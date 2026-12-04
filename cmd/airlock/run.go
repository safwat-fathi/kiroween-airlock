package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hugelgupf/p9/p9"
	"golang.org/x/sys/unix"

	"airlock/internal/audit"
	"airlock/internal/capfs"
	"airlock/internal/egress"
	"airlock/internal/journal"
	"airlock/internal/p9fs"
	"airlock/internal/policy"
	"airlock/internal/proto"
	"airlock/internal/quota"
	"airlock/internal/vm"
)

const placeholderKey = "airlock-placeholder-not-a-real-key"

var newMachine = func(cfg vm.Config) (vm.Machine, error) {
	return vm.New(cfg)
}

type envList []string

func (e *envList) String() string { return strings.Join(*e, ",") }
func (e *envList) Set(v string) error {
	*e = append(*e, v)
	return nil
}

func baseName(p string) string {
	return filepath.Base(p)
}

func pkgCacheDir() string {
	if env := os.Getenv("AIRLOCK_CACHE"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".cache", "airlock", "pkg")
}

func defaultProviderPathPrefixes() map[string][]string {
	return map[string][]string{
		"anthropic":   {"/v1"},
		"claude":      {"/v1"},
		"openrouter":  {"/v1"},
		"meta":        {"/v1"},
		"google":      {"/v1beta"},
		"opencode-go": {"/v1"},
	}
}

func defaultPkgKindAliases() map[string]string {
	return map[string]string{
		"files-pypi":  "pypi-files",
		"gh-zip":      "packagist-api",
		"gh-codeload": "packagist-dist",
	}
}

func cmdRun(args []string) int {
	setupCfg := loadSetupConfig()
	fsFlags := flag.NewFlagSet("run", flag.ContinueOnError)
	phaseFlag := fsFlags.String("phase", "", "phase (pkg:install or agent:code)")
	projectFlag := fsFlags.String("project", ".", "project directory")
	permitFlag := fsFlags.String("permit", "", "permit file path")
	imageFlag := fsFlags.String("image", "", "override rootfs.img path")
	ttlFlag := fsFlags.String("ttl", setupCfg.TTL, "session timeout duration")
	cpusFlag := fsFlags.Uint("cpus", setupCfg.CPUs, "VM vCPUs")
	memFlag := fsFlags.Uint64("mem", setupCfg.MemMiB, "VM memory MiB")
	consoleFlag := fsFlags.Bool("console", false, "print sanitized VM console output")
	rawFlag := fsFlags.Bool("raw", false, "force non-tty mode (refused when stdout is a terminal)")
	routeFlag := fsFlags.String("route", "", "Factotum provider route for claude")
	stdinFlag := fsFlags.Bool("stdin", false, "forward stdin to guest in non-tty mode")
	ttyFlag := fsFlags.Bool("tty", false, "allocate a guest PTY (default when stdin & stdout are ttys)")
	var extraEnvs envList
	fsFlags.Var(&extraEnvs, "env", "extra K=V guest env var (repeatable)")
	if err := fsFlags.Parse(args); err != nil {
		return 2
	}
	guestArgv := fsFlags.Args()
	if len(guestArgv) == 0 {
		fmt.Fprintln(os.Stderr, "airlock run: expected command after options (e.g. airlock run -- pnpm install)")
		return 2
	}

	ttySet := false
	fsFlags.Visit(func(f *flag.Flag) {
		if f.Name == "tty" {
			ttySet = true
		}
	})

	stdinIsTTY := isTerminal(os.Stdin)
	stdoutIsTTY := isTerminal(os.Stdout)
	if *rawFlag && stdoutIsTTY {
		fmt.Fprintln(os.Stderr, "airlock run: --raw is refused when stdout is a terminal")
		return 2
	}
	useTTY := stdinIsTTY && stdoutIsTTY
	if ttySet {
		if *ttyFlag && (!stdinIsTTY || !stdoutIsTTY) {
			fmt.Fprintln(os.Stderr, "airlock run: --tty requires stdin and stdout to be terminals")
			return 2
		}
		useTTY = *ttyFlag
	}
	if *rawFlag {
		useTTY = false
	}

	ph := policy.PkgInstall
	if *phaseFlag != "" {
		parsed, err := policy.ParsePhase(*phaseFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
			return 2
		}
		ph = parsed
	} else if base := baseName(guestArgv[0]); base == "claude" || base == "opencode" {
		ph = policy.AgentCode
	}

	parsedExtraEnv := make(map[string]string, len(extraEnvs))
	for _, kv := range extraEnvs {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			fmt.Fprintf(os.Stderr, "airlock run: invalid --env %q (expected K=V)\n", kv)
			return 2
		}
		if err := CheckGuestEnvName(k); err != nil {
			fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
			return 2
		}
		if len(v) > 1000 {
			fmt.Fprintf(os.Stderr, "airlock run: --env %s value exceeds 1000 bytes\n", k)
			return 2
		}
		for i := 0; i < len(v); i++ {
			if v[i] < 0x20 || v[i] == 0x7f {
				fmt.Fprintf(os.Stderr, "airlock run: --env %s contains control byte\n", k)
				return 2
			}
		}
		parsedExtraEnv[k] = v
	}

	// 1. Mandatory host kernel confinement self-test before serving anything.
	if err := capfs.SelfTest(); err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: confinement self-test failed: %v\n", err)
		return 1
	}

	// 2. Locate guest assets and resolve project.
	assetDir, err := resolveAssets()
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	kernelPath := filepath.Join(assetDir, "Image")
	initrdPath := filepath.Join(assetDir, "initramfs.gz")
	rootfsPath := filepath.Join(assetDir, "rootfs.img")
	if *imageFlag != "" {
		rootfsPath = *imageFlag
	}

	realProj, err := resolveProjectDir(*projectFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	root, err := capfs.Open(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	defer root.Close()

	// 3. Load host permit and apply per-project narrowing.
	basePermit, decOpts, initialNotices, err := loadPolicy(realProj, *permitFlag, root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	permit, _, err := applyProjectNarrowing(root, basePermit)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	if cmdBase := baseName(guestArgv[0]); cmdBase == "claude" || cmdBase == "opencode" {
		if !slices.Contains(permit.Agents(), cmdBase) {
			fmt.Fprintf(os.Stderr, "airlock run: agent %q is not allowed by policy/airlock.toml\n", cmdBase)
			return 1
		}
	}

	decider, err := permit.Decider(decOpts...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	limits, err := permit.LimitsFor(ph)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}

	ttlDur := 10 * time.Minute
	if useTTY {
		ttlDur = 12 * time.Hour
	}
	if *ttlFlag != "" {
		d, derr := time.ParseDuration(*ttlFlag)
		if derr != nil || d <= 0 {
			fmt.Fprintf(os.Stderr, "airlock run: invalid --ttl %q\n", *ttlFlag)
			return 2
		}
		ttlDur = d
	}
	if limits.SessionSeconds > 0 && time.Duration(limits.SessionSeconds)*time.Second < ttlDur {
		ttlDur = time.Duration(limits.SessionSeconds) * time.Second
	}

	// 4. Acquire per-project lock and create session state dir.
	stateDir, err := ensureProjectStateDir(realProj)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	lockFile, err := acquireLock(stateDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	defer lockFile.Close()

	sessID := fmt.Sprintf("%s-%d", time.Now().UTC().Format("20060102T150405.000Z"), os.Getpid())
	sessDir := filepath.Join(stateDir, "sessions", sessID)
	budget := quota.New(limits.WriteBudgetBytes)
	j, err := journal.Open(root, sessDir, permit, budget)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: open journal: %v\n", err)
		return 1
	}
	defer j.Close()

	auditPath := filepath.Join(sessDir, "audit.jsonl")
	auditLog, err := audit.Create(auditPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "airlock run: create audit log: %v\n", err)
		return 1
	}
	auditLog.SetLimit(256 << 20)

	// 5. Clone rootfs image into a temporary directory (deleted on exit).
	// airlock:allow-host-fs creating private temp dir for per-run rootfs APFS clone outside project
	runTmp, err := os.MkdirTemp("", "airlock-run-*")
	if err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: %v\n", err)
		return 1
	}
	defer func() {
		// airlock:allow-host-fs cleaning temporary run directory outside project
		_ = os.RemoveAll(runTmp)
	}()

	clonedDisk := filepath.Join(runTmp, "rootfs.img")
	if err := cloneDiskImage(rootfsPath, clonedDisk); err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: clone rootfs: %v\n", err)
		return 1
	}

	var noticesMu sync.Mutex
	notices := initialNotices
	addNotice := func(s string) {
		noticesMu.Lock()
		notices = append(notices, s)
		noticesMu.Unlock()
	}
	snapshotNotices := func() []string {
		noticesMu.Lock()
		defer noticesMu.Unlock()
		return slices.Clone(notices)
	}

	// 6. Select Factotum route and narrow egress permit for claude if single-route.
	servedPermit := permit
	selectedRoute := ""
	if ph == policy.AgentCode {
		var rerr error
		selectedRoute, rerr = selectRoute(permit, *routeFlag, baseName(guestArgv[0]))
		if rerr != nil {
			_ = auditLog.Close()
			fmt.Fprintf(os.Stderr, "airlock run: %v\n", rerr)
			return 1
		}
		if selectedRoute != "" && baseName(guestArgv[0]) != "opencode" {
			if np, nerr := policy.Narrow(permit, []byte(fmt.Sprintf("providers = [%q]\n", selectedRoute))); nerr == nil {
				servedPermit = np
			}
			addNotice("airlock: model route: " + selectedRoute)
		}
	}

	// Build guest env and seed.
	guestEnv := buildGuestEnv(ph, servedPermit, selectedRoute, useTTY, parsedExtraEnv)
	finalArgv := slices.Clone(guestArgv)
	if ph == policy.AgentCode && len(servedPermit.MCPServers()) > 0 {
		var mcpNotices []string
		var merr error
		finalArgv, mcpNotices, merr = wireMCP(finalArgv, guestEnv, servedPermit.MCPServers())
		if merr != nil {
			_ = auditLog.Close()
			fmt.Fprintf(os.Stderr, "airlock run: mcp wiring: %v\n", merr)
			return 1
		}
		for _, mn := range mcpNotices {
			addNotice(mn)
		}
	}

	seedBytes, err := buildHomeSeed(ph, setupCfg, servedPermit)
	if err != nil {
		addNotice("warning: home seed skipped: " + err.Error())
		seedBytes = nil
	}

	var halted atomic.Bool
	var canaryKilled atomic.Bool
	var timedOut atomic.Bool
	var auditFailed atomic.Bool
	var machineRef atomic.Pointer[vm.Machine]

	triggerStop := func() {
		halted.Store(true)
		if mp := machineRef.Load(); mp != nil {
			_ = (*mp).Stop()
		}
	}

	appendAudit := func(phaseStr, op, target, decision, detail string) {
		if err := auditLog.Append(audit.Record{
			Time:     time.Now().UTC(),
			Phase:    phaseStr,
			Op:       op,
			Path:     target,
			Decision: decision,
			Detail:   detail,
		}); err != nil {
			if !auditFailed.Swap(true) {
				fmt.Fprintf(os.Stderr, "airlock: audit write failed (%v); halting session\n", err)
			}
			triggerStop()
		}
	}

	// 7. Construct p9fs, egress, and VM.
	p9Srv, err := p9fs.New(p9fs.Config{
		Root:    root,
		Permit:  permit,
		Decider: decider,
		Phase:   func() policy.Phase { return ph },
		Emit: func(ev p9fs.Event) {
			appendAudit(phaseString(ev.Phase), ev.Op, ev.Path, ev.Decision, ev.Detail)
		},
		OnCanary: func(ev p9fs.Event) {
			act := permit.CanaryAction(ph)
			if act == policy.CanaryKill {
				canaryKilled.Store(true)
				addNotice(fmt.Sprintf("airlock: canary triggered on %s -> killing VM", proto.OneLine(ev.Path)))
				triggerStop()
			} else {
				addNotice(fmt.Sprintf("airlock: canary alert on %s", proto.OneLine(ev.Path)))
			}
		},
		Journal: j,
		Budget:  budget,
		Halted:  func() bool { return halted.Load() },
	})
	if err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: p9fs: %v\n", err)
		return 1
	}

	egressHandler := egress.New(egress.Config{
		Permit:   servedPermit,
		Phase:    ph,
		PkgProxy: ph == policy.PkgInstall,
		Halted:   func() bool { return halted.Load() },
		Emit: func(ev egress.Event) {
			appendAudit(phaseString(ev.Phase), ev.Component, ev.Target, ev.Decision, ev.Detail)
		},
		PkgCacheDir:          pkgCacheDir(),
		PkgCacheMax:          4 << 30,
		ProviderPathPrefixes: defaultProviderPathPrefixes(),
		PkgKindAliases:       defaultPkgKindAliases(),
	})

	consoleBuf := newSyncBuf(defaultConsoleMaxBytes)
	var consoleWriter io.Writer = consoleBuf
	if *consoleFlag {
		consoleWriter = io.MultiWriter(consoleBuf, sanitizedWriter{w: os.Stderr})
	}

	machine, err := newMachine(vm.Config{
		Kernel:  kernelPath,
		Initrd:  initrdPath,
		Cmdline: "console=hvc0 rdinit=/init quiet airlock.rootfs airlock.run airlock.cache=loose",
		CPUs:    *cpusFlag,
		MemMiB:  *memFlag,
		Console: consoleWriter,
		Disk:    clonedDisk,
	})
	if err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: vm: %v\n", err)
		return 1
	}
	machineRef.Store(&machine)

	fsLn, err := machine.ListenVsock(proto.PortFS)
	if err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: vsock %d: %v\n", proto.PortFS, err)
		return 1
	}
	defer fsLn.Close()

	ctlLn, err := machine.ListenVsock(proto.PortCtl)
	if err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: vsock %d: %v\n", proto.PortCtl, err)
		return 1
	}
	defer ctlLn.Close()

	proxyLnRaw, err := machine.ListenVsock(proto.PortProxy)
	if err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: vsock %d: %v\n", proto.PortProxy, err)
		return 1
	}
	proxyLn := newLimitListener(proxyLnRaw, maxProxyConns)
	defer proxyLn.Close()

	// Serve 9P (serveOnce: accept one guest mount connection, then close listener).
	go func() {
		conn, aerr := fsLn.Accept()
		_ = fsLn.Close()
		if aerr != nil {
			return
		}
		defer conn.Close()
		_ = p9.NewServer(p9Srv.Attacher()).Handle(conn, conn)
	}()

	// Serve HTTP proxy over vsock PortProxy.
	httpSrv := &http.Server{Handler: egressHandler}
	go func() { _ = httpSrv.Serve(proxyLn) }()
	defer httpSrv.Close()

	if !useTTY {
		for _, n := range snapshotNotices() {
			fmt.Fprintln(os.Stderr, proto.Sanitize(n))
		}
	}

	if err := machine.Start(); err != nil {
		_ = auditLog.Close()
		fmt.Fprintf(os.Stderr, "airlock run: start VM: %v\n", err)
		return 1
	}

	// TTL & signal handling.
	ttlTimer := time.AfterFunc(ttlDur, func() {
		timedOut.Store(true)
		triggerStop()
	})
	defer ttlTimer.Stop()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, unix.SIGINT, unix.SIGTERM, unix.SIGHUP)
	defer signal.Stop(sigCh)
	go func() {
		for range sigCh {
			triggerStop()
		}
	}()

	// Control channel session.
	rows, cols := 24, 80
	var restoreTTY func()
	var stopWinch func()
	if useTTY {
		rows, cols = terminalSize(os.Stdin)
		var rerr error
		restoreTTY, rerr = makeRawTerminal(os.Stdin)
		if rerr == nil {
			defer restoreTTY()
		}
	}

	var guestExit atomic.Int32
	var gotExitFrame atomic.Bool
	ctlDone := make(chan struct{})

	go func() {
		defer close(ctlDone)
		conn, aerr := ctlLn.Accept()
		_ = ctlLn.Close()
		if aerr != nil {
			return
		}
		defer conn.Close()

		var writeMu sync.Mutex
		req := proto.Request{
			Argv:    finalArgv,
			Dir:     "/workspace",
			Env:     guestEnv,
			TTY:     useTTY,
			Rows:    rows,
			Cols:    cols,
			SeedLen: int64(len(seedBytes)),
		}
		reqBytes, rerr := proto.EncodeRequest(req)
		if rerr != nil {
			return
		}
		writeMu.Lock()
		werr := proto.WriteFrame(conn, proto.FrameType('R'), reqBytes)
		writeMu.Unlock()
		if werr != nil {
			return
		}
		// Send seed chunks.
		for off := 0; off < len(seedBytes); off += proto.MaxFrame {
			end := off + proto.MaxFrame
			if end > len(seedBytes) {
				end = len(seedBytes)
			}
			writeMu.Lock()
			serr := proto.WriteFrame(conn, proto.FrameType('S'), seedBytes[off:end])
			writeMu.Unlock()
			if serr != nil {
				return
			}
		}

		if useTTY {
			stopWinch = watchSIGWINCH(os.Stdin, conn, &writeMu)
		}

		// Forward host stdin if TTY or --stdin; otherwise send StdinEOF asynchronously.
		if useTTY || *stdinFlag {
			go func() {
				buf := make([]byte, 32*1024)
				for {
					nr, rerr := os.Stdin.Read(buf)
					if nr > 0 {
						writeMu.Lock()
						_ = proto.WriteFrame(conn, proto.FrameType('I'), buf[:nr])
						writeMu.Unlock()
					}
					if rerr != nil {
						if !useTTY {
							writeMu.Lock()
							_ = proto.WriteFrame(conn, proto.FrameType('Z'), nil)
							writeMu.Unlock()
						}
						return
					}
				}
			}()
		} else {
			go func() {
				writeMu.Lock()
				_ = proto.WriteFrame(conn, proto.FrameType('Z'), nil)
				writeMu.Unlock()
			}()
		}

		var termFilter *proto.TermFilter
		if useTTY {
			termFilter = proto.NewTermFilter()
		}

		for {
			ft, payload, rerr := proto.ReadFrame(conn)
			if rerr != nil {
				return
			}
			switch ft {
			case proto.FrameType('O'):
				if useTTY {
					_, _ = os.Stdout.Write(termFilter.Filter(payload))
				} else if *rawFlag {
					_, _ = os.Stdout.Write(payload)
				} else {
					_, _ = os.Stdout.WriteString(proto.Sanitize(string(payload)))
				}
			case proto.FrameType('E'):
				// stderr is always sanitized even with --raw.
				_, _ = os.Stderr.WriteString(proto.Sanitize(string(payload)))
			case proto.FrameType('X'):
				if len(payload) == 4 {
					code := int32(binary.BigEndian.Uint32(payload))
					guestExit.Store(code)
					gotExitFrame.Store(true)
				}
				return
			}
		}
	}()

	vmWaitErr := machine.Wait()
	_ = ctlLn.Close()
	_ = fsLn.Close()
	<-ctlDone
	if stopWinch != nil {
		stopWinch()
	}
	if restoreTTY != nil {
		restoreTTY()
	}
	if useTTY {
		for _, n := range snapshotNotices() {
			fmt.Fprintln(os.Stderr, proto.Sanitize(n))
		}
	}

	_ = auditLog.Close()
	if _, _, verr := audit.Verify(auditPath); verr != nil {
		fmt.Fprintf(os.Stderr, "airlock: audit verification failed: %v\n", verr)
	}

	var code int
	switch {
	case canaryKilled.Load():
		code = 137
	case timedOut.Load():
		fmt.Fprintf(os.Stderr, "airlock: timed out after %s\n", ttlDur)
		code = 124
	case gotExitFrame.Load():
		code = int(guestExit.Load())
	default:
		tail := proto.Sanitize(string(consoleBuf.Tail(2000)))
		if vmWaitErr != nil {
			fmt.Fprintf(os.Stderr, "airlock: VM lost (%v)\n", vmWaitErr)
		} else {
			fmt.Fprintln(os.Stderr, "airlock: VM stopped without exit frame")
		}
		if tail != "" {
			fmt.Fprintln(os.Stderr, tail)
		}
		code = 125
	}

	fmt.Fprintf(os.Stderr, "airlock: session %s exit=%d\n", sessID, code)
	return code
}

type sanitizedWriter struct {
	w io.Writer
}

func (s sanitizedWriter) Write(p []byte) (int, error) {
	_, err := io.WriteString(s.w, proto.Sanitize(string(p)))
	return len(p), err
}

func cloneDiskImage(src, dst string) error {
	cmd := exec.Command("/bin/cp", "-c", src, dst)
	if err := cmd.Run(); err == nil {
		return nil
	}
	return exec.Command("/bin/cp", src, dst).Run()
}

func phaseString(ph policy.Phase) string {
	switch ph {
	case policy.PkgInstall:
		return "pkg:install"
	case policy.AgentCode:
		return "agent:code"
	default:
		return "unknown"
	}
}

func selectRoute(permit policy.Permit, explicit, cmdName string) (string, error) {
	routes := permit.ProviderRoutes()
	if explicit != "" {
		for _, rt := range routes {
			if rt.Provider == explicit {
				return explicit, nil
			}
		}
		return "", fmt.Errorf("route %q is not enabled in policy", explicit)
	}
	if cmdName == "opencode" {
		return "", nil
	}
	for _, rt := range routes {
		if secretExists(rt.Credential) {
			return rt.Provider, nil
		}
	}
	for _, rt := range routes {
		if rt.Provider == "anthropic" {
			return rt.Provider, nil
		}
	}
	if len(routes) == 1 {
		return routes[0].Provider, nil
	}
	return "", nil
}

func secretExists(ref string) bool {
	if strings.HasPrefix(ref, "env:") {
		return os.Getenv(strings.TrimPrefix(ref, "env:")) != ""
	}
	if strings.HasPrefix(ref, "keychain:") {
		svc := strings.TrimPrefix(ref, "keychain:")
		var buf bytes.Buffer
		cmd := exec.Command("/usr/bin/security", "find-generic-password", "-s", svc)
		cmd.Stdout = &buf
		cmd.Stderr = &buf
		return cmd.Run() == nil
	}
	return false
}

func buildGuestEnv(ph policy.Phase, permit policy.Permit, selectedRoute string, useTTY bool, extra map[string]string) map[string]string {
	env := map[string]string{
		"PATH":               "/usr/local/bin:/usr/bin:/bin:/sbin:/usr/sbin",
		"HOME":               "/root",
		"XDG_CONFIG_HOME":    "/root/.config",
		"XDG_DATA_HOME":      "/root/.local/share",
		"XDG_CACHE_HOME":     "/root/.cache",
		"TMPDIR":             "/tmp",
		"MYPY_CACHE_DIR":     "/tmp/.mypy_cache",
		"TERM":               "dumb",
		"PWD":                "/workspace",
		"HTTP_PROXY":         "http://" + proto.ProxyListen,
		"HTTPS_PROXY":        "http://" + proto.ProxyListen,
		"http_proxy":         "http://" + proto.ProxyListen,
		"https_proxy":        "http://" + proto.ProxyListen,
		"NO_PROXY":           "127.0.0.1,localhost",
		"no_proxy":           "127.0.0.1,localhost",
		"NODE_USE_ENV_PROXY": "1",
	}
	if useTTY {
		env["TERM"] = "xterm-256color"
		env["LANG"] = "C.UTF-8"
		if ct := os.Getenv("COLORTERM"); ct == "truecolor" || ct == "24bit" {
			env["COLORTERM"] = ct
		}
	}
	if ph == policy.PkgInstall {
		env["NPM_CONFIG_REGISTRY"] = "http://" + proto.ProxyListen + "/pkg/npm"
		env["npm_config_registry"] = "http://" + proto.ProxyListen + "/pkg/npm"
		env["pnpm_config_registry"] = "http://" + proto.ProxyListen + "/pkg/npm"
		env["PIP_INDEX_URL"] = "http://" + proto.ProxyListen + "/pkg/pypi/simple"
		env["PIP_TRUSTED_HOST"] = "127.0.0.1"
		env["COMPOSER_ALLOW_SUPERUSER"] = "1"
	} else if ph == policy.AgentCode {
		env["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"] = "1"
		env["DISABLE_AUTOUPDATER"] = "1"
		env["OPENCODE_DISABLE_AUTOUPDATE"] = "1"
		env["OPENCODE_DISABLE_MODELS_FETCH"] = "1"
		env["OPENCODE_DISABLE_LSP_DOWNLOAD"] = "1"
		env["OPENCODE_DISABLE_DEFAULT_PLUGINS"] = "1"
		env["OPENCODE_DISABLE_TERMINAL_TITLE"] = "1"

		for _, rt := range permit.ProviderRoutes() {
			base := "http://" + proto.ProxyListen + strings.TrimSuffix(rt.Prefix, "/")
			key := "AIRLOCK_ROUTE_" + strings.ToUpper(strings.ReplaceAll(rt.Provider, "-", "_"))
			env[key] = base
			if rt.Provider == selectedRoute || selectedRoute == "" {
				if rt.Provider == "anthropic" {
					env["ANTHROPIC_BASE_URL"] = base
					env["ANTHROPIC_API_KEY"] = placeholderKey
				} else if rt.Provider == "claude" {
					env["ANTHROPIC_BASE_URL"] = base
					env["CLAUDE_CODE_OAUTH_TOKEN"] = placeholderKey
					env["ANTHROPIC_API_KEY"] = ""
				} else if rt.Provider == "openrouter" {
					env["ANTHROPIC_BASE_URL"] = base
					env["ANTHROPIC_AUTH_TOKEN"] = placeholderKey
					env["ANTHROPIC_API_KEY"] = ""
				}
			}
		}
	}
	for k, v := range extra {
		env[k] = v
	}
	return env
}
