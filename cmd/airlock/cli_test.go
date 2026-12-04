package main

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hugelgupf/p9/p9"

	"airlock/internal/capfs"
	"airlock/internal/policy"
	"airlock/internal/proto"
	"airlock/internal/vm"
)

func TestCheckGuestEnvName(t *testing.T) {
	for _, okName := range []string{"ANTHROPIC_MODEL", "FOO_1", "A"} {
		if err := CheckGuestEnvName(okName); err != nil {
			t.Fatalf("expected %q to pass, got %v", okName, err)
		}
	}
	for _, bad := range []string{
		"", "lower", "1ABC", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES",
		"HTTP_PROXY", "MY_PROXY", "PATH", "HOME", "NODE_OPTIONS", "PYTHONPATH",
	} {
		if err := CheckGuestEnvName(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestTrustedPath(t *testing.T) {
	tmp := t.TempDir()
	nmBin := filepath.Join(tmp, "node_modules", ".bin")
	if err := os.MkdirAll(nmBin, 0o755); err != nil {
		t.Fatal(err)
	}
	goodDir := filepath.Join(tmp, "goodbin")
	if err := os.MkdirAll(goodDir, 0o755); err != nil {
		t.Fatal(err)
	}
	vendorDir := filepath.Join(tmp, "Vendor", "bin")
	if err := os.MkdirAll(vendorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	linkToVendor := filepath.Join(tmp, "sneaky")
	if err := os.Symlink(vendorDir, linkToVendor); err != nil {
		t.Fatal(err)
	}

	raw := "::relative/dir:/tmp/../etc:" + nmBin + ":" + vendorDir + ":" + linkToVendor + ":" + goodDir
	got := trustedPath(raw)
	if got != goodDir {
		t.Fatalf("trustedPath = %q, want %q", got, goodDir)
	}
	if got := trustedPath("relative:node_modules/.bin"); got != "/usr/bin:/bin" {
		t.Fatalf("trustedPath fallback = %q, want /usr/bin:/bin", got)
	}
}

func TestSyncBuf(t *testing.T) {
	b := newSyncBuf(8)
	_, _ = b.Write([]byte("12345"))
	_, _ = b.Write([]byte("67890"))
	if got := string(b.Tail(8)); got != "34567890" {
		t.Fatalf("Tail = %q, want 34567890", got)
	}
	if got := string(b.Tail(3)); got != "890" {
		t.Fatalf("Tail(3) = %q, want 890", got)
	}
}

func TestLimitListener(t *testing.T) {
	rawLn := newPipeListener()
	ln := newLimitListener(rawLn, 2)
	defer ln.Close()

	var accepted []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			accepted = append(accepted, c)
			mu.Unlock()
		}
	}()

	c1, err := rawLn.Dial()
	if err != nil {
		t.Fatal(err)
	}
	c2, err := rawLn.Dial()
	if err != nil {
		t.Fatal(err)
	}
	c3, err := rawLn.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()

	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	count := len(accepted)
	mu.Unlock()
	if count != 2 {
		t.Fatalf("accepted = %d while 2 held, want 2", count)
	}

	_ = c1.Close()
	mu.Lock()
	if len(accepted) > 0 {
		_ = accepted[0].Close()
	}
	mu.Unlock()
	time.Sleep(30 * time.Millisecond)
	mu.Lock()
	count = len(accepted)
	mu.Unlock()
	if count != 3 {
		t.Fatalf("accepted = %d after release, want 3", count)
	}
	_ = c2.Close()
	mu.Lock()
	for _, ac := range accepted {
		_ = ac.Close()
	}
	mu.Unlock()
}

func TestPolicyCheckAndInit(t *testing.T) {
	tmpHome := t.TempDir()
	t.Setenv("HOME", tmpHome)
	t.Setenv("AIRLOCK_HOME", filepath.Join(tmpHome, "home"))
	t.Setenv("AIRLOCK_STATE", filepath.Join(tmpHome, "state"))
	t.Setenv("AIRLOCK_CACHE", filepath.Join(tmpHome, "cache"))

	proj := t.TempDir()
	if err := os.WriteFile(filepath.Join(proj, "package.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(proj, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(proj, "src", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if code := cmdPolicy([]string{"check", "--phase", "agent:code", "--project", proj, "write", "src/main.go"}); code != 0 {
		t.Fatalf("policy check src/main.go write = %d, want 0", code)
	}
	if code := cmdPolicy([]string{"check", "--phase", "agent:code", "--project", proj, "write", ".git/hooks/pre-commit"}); code != 1 {
		t.Fatalf("policy check .git write = %d, want 1", code)
	}
	if code := cmdPolicy([]string{"check", "--phase", "pkg:install", "--project", proj, "read", ".env"}); code != 1 {
		t.Fatalf("policy check .env read = %d, want 1", code)
	}

	// Place a symlink at airlock.toml pointing outside project; init must replace it, never follow it.
	outside := filepath.Join(t.TempDir(), "outside.toml")
	if err := os.WriteFile(outside, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(proj, "airlock.toml")); err != nil {
		t.Fatal(err)
	}
	if code := cmdInit([]string{"--project", proj, "--yes", "--force"}); code != 0 {
		t.Fatalf("cmdInit = %d, want 0", code)
	}
	gotOutside, err := os.ReadFile(outside)
	if err != nil || string(gotOutside) != "keep\n" {
		t.Fatalf("outside target modified via symlink: %q (%v)", gotOutside, err)
	}
	root, err := capfs.Open(proj)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	narrowed, ok, err := applyProjectNarrowing(root, mustDefaultPermit(t))
	if err != nil || !ok {
		t.Fatalf("applyProjectNarrowing = (%v, %v)", ok, err)
	}
	if len(narrowed.RegistryRoutes()) != 1 || narrowed.RegistryRoutes()[0].Registry != "npm" {
		t.Fatalf("expected only npm registry routes after init, got %+v", narrowed.RegistryRoutes())
	}
}

func mustDefaultPermit(t *testing.T) policy.Permit {
	t.Helper()
	p, err := policy.Parse(policy.DefaultPermitBytes())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type pipeListener struct {
	ch        chan net.Conn
	closeCh   chan struct{}
	closeOnce sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:      make(chan net.Conn, 16),
		closeCh: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce.Do(func() { close(l.closeCh) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr("pipe") }

func (l *pipeListener) Dial() (net.Conn, error) {
	c1, c2 := net.Pipe()
	select {
	case l.ch <- c2:
		return c1, nil
	case <-l.closeCh:
		_ = c1.Close()
		_ = c2.Close()
		return nil, net.ErrClosed
	}
}

// fakeMachine implements vm.Machine using in-memory net.Pipe listeners to simulate virtio-vsock ports.
type fakeMachine struct {
	mu        sync.Mutex
	listeners map[uint32]*pipeListener
	console   io.Writer
	stopCh    chan struct{}
	stopOnce  sync.Once
	runGuest  func(m *fakeMachine)
}

func newFakeMachine(cfg vm.Config, runGuest func(m *fakeMachine)) *fakeMachine {
	return &fakeMachine{
		listeners: make(map[uint32]*pipeListener),
		console:   cfg.Console,
		stopCh:    make(chan struct{}),
		runGuest:  runGuest,
	}
}

func (m *fakeMachine) ListenVsock(port uint32) (net.Listener, error) {
	ln := newPipeListener()
	m.mu.Lock()
	m.listeners[port] = ln
	m.mu.Unlock()
	return ln, nil
}

func (m *fakeMachine) DialPort(port uint32) (net.Conn, error) {
	m.mu.Lock()
	ln := m.listeners[port]
	m.mu.Unlock()
	return ln.Dial()
}

func (m *fakeMachine) Start() error {
	go m.runGuest(m)
	return nil
}

func (m *fakeMachine) Wait() error {
	<-m.stopCh
	return nil
}

func (m *fakeMachine) Stop() error {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	return nil
}

func (m *fakeMachine) Finish() {
	_ = m.Stop()
}

func setupFakeEnv(t *testing.T) (projDir, stateDir, homeDir string) {
	t.Helper()
	tmp := t.TempDir()
	homeDir = filepath.Join(tmp, "home")
	stateDir = filepath.Join(tmp, "state")
	cacheDir := filepath.Join(tmp, "cache")
	projDir = filepath.Join(tmp, "proj")
	if err := os.MkdirAll(homeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, f := range requiredAssets {
		if err := os.WriteFile(filepath.Join(homeDir, f), []byte("stub"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("AIRLOCK_HOME", homeDir)
	t.Setenv("AIRLOCK_STATE", stateDir)
	t.Setenv("AIRLOCK_CACHE", cacheDir)
	return projDir, stateDir, homeDir
}

func sendGuestExit(c net.Conn, code int32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], uint32(code))
	_ = proto.WriteFrame(c, proto.FrameType('X'), b[:])
}

func TestCmdRunLifecycleWithFakeVM(t *testing.T) {
	origNewMachine := newMachine
	t.Cleanup(func() { newMachine = origNewMachine })

	t.Run("normal run + 9p write + diff + rollback + verify + clean", func(t *testing.T) {
		projDir, _, _ := setupFakeEnv(t)
		if err := os.WriteFile(filepath.Join(projDir, "package.json"), []byte(`{"name":"x"}`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		newMachine = func(cfg vm.Config) (vm.Machine, error) {
			return newFakeMachine(cfg, func(m *fakeMachine) {
				defer m.Finish()
				fsConn, err := m.DialPort(proto.PortFS)
				if err != nil {
					return
				}
				p9c, err := p9.NewClient(fsConn)
				if err == nil {
					if rf, aerr := p9c.Attach("/"); aerr == nil {
						if _, pkg, werr := rf.Walk([]string{"package.json"}); werr == nil {
							if _, _, oerr := pkg.Open(p9.ReadWrite); oerr == nil {
								_, _ = pkg.WriteAt([]byte(`{"name":"y"}`+"\n"), 0)
							}
							_ = pkg.Close()
						}
						_ = rf.Close()
					}
					_ = p9c.Close()
				}
				ctl, err := m.DialPort(proto.PortCtl)
				if err != nil {
					return
				}
				defer ctl.Close()
				_, payload, _ := proto.ReadFrame(ctl)
				req, _ := proto.DecodeRequest(payload)
				for off := int64(0); off < req.SeedLen; {
					_, sp, rerr := proto.ReadFrame(ctl)
					if rerr != nil {
						break
					}
					off += int64(len(sp))
				}
				go func() {
					for {
						if _, _, rerr := proto.ReadFrame(ctl); rerr != nil {
							return
						}
					}
				}()
				_ = proto.WriteFrame(ctl, proto.FrameType('O'), []byte("ok\x1b[31m\n"))
				sendGuestExit(ctl, 7)
			}), nil
		}

		if code := cmdRun([]string{"--project", projDir, "--", "pnpm", "install"}); code != 7 {
			t.Fatalf("cmdRun exit = %d, want 7", code)
		}
		got, err := os.ReadFile(filepath.Join(projDir, "package.json"))
		if err != nil || string(got) != `{"name":"y"}`+"\n" {
			t.Fatalf("package.json after run = %q (%v)", got, err)
		}
		if code := cmdVerify([]string{"--project", projDir}); code != 0 {
			t.Fatalf("cmdVerify = %d, want 0", code)
		}
		if code := cmdDiff([]string{"--project", projDir}); code != 0 {
			t.Fatalf("cmdDiff = %d, want 0", code)
		}
		if code := cmdRollback([]string{"--project", projDir}); code != 0 {
			t.Fatalf("cmdRollback = %d, want 0", code)
		}
		got, err = os.ReadFile(filepath.Join(projDir, "package.json"))
		if err != nil || string(got) != `{"name":"x"}`+"\n" {
			t.Fatalf("package.json after rollback = %q (%v)", got, err)
		}
		if code := cmdClean([]string{"--project", projDir, "--keep", "1", "--yes"}); code != 0 {
			t.Fatalf("cmdClean = %d, want 0", code)
		}
	})

	t.Run("canary kill exits 137", func(t *testing.T) {
		projDir, _, _ := setupFakeEnv(t)
		if err := os.WriteFile(filepath.Join(projDir, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		newMachine = func(cfg vm.Config) (vm.Machine, error) {
			return newFakeMachine(cfg, func(m *fakeMachine) {
				defer m.Finish()
				fsConn, err := m.DialPort(proto.PortFS)
				if err != nil {
					return
				}
				if p9c, err := p9.NewClient(fsConn); err == nil {
					if rf, err := p9c.Attach("/"); err == nil {
						if _, envF, err := rf.Walk([]string{".env"}); err == nil {
							_, _, _ = envF.Open(p9.ReadOnly)
							_ = envF.Close()
						}
						_ = rf.Close()
					}
					_ = p9c.Close()
				}
			}), nil
		}
		if code := cmdRun([]string{"--project", projDir, "--phase", "pkg:install", "--", "pnpm", "install"}); code != 137 {
			t.Fatalf("canary kill exit = %d, want 137", code)
		}
	})

	t.Run("ttl expires with exit 124", func(t *testing.T) {
		projDir, _, _ := setupFakeEnv(t)
		newMachine = func(cfg vm.Config) (vm.Machine, error) {
			return newFakeMachine(cfg, func(m *fakeMachine) {
				<-m.stopCh
			}), nil
		}
		if code := cmdRun([]string{"--project", projDir, "--ttl", "40ms", "--", "pnpm", "install"}); code != 124 {
			t.Fatalf("ttl exit = %d, want 124", code)
		}
	})

	t.Run("lost VM exits 125", func(t *testing.T) {
		projDir, _, _ := setupFakeEnv(t)
		newMachine = func(cfg vm.Config) (vm.Machine, error) {
			return newFakeMachine(cfg, func(m *fakeMachine) {
				if cfg.Console != nil {
					_, _ = io.WriteString(cfg.Console, "kernel panic\n")
				}
				m.Finish()
			}), nil
		}
		if code := cmdRun([]string{"--project", projDir, "--", "pnpm", "install"}); code != 125 {
			t.Fatalf("lost VM exit = %d, want 125", code)
		}
	})

	_ = errors.New
}
