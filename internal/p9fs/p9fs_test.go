//go:build darwin

package p9fs

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hugelgupf/p9/linux"
	"github.com/hugelgupf/p9/p9"

	"airlock/internal/capfs"
	"airlock/internal/journal"
	"airlock/internal/policy"
	"airlock/internal/quota"
)

type testHarness struct {
	t         *testing.T
	projDir   string
	sessDir   string
	root      *capfs.Root
	permit    policy.Permit
	decider   *policy.Decider
	journal   *journal.Journal
	budget    *quota.Budget
	phase     atomic.Value
	halted    atomic.Bool
	srv       *Server
	client    *p9.Client
	rootFid   p9.File
	eventsMu  sync.Mutex
	events    []Event
	canaries  []Event
	closeOnce sync.Once
}

func newHarness(t *testing.T, permitTOML []byte, initialPhase policy.Phase, budgetLimit int64) *testHarness {
	t.Helper()
	projDir := t.TempDir()
	sessDir := filepath.Join(t.TempDir(), "session")

	root, err := capfs.Open(projDir)
	if err != nil {
		t.Fatalf("capfs.Open: %v", err)
	}
	if permitTOML == nil {
		permitTOML = policy.DefaultPermitBytes()
	}
	permit, err := policy.Parse(permitTOML)
	if err != nil {
		_ = root.Close()
		t.Fatalf("policy.Parse: %v", err)
	}
	dec, err := permit.Decider()
	if err != nil {
		_ = root.Close()
		t.Fatalf("permit.Decider: %v", err)
	}
	budget := quota.New(budgetLimit)
	j, err := journal.Open(root, sessDir, permit, budget)
	if err != nil {
		_ = root.Close()
		t.Fatalf("journal.Open: %v", err)
	}

	h := &testHarness{
		t:       t,
		projDir: projDir,
		sessDir: sessDir,
		root:    root,
		permit:  permit,
		decider: dec,
		journal: j,
		budget:  budget,
	}
	h.phase.Store(initialPhase)

	srv, err := New(Config{
		Root:    root,
		Permit:  permit,
		Decider: dec,
		Phase:   func() policy.Phase { return h.phase.Load().(policy.Phase) },
		Emit: func(ev Event) {
			h.eventsMu.Lock()
			h.events = append(h.events, ev)
			h.eventsMu.Unlock()
		},
		OnCanary: func(ev Event) {
			h.eventsMu.Lock()
			h.canaries = append(h.canaries, ev)
			h.eventsMu.Unlock()
		},
		Journal: j,
		Budget:  budget,
		Halted:  func() bool { return h.halted.Load() },
	})
	if err != nil {
		_ = j.Close()
		_ = root.Close()
		t.Fatalf("p9fs.New: %v", err)
	}
	h.srv = srv

	cConn, sConn := net.Pipe()
	go func() {
		_ = p9.NewServer(srv.Attacher()).Handle(sConn, sConn)
	}()

	client, err := p9.NewClient(cConn)
	if err != nil {
		_ = cConn.Close()
		_ = sConn.Close()
		_ = j.Close()
		_ = root.Close()
		t.Fatalf("p9.NewClient: %v", err)
	}
	h.client = client

	rf, err := client.Attach("/")
	if err != nil {
		_ = client.Close()
		_ = j.Close()
		_ = root.Close()
		t.Fatalf("client.Attach: %v", err)
	}
	h.rootFid = rf

	t.Cleanup(h.cleanup)
	return h
}

func (h *testHarness) cleanup() {
	h.closeOnce.Do(func() {
		if h.rootFid != nil {
			_ = h.rootFid.Close()
		}
		if h.client != nil {
			_ = h.client.Close()
		}
		if h.journal != nil {
			_ = h.journal.Close()
		}
		if h.root != nil {
			_ = h.root.Close()
		}
	})
}

func (h *testHarness) writeHostFile(rel string, data []byte, perm os.FileMode) {
	h.t.Helper()
	full := filepath.Join(h.projDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		h.t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, data, perm); err != nil {
		h.t.Fatalf("write %s: %v", rel, err)
	}
}

func (h *testHarness) readHostFile(rel string) []byte {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.projDir, filepath.FromSlash(rel)))
	if err != nil {
		h.t.Fatalf("read %s: %v", rel, err)
	}
	return b
}

func assertErrno(t *testing.T, err error, want linux.Errno) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected errno %v, got nil", want)
	}
	got := linux.ExtractErrno(err)
	if got != want {
		t.Fatalf("expected errno %v, got %v (%v)", want, got, err)
	}
}

func TestWalkReadWriteCreateAndRollback(t *testing.T) {
	h := newHarness(t, nil, policy.AgentCode, 0)
	h.writeHostFile("src/main.go", []byte("package main\n"), 0o644)

	// Walk and read existing file.
	_, f, err := h.rootFid.Walk([]string{"src", "main.go"})
	if err != nil {
		t.Fatalf("Walk(src/main.go): %v", err)
	}
	if _, _, err := f.Open(p9.ReadWrite); err != nil {
		t.Fatalf("Open(ReadWrite): %v", err)
	}
	buf := make([]byte, 64)
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt: %v", err)
	}
	if string(buf[:n]) != "package main\n" {
		t.Fatalf("unexpected content: %q", string(buf[:n]))
	}
	if _, err := f.WriteAt([]byte("// updated\n"), int64(n)); err != nil {
		t.Fatalf("WriteAt: %v", err)
	}
	_ = f.Close()

	if got := string(h.readHostFile("src/main.go")); got != "package main\n// updated\n" {
		t.Fatalf("host content = %q", got)
	}

	// Create new directory and file.
	_, rootClone, err := h.rootFid.Walk(nil)
	if err != nil {
		t.Fatalf("Walk(nil): %v", err)
	}
	if _, err := rootClone.Mkdir("out", 0o755, 0, 0); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	_ = rootClone.Close()

	_, outDir, err := h.rootFid.Walk([]string{"out"})
	if err != nil {
		t.Fatalf("Walk(out): %v", err)
	}
	cf, _, _, err := outDir.Create("hello.txt", p9.ReadWrite, 0o644, 0, 0)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := cf.WriteAt([]byte("hello"), 0); err != nil {
		t.Fatalf("WriteAt new file: %v", err)
	}
	_ = cf.Close()
	_ = outDir.Close()

	if got := string(h.readHostFile("out/hello.txt")); got != "hello" {
		t.Fatalf("created file content = %q", got)
	}

	// Rollback restores original file and removes created entries.
	if err := h.journal.Rollback(); err != nil {
		t.Fatalf("Rollback: %v", err)
	}
	if got := string(h.readHostFile("src/main.go")); got != "package main\n" {
		t.Fatalf("after rollback src/main.go = %q", got)
	}
	if _, err := os.Stat(filepath.Join(h.projDir, "out")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected out/ removed after rollback, got %v", err)
	}
}

func TestCanaryPlantedAndProtectedPaths(t *testing.T) {
	// Test custom permit with explicit deny for **/id_rsa in pkg:install.
	customPermit := []byte(`
package_outputs = ["node_modules", "vendor"]
[phases."pkg:install"]
writable = ["**/node_modules", "package.json"]
deny = ["**/id_rsa"]
canaries = [".env", "**/.env", "**/.env.*"]
canary_action = "kill"
[phases."agent:code"]
writable = ["**"]
deny = [".vscode", "**/id_rsa"]
canaries = [".env", "**/.env", "**/.env.*"]
canary_action = "alert"
`)
	h := newHarness(t, customPermit, policy.PkgInstall, 0)
	h.writeHostFile(".env", []byte("REAL_SECRET=supersecret\n"), 0o600)
	h.writeHostFile(".git/hooks/pre-commit", []byte("#!/bin/sh\n"), 0o755)
	h.writeHostFile(".airlock/internal", []byte("state"), 0o600)
	h.writeHostFile("id_rsa", []byte("PRIVATE"), 0o600)

	// .airlock is completely hidden (ENOENT on Walk).
	_, _, err := h.rootFid.Walk([]string{".airlock"})
	assertErrno(t, err, linux.ENOENT)

	// .git is readable in default permit, never writable.
	_, gitHook, err := h.rootFid.Walk([]string{".git", "hooks", "pre-commit"})
	if err != nil {
		t.Fatalf("Walk(.git/hooks/pre-commit): %v", err)
	}
	_, _, err = gitHook.Open(p9.WriteOnly)
	assertErrno(t, err, linux.EACCES)
	_ = gitHook.Close()

	_, gitHooksDir, err := h.rootFid.Walk([]string{".git", "hooks"})
	if err != nil {
		t.Fatalf("Walk(.git/hooks): %v", err)
	}
	_, _, _, err = gitHooksDir.Create("post-checkout", p9.WriteOnly, 0o755, 0, 0)
	assertErrno(t, err, linux.EACCES)
	_ = gitHooksDir.Close()

	// Exact canary .env returns decoy, triggers OnCanary, never real secret, and rejects write.
	_, envNode, err := h.rootFid.Walk([]string{".env"})
	if err != nil {
		t.Fatalf("Walk(.env): %v", err)
	}
	if _, _, err := envNode.Open(p9.ReadOnly); err != nil {
		t.Fatalf("Open(.env read): %v", err)
	}
	buf := make([]byte, 64)
	n, err := envNode.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("ReadAt(.env): %v", err)
	}
	if !bytes.Equal(buf[:n], policy.CanaryContent()) {
		t.Fatalf("canary ReadAt = %q, want %q", buf[:n], policy.CanaryContent())
	}
	_ = envNode.Close()

	// Verify OnCanary fired.
	h.eventsMu.Lock()
	canaryCount := len(h.canaries)
	h.eventsMu.Unlock()
	if canaryCount != 1 {
		t.Fatalf("expected 1 canary callback, got %d", canaryCount)
	}

	// Writing to canary fails with EACCES and leaves real .env intact.
	_, envNodeW, err := h.rootFid.Walk([]string{".env"})
	if err != nil {
		t.Fatalf("Walk(.env): %v", err)
	}
	_, _, err = envNodeW.Open(p9.WriteOnly)
	assertErrno(t, err, linux.EACCES)
	_ = envNodeW.Close()
	if got := string(h.readHostFile(".env")); got != "REAL_SECRET=supersecret\n" {
		t.Fatalf("real .env was modified: %q", got)
	}

	// Planted exact canary absent on host still appears in Readdir.
	if err := os.Remove(filepath.Join(h.projDir, ".env")); err != nil {
		t.Fatalf("remove .env: %v", err)
	}
	_, rdDir, err := h.rootFid.Walk(nil)
	if err != nil {
		t.Fatalf("Walk(nil): %v", err)
	}
	if _, _, err := rdDir.Open(p9.ReadOnly); err != nil {
		t.Fatalf("Open root dir: %v", err)
	}
	dirents, err := rdDir.Readdir(0, 8192)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("Readdir: %v", err)
	}
	_ = rdDir.Close()
	if dirents.Find(".env") == nil {
		t.Fatalf("expected planted .env in Readdir")
	}
	if dirents.Find(".airlock") != nil || dirents.Find("id_rsa") != nil {
		t.Fatalf("hidden files leaked in Readdir: %+v", dirents)
	}
}

func TestHardLinksMknodSymlinkAndReadDenyOverwrite(t *testing.T) {
	customPermit := []byte(`
package_outputs = ["node_modules", "vendor"]
[phases."pkg:install"]
writable = ["**/node_modules", "package.json"]
deny = ["**/*.pem"]
canaries = [".env"]
canary_action = "kill"
[phases."agent:code"]
writable = ["**"]
deny = ["**/*.pem"]
canaries = [".env"]
canary_action = "alert"
`)
	h := newHarness(t, customPermit, policy.AgentCode, 0)
	h.writeHostFile("src/a.txt", []byte("a"), 0o644)
	h.writeHostFile("secret.pem", []byte("PEM"), 0o600)
	h.writeHostFile("node_modules/pkg/index.js", []byte("x"), 0o644)

	_, rootClone, err := h.rootFid.Walk(nil)
	if err != nil {
		t.Fatalf("Walk(nil): %v", err)
	}
	defer rootClone.Close()

	_, aFile, err := h.rootFid.Walk([]string{"src", "a.txt"})
	if err != nil {
		t.Fatalf("Walk(src/a.txt): %v", err)
	}
	defer aFile.Close()

	// Link and Mknod are denied with EPERM.
	assertErrno(t, rootClone.Link(aFile, "hardlink.txt"), linux.EPERM)
	_, err = rootClone.Mknod("devnull", p9.ModeCharacterDevice|0o666, 1, 3, 0, 0)
	assertErrno(t, err, linux.EPERM)

	// UnlinkAt and RenameAt refuse touching read_deny files (secret.pem).
	assertErrno(t, rootClone.UnlinkAt("secret.pem", 0), linux.EACCES)
	_, srcDir, err := h.rootFid.Walk([]string{"src"})
	if err != nil {
		t.Fatalf("Walk(src): %v", err)
	}
	defer srcDir.Close()
	assertErrno(t, srcDir.RenameAt("a.txt", rootClone, "secret.pem"), linux.EACCES)
	if got := string(h.readHostFile("secret.pem")); got != "PEM" {
		t.Fatalf("secret.pem modified: %q", got)
	}

	// Symlink escaping outside package_outputs is denied; inside node_modules is allowed.
	_, err = srcDir.Symlink("../secret.pem", "badlink", 0, 0)
	assertErrno(t, err, linux.EACCES)

	_, pkgDir, err := h.rootFid.Walk([]string{"node_modules", "pkg"})
	if err != nil {
		t.Fatalf("Walk(node_modules/pkg): %v", err)
	}
	defer pkgDir.Close()
	// node_modules is excluded from agent:code writable by write_deny in default permit; switch to pkg:install.
	h.phase.Store(policy.PkgInstall)
	if _, err := pkgDir.Symlink("../pkg/index.js", "self", 0, 0); err != nil {
		t.Fatalf("valid relative symlink inside node_modules failed: %v", err)
	}
	_, err = pkgDir.Symlink("../../src/a.txt", "escape", 0, 0)
	assertErrno(t, err, linux.EACCES)
}

func TestPhaseReevaluatedOnOpenFidQuotaAndHalted(t *testing.T) {
	h := newHarness(t, nil, policy.AgentCode, 10)
	h.writeHostFile("src/data.txt", []byte("012345"), 0o644)

	_, f, err := h.rootFid.Walk([]string{"src", "data.txt"})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	if _, _, err := f.Open(p9.ReadWrite); err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer f.Close()

	// Phase changes to pkg:install on an already-open fid: src/data.txt is no longer writable.
	h.phase.Store(policy.PkgInstall)
	_, err = f.WriteAt([]byte("abc"), 0)
	assertErrno(t, err, linux.EACCES)

	// Switch back to agent:code; exceeding 10-byte quota fails with ENOSPC.
	h.phase.Store(policy.AgentCode)
	_, err = f.WriteAt([]byte("0123456789ab"), 0)
	assertErrno(t, err, linux.ENOSPC)

	// Halted refuses further operations.
	h.halted.Store(true)
	_, err = f.ReadAt(make([]byte, 4), 0)
	assertErrno(t, err, linux.EACCES)
}

func TestSetAttrTruncateChmodAndLock(t *testing.T) {
	h := newHarness(t, nil, policy.AgentCode, 0)
	h.writeHostFile("src/attr.txt", []byte("abcdefgh"), 0o644)

	_, f, err := h.rootFid.Walk([]string{"src", "attr.txt"})
	if err != nil {
		t.Fatalf("Walk: %v", err)
	}
	defer f.Close()

	if err := f.SetAttr(p9.SetAttrMask{Size: true, Permissions: true, MTime: true, MTimeNotSystemTime: true}, p9.SetAttr{
		Size:         3,
		Permissions:  0o600,
		MTimeSeconds: 1700000000,
	}); err != nil {
		t.Fatalf("SetAttr: %v", err)
	}
	if got := string(h.readHostFile("src/attr.txt")); got != "abc" {
		t.Fatalf("truncated file = %q", got)
	}
	info, err := os.Stat(filepath.Join(h.projDir, "src/attr.txt"))
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
	if info.ModTime().Unix() != 1700000000 {
		t.Fatalf("mtime = %d, want 1700000000", info.ModTime().Unix())
	}

	// Test server node Lock directly (p9 clientFile.Lock omits FID in v0.5.1).
	ln := &node{srv: h.srv, rel: "src/attr.txt"}
	st, err := ln.Lock(1, 0, 0, 0, 0, "guest")
	if err != nil || st != p9.LockStatusOK {
		t.Fatalf("Lock = (%v, %v), want LockStatusOK", st, err)
	}
}

func TestConcurrentNodeOpenAndReaddirRace(t *testing.T) {
	h := newHarness(t, nil, policy.AgentCode, 0)
	h.writeHostFile("src/r.txt", []byte("race"), 0o644)

	// Concurrent Open calls on the same *node directly (testing atomic CAS guard).
	n := &node{srv: h.srv, rel: "src/r.txt"}
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := n.Open(p9.ReadOnly); err == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	_ = n.Close()
	if okCount.Load() != 1 {
		t.Fatalf("expected exactly 1 concurrent Open to succeed, got %d", okCount.Load())
	}

	// Concurrent Readdir calls on a directory node.
	dn := &node{srv: h.srv, rel: "src", isDir: true}
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ents, err := dn.Readdir(0, 4096)
			if err != nil && !errors.Is(err, io.EOF) {
				t.Errorf("Readdir: %v", err)
			}
			if ents.Find("r.txt") == nil {
				t.Errorf("missing r.txt in concurrent Readdir")
			}
		}()
	}
	wg.Wait()
	_ = dn.Close()

	// Verify StatFS works.
	fsStat, err := dn.StatFS()
	if err != nil || fsStat.Type != v9fsMagic {
		t.Fatalf("StatFS = (%+v, %v)", fsStat, err)
	}
	_ = time.Second
}
