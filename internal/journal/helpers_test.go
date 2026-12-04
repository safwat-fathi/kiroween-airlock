//go:build darwin

package journal

// Shared test helpers for the journal package (task 7.3). Tests of Open, the hooks, Rollback and Diff build on these,
// so every name below is stable. Nothing here changes a non-test file.
//
// Conventions
//
//   - Directories. A Journal needs a project directory (the Capfs_Root) and a Session_Dir that is outside it. The
//     helpers put both under one fresh base directory as siblings: <base>/project and <base>/session. The session
//     directory is never inside the project. newJournal takes the base from t.TempDir(). newJournalIn takes an
//     explicit base, which a rapid check makes with freshDir(rt, outer), because rapid.T has no TempDir.
//   - testTB is what the constructors take. Both *testing.T and *rapid.T satisfy it. A rapid.T runs the Cleanup
//     functions after each check, so a journal made inside a check body is closed when that check ends.
//   - Numbering is 1-based everywhere: failWriteAt(1) fails the first Write call.
//   - Seams (testFault, testAfterStat, syncFile) are package variables. A helper that sets one restores the previous
//     value with t.Cleanup. A test that sets one must not call t.Parallel.
//   - Fixture builders and snapshots use package os directly, on paths under the test's temporary directory.
//
// Index
//
//	directories     freshDir, newRoot, newRootIn, newRootAt, makeWritable
//	journals        journalOpts, journalFixture (Close, reopen), newJournal, newJournalIn, openJournal, defaultPermit
//	fixture builder addFile, addDir, addSymlink, addFifo, addSocket, addAllKinds
//	snapshots       snapshotTree, snapshotSession, equalSnapshots, requireEqualSnapshots
//	undo descriptor countingUndo, wrapUndo
//	seams           withFault, withAfterStat, withSyncFile, noSync, faultAt, recordSteps
//	guards          callWithin, guardTimeout
//	inspection      readUndo, readUndoDir, stateOf, dumpState

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pgregory.net/rapid"

	"airlock/internal/capfs"
	"airlock/internal/policy"
	"airlock/internal/quota"
)

// guardTimeout is how long a call that could block on a FIFO may run before callWithin fails the test (Requirement
// 23 criterion 6).
const guardTimeout = 2 * time.Second

// testTB is the part of testing.TB that the constructors use. *testing.T and *rapid.T both implement it.
type testTB interface {
	rapid.TB
	Cleanup(func())
}

// The errors that the helpers inject. A test asserts the one it injected with errors.Is.
var (
	errInjected      = errors.New("journal test: injected failure")       // faultAt, withFault
	errInjectedWrite = errors.New("journal test: injected write failure") // countingUndo.failWriteAt
	errInjectedSync  = errors.New("journal test: injected sync failure")  // countingUndo.failSyncAt
)

// ---------------------------------------------------------------------------------------------------------------------
// Directories and journals
// ---------------------------------------------------------------------------------------------------------------------

// freshDir makes a new, empty directory under outer and returns its path. A rapid check runs its body many times and
// rapid.T has no TempDir, so each check takes its base directory from here, with outer being the t.TempDir() of the
// test that called rapid.Check. The test removes outer, and so every directory freshDir made, when it ends.
func freshDir(tb rapid.TB, outer string) string {
	tb.Helper()
	dir, err := os.MkdirTemp(outer, "check-*")
	if err != nil {
		tb.Fatalf("freshDir: %v", err)
	}
	return dir
}

// mkProject makes <base>/project with mode 0755 (exactly, whatever the umask) and returns its path.
func mkProject(tb rapid.TB, base string) string {
	tb.Helper()
	project := filepath.Join(base, "project")
	if err := os.Mkdir(project, 0o755); err != nil {
		tb.Fatalf("mkProject: %v", err)
	}
	if err := os.Chmod(project, 0o755); err != nil {
		tb.Fatalf("mkProject: %v", err)
	}
	return project
}

// newRootAt opens a real *capfs.Root on the existing directory hostPath and closes it at cleanup. A Root that the
// test closed itself is not an error at cleanup.
func newRootAt(tb testTB, hostPath string) *capfs.Root {
	tb.Helper()
	root, err := capfs.Open(hostPath)
	if err != nil {
		tb.Fatalf("newRootAt: capfs.Open(%q): %v", hostPath, err)
	}
	tb.Cleanup(func() {
		if err := root.Close(); err != nil && !errors.Is(err, capfs.ErrClosed) {
			tb.Logf("newRootAt cleanup: %v", err)
		}
	})
	return root
}

// newRootIn makes <base>/project and opens a real *capfs.Root on it. It returns the Root and the host path of the
// project directory. base must exist and should be fresh (freshDir, or t.TempDir()). At cleanup the Root is closed,
// then every directory under base is made writable again so that the temporary directory can be removed.
func newRootIn(tb testTB, base string) (*capfs.Root, string) {
	tb.Helper()
	tb.Cleanup(func() { makeWritable(base) })
	project := mkProject(tb, base)
	return newRootAt(tb, project), project
}

// newRoot is newRootIn on a fresh t.TempDir().
func newRoot(t *testing.T) (*capfs.Root, string) {
	t.Helper()
	return newRootIn(t, t.TempDir())
}

// makeWritable gives the owner rwx on dir and on every directory below it, without following symlinks. Tests leave
// read-only and unreadable directories behind (mode 0500 or 0), and os.RemoveAll in the TempDir cleanup cannot delete
// their contents. It is best effort: a failure shows up as the TempDir cleanup error.
func makeWritable(dir string) {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return
	}
	if fi.Mode().Perm()&0o700 != 0o700 {
		_ = os.Chmod(dir, fi.Mode().Perm()|0o700) // best effort, see above
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			makeWritable(filepath.Join(dir, e.Name()))
		}
	}
}

// journalOpts configures newJournal, newJournalIn, openJournal and journalFixture.reopen. The zero value gives the
// default permit, an unlimited budget and the real *os.File as the undo descriptor.
type journalOpts struct {
	permit     *policy.Permit // nil: policy.Parse(policy.DefaultPermitBytes())
	budget     *quota.Budget  // nil: unlimited
	wrap       bool           // wrap the undo descriptor in a countingUndo whose Sync is the real fsync
	noUndoSync bool           // wrap it in a countingUndo whose Sync only counts (implies wrap)
}

// defaultPermit parses the embedded default permit.
func defaultPermit(tb rapid.TB) policy.Permit {
	tb.Helper()
	p, err := policy.Parse(policy.DefaultPermitBytes())
	if err != nil {
		tb.Fatalf("defaultPermit: %v", err)
	}
	return p
}

// openJournal calls Open(root, sessionDir, permit, budget) with the permit and budget of opts and, when opts asks for
// it, wraps the undo descriptor (see wrapUndo). The countingUndo is nil when it did not wrap. It does not register a
// cleanup: the caller closes the Journal. A test of an Open that must fail calls Open directly.
func openJournal(tb rapid.TB, root *capfs.Root, sessionDir string, opts journalOpts) (*Journal, *countingUndo) {
	tb.Helper()
	var permit policy.Permit
	if opts.permit != nil {
		permit = *opts.permit
	} else {
		permit = defaultPermit(tb)
	}
	j, err := Open(root, sessionDir, permit, opts.budget)
	if err != nil {
		tb.Fatalf("openJournal: Open(%q): %v", sessionDir, err)
	}
	var cu *countingUndo
	if opts.wrap || opts.noUndoSync {
		cu = wrapUndo(j, !opts.noUndoSync)
	}
	return j, cu
}

// journalFixture is a Journal over a real Capfs_Root.
//
// Layout: Base holds two siblings, Project (the directory the Root is open on) and Session (the Session_Dir, which
// Open creates). Session is never inside Project.
type journalFixture struct {
	Base    string        // the fresh directory that holds Project and Session
	Project string        // host path of the project directory; Root is open on it
	Session string        // host path of the Session_Dir, a sibling of Project
	Root    *capfs.Root   // a real capfs root; the Journal never closes it
	J       *Journal      // the current Journal (reopen replaces it)
	Undo    *countingUndo // the wrapper installed on J.undo; nil when opts.wrap and opts.noUndoSync were both false
}

// newJournalIn builds a journalFixture under base, which must exist and should be fresh (freshDir, or t.TempDir()).
// At cleanup it closes the Journal, then the Root, then makes every directory under base writable. For a rapid check
// call it with the *rapid.T and a freshDir; the cleanup then runs when that check ends.
func newJournalIn(tb testTB, base string, opts journalOpts) *journalFixture {
	tb.Helper()
	root, project := newRootIn(tb, base)
	fx := &journalFixture{Base: base, Project: project, Session: filepath.Join(base, "session"), Root: root}
	tb.Cleanup(func() {
		if err := fx.Close(); err != nil {
			tb.Logf("journalFixture cleanup: %v", err)
		}
	})
	fx.J, fx.Undo = openJournal(tb, root, fx.Session, opts)
	return fx
}

// newJournal is newJournalIn on a fresh t.TempDir().
func newJournal(t *testing.T, opts journalOpts) *journalFixture {
	t.Helper()
	return newJournalIn(t, t.TempDir(), opts)
}

// Close closes the Journal and then the Root. It is idempotent: a Journal or Root that is already closed is not an
// error, so a test may close either first. It returns the other errors joined. The cleanup of newJournalIn calls it.
func (fx *journalFixture) Close() error {
	var errs []error
	if fx.J != nil {
		if err := fx.J.Close(); err != nil && !errors.Is(err, ErrClosed) {
			errs = append(errs, err)
		}
	}
	if fx.Root != nil {
		if err := fx.Root.Close(); err != nil && !errors.Is(err, capfs.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// reopen closes the current Journal (already closed is fine) and opens a new one on the same Session_Dir and the same
// Root, with the permit, budget and wrapping of opts. It replaces fx.J and fx.Undo and returns the new Journal. A
// fresh Journal has an empty state trie and counts Pre_Images on from what it finds on disk.
func (fx *journalFixture) reopen(tb rapid.TB, opts journalOpts) *Journal {
	tb.Helper()
	if err := fx.J.Close(); err != nil && !errors.Is(err, ErrClosed) {
		tb.Fatalf("reopen: closing the old Journal: %v", err)
	}
	fx.J, fx.Undo = openJournal(tb, fx.Root, fx.Session, opts)
	return fx.J
}

// ---------------------------------------------------------------------------------------------------------------------
// Fixture builders
// ---------------------------------------------------------------------------------------------------------------------
//
// Each builder takes the project directory dir (a host path) and rel, a slash-separated path below it, creates the
// missing parent directories with mode 0755, creates the entry, sets its permission bits to exactly mode whatever the
// umask, and returns the host path of the entry. A builder never follows or creates anything outside dir except the
// short-lived scratch directory of addSocket.

// entryPath returns the host path of rel below dir and makes its parent directories.
func entryPath(tb rapid.TB, dir, rel string) string {
	tb.Helper()
	abs := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		tb.Fatalf("fixture: parent of %q: %v", rel, err)
	}
	return abs
}

// addFile creates (or overwrites, when it is writable) a regular file with the bytes data and the permission bits
// mode. The mode may lack owner-write or owner-read: the file is written first and chmod-ed after.
func addFile(tb rapid.TB, dir, rel string, data []byte, mode os.FileMode) string {
	tb.Helper()
	abs := entryPath(tb, dir, rel)
	if err := os.WriteFile(abs, data, 0o600); err != nil {
		tb.Fatalf("addFile %q: %v", rel, err)
	}
	if err := os.Chmod(abs, mode); err != nil {
		tb.Fatalf("addFile %q: chmod: %v", rel, err)
	}
	return abs
}

// addDir creates a directory with the permission bits mode. An existing directory only gets the mode. Add the
// children before a mode that lacks owner-write: a later addFile into it would fail.
func addDir(tb rapid.TB, dir, rel string, mode os.FileMode) string {
	tb.Helper()
	abs := entryPath(tb, dir, rel)
	if err := os.Mkdir(abs, 0o700); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			tb.Fatalf("addDir %q: %v", rel, err)
		}
		if fi, lerr := os.Lstat(abs); lerr != nil || !fi.IsDir() {
			tb.Fatalf("addDir %q: exists and is not a directory", rel)
		}
	}
	if err := os.Chmod(abs, mode); err != nil {
		tb.Fatalf("addDir %q: chmod: %v", rel, err)
	}
	return abs
}

// addSymlink creates a symlink whose stored target is exactly target. The target need not exist. A symlink has no
// permission bits of its own that the helpers track.
func addSymlink(tb rapid.TB, dir, rel, target string) string {
	tb.Helper()
	abs := entryPath(tb, dir, rel)
	if err := os.Symlink(target, abs); err != nil {
		tb.Fatalf("addSymlink %q: %v", rel, err)
	}
	return abs
}

// addFifo creates a named pipe with the permission bits mode. Nothing opens it: opening a FIFO with no writer blocks.
func addFifo(tb rapid.TB, dir, rel string, mode os.FileMode) string {
	tb.Helper()
	abs := entryPath(tb, dir, rel)
	if err := unix.Mkfifo(abs, 0o600); err != nil {
		tb.Fatalf("addFifo %q: %v", rel, err)
	}
	noteFifo(abs)
	if err := os.Chmod(abs, mode); err != nil {
		tb.Fatalf("addFifo %q: chmod: %v", rel, err)
	}
	return abs
}

// fifoRegistry lists the FIFOs that tests made, so callWithin can release an open that a mutant left blocked.
var fifoRegistry struct {
	mu    sync.Mutex
	paths []string
}

// noteFifo records the path of a FIFO that a test made.
func noteFifo(abs string) {
	fifoRegistry.mu.Lock()
	fifoRegistry.paths = append(fifoRegistry.paths, abs)
	fifoRegistry.mu.Unlock()
}

// mkfifo makes a FIFO at abs and records it for releaseFifos.
func mkfifo(tb rapid.TB, abs string, mode uint32) {
	tb.Helper()
	if err := unix.Mkfifo(abs, mode); err != nil {
		tb.Fatalf("mkfifo %q: %v", abs, err)
	}
	noteFifo(abs)
}

// releaseFifos opens every recorded FIFO for reading and writing without blocking and closes it again. A reader that
// is blocked in open(2) on such a FIFO waits for a writer, and this open is one, so the reader returns. callWithin
// calls it after a timeout, because capfs.Root.Close, which a cleanup calls, waits for every operation in flight.
func releaseFifos() {
	fifoRegistry.mu.Lock()
	paths := slices.Clone(fifoRegistry.paths)
	fifoRegistry.mu.Unlock()
	for _, p := range paths {
		if fd, err := unix.Open(p, unix.O_RDWR|unix.O_NONBLOCK, 0); err == nil {
			unix.Close(fd) //nolint:errcheck // a descriptor that was opened only to wake a reader
		}
	}
}

// maxSocketPath is the longest path addSocket binds. macOS limits a Unix socket path to 104 bytes, NUL included, and
// t.TempDir() paths are often longer, so addSocket cannot bind inside the project directly.
const maxSocketPath = 100

// addSocket creates a Unix domain socket file (a bound socket that nothing listens on) with the permission bits mode.
//
// It binds the socket in a short scratch directory (os.MkdirTemp("", "al"), or under /tmp when TMPDIR is long), keeps
// the file when the listener closes (SetUnlinkOnClose(false)), and renames it to its place with os.Rename, so the
// length of the project path does not matter. The scratch directory is removed before addSocket returns. The rename
// works because both directories are on the same volume.
func addSocket(tb rapid.TB, dir, rel string, mode os.FileMode) string {
	tb.Helper()
	abs := entryPath(tb, dir, rel)
	scratch, err := os.MkdirTemp("", "al")
	if err == nil && len(filepath.Join(scratch, "s")) > maxSocketPath {
		os.RemoveAll(scratch)
		scratch, err = os.MkdirTemp("/tmp", "al")
	}
	if err != nil {
		tb.Fatalf("addSocket %q: scratch directory: %v", rel, err)
	}
	defer os.RemoveAll(scratch)
	sock := filepath.Join(scratch, "s")
	if len(sock) > maxSocketPath {
		tb.Fatalf("addSocket %q: scratch path %q is too long for a Unix socket", rel, sock)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		tb.Fatalf("addSocket %q: bind: %v", rel, err)
	}
	ln.SetUnlinkOnClose(false)
	if err := ln.Close(); err != nil {
		tb.Fatalf("addSocket %q: close listener: %v", rel, err)
	}
	if err := os.Rename(sock, abs); err != nil {
		tb.Fatalf("addSocket %q: move into place: %v", rel, err)
	}
	if err := os.Chmod(abs, mode); err != nil {
		tb.Fatalf("addSocket %q: chmod: %v", rel, err)
	}
	return abs
}

// addAllKinds builds one entry of every kind in dir: "f" (file "hello", 0640), "d" (directory, 0750) holding
// "d/inner" (file "in", 0600), "l" (symlink to "f"), "p" (FIFO, 0600) and "s" (Unix socket, 0600).
func addAllKinds(tb rapid.TB, dir string) {
	tb.Helper()
	addFile(tb, dir, "f", []byte("hello"), 0o640)
	addDir(tb, dir, "d", 0o750)
	addFile(tb, dir, "d/inner", []byte("in"), 0o600)
	addSymlink(tb, dir, "l", "f")
	addFifo(tb, dir, "p", 0o600)
	addSocket(tb, dir, "s", 0o600)
}

// ---------------------------------------------------------------------------------------------------------------------
// Snapshots
// ---------------------------------------------------------------------------------------------------------------------

// The entry kinds that the snapshots report.
const (
	kindFile    = "file"
	kindDir     = "dir"
	kindSymlink = "symlink"
	kindFifo    = "fifo"
	kindSocket  = "socket"
	kindOther   = "other" // a device or another irregular file
	kindMissing = "missing"
)

// kindOf names the type bits of m.
func kindOf(m os.FileMode) string {
	switch m.Type() {
	case 0:
		return kindFile
	case os.ModeDir:
		return kindDir
	case os.ModeSymlink:
		return kindSymlink
	case os.ModeNamedPipe:
		return kindFifo
	case os.ModeSocket:
		return kindSocket
	default:
		return kindOther
	}
}

// permOf returns the permission bits (mode & 0o777) that a snapshot records. A symlink records 0: its bits mean
// nothing on macOS and follow the umask of whoever created it, so recording them would report differences that no
// operation can change.
func permOf(fi fs.FileInfo) os.FileMode {
	if fi.Mode().Type() == os.ModeSymlink {
		return 0
	}
	return fi.Mode().Perm()
}

// snapshot is implemented by treeSnapshot and sessionSnapshot.
type snapshot interface {
	// diffFrom returns "" when other equals the receiver, and otherwise a readable list of the differences.
	diffFrom(other snapshot) string
}

// equalSnapshots compares two snapshots of the same type and returns "" when they are equal, and otherwise a
// multi-line message that names each difference (A is a, B is b). Two snapshots of different types differ.
func equalSnapshots(a, b snapshot) string { return a.diffFrom(b) }

// requireEqualSnapshots fails the test, with the message of equalSnapshots, when want and got differ. what names the
// thing that should be unchanged.
func requireEqualSnapshots(tb rapid.TB, what string, want, got snapshot) {
	tb.Helper()
	if msg := equalSnapshots(want, got); msg != "" {
		tb.Fatalf("%s changed:\n%s", what, msg)
	}
}

// treeEntry is what snapshotTree records about one entry. Modification times are not recorded.
type treeEntry struct {
	Kind   string      // kindFile, kindDir, kindSymlink, kindFifo, kindSocket or kindOther
	Perm   os.FileMode // mode & 0o777; 0 for a symlink
	Data   string      // the bytes of a regular file
	Target string      // the stored target of a symlink
}

func (e treeEntry) String() string {
	s := fmt.Sprintf("%s %04o", e.Kind, e.Perm)
	switch e.Kind {
	case kindFile:
		s += fmt.Sprintf(" %d bytes %s", len(e.Data), preview(e.Data))
	case kindSymlink:
		s += fmt.Sprintf(" -> %q", e.Target)
	}
	return s
}

// delta lists how o differs from e, or returns "".
func (e treeEntry) delta(o treeEntry) string {
	var parts []string
	if e.Kind != o.Kind {
		parts = append(parts, fmt.Sprintf("kind %s -> %s", e.Kind, o.Kind))
	}
	if e.Perm != o.Perm {
		parts = append(parts, fmt.Sprintf("perm %04o -> %04o", e.Perm, o.Perm))
	}
	if e.Target != o.Target {
		parts = append(parts, fmt.Sprintf("symlink target %q -> %q", e.Target, o.Target))
	}
	if e.Data != o.Data {
		parts = append(parts, "bytes "+bytesDelta(e.Data, o.Data))
	}
	return strings.Join(parts, "; ")
}

// treeSnapshot maps the slash-separated path of every entry below a directory to its treeEntry. The directory itself
// is the key ".".
type treeSnapshot map[string]treeEntry

// names returns the keys in ascending byte order.
func (s treeSnapshot) names() []string {
	out := make([]string, 0, len(s))
	for k := range s {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (a treeSnapshot) diffFrom(other snapshot) string {
	b, ok := other.(treeSnapshot)
	if !ok {
		return fmt.Sprintf("snapshot types differ: treeSnapshot vs %T", other)
	}
	keys := map[string]struct{}{}
	for k := range a {
		keys[k] = struct{}{}
	}
	for k := range b {
		keys[k] = struct{}{}
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	var lines []string
	for _, k := range sorted {
		x, inA := a[k]
		y, inB := b[k]
		switch {
		case inA && !inB:
			lines = append(lines, fmt.Sprintf("  %q: only in A: %s", k, x))
		case !inA && inB:
			lines = append(lines, fmt.Sprintf("  %q: only in B: %s", k, y))
		default:
			if d := x.delta(y); d != "" {
				lines = append(lines, fmt.Sprintf("  %q: %s", k, d))
			}
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return "tree snapshots differ:\n" + strings.Join(lines, "\n")
}

// childInfo is one directory entry with its Lstat result.
type childInfo struct {
	name string
	fi   fs.FileInfo
}

// listDir lists the entries of dir in name order, each with its Lstat result.
func listDir(dir string) ([]childInfo, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]childInfo, 0, len(entries))
	for _, e := range entries {
		fi, err := os.Lstat(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, childInfo{name: e.Name(), fi: fi})
	}
	return out, nil
}

// readFileTemp reads the file at abs. When the owner cannot read it, it adds owner-read to perm (the current bits of
// abs) for the moment of the read and puts perm back, so a snapshot can read a mode 000 file and leave it as it found
// it. Only abs is changed, never what it points to.
func readFileTemp(abs string, perm os.FileMode) (data []byte, err error) {
	data, err = os.ReadFile(abs)
	if !errors.Is(err, fs.ErrPermission) {
		return data, err
	}
	if cerr := os.Chmod(abs, perm|0o400); cerr != nil {
		return nil, errors.Join(err, cerr)
	}
	defer func() {
		if rerr := os.Chmod(abs, perm); rerr != nil {
			err = errors.Join(err, rerr)
		}
	}()
	return os.ReadFile(abs)
}

// snapshotTree records every entry below dir (and dir itself, as ".") without opening a FIFO or a socket and without
// following a symlink: its kind, its name, its permission bits (mode & 0o777), the bytes of a regular file and the
// target of a symlink. It records no time. A file or directory that the owner cannot read is made readable for the
// moment of the read and put back (a directory, until its whole subtree has been read). It fails the test on any other error.
func snapshotTree(tb rapid.TB, dir string) treeSnapshot {
	tb.Helper()
	fi, err := os.Lstat(dir)
	if err != nil {
		tb.Fatalf("snapshotTree: %v", err)
	}
	snap := treeSnapshot{}
	snapNode(tb, snap, dir, ".", fi)
	return snap
}

func snapNode(tb rapid.TB, snap treeSnapshot, abs, rel string, fi fs.FileInfo) {
	tb.Helper()
	e := treeEntry{Kind: kindOf(fi.Mode()), Perm: permOf(fi)}
	switch e.Kind {
	case kindFile:
		data, err := readFileTemp(abs, e.Perm)
		if err != nil {
			tb.Fatalf("snapshotTree: read %q: %v", rel, err)
		}
		e.Data = string(data)
	case kindSymlink:
		target, err := os.Readlink(abs)
		if err != nil {
			tb.Fatalf("snapshotTree: readlink %q: %v", rel, err)
		}
		e.Target = target
	}
	snap[rel] = e
	if e.Kind != kindDir {
		return
	}
	kids, err := listDir(abs)
	if errors.Is(err, fs.ErrPermission) {
		// The owner cannot list the directory. Add owner read and search until the whole subtree has been read, because
		// the children of a mode 000 directory cannot be reached without it, then put the bits back.
		if cerr := os.Chmod(abs, e.Perm|0o500); cerr != nil {
			tb.Fatalf("snapshotTree: make %q listable: %v", rel, cerr)
		}
		defer func() {
			if rerr := os.Chmod(abs, e.Perm); rerr != nil {
				tb.Fatalf("snapshotTree: restore the mode of %q: %v", rel, rerr)
			}
		}()
		kids, err = listDir(abs)
	}
	if err != nil {
		tb.Fatalf("snapshotTree: list %q: %v", rel, err)
	}
	for _, k := range kids {
		childRel := k.name
		if rel != "." {
			childRel = rel + "/" + k.name
		}
		snapNode(tb, snap, filepath.Join(abs, k.name), childRel, k.fi)
	}
}

// sessionFile is one entry of a Session_Dir snapshot.
type sessionFile struct {
	Kind   string
	Perm   os.FileMode
	Size   int64  // the size of a regular file
	SHA256 string // hex SHA-256 of the bytes of a regular file
	Data   string // the bytes of a regular file; filled for Other entries only
	Target string // the target of a symlink
}

func (f sessionFile) String() string {
	s := fmt.Sprintf("%s %04o", f.Kind, f.Perm)
	switch f.Kind {
	case kindFile:
		s += fmt.Sprintf(" %d bytes sha256 %.12s", f.Size, f.SHA256)
		if f.Data != "" {
			s += " " + preview(f.Data)
		}
	case kindSymlink:
		s += fmt.Sprintf(" -> %q", f.Target)
	}
	return s
}

func (f sessionFile) delta(o sessionFile) string {
	var parts []string
	if f.Kind != o.Kind {
		parts = append(parts, fmt.Sprintf("kind %s -> %s", f.Kind, o.Kind))
	}
	if f.Perm != o.Perm {
		parts = append(parts, fmt.Sprintf("perm %04o -> %04o", f.Perm, o.Perm))
	}
	if f.Target != o.Target {
		parts = append(parts, fmt.Sprintf("symlink target %q -> %q", f.Target, o.Target))
	}
	if f.Size != o.Size || f.SHA256 != o.SHA256 {
		parts = append(parts, fmt.Sprintf("content %d bytes sha256 %.12s -> %d bytes sha256 %.12s", f.Size, f.SHA256, o.Size, o.SHA256))
	}
	if f.Data != o.Data {
		parts = append(parts, "bytes "+bytesDelta(f.Data, o.Data))
	}
	return strings.Join(parts, "; ")
}

// sessionSnapshot is what snapshotSession records about a Session_Dir.
type sessionSnapshot struct {
	Kind     string                 // the Lstat kind of the Session_Dir itself; kindMissing when nothing is there
	Perm     os.FileMode            // its permission bits (0 for a symlink or a missing path)
	Target   string                 // the target when the Session_Dir path is a symlink (it is not followed)
	Undo     string                 // the bytes of undo.jsonl ("" when it is missing or empty)
	UndoKind string                 // kindFile, kindMissing, ...
	UndoPerm os.FileMode            // the permission bits of undo.jsonl
	PreKind  string                 // the kind of pre/
	PrePerm  os.FileMode            // the permission bits of pre/
	Pre      map[string]sessionFile // pre/ listing: name -> kind, bits, size and SHA-256 (no bytes)
	Other    map[string]sessionFile // every other name in the Session_Dir (rolled-back.jsonl, diff-*, ...), with bytes
}

func (a sessionSnapshot) diffFrom(other snapshot) string {
	b, ok := other.(sessionSnapshot)
	if !ok {
		return fmt.Sprintf("snapshot types differ: sessionSnapshot vs %T", other)
	}
	var lines []string
	add := func(format string, args ...any) { lines = append(lines, "  "+fmt.Sprintf(format, args...)) }
	if a.Kind != b.Kind {
		add("session dir kind %s -> %s", a.Kind, b.Kind)
	}
	if a.Perm != b.Perm {
		add("session dir perm %04o -> %04o", a.Perm, b.Perm)
	}
	if a.Target != b.Target {
		add("session dir symlink target %q -> %q", a.Target, b.Target)
	}
	if a.UndoKind != b.UndoKind {
		add("undo.jsonl kind %s -> %s", a.UndoKind, b.UndoKind)
	}
	if a.UndoPerm != b.UndoPerm {
		add("undo.jsonl perm %04o -> %04o", a.UndoPerm, b.UndoPerm)
	}
	if a.Undo != b.Undo {
		add("undo.jsonl bytes %s", bytesDelta(a.Undo, b.Undo))
	}
	if a.PreKind != b.PreKind {
		add("pre/ kind %s -> %s", a.PreKind, b.PreKind)
	}
	if a.PrePerm != b.PrePerm {
		add("pre/ perm %04o -> %04o", a.PrePerm, b.PrePerm)
	}
	diffFiles("pre/", a.Pre, b.Pre, add)
	diffFiles("", a.Other, b.Other, add)
	if len(lines) == 0 {
		return ""
	}
	return "session snapshots differ:\n" + strings.Join(lines, "\n")
}

// diffFiles reports the names that differ between two listings through add.
func diffFiles(prefix string, a, b map[string]sessionFile, add func(format string, args ...any)) {
	keys := map[string]struct{}{}
	for k := range a {
		keys[k] = struct{}{}
	}
	for k := range b {
		keys[k] = struct{}{}
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		x, inA := a[k]
		y, inB := b[k]
		switch {
		case inA && !inB:
			add("%s%q: only in A: %s", prefix, k, x)
		case !inA && inB:
			add("%s%q: only in B: %s", prefix, k, y)
		default:
			if d := x.delta(y); d != "" {
				add("%s%q: %s", prefix, k, d)
			}
		}
	}
}

// describeSessionFile records one Session_Dir entry. withData also keeps the bytes of a regular file.
func describeSessionFile(tb rapid.TB, abs string, fi fs.FileInfo, withData bool) sessionFile {
	tb.Helper()
	f := sessionFile{Kind: kindOf(fi.Mode()), Perm: permOf(fi)}
	switch f.Kind {
	case kindFile:
		data, err := os.ReadFile(abs)
		if err != nil {
			tb.Fatalf("snapshotSession: read %q: %v", abs, err)
		}
		sum := sha256.Sum256(data)
		f.Size, f.SHA256 = int64(len(data)), hex.EncodeToString(sum[:])
		if withData {
			f.Data = string(data)
		}
	case kindSymlink:
		target, err := os.Readlink(abs)
		if err != nil {
			tb.Fatalf("snapshotSession: readlink %q: %v", abs, err)
		}
		f.Target = target
	}
	return f
}

// snapshotSession records a Session_Dir without changing it and without following a symlink: the kind and bits of
// the directory, the bytes of undo.jsonl, the kind and bits of pre/ and its listing (name -> kind, bits, size and
// SHA-256 of the bytes), and every other name in the directory with its bytes. A Session_Dir that is missing gives
// Kind kindMissing, and one that is not a directory gives its own Kind and nothing else. It works on a live Journal.
func snapshotSession(tb rapid.TB, dir string) sessionSnapshot {
	tb.Helper()
	snap := sessionSnapshot{UndoKind: kindMissing, PreKind: kindMissing, Pre: map[string]sessionFile{}, Other: map[string]sessionFile{}}
	fi, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		snap.Kind = kindMissing
		return snap
	}
	if err != nil {
		tb.Fatalf("snapshotSession: %v", err)
	}
	snap.Kind, snap.Perm = kindOf(fi.Mode()), permOf(fi)
	switch snap.Kind {
	case kindSymlink:
		if snap.Target, err = os.Readlink(dir); err != nil {
			tb.Fatalf("snapshotSession: readlink: %v", err)
		}
		return snap
	case kindDir:
	default:
		return snap
	}
	kids, err := listDir(dir)
	if err != nil {
		tb.Fatalf("snapshotSession: list: %v", err)
	}
	for _, k := range kids {
		abs := filepath.Join(dir, k.name)
		switch k.name {
		case undoLogName:
			f := describeSessionFile(tb, abs, k.fi, true)
			snap.UndoKind, snap.UndoPerm, snap.Undo = f.Kind, f.Perm, f.Data
		case preDirName:
			snap.PreKind, snap.PrePerm = kindOf(k.fi.Mode()), permOf(k.fi)
			if snap.PreKind != kindDir {
				continue
			}
			pre, err := listDir(abs)
			if err != nil {
				tb.Fatalf("snapshotSession: list pre/: %v", err)
			}
			for _, p := range pre {
				snap.Pre[p.name] = describeSessionFile(tb, filepath.Join(abs, p.name), p.fi, false)
			}
		default:
			snap.Other[k.name] = describeSessionFile(tb, abs, k.fi, true)
		}
	}
	return snap
}

// preview quotes the first 32 bytes of s for a message.
func preview(s string) string {
	const n = 32
	if len(s) <= n {
		return strconv.Quote(s)
	}
	return strconv.Quote(s[:n]) + "..."
}

// bytesDelta describes where two byte strings first differ.
func bytesDelta(a, b string) string {
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	return fmt.Sprintf("differ (%d -> %d bytes, first difference at offset %d: %s vs %s)", len(a), len(b), i, preview(a[i:]), preview(b[i:]))
}

// ---------------------------------------------------------------------------------------------------------------------
// The undo descriptor
// ---------------------------------------------------------------------------------------------------------------------

// countingUndo wraps the undoFile of a Journal. It counts Write, Sync and Close calls, keeps the lines that reached the
// file, can fail or shorten the n-th Write and fail the n-th Sync, and can call a hook at the moment of each Write.
//
// Build one with wrapUndo (or journalOpts.wrap / noUndoSync), which installs it on a Journal under the lock. A literal
// &countingUndo{undoFile: f} has realSync false, so its Sync only counts.
//
// All numbering is 1-based and counts calls since the wrapper was made, failed calls included. Close always reaches the
// wrapped file, so no descriptor leaks. Counts, Lines and the setters are safe for concurrent use.
type countingUndo struct {
	undoFile // the wrapped descriptor

	// realSync makes Sync call the wrapped file's Sync. When false, Sync only counts and returns nil, so a stateful
	// property does not spend its checks in F_FULLFSYNC.
	realSync bool

	// onWrite, when not nil, is called with a copy of the line at the start of every Write, before the bytes reach the
	// file, whether or not that Write is set to fail. A test uses it to look at the project, the Pre_Image or the log
	// at the moment of the write. Set it before the Journal call that triggers it. The hook must not call a method of
	// the Journal, which holds its lock during the Write.
	onWrite func(line []byte)

	mu                    sync.Mutex
	writes, syncs, closes int
	failWrite, failSync   int // the call number that fails; 0 never
	shortWrite, shortKeep int // the Write call that writes only its first shortKeep bytes; 0 never
	lines                 [][]byte
}

// wrapUndo installs a countingUndo around j's undo file under j's lock and returns it. Wrapping twice wraps the
// wrapper. realSync chooses whether the wrapper's Sync reaches the file.
func wrapUndo(j *Journal, realSync bool) *countingUndo {
	cu := &countingUndo{realSync: realSync}
	j.mu.Lock()
	cu.undoFile = j.undo
	j.undo = cu
	j.mu.Unlock()
	return cu
}

// failWriteAt makes the n-th Write fail with errInjectedWrite, writing nothing. Other calls pass through. n <= 0
// removes the setting.
func (c *countingUndo) failWriteAt(n int) {
	c.mu.Lock()
	c.failWrite = n
	c.mu.Unlock()
}

// failSyncAt makes the n-th Sync fail with errInjectedSync, without reaching the wrapped file. n <= 0 removes the
// setting.
func (c *countingUndo) failSyncAt(n int) {
	c.mu.Lock()
	c.failSync = n
	c.mu.Unlock()
}

// shortWriteAt makes the n-th Write pass only its first keep bytes to the file and return (keep, nil), a short write
// that the Journal reports as io.ErrShortWrite and that leaves a torn line behind. n <= 0 removes the setting.
func (c *countingUndo) shortWriteAt(n, keep int) {
	c.mu.Lock()
	c.shortWrite, c.shortKeep = n, keep
	c.mu.Unlock()
}

// Writes returns the number of Write calls so far, failed ones included.
func (c *countingUndo) Writes() int { c.mu.Lock(); defer c.mu.Unlock(); return c.writes }

// Syncs returns the number of Sync calls so far, failed ones included.
func (c *countingUndo) Syncs() int { c.mu.Lock(); defer c.mu.Unlock(); return c.syncs }

// Closes returns the number of Close calls so far.
func (c *countingUndo) Closes() int { c.mu.Lock(); defer c.mu.Unlock(); return c.closes }

// Lines returns a copy of every byte slice that was passed to the wrapped file, in order. A failed Write adds none, and
// a short Write adds the bytes it kept.
func (c *countingUndo) Lines() [][]byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([][]byte, len(c.lines))
	for i, l := range c.lines {
		out[i] = bytes.Clone(l)
	}
	return out
}

func (c *countingUndo) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.writes++
	n := c.writes
	hook := c.onWrite
	fail := c.failWrite == n
	keep := -1
	if c.shortWrite == n {
		keep = min(max(c.shortKeep, 0), len(p))
	}
	c.mu.Unlock()

	if hook != nil {
		hook(bytes.Clone(p))
	}
	if fail {
		return 0, errInjectedWrite
	}
	q := p
	if keep >= 0 {
		q = p[:keep]
	}
	m, err := c.undoFile.Write(q)
	if m > 0 {
		c.mu.Lock()
		c.lines = append(c.lines, bytes.Clone(q[:m]))
		c.mu.Unlock()
	}
	return m, err
}

func (c *countingUndo) Sync() error {
	c.mu.Lock()
	c.syncs++
	n := c.syncs
	fail := c.failSync == n
	c.mu.Unlock()

	if fail {
		return errInjectedSync
	}
	if !c.realSync {
		return nil
	}
	return c.undoFile.Sync()
}

func (c *countingUndo) Close() error {
	c.mu.Lock()
	c.closes++
	c.mu.Unlock()
	return c.undoFile.Close()
}

// ---------------------------------------------------------------------------------------------------------------------
// Seams
// ---------------------------------------------------------------------------------------------------------------------

// withFault installs fn as testFault until t ends, then restores the previous value. fn gets the step names of
// hooks.go (stepOpen, stepCreatePre, stepCopy, stepFsyncPre, stepWriteRecord, stepFsyncUndo); a non-nil result fails
// that step. A test that calls it must not run in parallel.
func withFault(t testTB, fn func(step string) error) {
	t.Helper()
	prev := testFault
	testFault = fn
	t.Cleanup(func() { testFault = prev })
}

// withAfterStat installs fn as testAfterStat until t ends, then restores the previous value. fn runs after Stat and the
// budget take and before the open of a regular file's save, with the path.
func withAfterStat(t testTB, fn func(path string)) {
	t.Helper()
	prev := testAfterStat
	testAfterStat = fn
	t.Cleanup(func() { testAfterStat = prev })
}

// withSyncFile installs fn as the syncFile seam (the Pre_Image fsync) until t ends, then restores the previous value.
func withSyncFile(t testTB, fn func(*os.File) error) {
	t.Helper()
	prev := syncFile
	syncFile = fn
	t.Cleanup(func() { syncFile = prev })
}

// syncCounter counts the Pre_Image fsyncs that noSync swallowed.
type syncCounter struct{ n atomic.Int64 }

// Count returns the number of Pre_Image fsyncs so far.
func (c *syncCounter) Count() int { return int(c.n.Load()) }

// noSync replaces the Pre_Image fsync with a counting no-op until t ends, then restores the previous seam. Stateful
// properties call it on the outer *testing.T, together with journalOpts{noUndoSync: true}, so 1,000 checks are not
// spent in F_FULLFSYNC. A unit test keeps the real fsync.
func noSync(t testTB) *syncCounter {
	t.Helper()
	c := &syncCounter{}
	withSyncFile(t, func(*os.File) error {
		c.n.Add(1)
		return nil
	})
	return c
}

// faultAt returns a testFault function that returns err at the step named step, and nil at every other step.
func faultAt(step string, err error) func(string) error {
	return func(s string) error {
		if s == step {
			return err
		}
		return nil
	}
}

// stepLog records the testFault steps that hooks reached.
type stepLog struct {
	mu    sync.Mutex
	steps []string
}

// Steps returns the recorded step names in order.
func (l *stepLog) Steps() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.steps)
}

// recordSteps installs a testFault that records every step and fails none, until t ends. A regular file reaches
// open, create-pre, copy, fsync-pre, write-record and fsync-undo in that order; a directory or a symlink reaches only
// the last two.
func recordSteps(t testTB) *stepLog {
	t.Helper()
	l := &stepLog{}
	withFault(t, func(step string) error {
		l.mu.Lock()
		l.steps = append(l.steps, step)
		l.mu.Unlock()
		return nil
	})
	return l
}

// ---------------------------------------------------------------------------------------------------------------------
// Guards and inspection
// ---------------------------------------------------------------------------------------------------------------------

// callWithin runs fn in a goroutine and returns its result. When fn has not returned after d it fails the test, so a
// mutant that opens a FIFO fails instead of hanging the run (Requirement 23 criterion 6). It also fails the test when
// fn panics or leaves its goroutine without returning. Use guardTimeout for d. fn must not use tb: it runs on another
// goroutine, and after a timeout it may still be running.
func callWithin(tb rapid.TB, d time.Duration, fn func() error) error {
	tb.Helper()
	type outcome struct {
		err      error
		returned bool
		panicked any
		stack    []byte
	}
	done := make(chan outcome, 1)
	go func() {
		var o outcome
		defer func() {
			if r := recover(); r != nil {
				o.panicked, o.stack = r, debug.Stack()
			}
			done <- o
		}()
		o.err = fn()
		o.returned = true
	}()
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case o := <-done:
		switch {
		case o.panicked != nil:
			tb.Fatalf("callWithin: the call panicked: %v\n%s", o.panicked, o.stack)
		case !o.returned:
			tb.Fatalf("callWithin: the call ended its goroutine without returning (a Fatal or runtime.Goexit inside it?)")
		}
		return o.err
	case <-timer.C:
		releaseFifos()
		tb.Fatalf("callWithin: the call did not return within %v (blocked, for example opening a FIFO); its goroutine is still running", d)
		return nil // a real tb.Fatalf does not return
	}
}

// readUndo returns the records of j's undo.jsonl, read through a separate read-only descriptor, so it works on an open
// Journal and does not move the Journal's own offset. A torn final line is ignored. It fails the test when a complete
// line does not decode or the file cannot be read.
func readUndo(tb rapid.TB, j *Journal) []undoRecord {
	tb.Helper()
	return readUndoDir(tb, j.dir)
}

// readUndoDir is readUndo for a Session_Dir without a Journal in hand, for example after Close.
func readUndoDir(tb rapid.TB, sessionDir string) []undoRecord {
	tb.Helper()
	f, err := os.Open(filepath.Join(sessionDir, undoLogName))
	if err != nil {
		tb.Fatalf("readUndo: %v", err)
	}
	defer f.Close()
	var recs []undoRecord
	if _, _, err := scanUndoLog(f, func(r undoRecord) { recs = append(recs, r) }); err != nil {
		tb.Fatalf("readUndo: %v", err)
	}
	return recs
}

// stateOf returns the Entry_State that j holds for path, under j's lock.
func stateOf(j *Journal, path string) entryState {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.state.get(path)
}

// dumpState returns every entry that has a state (saved or created) in j's trie, keyed by path, under j's lock. Two
// Journals hold the same state exactly when their dumps are equal.
func dumpState(j *Journal) map[string]entryState {
	j.mu.Lock()
	defer j.mu.Unlock()
	out := map[string]entryState{}
	var walk func(prefix string, depth int, n *stateNode)
	walk = func(prefix string, depth int, n *stateNode) {
		for name, kid := range n.kids {
			p := name
			if depth > 0 {
				p = prefix + "/" + name
			}
			if kid.st != stateNone {
				out[p] = kid.st
			}
			walk(p, depth+1, kid)
		}
	}
	walk("", 0, &j.state.root)
	return out
}

// ---------------------------------------------------------------------------------------------------------------------
// Self-tests of the helpers
// ---------------------------------------------------------------------------------------------------------------------

// fakeTB records the first Fatalf and stops the call with a panic, as a real Fatalf stops its goroutine. It embeds a
// nil rapid.TB, so a helper that calls anything but Helper, Logf and Fatalf panics, which keeps these tests honest.
type fakeTB struct {
	rapid.TB
	msg string
}

var errFakeFatal = errors.New("fakeTB: Fatalf")

func (f *fakeTB) Helper()                         {}
func (f *fakeTB) Logf(format string, args ...any) {}
func (f *fakeTB) Fatalf(format string, args ...any) {
	f.msg = fmt.Sprintf(format, args...)
	panic(errFakeFatal)
}

// expectFatal runs call with a fakeTB on its own goroutine and returns the message of the Fatalf it must have raised.
func expectFatal(t *testing.T, call func(tb rapid.TB)) string {
	t.Helper()
	f := &fakeTB{}
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		call(f)
	}()
	if r := <-done; r != errFakeFatal {
		t.Fatalf("the call did not raise Fatalf (recovered %v)", r)
	}
	return f.msg
}

func mustContain(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Errorf("%s = %q, want it to contain %q", what, got, w)
		}
	}
}

func TestHelpersFreshDir(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	a, b := freshDir(t, outer), freshDir(t, outer)
	if a == b || filepath.Dir(a) != outer || filepath.Dir(b) != outer {
		t.Fatalf("freshDir gave %q and %q under %q, want two distinct children", a, b, outer)
	}
	if !strings.HasPrefix(filepath.Base(a), "check-") {
		t.Fatalf("freshDir name %q, want the check- prefix", filepath.Base(a))
	}
	if kids, err := os.ReadDir(a); err != nil || len(kids) != 0 {
		t.Fatalf("freshDir(%q) holds %v (err %v), want an empty directory", a, kids, err)
	}
}

func TestHelpersNewRootIsReal(t *testing.T) {
	isolateEnv(t)
	root, project := newRoot(t)
	if filepath.Base(project) != "project" {
		t.Fatalf("project = %q, want a directory named project", project)
	}
	addFile(t, project, "dir/a", []byte("x"), 0o644)

	// The root is open on project: its own Stat is the project directory.
	rootInfo, err := root.Stat("")
	if err != nil {
		t.Fatalf("Stat(\"\") = %v", err)
	}
	osInfo, err := os.Stat(project)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := rootInfo.Sys().(*unix.Stat_t).Ino, osInfo.Sys().(*syscall.Stat_t).Ino; got != want {
		t.Fatalf("root inode %d, project inode %d, want the same directory", got, want)
	}
	if fi, err := root.Stat("dir/a"); err != nil || fi.Size() != 1 {
		t.Fatalf("Stat(dir/a) = %v, %v, want the file of size 1", fi, err)
	}

	// The root is the real capfs, not a stand-in: it refuses a symlink in a middle component and a "..".
	addSymlink(t, project, "link", "dir")
	if _, err := root.Stat("link/a"); !errors.Is(err, capfs.ErrSymlink) {
		t.Fatalf("Stat(link/a) = %v, want capfs.ErrSymlink", err)
	}
	if _, err := root.Stat("../project"); !errors.Is(err, capfs.ErrEscapes) {
		t.Fatalf("Stat(../project) = %v, want capfs.ErrEscapes", err)
	}
}

func TestHelpersNewJournalLayout(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{})
	if filepath.Dir(fx.Project) != fx.Base || filepath.Dir(fx.Session) != fx.Base {
		t.Fatalf("project %q and session %q are not siblings under %q", fx.Project, fx.Session, fx.Base)
	}
	if rel, err := filepath.Rel(fx.Project, fx.Session); err != nil || !strings.HasPrefix(rel, "..") {
		t.Fatalf("session %q is inside project %q (rel %q, err %v)", fx.Session, fx.Project, rel, err)
	}
	for _, c := range []struct {
		path string
		mode os.FileMode
		kind string
	}{
		{fx.Session, 0o700, kindDir},
		{filepath.Join(fx.Session, preDirName), 0o700, kindDir},
		{filepath.Join(fx.Session, undoLogName), 0o600, kindFile},
	} {
		fi, err := os.Lstat(c.path)
		if err != nil || kindOf(fi.Mode()) != c.kind || fi.Mode().Perm() != c.mode {
			t.Errorf("%s: %v, %v, want a %s with mode %04o", c.path, fi, err, c.kind, c.mode)
		}
	}
	if !fx.J.permit.Equal(defaultPermit(t)) {
		t.Errorf("default journalOpts gave a permit other than the embedded default")
	}
	if fx.J.budget != nil || fx.Undo != nil {
		t.Errorf("default journalOpts gave budget %v and undo wrapper %v, want both nil", fx.J.budget, fx.Undo)
	}
	if fx.J.root != fx.Root {
		t.Errorf("the Journal is not open on the fixture's Root")
	}
}

func TestHelpersNewJournalOptions(t *testing.T) {
	isolateEnv(t)
	noSync(t)

	budget := quota.New(100)
	fx := newJournal(t, journalOpts{budget: budget})
	if fx.J.budget != budget {
		t.Fatalf("journalOpts.budget did not reach the Journal")
	}
	addFile(t, fx.Project, "f", []byte("0123456789"), 0o644)
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	if n, _ := budget.Remaining(); n != 90 {
		t.Fatalf("Remaining = %d after saving 10 bytes, want 90", n)
	}

	var zero policy.Permit
	fz := newJournal(t, journalOpts{permit: &zero})
	if got := fz.J.permit.PackageOutputNames(); len(got) != 0 {
		t.Fatalf("journalOpts.permit (the zero permit) gave package outputs %v, want none", got)
	}
	if got := fx.J.permit.PackageOutputNames(); !slices.Equal(got, []string{"node_modules", "vendor"}) {
		t.Fatalf("default permit package outputs = %v", got)
	}

	fw := newJournal(t, journalOpts{wrap: true})
	if fw.Undo == nil || !fw.Undo.realSync {
		t.Fatalf("wrap: Undo = %+v, want a wrapper with a real Sync", fw.Undo)
	}
	fn := newJournal(t, journalOpts{noUndoSync: true})
	if fn.Undo == nil || fn.Undo.realSync {
		t.Fatalf("noUndoSync: Undo = %+v, want a wrapper whose Sync only counts", fn.Undo)
	}
	addFile(t, fn.Project, "f", []byte("abc"), 0o644)
	if err := fn.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	if fn.Undo.Writes() != 1 || fn.Undo.Syncs() != 1 {
		t.Fatalf("one BeforeModify gave %d writes and %d syncs on the undo log, want 1 and 1", fn.Undo.Writes(), fn.Undo.Syncs())
	}
}

func TestHelpersRapidVariantsCloseAtCleanup(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var made []*journalFixture
	rapid.Check(t, func(rt *rapid.T) {
		fx := newJournalIn(rt, freshDir(rt, outer), journalOpts{noUndoSync: true})
		name := rapid.StringMatching(`[a-z]{1,8}`).Draw(rt, "name")
		addFile(rt, fx.Project, name, []byte(name), 0o600)
		if err := fx.J.BeforeModify(name); err != nil {
			rt.Fatalf("BeforeModify(%q) = %v", name, err)
		}
		if recs := readUndo(rt, fx.J); len(recs) != 1 || recs[0].Path != name {
			rt.Fatalf("readUndo = %+v, want one record for %q", recs, name)
		}
		made = append(made, fx)
	})
	if len(made) == 0 {
		t.Fatal("rapid ran no check")
	}
	for i, fx := range made {
		if err := fx.J.Close(); !errors.Is(err, ErrClosed) {
			t.Fatalf("check %d: Journal.Close after the check = %v, want ErrClosed (the cleanup closed it)", i, err)
		}
		if err := fx.Root.Close(); !errors.Is(err, capfs.ErrClosed) {
			t.Fatalf("check %d: Root.Close after the check = %v, want capfs.ErrClosed", i, err)
		}
	}
}

func TestHelpersFixtureBuilders(t *testing.T) {
	isolateEnv(t)
	project := t.TempDir()
	for _, um := range []int{0o022, 0o077, 0o000} {
		func() {
			old := syscall.Umask(um)
			defer syscall.Umask(old)
			base := fmt.Sprintf("u%03o", um)

			f := addFile(t, project, base+"/a/f", []byte("data"), 0o644)
			ro := addFile(t, project, base+"/ro", []byte("ro"), 0o444)
			closed := addFile(t, project, base+"/closed", nil, 0o000)
			d := addDir(t, project, base+"/a/d", 0o750)
			l := addSymlink(t, project, base+"/a/l", "../../missing")
			p := addFifo(t, project, base+"/a/p", 0o640)
			s := addSocket(t, project, base+"/a/s", 0o600)

			for _, c := range []struct {
				path string
				kind string
				perm os.FileMode
			}{
				{f, kindFile, 0o644}, {ro, kindFile, 0o444}, {closed, kindFile, 0o000},
				{d, kindDir, 0o750}, {l, kindSymlink, 0}, {p, kindFifo, 0o640}, {s, kindSocket, 0o600},
			} {
				fi, err := os.Lstat(c.path)
				if err != nil {
					t.Errorf("umask %04o: %v", um, err)
					continue
				}
				if kindOf(fi.Mode()) != c.kind || permOf(fi) != c.perm {
					t.Errorf("umask %04o: %s is %s %04o, want %s %04o", um, c.path, kindOf(fi.Mode()), permOf(fi), c.kind, c.perm)
				}
			}
			if data, err := os.ReadFile(f); err != nil || string(data) != "data" {
				t.Errorf("file bytes = %q, %v", data, err)
			}
			if target, err := os.Readlink(l); err != nil || target != "../../missing" {
				t.Errorf("symlink target = %q, %v, want the dangling target as written", target, err)
			}
		}()
	}

	// A socket deep in a long path: the path is over the 104 byte limit of sun_path, so it cannot be bound in place.
	deep := strings.Repeat("dd/", 40)
	s := addSocket(t, project, deep+"sock", 0o600)
	if len(s) <= 104 {
		t.Fatalf("socket path %q is only %d bytes, want one over the sun_path limit", s, len(s))
	}
	if fi, err := os.Lstat(s); err != nil || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("deep socket: %v, %v, want a socket", fi, err)
	}
}

func TestHelpersSnapshotTreeKinds(t *testing.T) {
	isolateEnv(t)
	_, project := newRoot(t)
	addAllKinds(t, project)

	// snapshotTree must neither open the FIFO nor follow the symlink: guard it, so a bug fails and does not hang.
	var snap treeSnapshot
	if err := callWithin(t, guardTimeout, func() error { snap = snapshotTree(t, project); return nil }); err != nil {
		t.Fatal(err)
	}
	if got, want := snap.names(), []string{".", "d", "d/inner", "f", "l", "p", "s"}; !slices.Equal(got, want) {
		t.Fatalf("names = %v, want %v", got, want)
	}
	want := treeSnapshot{
		".":       {Kind: kindDir, Perm: 0o755},
		"d":       {Kind: kindDir, Perm: 0o750},
		"d/inner": {Kind: kindFile, Perm: 0o600, Data: "in"},
		"f":       {Kind: kindFile, Perm: 0o640, Data: "hello"},
		"l":       {Kind: kindSymlink, Target: "f"},
		"p":       {Kind: kindFifo, Perm: 0o600},
		"s":       {Kind: kindSocket, Perm: 0o600},
	}
	requireEqualSnapshots(t, "snapshot of a fresh tree", want, snap)
	if msg := equalSnapshots(snap, snapshotTree(t, project)); msg != "" {
		t.Fatalf("two snapshots of an untouched tree differ: %s", msg)
	}
}

func TestHelpersSnapshotTreeSeesChanges(t *testing.T) {
	isolateEnv(t)
	later := time.Now().Add(-48 * time.Hour)
	tests := []struct {
		name   string
		mutate func(t *testing.T, p string)
		want   []string // substrings of the difference; none means the snapshots must be equal
	}{
		{"same-length bytes", func(t *testing.T, p string) { addFile(t, p, "f", []byte("HELLO"), 0o640) }, []string{`"f"`, "bytes differ", "offset 0"}},
		{"longer bytes", func(t *testing.T, p string) { addFile(t, p, "f", []byte("hello!"), 0o640) }, []string{`"f"`, "5 -> 6 bytes"}},
		{"nested bytes", func(t *testing.T, p string) { addFile(t, p, "d/inner", []byte("xx"), 0o600) }, []string{`"d/inner"`, "bytes differ"}},
		{"file mode", func(t *testing.T, p string) { addFile(t, p, "f", []byte("hello"), 0o600) }, []string{`"f"`, "perm 0640 -> 0600"}},
		{"dir mode", func(t *testing.T, p string) { addDir(t, p, "d", 0o700) }, []string{`"d"`, "perm 0750 -> 0700"}},
		{"symlink target", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "l")); err != nil {
				t.Fatal(err)
			}
			addSymlink(t, p, "l", "d")
		}, []string{`"l"`, `symlink target "f" -> "d"`}},
		{"file removed", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "f")); err != nil {
				t.Fatal(err)
			}
		}, []string{`"f"`, "only in A"}},
		{"socket removed", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "s")); err != nil {
				t.Fatal(err)
			}
		}, []string{`"s"`, "only in A", "socket"}},
		{"entry added", func(t *testing.T, p string) { addFile(t, p, "new", nil, 0o600) }, []string{`"new"`, "only in B"}},
		{"file replaced by dir", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "f")); err != nil {
				t.Fatal(err)
			}
			addDir(t, p, "f", 0o755)
		}, []string{`"f"`, "kind file -> dir"}},
		{"fifo replaced by file", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "p")); err != nil {
				t.Fatal(err)
			}
			addFile(t, p, "p", nil, 0o600)
		}, []string{`"p"`, "kind fifo -> file"}},
		{"modification time only", func(t *testing.T, p string) {
			if err := os.Chtimes(filepath.Join(p, "f"), later, later); err != nil {
				t.Fatal(err)
			}
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			isolateEnv(t)
			_, project := newRoot(t)
			addAllKinds(t, project)
			before := snapshotTree(t, project)
			tc.mutate(t, project)
			msg := equalSnapshots(before, snapshotTree(t, project))
			if len(tc.want) == 0 {
				if msg != "" {
					t.Fatalf("a change that is not tracked produced a difference: %s", msg)
				}
				return
			}
			if msg == "" {
				t.Fatalf("snapshots equal after %s, want a difference", tc.name)
			}
			mustContain(t, "difference", msg, tc.want...)
		})
	}
}

func TestHelpersSnapshotTreeReadsWhatTheOwnerCannotRead(t *testing.T) {
	isolateEnv(t)
	_, project := newRoot(t) // its cleanup makes the locked directory removable
	addFile(t, project, "locked/x", []byte("inside"), 0o644)
	addFile(t, project, "secret", []byte("hidden"), 0o000)
	addDir(t, project, "locked", 0o000)

	snap := snapshotTree(t, project)
	if got := snap["secret"]; got.Data != "hidden" || got.Perm != 0 {
		t.Errorf("secret = %v, want hidden bytes and mode 0000", got)
	}
	if got := snap["locked/x"]; got.Data != "inside" {
		t.Errorf("locked/x = %v, want the bytes inside the mode 0000 directory", got)
	}
	if got := snap["locked"]; got.Kind != kindDir || got.Perm != 0 {
		t.Errorf("locked = %v, want a directory with mode 0000", got)
	}
	for _, name := range []string{"secret", "locked"} {
		if fi, err := os.Lstat(filepath.Join(project, name)); err != nil || fi.Mode().Perm() != 0 {
			t.Errorf("%s after the snapshot: %v, %v, want mode 0000 restored", name, fi, err)
		}
	}
}

func TestHelpersSnapshotSession(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	fx := newJournal(t, journalOpts{noUndoSync: true})

	empty := snapshotSession(t, fx.Session)
	if empty.Kind != kindDir || empty.Perm != 0o700 || empty.UndoKind != kindFile || empty.UndoPerm != 0o600 ||
		empty.PreKind != kindDir || empty.PrePerm != 0o700 || empty.Undo != "" || len(empty.Pre) != 0 || len(empty.Other) != 0 {
		t.Fatalf("snapshot of a new session = %+v", empty)
	}
	requireEqualSnapshots(t, "two snapshots of an idle session", empty, snapshotSession(t, fx.Session))

	addFile(t, fx.Project, "f", []byte("abcd"), 0o644)
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	saved := snapshotSession(t, fx.Session)
	sum := sha256.Sum256([]byte("abcd"))
	if pre, ok := saved.Pre["000001"]; !ok || pre.Size != 4 || pre.SHA256 != hex.EncodeToString(sum[:]) || pre.Kind != kindFile || pre.Perm != 0o600 {
		t.Fatalf("pre/ = %+v, want 000001 with 4 bytes, mode 0600 and the SHA-256 of the bytes", saved.Pre)
	}
	if !strings.Contains(saved.Undo, `"kind":"modify"`) || !strings.HasSuffix(saved.Undo, "\n") {
		t.Fatalf("Undo = %q, want one modify line", saved.Undo)
	}
	mustContain(t, "difference after a save", equalSnapshots(empty, saved), "undo.jsonl bytes", `pre/"000001"`, "only in B")

	// Names other than undo.jsonl and pre/ are listed with their bytes.
	if err := os.WriteFile(filepath.Join(fx.Session, "rolled-back.jsonl"), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(fx.Session, "diff-1"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := snapshotSession(t, fx.Session)
	if got := other.Other["rolled-back.jsonl"]; got.Data != "old\n" || got.Kind != kindFile {
		t.Fatalf("Other[rolled-back.jsonl] = %+v", got)
	}
	if _, ok := other.Other["diff-1"]; !ok || len(other.Other) != 2 {
		t.Fatalf("Other = %+v, want rolled-back.jsonl and diff-1", other.Other)
	}
	mustContain(t, "difference", equalSnapshots(saved, other), `"rolled-back.jsonl"`, `"diff-1"`)

	// A missing path, a file and a symlink at the Session_Dir path are described and not followed.
	if got := snapshotSession(t, filepath.Join(fx.Base, "nope")); got.Kind != kindMissing || got.UndoKind != kindMissing {
		t.Errorf("missing session dir = %+v", got)
	}
	file := filepath.Join(fx.Base, "afile")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := snapshotSession(t, file); got.Kind != kindFile || got.UndoKind != kindMissing {
		t.Errorf("session path that is a file = %+v", got)
	}
	link := filepath.Join(fx.Base, "alink")
	if err := os.Symlink(fx.Session, link); err != nil {
		t.Fatal(err)
	}
	if got := snapshotSession(t, link); got.Kind != kindSymlink || got.Target != fx.Session || got.Undo != "" {
		t.Errorf("session path that is a symlink = %+v, want it described and not followed", got)
	}

	mustContain(t, "difference of mixed types", equalSnapshots(treeSnapshot{}, empty), "types differ")
}

// spyFile is an in-memory undoFile that counts the calls that reach it.
type spyFile struct {
	bytes.Buffer
	syncs, closes int
}

func (s *spyFile) Sync() error  { s.syncs++; return nil }
func (s *spyFile) Close() error { s.closes++; return nil }

func TestHelpersCountingUndo(t *testing.T) {
	t.Run("counts and counter-only sync", func(t *testing.T) {
		spy := &spyFile{}
		c := &countingUndo{undoFile: spy}
		for _, s := range []string{"one\n", "two\n"} {
			if n, err := c.Write([]byte(s)); err != nil || n != len(s) {
				t.Fatalf("Write = %d, %v", n, err)
			}
		}
		for i := 0; i < 3; i++ {
			if err := c.Sync(); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.Close(); err != nil {
			t.Fatal(err)
		}
		if c.Writes() != 2 || c.Syncs() != 3 || c.Closes() != 1 {
			t.Fatalf("counts %d writes, %d syncs, %d closes, want 2, 3, 1", c.Writes(), c.Syncs(), c.Closes())
		}
		if spy.syncs != 0 || spy.closes != 1 || spy.String() != "one\ntwo\n" {
			t.Fatalf("wrapped file saw %d syncs, %d closes, %q; want 0 syncs (counter only), 1 close, both lines", spy.syncs, spy.closes, spy.String())
		}
		if got := c.Lines(); len(got) != 2 || string(got[0]) != "one\n" || string(got[1]) != "two\n" {
			t.Fatalf("Lines = %q", got)
		}
	})

	t.Run("real sync passes through", func(t *testing.T) {
		spy := &spyFile{}
		c := &countingUndo{undoFile: spy, realSync: true}
		if err := c.Sync(); err != nil || spy.syncs != 1 || c.Syncs() != 1 {
			t.Fatalf("Sync = %v, wrapped saw %d, counted %d, want 1 and 1", err, spy.syncs, c.Syncs())
		}
	})

	t.Run("fails the Nth write only", func(t *testing.T) {
		spy := &spyFile{}
		c := &countingUndo{undoFile: spy}
		c.failWriteAt(2)
		results := make([]error, 3)
		for i := range results {
			_, results[i] = c.Write([]byte{byte('a' + i)})
		}
		if results[0] != nil || !errors.Is(results[1], errInjectedWrite) || results[2] != nil {
			t.Fatalf("results = %v, want nil, errInjectedWrite, nil", results)
		}
		if spy.String() != "ac" || c.Writes() != 3 || len(c.Lines()) != 2 {
			t.Fatalf("file holds %q after %d writes with %d lines, want ac, 3, 2 (a failed write reaches nothing)", spy.String(), c.Writes(), len(c.Lines()))
		}
		c.failWriteAt(0)
		if _, err := c.Write([]byte("d")); err != nil {
			t.Fatalf("failWriteAt(0) still failed: %v", err)
		}
	})

	t.Run("fails the Nth sync only", func(t *testing.T) {
		spy := &spyFile{}
		c := &countingUndo{undoFile: spy, realSync: true}
		c.failSyncAt(2)
		results := []error{c.Sync(), c.Sync(), c.Sync()}
		if results[0] != nil || !errors.Is(results[1], errInjectedSync) || results[2] != nil {
			t.Fatalf("results = %v, want nil, errInjectedSync, nil", results)
		}
		if spy.syncs != 2 || c.Syncs() != 3 {
			t.Fatalf("wrapped saw %d syncs and the wrapper counted %d, want 2 and 3", spy.syncs, c.Syncs())
		}
	})

	t.Run("short write", func(t *testing.T) {
		spy := &spyFile{}
		c := &countingUndo{undoFile: spy}
		c.shortWriteAt(1, 3)
		if n, err := c.Write([]byte("abcdefgh")); n != 3 || err != nil {
			t.Fatalf("Write = %d, %v, want 3, nil", n, err)
		}
		if spy.String() != "abc" {
			t.Fatalf("file holds %q, want abc", spy.String())
		}
		if n, err := c.Write([]byte("xy")); n != 2 || err != nil || spy.String() != "abcxy" {
			t.Fatalf("second Write = %d, %v, file %q, want a full write", n, err, spy.String())
		}
	})

	t.Run("onWrite runs before the bytes reach the file and gets a copy", func(t *testing.T) {
		spy := &spyFile{}
		c := &countingUndo{undoFile: spy}
		sawLen, sawLine := -1, ""
		c.onWrite = func(line []byte) {
			sawLen, sawLine = spy.Len(), string(line)
			line[0] = 'X' // a copy: this must not reach the file
		}
		if _, err := c.Write([]byte("abc")); err != nil {
			t.Fatal(err)
		}
		if sawLen != 0 || sawLine != "abc" || spy.String() != "abc" {
			t.Fatalf("hook saw %d bytes in the file and line %q; file now %q; want 0, abc, abc", sawLen, sawLine, spy.String())
		}
		c.failWriteAt(2)
		sawLine = ""
		if _, err := c.Write([]byte("def")); !errors.Is(err, errInjectedWrite) || sawLine != "def" {
			t.Fatalf("a failing Write: err %v, hook saw %q, want errInjectedWrite and def", err, sawLine)
		}
	})

	t.Run("Lines holds copies", func(t *testing.T) {
		c := &countingUndo{undoFile: &spyFile{}}
		p := []byte("abc")
		if _, err := c.Write(p); err != nil {
			t.Fatal(err)
		}
		p[0] = 'Z'
		got := c.Lines()
		got[0][1] = 'Z'
		if string(c.Lines()[0]) != "abc" {
			t.Fatalf("Lines = %q, want the caller's later changes not to reach it", c.Lines())
		}
	})
}

func TestHelpersCountingUndoOnAJournal(t *testing.T) {
	isolateEnv(t)
	noSync(t)

	t.Run("a failed write latches the Journal", func(t *testing.T) {
		fx := newJournal(t, journalOpts{wrap: true})
		addFile(t, fx.Project, "f", []byte("abc"), 0o644)
		fx.Undo.failWriteAt(1)
		if err := fx.J.BeforeModify("f"); !errors.Is(err, errInjectedWrite) {
			t.Fatalf("BeforeModify = %v, want errInjectedWrite", err)
		}
		if err := fx.J.Created("f"); !errors.Is(err, errInjectedWrite) {
			t.Fatalf("Created after a failed write = %v, want the latched error", err)
		}
		if fx.Undo.Writes() != 1 {
			t.Fatalf("%d writes, want 1: nothing is written after the latch", fx.Undo.Writes())
		}
	})

	t.Run("a failed sync latches the Journal", func(t *testing.T) {
		fx := newJournal(t, journalOpts{noUndoSync: true})
		addFile(t, fx.Project, "f", []byte("abc"), 0o644)
		fx.Undo.failSyncAt(1)
		if err := fx.J.BeforeModify("f"); !errors.Is(err, errInjectedSync) {
			t.Fatalf("BeforeModify = %v, want errInjectedSync", err)
		}
	})

	t.Run("a short write is reported and leaves a torn line", func(t *testing.T) {
		fx := newJournal(t, journalOpts{wrap: true})
		addFile(t, fx.Project, "f", nil, 0o644)
		fx.Undo.shortWriteAt(1, 5)
		if err := fx.J.Created("f"); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("Created = %v, want io.ErrShortWrite", err)
		}
		if got := snapshotSession(t, fx.Session).Undo; len(got) != 5 || strings.HasSuffix(got, "\n") {
			t.Fatalf("undo.jsonl = %q, want a torn 5-byte line", got)
		}
		if recs := readUndo(t, fx.J); len(recs) != 0 {
			t.Fatalf("readUndo = %+v, want the torn line ignored", recs)
		}
	})

	t.Run("onWrite sees a complete Pre_Image", func(t *testing.T) {
		fx := newJournal(t, journalOpts{wrap: true})
		addFile(t, fx.Project, "f", []byte("abcdef"), 0o644)
		preSize, line := int64(-1), ""
		fx.Undo.onWrite = func(l []byte) {
			line = string(l)
			if fi, err := os.Stat(filepath.Join(fx.Session, preDirName, preName(1))); err == nil {
				preSize = fi.Size()
			}
		}
		if err := fx.J.BeforeModify("f"); err != nil {
			t.Fatal(err)
		}
		if preSize != 6 || !strings.Contains(line, `"kind":"modify"`) {
			t.Fatalf("at the record write the Pre_Image had %d bytes and the line was %q, want 6 and a modify record", preSize, line)
		}
		if got := fx.Undo.Lines(); len(got) != 1 || string(got[0]) != line {
			t.Fatalf("Lines = %q, want the one record", got)
		}
	})
}

func TestHelpersSeamsRestore(t *testing.T) {
	isolateEnv(t)
	if testFault != nil || testAfterStat != nil {
		t.Fatal("a seam is set before the test started: an earlier test did not restore it")
	}
	errOuter, errNested := errors.New("outer"), errors.New("nested")

	t.Run("inner", func(t *testing.T) {
		withFault(t, faultAt(stepCopy, errOuter))
		withAfterStat(t, func(string) {})
		counter := noSync(t)

		if got := testFault(stepCopy); got != errOuter {
			t.Fatalf("testFault(copy) = %v, want the injected error", got)
		}
		if got := testFault(stepOpen); got != nil {
			t.Fatalf("testFault(open) = %v, want nil: faultAt fails only its own step", got)
		}
		t.Run("nested", func(t *testing.T) {
			withFault(t, faultAt(stepOpen, errNested))
			if testFault(stepOpen) != errNested || testFault(stepCopy) != nil {
				t.Fatalf("nested fault not in force")
			}
		})
		if testFault(stepOpen) != nil || testFault(stepCopy) != errOuter {
			t.Fatalf("after the nested test the outer fault is not back")
		}

		f, err := os.CreateTemp(t.TempDir(), "x")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := syncFile(f); err != nil || counter.Count() != 1 {
			t.Fatalf("noSync: syncFile(closed file) = %v, count %d, want nil and 1", err, counter.Count())
		}
	})

	if testFault != nil || testAfterStat != nil {
		t.Fatalf("seams still set after the subtest ended")
	}
	f, err := os.CreateTemp(t.TempDir(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := syncFile(f); err == nil {
		t.Fatal("syncFile on a closed file succeeded: the no-op was not restored")
	}
}

func TestHelpersRecordSteps(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	fx := newJournal(t, journalOpts{noUndoSync: true})
	addFile(t, fx.Project, "f", []byte("abc"), 0o644)
	addDir(t, fx.Project, "d", 0o755)

	steps := recordSteps(t)
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	want := []string{stepOpen, stepCreatePre, stepCopy, stepFsyncPre, stepWriteRecord, stepFsyncUndo}
	if got := steps.Steps(); !slices.Equal(got, want) {
		t.Fatalf("steps of a file save = %v, want %v", got, want)
	}
	if err := fx.J.BeforeModify("d"); err != nil {
		t.Fatal(err)
	}
	if got := steps.Steps()[len(want):]; !slices.Equal(got, []string{stepWriteRecord, stepFsyncUndo}) {
		t.Fatalf("steps of a directory save = %v, want write-record and fsync-undo", got)
	}
}

func TestHelpersCallWithin(t *testing.T) {
	t.Run("returns the result of a fast call", func(t *testing.T) {
		if err := callWithin(t, guardTimeout, func() error { return nil }); err != nil {
			t.Fatalf("= %v, want nil", err)
		}
		if err := callWithin(t, guardTimeout, func() error { return errInjected }); !errors.Is(err, errInjected) {
			t.Fatalf("= %v, want the call's error", err)
		}
	})
	t.Run("fails a call that blocks", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		msg := expectFatal(t, func(tb rapid.TB) {
			callWithin(tb, 30*time.Millisecond, func() error { <-release; return nil })
		})
		mustContain(t, "message", msg, "did not return within")
	})
	t.Run("fails a call that panics", func(t *testing.T) {
		msg := expectFatal(t, func(tb rapid.TB) {
			callWithin(tb, guardTimeout, func() error { panic("boom") })
		})
		mustContain(t, "message", msg, "panicked", "boom")
	})
	t.Run("fails a call that leaves its goroutine", func(t *testing.T) {
		msg := expectFatal(t, func(tb rapid.TB) {
			callWithin(tb, guardTimeout, func() error { runtime.Goexit(); return nil })
		})
		mustContain(t, "message", msg, "without returning")
	})
}

func TestHelpersReadUndo(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	fx := newJournal(t, journalOpts{noUndoSync: true})
	addFile(t, fx.Project, "f", []byte("abc"), 0o644)
	addDir(t, fx.Project, "d", 0o755)

	if recs := readUndo(t, fx.J); len(recs) != 0 {
		t.Fatalf("readUndo of an empty log = %+v", recs)
	}
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Created("d"); err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Renamed("a", "b"); err != nil {
		t.Fatal(err)
	}
	check := func(recs []undoRecord) {
		t.Helper()
		if len(recs) != 3 ||
			recs[0].Kind != undoKindModify || recs[0].Path != "f" || recs[0].Type != undoTypeFile || recs[0].Pre == nil || *recs[0].Pre != 1 ||
			recs[1].Kind != undoKindCreate || recs[1].Path != "d" || recs[1].Type != undoTypeDir ||
			recs[2].Kind != undoKindRename || recs[2].From != "a" || recs[2].To != "b" {
			t.Fatalf("readUndo = %+v, want modify f, create d, rename a b", recs)
		}
	}
	check(readUndo(t, fx.J))

	// A torn final line, written through another descriptor, is ignored.
	tail, err := os.OpenFile(filepath.Join(fx.Session, undoLogName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer tail.Close()
	if _, err := tail.WriteString(`{"kind":"cre`); err != nil {
		t.Fatal(err)
	}
	check(readUndo(t, fx.J))
	check(readUndoDir(t, fx.Session))

	// A complete line that does not decode fails the test.
	if _, err := tail.WriteString("ate\"}\nnot json\n"); err != nil {
		t.Fatal(err)
	}
	msg := expectFatal(t, func(tb rapid.TB) { readUndo(tb, fx.J) })
	mustContain(t, "message", msg, "readUndo", "undo")
}

func TestHelpersStateAccessors(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	fx := newJournal(t, journalOpts{noUndoSync: true})
	addFile(t, fx.Project, "a/b", []byte("x"), 0o644)
	addFile(t, fx.Project, "c", []byte("y"), 0o644)

	if got := dumpState(fx.J); len(got) != 0 {
		t.Fatalf("dumpState of a new Journal = %v, want empty", got)
	}
	if err := fx.J.BeforeModify("a/b"); err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Created("c"); err != nil {
		t.Fatal(err)
	}
	if got, want := dumpState(fx.J), map[string]entryState{"a/b": stateSaved, "c": stateCreated}; len(got) != 2 || got["a/b"] != want["a/b"] || got["c"] != want["c"] {
		t.Fatalf("dumpState = %v, want %v", got, want)
	}
	if stateOf(fx.J, "a") != stateNone || stateOf(fx.J, "a/b") != stateSaved || stateOf(fx.J, "c") != stateCreated {
		t.Fatalf("stateOf: a=%v a/b=%v c=%v", stateOf(fx.J, "a"), stateOf(fx.J, "a/b"), stateOf(fx.J, "c"))
	}
	if err := fx.J.BeforeRemove("a/b"); err != nil {
		t.Fatal(err)
	}
	if got := dumpState(fx.J); len(got) != 1 || got["c"] != stateCreated {
		t.Fatalf("dumpState after BeforeRemove = %v, want only c", got)
	}
}

func TestHelpersReopen(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	fx := newJournal(t, journalOpts{noUndoSync: true})
	addFile(t, fx.Project, "f", []byte("abc"), 0o644)
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	old := fx.J
	j := fx.reopen(t, journalOpts{wrap: true})
	if j == old || fx.J != j || fx.Undo == nil || !fx.Undo.realSync {
		t.Fatalf("reopen did not replace the Journal and the wrapper (new %p, old %p, undo %v)", j, old, fx.Undo)
	}
	if err := old.Close(); !errors.Is(err, ErrClosed) {
		t.Fatalf("old Journal Close = %v, want ErrClosed: reopen closes it", err)
	}
	if got := dumpState(j); len(got) != 0 {
		t.Fatalf("a reopened Journal has state %v, want none", got)
	}
	if err := j.BeforeModify("f"); err != nil { // a fresh Journal saves again, under the next number
		t.Fatal(err)
	}
	recs := readUndo(t, j)
	if len(recs) != 2 || *recs[0].Pre != 1 || *recs[1].Pre != 2 {
		t.Fatalf("records = %+v, want two saves numbered 1 and 2", recs)
	}
	if err := fx.Root.Close(); err != nil { // the Root is shared: closing it ends the fixture, and Close tolerates that
		t.Fatal(err)
	}
	if err := fx.Close(); err != nil {
		t.Fatalf("fixture Close after the Root was closed = %v, want nil", err)
	}
	if err := fx.Close(); err != nil {
		t.Fatalf("second fixture Close = %v, want nil (idempotent)", err)
	}
}

func TestHelpersCleanupHandlesReadOnlyTrees(t *testing.T) {
	isolateEnv(t)
	// The test passes only when the TempDir cleanup can remove what is left behind: read-only and unreadable
	// directories that hold files.
	fx := newJournal(t, journalOpts{})
	addFile(t, fx.Project, "ro/sub/f", []byte("x"), 0o400)
	addFile(t, fx.Project, "closed/f", []byte("x"), 0o400)
	addDir(t, fx.Project, "ro/sub", 0o500)
	addDir(t, fx.Project, "ro", 0o500)
	addDir(t, fx.Project, "closed", 0o000)

	// makeWritable restores owner rwx everywhere below and leaves the files alone.
	makeWritable(fx.Base)
	for _, rel := range []string{"ro", "ro/sub", "closed"} {
		if fi, err := os.Lstat(filepath.Join(fx.Project, rel)); err != nil || fi.Mode().Perm()&0o700 != 0o700 {
			t.Errorf("%s after makeWritable: %v, %v, want owner rwx", rel, fi, err)
		}
	}
	if fi, err := os.Lstat(filepath.Join(fx.Project, "ro/sub/f")); err != nil || fi.Mode().Perm() != 0o400 {
		t.Errorf("file after makeWritable: %v, %v, want mode 0400 unchanged", fi, err)
	}

	// Leave them locked again for the cleanup to deal with.
	addDir(t, fx.Project, "ro", 0o500)
	addDir(t, fx.Project, "closed", 0o000)
}
