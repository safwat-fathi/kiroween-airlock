//go:build darwin

package journal

// Unit tests of the five hooks (task 7.5): BeforeModify, BeforeRemove, BeforeRename, Created and Renamed.
//
// Every test builds a Journal over a real *capfs.Root (helpers_test.go), keeps the real fsync, and wraps the undo
// descriptor in a countingUndo so that it can count Write and Sync calls and fail the n-th one. Every test of an IF
// criterion also asserts Requirement 23 criterion 5: it takes a snapshot of the project tree and of the Session_Dir
// (the undo log bytes and the pre/ listing) before the call and compares both after it, so a failed hook that left a
// partial Pre_Image, a stray record or a changed project byte fails the test.
//
// Names. Tests start with TestHook and helpers with hk, so task 12.1 can name them in the mutation register. The
// criterion that each test pins is in the comment above it. A test that could block on a FIFO makes the call through
// callWithin with guardTimeout, and hkUnblockFifos opens the write end of the FIFO at cleanup when the test failed,
// so a mutant that opens the FIFO leaves a failed test and no hung Close.
//
// Deviation from the task text, with the reason. The task text says that a fault at every step removes any partial
// Pre_Image and appends no record. That holds for every testFault step (a fault is raised before its step runs, so a
// fault at write-record or fsync-undo precedes the write) and for a failed write of the undo log. It does not hold
// for a real fsync failure of the undo log. There the record is already in the file and names the Pre_Image, so
// hooks.go keeps the Pre_Image and latches the Journal: removing it would make every later Rollback fail that record
// with ErrPreImage. Requirement 13 criterion 8 asks to "remove any partial Pre_Image", and a Pre_Image that a written
// record names is complete, so the requirement does not demand removal. TestHookUndoFsyncFailure asserts the
// implemented behaviour.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"airlock/internal/capfs"
	"airlock/internal/quota"
)

// ---------------------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------------------

// hkNew makes a journalFixture whose undo descriptor is wrapped with the real fsync, with the given Pre_Image_Budget
// (nil is unlimited). It isolates the environment first.
func hkNew(t *testing.T, budget *quota.Budget) *journalFixture {
	t.Helper()
	isolateEnv(t)
	return newJournal(t, journalOpts{wrap: true, budget: budget})
}

// hkSnap is a snapshot of everything a failed hook must leave alone: the project tree, and the Session_Dir (undo log
// bytes and the pre/ listing).
type hkSnap struct {
	tree    treeSnapshot
	session sessionSnapshot
}

func hkTake(t *testing.T, fx *journalFixture) hkSnap {
	t.Helper()
	return hkSnap{tree: snapshotTree(t, fx.Project), session: snapshotSession(t, fx.Session)}
}

// hkRequireSame fails when the project tree or the Session_Dir differs from s.
func hkRequireSame(t *testing.T, fx *journalFixture, s hkSnap, what string) {
	t.Helper()
	requireEqualSnapshots(t, what+": project tree", s.tree, snapshotTree(t, fx.Project))
	requireEqualSnapshots(t, what+": Session_Dir (undo log and pre/)", s.session, snapshotSession(t, fx.Session))
}

// hkRequireProjectSame fails when the project tree differs from s.tree. It does not look at the Session_Dir.
func hkRequireProjectSame(t *testing.T, fx *journalFixture, s hkSnap, what string) {
	t.Helper()
	requireEqualSnapshots(t, what+": project tree", s.tree, snapshotTree(t, fx.Project))
}

func hkRemaining(b *quota.Budget) int64 {
	n, _ := b.Remaining()
	return n
}

// hkBytes returns n deterministic bytes that do not repeat with a short period.
func hkBytes(n int, seed int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*131 + i/7 + seed*17) % 251)
	}
	return b
}

// hkPreNames lists the names in pre/ in order.
func hkPreNames(t *testing.T, fx *journalFixture) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(fx.Session, preDirName))
	if err != nil {
		t.Fatalf("list pre/: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	slices.Sort(names)
	return names
}

func hkPreBytes(t *testing.T, fx *journalFixture, n uint64) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fx.Session, preDirName, preName(n)))
	if err != nil {
		t.Fatalf("read Pre_Image %d: %v", n, err)
	}
	return data
}

// hkRequirePreMatchRecords fails unless pre/ holds exactly the Pre_Images that the records of the undo log name, each
// with the size its record states. A partial Pre_Image that a failed save left behind, or a record that names a
// missing Pre_Image, fails it.
func hkRequirePreMatchRecords(t *testing.T, fx *journalFixture) {
	t.Helper()
	want := map[string]int64{}
	for _, r := range readUndo(t, fx.J) {
		if r.Pre != nil {
			want[preName(*r.Pre)] = int64(*r.Size)
		}
	}
	entries, err := os.ReadDir(filepath.Join(fx.Session, preDirName))
	if err != nil {
		t.Fatalf("list pre/: %v", err)
	}
	got := map[string]int64{}
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			t.Fatalf("stat Pre_Image %s: %v", e.Name(), err)
		}
		got[e.Name()] = fi.Size()
	}
	if !maps.Equal(want, got) {
		t.Fatalf("pre/ holds %v (name -> size), the records of undo.jsonl name %v", got, want)
	}
}

func hkU32(v uint32) *uint32 { return &v }
func hkU64(v uint64) *uint64 { return &v }

func hkFileRec(kind, path string, mode uint32, size, pre uint64) undoRecord {
	return undoRecord{Kind: kind, Path: path, Type: undoTypeFile, Mode: hkU32(mode), Size: hkU64(size), Pre: hkU64(pre)}
}

func hkDirRec(kind, path string, mode uint32) undoRecord {
	return undoRecord{Kind: kind, Path: path, Type: undoTypeDir, Mode: hkU32(mode)}
}

func hkLinkRec(kind, path, target string) undoRecord {
	return undoRecord{Kind: kind, Path: path, Type: undoTypeSymlink, Target: target}
}

func hkCreateRec(path, typ string) undoRecord {
	return undoRecord{Kind: undoKindCreate, Path: path, Type: typ}
}

func hkRenameRec(from, to string) undoRecord {
	return undoRecord{Kind: undoKindRename, From: from, To: to}
}

// hkRecString renders a record as its undo log line, for messages.
func hkRecString(r undoRecord) string {
	b, err := encodeUndo(r)
	if err != nil {
		return fmt.Sprintf("%+v", r)
	}
	return strings.TrimSuffix(string(b), "\n")
}

func hkRecsString(rs []undoRecord) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = hkRecString(r)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// hkRequireRecords fails unless the undo log holds exactly want.
func hkRequireRecords(t *testing.T, fx *journalFixture, want ...undoRecord) {
	t.Helper()
	got := readUndo(t, fx.J)
	if len(got) == 0 && len(want) == 0 {
		return
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("undo log holds %s, want %s", hkRecsString(got), hkRecsString(want))
	}
}

// hkRequireWholeLine fails unless line is one JSON record that ends in the only '\n' it contains (Requirement 12
// criteria 1 and 6), and returns the decoded record.
func hkRequireWholeLine(t *testing.T, line []byte) undoRecord {
	t.Helper()
	if len(line) == 0 || line[len(line)-1] != '\n' || bytes.Count(line, []byte{'\n'}) != 1 {
		t.Fatalf("record line %q: want exactly one '\\n', as the last byte", line)
	}
	rec, err := decodeUndo(line)
	if err != nil {
		t.Fatalf("record line %q does not decode: %v", line, err)
	}
	return rec
}

// hkRequireWrites fails unless the wrapped undo file saw exactly n Write calls and each wrote one whole record line
// (Requirement 12 criterion 1: one record, one Write).
func hkRequireWrites(t *testing.T, fx *journalFixture, n int) {
	t.Helper()
	if got := fx.Undo.Writes(); got != n {
		t.Fatalf("undo log saw %d Write calls, want %d", got, n)
	}
	lines := fx.Undo.Lines()
	if len(lines) != n {
		t.Fatalf("undo log received %d lines, want %d", len(lines), n)
	}
	for _, l := range lines {
		hkRequireWholeLine(t, l)
	}
}

func hkRequireState(t *testing.T, fx *journalFixture, path string, want entryState) {
	t.Helper()
	if got := stateOf(fx.J, path); got != want {
		t.Fatalf("Entry_State of %q = %d, want %d (state: %v)", path, got, want, dumpState(fx.J))
	}
}

// hkSentinels names the errors that hkKinds reports, so that two calls can be compared by what they return.
var hkSentinels = []struct {
	name string
	err  error
}{
	{"fs.ErrNotExist", fs.ErrNotExist},
	{"fs.ErrPermission", fs.ErrPermission},
	{"capfs.ErrEscapes", capfs.ErrEscapes},
	{"capfs.ErrInvalidPath", capfs.ErrInvalidPath},
	{"capfs.ErrSymlink", capfs.ErrSymlink},
	{"ErrUnsupportedType", ErrUnsupportedType},
	{"quota.ErrFull", quota.ErrFull},
	{"ErrClosed", ErrClosed},
	{"errSwapped", errSwapped},
	{"errGrew", errGrew},
}

// hkKinds names the sentinels that err matches, "nil" for nil, and "other" for an error that matches none.
func hkKinds(err error) string {
	if err == nil {
		return "nil"
	}
	var names []string
	for _, s := range hkSentinels {
		if errors.Is(err, s.err) {
			names = append(names, s.name)
		}
	}
	if len(names) == 0 {
		return "other"
	}
	return strings.Join(names, "+")
}

// hkHook is one hook, called with one path.
type hkHook struct {
	name string
	call func(j *Journal, path string) error
}

// hkSaveHooks are the hooks that save the entry at the path they get. BeforeRename gets a source that it must ignore.
var hkSaveHooks = []hkHook{
	{"BeforeModify", func(j *Journal, p string) error { return j.BeforeModify(p) }},
	{"BeforeRemove", func(j *Journal, p string) error { return j.BeforeRemove(p) }},
	{"BeforeRename", func(j *Journal, p string) error { return j.BeforeRename("ignored-source", p) }},
}

var hkCreated = hkHook{"Created", func(j *Journal, p string) error { return j.Created(p) }}

// hkRecordKind is the record kind that a save hook appends.
func hkRecordKind(hook string) string {
	if hook == "BeforeModify" {
		return undoKindModify
	}
	return undoKindRemove
}

// hkEntry is one type of entry at path "e", with the record that saving it appends.
type hkEntry struct {
	typ  string
	add  func(t *testing.T, project string)
	rec  func(kind string, pre uint64) undoRecord
	size int64 // bytes that a save takes from the budget
}

func hkEntries() []hkEntry {
	return []hkEntry{
		{
			typ:  undoTypeFile,
			add:  func(t *testing.T, p string) { addFile(t, p, "e", []byte("file-bytes"), 0o640) },
			rec:  func(kind string, pre uint64) undoRecord { return hkFileRec(kind, "e", 0o640, 10, pre) },
			size: 10,
		},
		{
			typ: undoTypeDir,
			add: func(t *testing.T, p string) { addDir(t, p, "e", 0o750) },
			rec: func(kind string, _ uint64) undoRecord { return hkDirRec(kind, "e", 0o750) },
		},
		{
			typ: undoTypeSymlink,
			add: func(t *testing.T, p string) { addSymlink(t, p, "e", "target/x") },
			rec: func(kind string, _ uint64) undoRecord { return hkLinkRec(kind, "e", "target/x") },
		},
	}
}

// hkUnblockFifos opens and closes the write end of each named FIFO, for as long as the Journal's lock is held, when the
// test has failed, so that a save that blocked in open(2) on one of them (a mutant that opens a FIFO blocks) can finish
// and the Journal can close. It does nothing when the test passed, and returns at once when no call holds the lock.
// Register it after the fixture, so it runs before the fixture's cleanup.
func hkUnblockFifos(t *testing.T, fx *journalFixture, rels ...string) {
	t.Helper()
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			if fx.J.mu.TryLock() {
				fx.J.mu.Unlock()
				return
			}
			for _, rel := range rels {
				if f, err := os.OpenFile(filepath.Join(fx.Project, rel), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
					f.Close()
				}
			}
		}
	})
}

// hkFailNextWrite makes the next Write of the undo log fail.
func hkFailNextWrite(fx *journalFixture) { fx.Undo.failWriteAt(fx.Undo.Writes() + 1) }

// hkFailNextSync makes the next Sync of the undo log fail.
func hkFailNextSync(fx *journalFixture) { fx.Undo.failSyncAt(fx.Undo.Syncs() + 1) }

// hkLatchFixture builds a fixture with a saved file "g" (Entry_State saved, one record, Pre_Image 1) and a budget of
// 1000 bytes, the starting point of the failure tests.
func hkLatchFixture(t *testing.T) (*journalFixture, *quota.Budget) {
	t.Helper()
	budget := quota.New(1000)
	fx := hkNew(t, budget)
	addFile(t, fx.Project, "g", []byte("saved-first"), 0o600)
	if err := fx.J.BeforeModify("g"); err != nil {
		t.Fatalf("BeforeModify(g) = %v", err)
	}
	return fx, budget
}

// hkRequireLatched fails unless every call that changes the log now returns an error that wraps cause, and changes
// nothing: not the undo log, not pre/, not the budget, not the project, and no Write or Sync reaches the log
// (Requirement 16 criterion 8).
func hkRequireLatched(t *testing.T, fx *journalFixture, budget *quota.Budget, cause error) {
	t.Helper()
	addFile(t, fx.Project, "h", []byte("later-file"), 0o600)
	addDir(t, fx.Project, "hd", 0o750)
	before := hkTake(t, fx)
	rem, writes, syncs := hkRemaining(budget), fx.Undo.Writes(), fx.Undo.Syncs()
	calls := []struct {
		name string
		call func() error
	}{
		{"BeforeModify of an unsaved file", func() error { return fx.J.BeforeModify("h") }},
		{"BeforeModify of a saved file", func() error { return fx.J.BeforeModify("g") }},
		{"BeforeModify of a directory", func() error { return fx.J.BeforeModify("hd") }},
		{"BeforeRemove", func() error { return fx.J.BeforeRemove("h") }},
		{"BeforeRename", func() error { return fx.J.BeforeRename("h", "h2") }},
		{"Created", func() error { return fx.J.Created("h") }},
		{"Renamed", func() error { return fx.J.Renamed("h", "h2") }},
	}
	for _, c := range calls {
		if err := c.call(); !errors.Is(err, cause) {
			t.Errorf("%s after a failed undo log = %v, want an error wrapping %v", c.name, err, cause)
		}
	}
	hkRequireSame(t, fx, before, "calls after a failed undo log")
	if got := hkRemaining(budget); got != rem {
		t.Errorf("Remaining = %d after refused calls, want %d", got, rem)
	}
	if got := fx.Undo.Writes(); got != writes {
		t.Errorf("undo log saw %d Write calls after refused calls, want %d", got, writes)
	}
	if got := fx.Undo.Syncs(); got != syncs {
		t.Errorf("undo log saw %d Sync calls after refused calls, want %d", got, syncs)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 13: BeforeModify
// ---------------------------------------------------------------------------------------------------------------------

// TestHookModifyFileOrder pins Requirement 13 criterion 1 and Requirement 12 criterion 1: for a regular file the
// hook takes the size, copies, fsyncs the Pre_Image, writes the record with one Write, and fsyncs the undo log, in
// that order. At the moment of the record write the Pre_Image already holds all its bytes and was already fsynced, the
// budget already dropped by the size and the undo log was not yet fsynced.
func TestHookModifyFileOrder(t *testing.T) {
	const limit = 1 << 20
	data := hkBytes(80000, 1) // more than one io.Copy buffer
	budget := quota.New(limit)
	fx := hkNew(t, budget)
	addFile(t, fx.Project, "f", data, 0o640)
	before := hkTake(t, fx)

	var events []string
	note := func(format string, args ...any) { events = append(events, fmt.Sprintf(format, args...)) }
	withFault(t, func(step string) error {
		note("step %s remaining=%d", step, hkRemaining(budget))
		return nil
	})
	withSyncFile(t, func(f *os.File) error {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		note("pre-image fsync size=%d", fi.Size())
		return f.Sync()
	})
	fx.Undo.onWrite = func([]byte) {
		got, err := os.ReadFile(filepath.Join(fx.Session, preDirName, preName(1)))
		note("record write pre-image-complete=%t remaining=%d undo-syncs=%d",
			err == nil && bytes.Equal(got, data), hkRemaining(budget), fx.Undo.Syncs())
	}

	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatalf("BeforeModify(f) = %v", err)
	}

	rem := int64(limit - len(data))
	want := []string{
		fmt.Sprintf("step %s remaining=%d", stepOpen, rem),
		fmt.Sprintf("step %s remaining=%d", stepCreatePre, rem),
		fmt.Sprintf("step %s remaining=%d", stepCopy, rem),
		fmt.Sprintf("step %s remaining=%d", stepFsyncPre, rem),
		fmt.Sprintf("pre-image fsync size=%d", len(data)),
		fmt.Sprintf("step %s remaining=%d", stepWriteRecord, rem),
		fmt.Sprintf("step %s remaining=%d", stepFsyncUndo, rem),
		fmt.Sprintf("record write pre-image-complete=true remaining=%d undo-syncs=0", rem),
	}
	if !slices.Equal(events, want) {
		t.Fatalf("events:\n  %s\nwant:\n  %s", strings.Join(events, "\n  "), strings.Join(want, "\n  "))
	}
	hkRequireWrites(t, fx, 1)
	if got := fx.Undo.Syncs(); got != 1 {
		t.Fatalf("undo log saw %d Sync calls, want 1 (after the record write)", got)
	}
	hkRequireRecords(t, fx, hkFileRec(undoKindModify, "f", 0o640, uint64(len(data)), 1))
	hkRequireState(t, fx, "f", stateSaved)
	if got := hkPreNames(t, fx); !slices.Equal(got, []string{"000001"}) {
		t.Fatalf("pre/ holds %v, want [000001]", got)
	}
	if got := hkPreBytes(t, fx, 1); !bytes.Equal(got, data) {
		t.Fatalf("Pre_Image holds %d bytes that differ from the file's %d", len(got), len(data))
	}
	if fi, err := os.Stat(filepath.Join(fx.Session, preDirName, preName(1))); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("Pre_Image mode = %v (err %v), want 0600", fi, err)
	}
	if got := hkRemaining(budget); got != rem {
		t.Fatalf("Remaining = %d, want %d", got, rem)
	}
	hkRequireProjectSame(t, fx, before, "BeforeModify")
}

// TestHookModifyRecordsBytesAndMode pins Requirement 13 criteria 10 and 11 and the read-only open of criterion 2: the
// Pre_Image holds exactly the bytes of the file, the record holds the number of bytes copied and the low nine mode
// bits, the budget drops by the size, and the Entry_State is saved. A file the owner can only read must still be
// saved, which an open for writing would not allow.
func TestHookModifyRecordsBytesAndMode(t *testing.T) {
	tests := []struct {
		name string
		size int
		mode os.FileMode
		want uint32
	}{
		{"empty 0600", 0, 0o600, 0o600},
		{"one byte 0640", 1, 0o640, 0o640},
		{"4096 bytes 0444", 4096, 0o444, 0o444},
		{"owner read only 0400", 100, 0o400, 0o400},
		{"over one copy buffer 0755", 32*1024 + 1, 0o755, 0o755},
		{"all bits 0777", 10, 0o777, 0o777},
		{"setuid is not a permission bit", 10, 0o755 | os.ModeSetuid, 0o755},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			const limit = 1 << 20
			budget := quota.New(limit)
			fx := hkNew(t, budget)
			data := hkBytes(tc.size, 3)
			addFile(t, fx.Project, "f", data, tc.mode)
			before := hkTake(t, fx)

			if err := fx.J.BeforeModify("f"); err != nil {
				t.Fatalf("BeforeModify(f) = %v", err)
			}
			hkRequireRecords(t, fx, hkFileRec(undoKindModify, "f", tc.want, uint64(tc.size), 1))
			if got := hkPreBytes(t, fx, 1); !bytes.Equal(got, data) {
				t.Fatalf("Pre_Image holds %d bytes, want the file's %d bytes", len(got), len(data))
			}
			hkRequireState(t, fx, "f", stateSaved)
			if got := hkRemaining(budget); got != int64(limit-tc.size) {
				t.Fatalf("Remaining = %d, want %d", got, limit-tc.size)
			}
			hkRequireWrites(t, fx, 1)
			hkRequireProjectSame(t, fx, before, "BeforeModify")
		})
	}
}

// TestHookModifyDirectorySaves pins Requirement 13 criteria 3 and 11 for a directory: one modify record with the
// low nine bits, one Write, one fsync of the undo log, no Pre_Image, nothing taken from the budget, no copy steps.
func TestHookModifyDirectorySaves(t *testing.T) {
	tests := []struct {
		name string
		mode os.FileMode
		want uint32
	}{
		{"0750", 0o750, 0o750},
		{"0700", 0o700, 0o700},
		{"0555", 0o555, 0o555},
		{"0000", 0o000, 0o000},
		{"sticky is not a permission bit", 0o755 | os.ModeSticky, 0o755},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			budget := quota.New(100)
			fx := hkNew(t, budget)
			addFile(t, fx.Project, "d/child", []byte("c"), 0o600)
			addDir(t, fx.Project, "d", tc.mode)
			steps := recordSteps(t)
			before := hkTake(t, fx)

			if err := fx.J.BeforeModify("d"); err != nil {
				t.Fatalf("BeforeModify(d) = %v", err)
			}
			hkRequireRecords(t, fx, hkDirRec(undoKindModify, "d", tc.want))
			hkRequireWrites(t, fx, 1)
			if got := fx.Undo.Syncs(); got != 1 {
				t.Fatalf("undo log saw %d Sync calls, want 1", got)
			}
			if got := steps.Steps(); !slices.Equal(got, []string{stepWriteRecord, stepFsyncUndo}) {
				t.Fatalf("steps = %v, want only the record write and the undo fsync", got)
			}
			if got := hkPreNames(t, fx); len(got) != 0 {
				t.Fatalf("pre/ holds %v, want nothing for a directory", got)
			}
			if got := hkRemaining(budget); got != 100 {
				t.Fatalf("Remaining = %d, want 100 (a directory takes nothing)", got)
			}
			hkRequireState(t, fx, "d", stateSaved)
			hkRequireProjectSame(t, fx, before, "BeforeModify")
		})
	}
}

// TestHookModifySymlinkSaves pins Requirement 13 criteria 3 and 11 for a symlink: the record holds the stored target,
// the target is never followed (it may be missing, outside the project or a FIFO), and the save takes one Write, one
// fsync and nothing from the budget.
func TestHookModifySymlinkSaves(t *testing.T) {
	addFifoTarget := func(t *testing.T, p string) { addFifo(t, p, "fifo", 0o600) }
	tests := []struct {
		name   string
		target string
		setup  func(t *testing.T, p string)
	}{
		{"relative", "f", func(t *testing.T, p string) { addFile(t, p, "f", []byte("x"), 0o600) }},
		{"dangling", "missing/deeper", nil},
		{"outside the project", "../../outside", nil},
		{"absolute", "/etc/passwd", nil},
		{"fifo target is not opened", "fifo", addFifoTarget},
		{"newline in the target", "a\nb", nil},
		{"quote and backslash", `q"uo\te`, nil},
		{"long", strings.Repeat("d/", 200) + "end", nil},
		{"non-ASCII", "é/ü", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			budget := quota.New(100)
			fx := hkNew(t, budget)
			hkUnblockFifos(t, fx, "fifo")
			if tc.setup != nil {
				tc.setup(t, fx.Project)
			}
			addSymlink(t, fx.Project, "l", tc.target)
			steps := recordSteps(t)
			before := hkTake(t, fx)

			err := callWithin(t, guardTimeout, func() error { return fx.J.BeforeModify("l") })
			if err != nil {
				t.Fatalf("BeforeModify(l) = %v", err)
			}
			hkRequireRecords(t, fx, hkLinkRec(undoKindModify, "l", tc.target))
			hkRequireWrites(t, fx, 1)
			if got := fx.Undo.Syncs(); got != 1 {
				t.Fatalf("undo log saw %d Sync calls, want 1", got)
			}
			if got := steps.Steps(); !slices.Equal(got, []string{stepWriteRecord, stepFsyncUndo}) {
				t.Fatalf("steps = %v, want only the record write and the undo fsync", got)
			}
			if got := hkPreNames(t, fx); len(got) != 0 {
				t.Fatalf("pre/ holds %v, want nothing for a symlink", got)
			}
			if got := hkRemaining(budget); got != 100 {
				t.Fatalf("Remaining = %d, want 100", got)
			}
			hkRequireState(t, fx, "l", stateSaved)
			hkRequireProjectSame(t, fx, before, "BeforeModify")
		})
	}
}

// TestHookRefusesFifoAndSocket pins Requirement 13 criteria 2 and 4, and the matching failure rule of Requirement 14
// criterion 6: a FIFO or a Unix socket returns ErrUnsupportedType in under two seconds, never opened (no step runs),
// with no Pre_Image, no record, nothing taken from the budget and no Entry_State. A symlink to a FIFO is saved as a
// symlink and not followed. Every hook that examines an entry is covered.
func TestHookRefusesFifoAndSocket(t *testing.T) {
	hooks := append(slices.Clone(hkSaveHooks), hkCreated)
	for _, h := range hooks {
		for _, name := range []string{"p", "s"} {
			t.Run(h.name+"/"+name, func(t *testing.T) {
				budget := quota.New(100)
				fx := hkNew(t, budget)
				addFifo(t, fx.Project, "p", 0o600)
				addSocket(t, fx.Project, "s", 0o600)
				hkUnblockFifos(t, fx, "p")
				steps := recordSteps(t)
				before := hkTake(t, fx)

				err := callWithin(t, guardTimeout, func() error { return h.call(fx.J, name) })
				if !errors.Is(err, ErrUnsupportedType) {
					t.Fatalf("%s(%q) = %v, want ErrUnsupportedType", h.name, name, err)
				}
				hkRequireSame(t, fx, before, h.name)
				if got := steps.Steps(); len(got) != 0 {
					t.Fatalf("steps = %v, want none: nothing may be opened or written", got)
				}
				hkRequireWrites(t, fx, 0)
				if got := fx.Undo.Syncs(); got != 0 {
					t.Fatalf("undo log saw %d Sync calls, want 0", got)
				}
				if got := hkRemaining(budget); got != 100 {
					t.Fatalf("Remaining = %d, want 100", got)
				}
				hkRequireState(t, fx, name, stateNone)
			})
		}
	}

	t.Run("symlink to a fifo is saved as a symlink", func(t *testing.T) {
		fx := hkNew(t, nil)
		addFifo(t, fx.Project, "p", 0o600)
		addSymlink(t, fx.Project, "lp", "p")
		hkUnblockFifos(t, fx, "p")
		steps := recordSteps(t)
		err := callWithin(t, guardTimeout, func() error { return fx.J.BeforeModify("lp") })
		if err != nil {
			t.Fatalf("BeforeModify(lp) = %v", err)
		}
		hkRequireRecords(t, fx, hkLinkRec(undoKindModify, "lp", "p"))
		if got := steps.Steps(); !slices.Equal(got, []string{stepWriteRecord, stepFsyncUndo}) {
			t.Fatalf("steps = %v, want only the record write and the undo fsync", got)
		}
	})
}

// TestHookModifyMissingEntry pins Requirement 13 criterion 5 and Requirement 15 criterion 2 for BeforeModify and
// Created: an entry that does not exist, also below a missing directory, returns an error that matches fs.ErrNotExist
// and leaves the undo log, pre/ and the project unchanged, with no Entry_State.
func TestHookModifyMissingEntry(t *testing.T) {
	budget := quota.New(100)
	fx := hkNew(t, budget)
	addDir(t, fx.Project, "a", 0o755)
	steps := recordSteps(t)
	before := hkTake(t, fx)
	for _, h := range []hkHook{hkSaveHooks[0], hkCreated} {
		for _, path := range []string{"nope", "a/b", "a/b/c", "nope/deeper"} {
			t.Run(h.name+"/"+path, func(t *testing.T) {
				err := h.call(fx.J, path)
				if !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("%s(%q) = %v, want an error matching fs.ErrNotExist", h.name, path, err)
				}
				hkRequireSame(t, fx, before, h.name)
				hkRequireState(t, fx, path, stateNone)
			})
		}
	}
	if got := steps.Steps(); len(got) != 0 {
		t.Fatalf("steps = %v, want none", got)
	}
	hkRequireWrites(t, fx, 0)
	if got := hkRemaining(budget); got != 100 {
		t.Fatalf("Remaining = %d, want 100", got)
	}
}

// TestHookParentIsRegularFile pins the fail-closed reading of a path whose parent is a regular file: capfs reports
// ENOTDIR, which is an error and not "missing", so BeforeRemove does not return nil for it (Requirement 14 criterion 3
// covers a path at which nothing exists, and this is not that case) and no hook records anything.
func TestHookParentIsRegularFile(t *testing.T) {
	fx := hkNew(t, quota.New(100))
	addFile(t, fx.Project, "reg", []byte("x"), 0o600)
	before := hkTake(t, fx)
	hooks := append(slices.Clone(hkSaveHooks), hkCreated)
	for _, h := range hooks {
		t.Run(h.name, func(t *testing.T) {
			err := h.call(fx.J, "reg/x")
			if err == nil {
				t.Fatalf("%s(reg/x) = nil, want an error: the parent is a regular file", h.name)
			}
			if !errors.Is(err, syscall.ENOTDIR) {
				t.Fatalf("%s(reg/x) = %v, want an error wrapping ENOTDIR", h.name, err)
			}
			if errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("%s(reg/x) = %v, which reports the entry as missing", h.name, err)
			}
			hkRequireSame(t, fx, before, h.name)
		})
	}
}

// TestHookBudgetRefusalReadsNoByte pins Requirement 13 criterion 6 (and the failure rule of Requirement 14 criterion
// 6): when the budget cannot hold the file, the hook returns quota.ErrFull before it opens the file. The file has mode
// 000, so any attempt to open it would return a permission error instead: seeing ErrFull and no permission error shows
// that no byte was read. No Pre_Image is created, no record is appended, and the refusal spends nothing. A paired case
// shows the file really cannot be opened, so the test is not vacuous.
func TestHookBudgetRefusalReadsNoByte(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open a mode 000 file, so the test could not show that no byte was read")
	}
	for _, h := range hkSaveHooks {
		t.Run(h.name, func(t *testing.T) {
			budget := quota.New(9)
			fx := hkNew(t, budget)
			addFile(t, fx.Project, "f", hkBytes(10, 1), 0o000)
			steps := recordSteps(t)
			afterStat := 0
			withAfterStat(t, func(string) { afterStat++ })
			before := hkTake(t, fx)

			err := h.call(fx.J, "f")
			if !errors.Is(err, quota.ErrFull) {
				t.Fatalf("%s = %v, want quota.ErrFull", h.name, err)
			}
			if errors.Is(err, fs.ErrPermission) {
				t.Fatalf("%s = %v is a permission error: the file was opened before the budget was asked", h.name, err)
			}
			if afterStat != 0 || len(steps.Steps()) != 0 {
				t.Fatalf("the save went on after the refusal: afterStat %d, steps %v", afterStat, steps.Steps())
			}
			hkRequireSame(t, fx, before, h.name)
			hkRequireWrites(t, fx, 0)
			if got := hkRemaining(budget); got != 9 {
				t.Fatalf("Remaining = %d, want 9: a refused take spends nothing", got)
			}
			hkRequireState(t, fx, "f", stateNone)
		})
	}

	t.Run("vacuity: with enough budget the open fails with a permission error", func(t *testing.T) {
		budget := quota.New(100)
		fx := hkNew(t, budget)
		addFile(t, fx.Project, "f", hkBytes(10, 1), 0o000)
		before := hkTake(t, fx)
		err := fx.J.BeforeModify("f")
		if !errors.Is(err, fs.ErrPermission) {
			t.Fatalf("BeforeModify(f) = %v, want a permission error from the open", err)
		}
		hkRequireSame(t, fx, before, "BeforeModify")
		hkRequireWrites(t, fx, 0)
		if got := hkRemaining(budget); got != 90 {
			t.Fatalf("Remaining = %d, want 90: the bytes taken stay spent (Decision D-6)", got)
		}
	})

	t.Run("the boundary: a file of exactly Remaining fits, one more does not and spends nothing", func(t *testing.T) {
		budget := quota.New(9)
		fx := hkNew(t, budget)
		addFile(t, fx.Project, "big", hkBytes(10, 1), 0o600)
		addFile(t, fx.Project, "small", hkBytes(9, 2), 0o600)
		addFile(t, fx.Project, "empty", nil, 0o600)
		if err := fx.J.BeforeModify("big"); !errors.Is(err, quota.ErrFull) {
			t.Fatalf("BeforeModify(big) = %v, want quota.ErrFull", err)
		}
		if got := hkRemaining(budget); got != 9 {
			t.Fatalf("Remaining = %d after the refusal, want 9", got)
		}
		if err := fx.J.BeforeModify("small"); err != nil {
			t.Fatalf("BeforeModify(small) = %v, want success: 9 bytes fit in 9", err)
		}
		if err := fx.J.BeforeModify("empty"); err != nil {
			t.Fatalf("BeforeModify(empty) = %v, want success: 0 bytes fit in an exhausted budget", err)
		}
		if got := hkRemaining(budget); got != 0 {
			t.Fatalf("Remaining = %d, want 0", got)
		}
		hkRequireRecords(t, fx, hkFileRec(undoKindModify, "small", 0o600, 9, 1), hkFileRec(undoKindModify, "empty", 0o600, 0, 2))
		hkRequirePreMatchRecords(t, fx)
	})
}

// TestHookFileGrowsAfterStat pins Requirement 13 criterion 7 (and criterion 6 of Requirement 14 for the removal
// hooks): a file that holds more bytes than Stat reported, even by one byte, fails the save, removes the partial
// Pre_Image and appends no record. The project keeps the grown file, and the bytes taken stay spent.
func TestHookFileGrowsAfterStat(t *testing.T) {
	for _, h := range hkSaveHooks {
		for _, grow := range []int{1, 100000} {
			t.Run(fmt.Sprintf("%s/grows by %d", h.name, grow), func(t *testing.T) {
				const limit = 1 << 20
				budget := quota.New(limit)
				fx := hkNew(t, budget)
				host := addFile(t, fx.Project, "f", hkBytes(10, 1), 0o640)
				before := hkTake(t, fx)
				extra := hkBytes(grow, 2)
				calls := 0
				withAfterStat(t, func(path string) {
					calls++
					f, err := os.OpenFile(host, os.O_WRONLY|os.O_APPEND, 0)
					if err != nil {
						t.Errorf("grow the file: %v", err)
						return
					}
					defer f.Close()
					if _, err := f.Write(extra); err != nil {
						t.Errorf("grow the file: %v", err)
					}
				})

				err := h.call(fx.J, "f")
				if !errors.Is(err, errGrew) {
					t.Fatalf("%s = %v, want an error wrapping errGrew", h.name, err)
				}
				if calls != 1 {
					t.Fatalf("testAfterStat ran %d times, want 1", calls)
				}
				want := hkSnap{tree: maps.Clone(before.tree), session: before.session}
				e := want.tree["f"]
				e.Data += string(extra)
				want.tree["f"] = e
				hkRequireSame(t, fx, want, h.name)
				hkRequireWrites(t, fx, 0)
				hkRequireState(t, fx, "f", stateNone)
				if got := hkRemaining(budget); got != limit-10 {
					t.Fatalf("Remaining = %d, want %d: only the Stat size was taken, and it is not refunded", got, limit-10)
				}
			})
		}
	}
}

// TestHookCopyIsBoundedByStatSize pins the copy bound of Requirement 13 criterion 7: the Journal copies no more bytes
// into a Pre_Image than it took from the budget, plus the one byte that shows the file grew. The file grows by 64 MiB
// (a sparse extension) between Stat and the copy while a poller watches the Pre_Image: the largest size it ever sees
// must be at most Stat size plus one. A correct hook cannot fail this test. A hook that copies without the bound writes
// 64 MiB into the Pre_Image before it notices, which the poller sees, though the final state (Pre_Image removed, error
// returned) is the same.
func TestHookCopyIsBoundedByStatSize(t *testing.T) {
	const size = 10
	fx := hkNew(t, quota.New(1<<20))
	host := addFile(t, fx.Project, "f", hkBytes(size, 1), 0o640)
	prePath := filepath.Join(fx.Session, preDirName, preName(1))

	var largest atomic.Int64
	var started bool
	stop, done := make(chan struct{}), make(chan struct{})
	withAfterStat(t, func(string) {
		if err := os.Truncate(host, 64<<20); err != nil {
			t.Errorf("grow the file: %v", err)
			return
		}
		started = true
		go func() {
			defer close(done)
			for {
				select {
				case <-stop:
					return
				default:
				}
				if fi, err := os.Stat(prePath); err == nil && fi.Size() > largest.Load() {
					largest.Store(fi.Size())
				}
			}
		}()
	})

	err := fx.J.BeforeModify("f")
	close(stop)
	if started {
		<-done
	}
	if !errors.Is(err, errGrew) {
		t.Fatalf("BeforeModify(f) = %v, want an error wrapping errGrew", err)
	}
	if got := largest.Load(); got > size+1 {
		t.Fatalf("the Pre_Image grew to %d bytes, want at most %d: the copy must stop one byte past the Stat size", got, size+1)
	}
	hkRequirePreMatchRecords(t, fx)
	hkRequireWrites(t, fx, 0)
}

// TestHookFileShrinksAfterStat pins Requirement 13 criterion 10: a file that holds fewer bytes than Stat reported is
// saved, and the record holds the number of bytes that were copied. The budget was charged the Stat size.
func TestHookFileShrinksAfterStat(t *testing.T) {
	const limit = 1000
	budget := quota.New(limit)
	fx := hkNew(t, budget)
	data := hkBytes(10, 1)
	host := addFile(t, fx.Project, "f", data, 0o640)
	withAfterStat(t, func(string) {
		if err := os.Truncate(host, 3); err != nil {
			t.Errorf("shrink the file: %v", err)
		}
	})
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatalf("BeforeModify(f) = %v", err)
	}
	hkRequireRecords(t, fx, hkFileRec(undoKindModify, "f", 0o640, 3, 1))
	if got := hkPreBytes(t, fx, 1); !bytes.Equal(got, data[:3]) {
		t.Fatalf("Pre_Image = %q, want the 3 bytes that were copied %q", got, data[:3])
	}
	hkRequirePreMatchRecords(t, fx)
	if got := hkRemaining(budget); got != limit-10 {
		t.Fatalf("Remaining = %d, want %d", got, limit-10)
	}
}

// TestHookEntrySwappedAfterStat pins the Dev/Ino check of Requirement 13 criterion 2 and the failure rule of criterion
// 8: when the entry that Stat examined is replaced before the open, the save fails, removes any Pre_Image and appends no
// record. A different regular file of the same size is the case only the Dev/Ino check can refuse. A directory and a
// symlink in its place are refused too, and a FIFO with no writer in its place is refused without blocking the open.
func TestHookEntrySwappedAfterStat(t *testing.T) {
	tests := []struct {
		name string
		swap func(t *testing.T, project string)
		want error
	}{
		{"another regular file of the same size", func(t *testing.T, p string) {
			if err := os.Rename(filepath.Join(p, "other"), filepath.Join(p, "f")); err != nil {
				t.Errorf("swap: %v", err)
			}
		}, errSwapped},
		{"a directory", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "f")); err != nil {
				t.Errorf("swap: %v", err)
			}
			if err := os.Mkdir(filepath.Join(p, "f"), 0o755); err != nil {
				t.Errorf("swap: %v", err)
			}
		}, errSwapped},
		{"a symlink", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "f")); err != nil {
				t.Errorf("swap: %v", err)
			}
			if err := os.Symlink("other", filepath.Join(p, "f")); err != nil {
				t.Errorf("swap: %v", err)
			}
		}, capfs.ErrSymlink},
		{"a FIFO with no writer", func(t *testing.T, p string) {
			if err := os.Remove(filepath.Join(p, "f")); err != nil {
				t.Errorf("swap: %v", err)
			}
			mkfifo(t, filepath.Join(p, "f"), 0o640)
		}, errSwapped},
	}
	for _, h := range hkSaveHooks {
		for _, tc := range tests {
			t.Run(h.name+"/"+tc.name, func(t *testing.T) {
				const limit = 1000
				budget := quota.New(limit)
				fx := hkNew(t, budget)
				addFile(t, fx.Project, "f", hkBytes(10, 1), 0o640)
				addFile(t, fx.Project, "other", hkBytes(10, 9), 0o640)
				before := hkTake(t, fx).session
				var swapped treeSnapshot
				withAfterStat(t, func(string) {
					tc.swap(t, fx.Project)
					swapped = snapshotTree(t, fx.Project)
				})

				err := callWithin(t, guardTimeout, func() error { return h.call(fx.J, "f") })
				if !errors.Is(err, tc.want) {
					t.Fatalf("%s = %v, want an error wrapping %v", h.name, err, tc.want)
				}
				if swapped == nil {
					t.Fatalf("testAfterStat never ran")
				}
				hkRequireSame(t, fx, hkSnap{tree: swapped, session: before}, h.name)
				hkRequireWrites(t, fx, 0)
				hkRequireState(t, fx, "f", stateNone)
				if got := hkRemaining(budget); got != limit-10 {
					t.Fatalf("Remaining = %d, want %d (the take is not refunded)", got, limit-10)
				}
			})
		}
	}
}

// TestHookFaultAtEachStep pins Requirement 13 criterion 8 and Requirement 14 criterion 6: a failure at the open, the
// Pre_Image create, the copy, the Pre_Image fsync (injected and a real syncFile failure), the record write and the
// undo fsync returns an error that wraps the cause, removes the partial Pre_Image, appends no record, changes no
// project byte, and leaves the Entry_State alone. The Journal is not latched by a failure that left no record, and the
// next save works and leaves exactly the Pre_Images its records name. The take is not refunded.
func TestHookFaultAtEachStep(t *testing.T) {
	steps := []string{stepOpen, stepCreatePre, stepCopy, stepFsyncPre, stepWriteRecord, stepFsyncUndo, "syncFile"}
	for _, h := range hkSaveHooks {
		for _, step := range steps {
			t.Run(h.name+"/"+step, func(t *testing.T) {
				const limit, size = 1000, 10
				budget := quota.New(limit)
				fx := hkNew(t, budget)
				host := addFile(t, fx.Project, "f", hkBytes(size, 1), 0o640)
				saves := 1 // saves that took bytes from the budget
				if h.name != "BeforeModify" {
					// A saved entry stays saved when the removal fails: the state is dropped only after a nil return.
					if err := fx.J.BeforeModify("f"); err != nil {
						t.Fatalf("BeforeModify(f) = %v", err)
					}
					saves++
				}
				wantState := dumpState(fx.J)
				before := hkTake(t, fx)
				writes, syncs := fx.Undo.Writes(), fx.Undo.Syncs()

				armed, syncFails := step, false
				if step == "syncFile" {
					armed, syncFails = "", true
				}
				withFault(t, func(s string) error {
					if s == armed {
						return errInjected
					}
					return nil
				})
				withSyncFile(t, func(f *os.File) error {
					if syncFails {
						return errInjected
					}
					return f.Sync()
				})

				err := h.call(fx.J, "f")
				if !errors.Is(err, errInjected) {
					t.Fatalf("%s with a fault at %s = %v, want an error wrapping the injected cause", h.name, step, err)
				}
				hkRequireSame(t, fx, before, h.name+" with a fault at "+step)
				if got := dumpState(fx.J); !maps.Equal(got, wantState) {
					t.Fatalf("Entry_State = %v after the failure, want %v", got, wantState)
				}
				if fx.Undo.Writes() != writes || fx.Undo.Syncs() != syncs {
					t.Fatalf("undo log saw %d writes and %d syncs, want %d and %d", fx.Undo.Writes(), fx.Undo.Syncs(), writes, syncs)
				}
				if got := hkRemaining(budget); got != int64(limit-size*saves) {
					t.Fatalf("Remaining = %d, want %d: the take stays spent", got, limit-size*saves)
				}
				hkRequirePreMatchRecords(t, fx)

				// Nothing latched: with the fault gone the same call succeeds and leaves one more record and its Pre_Image.
				armed, syncFails = "", false
				if err := h.call(fx.J, "f"); err != nil {
					t.Fatalf("%s after the fault was removed = %v, want success", h.name, err)
				}
				recs := readUndo(t, fx.J)
				if last := recs[len(recs)-1]; last.Kind != hkRecordKind(h.name) || last.Path != "f" {
					t.Fatalf("last record = %s, want a %s of f", hkRecString(last), hkRecordKind(h.name))
				}
				hkRequirePreMatchRecords(t, fx)
				if _, err := os.Stat(host); err != nil {
					t.Fatalf("the project file is gone: %v", err)
				}
			})
		}
	}

	for _, e := range hkEntries()[1:] { // a directory and a symlink reach only the last two steps
		for _, h := range hkSaveHooks {
			for _, step := range []string{stepWriteRecord, stepFsyncUndo} {
				t.Run(h.name+"/"+e.typ+"/"+step, func(t *testing.T) {
					fx := hkNew(t, quota.New(100))
					e.add(t, fx.Project)
					before := hkTake(t, fx)
					armed := step
					withFault(t, func(s string) error {
						if s == armed {
							return errInjected
						}
						return nil
					})
					err := h.call(fx.J, "e")
					if !errors.Is(err, errInjected) {
						t.Fatalf("%s with a fault at %s = %v, want an error wrapping the injected cause", h.name, step, err)
					}
					hkRequireSame(t, fx, before, h.name+" with a fault at "+step)
					hkRequireState(t, fx, "e", stateNone)
					armed = ""
					if err := h.call(fx.J, "e"); err != nil {
						t.Fatalf("%s after the fault was removed = %v, want success", h.name, err)
					}
					hkRequireRecords(t, fx, e.rec(hkRecordKind(h.name), 1))
				})
			}
		}
	}
}

// TestHookModifySavesOnce pins Requirement 13 criterion 9 and the example of Requirement 13 criterion 10: a second
// BeforeModify for an entry that is saved or created takes nothing, copies nothing and appends no record, for a file, a
// directory and a symlink. For a file the Pre_Image keeps the bytes of the first save when the file changes between
// the calls, and the fsyncs of the Pre_Image and of the undo log each ran once.
func TestHookModifySavesOnce(t *testing.T) {
	t.Run("saved file: one take, one copy, one record", func(t *testing.T) {
		const limit = 1000
		budget := quota.New(limit)
		fx := hkNew(t, budget)
		orig := hkBytes(10, 1)
		host := addFile(t, fx.Project, "f", orig, 0o640)
		steps := recordSteps(t)
		preSyncs := 0
		withSyncFile(t, func(f *os.File) error { preSyncs++; return f.Sync() })

		if err := fx.J.BeforeModify("f"); err != nil {
			t.Fatalf("first BeforeModify(f) = %v", err)
		}
		if err := os.WriteFile(host, []byte("CHANGED-AFTER-THE-SAVE"), 0o600); err != nil {
			t.Fatal(err)
		}
		before := hkTake(t, fx)
		if err := fx.J.BeforeModify("f"); err != nil {
			t.Fatalf("second BeforeModify(f) = %v", err)
		}
		hkRequireSame(t, fx, before, "second BeforeModify")
		hkRequireWrites(t, fx, 1)
		if got := fx.Undo.Syncs(); got != 1 {
			t.Fatalf("undo log saw %d Sync calls, want 1", got)
		}
		if preSyncs != 1 {
			t.Fatalf("Pre_Image fsync ran %d times, want 1", preSyncs)
		}
		if got := steps.Steps(); len(got) != 6 {
			t.Fatalf("steps = %v, want the six steps of one save", got)
		}
		if got := hkRemaining(budget); got != limit-10 {
			t.Fatalf("Remaining = %d, want %d: one take", got, limit-10)
		}
		hkRequireRecords(t, fx, hkFileRec(undoKindModify, "f", 0o640, 10, 1))
		if got := hkPreBytes(t, fx, 1); !bytes.Equal(got, orig) {
			t.Fatalf("Pre_Image = %q, want the bytes the file had at the first save %q", got, orig)
		}
	})

	for _, e := range hkEntries() {
		for _, prior := range []string{"BeforeModify", "Created"} {
			t.Run(prior+" then BeforeModify of a "+e.typ, func(t *testing.T) {
				budget := quota.New(100)
				fx := hkNew(t, budget)
				e.add(t, fx.Project)
				var err error
				if prior == "Created" {
					err = fx.J.Created("e")
				} else {
					err = fx.J.BeforeModify("e")
				}
				if err != nil {
					t.Fatalf("%s(e) = %v", prior, err)
				}
				steps := recordSteps(t)
				rem := hkRemaining(budget)
				before := hkTake(t, fx)
				writes, syncs := fx.Undo.Writes(), fx.Undo.Syncs()

				if err := fx.J.BeforeModify("e"); err != nil {
					t.Fatalf("BeforeModify(e) = %v", err)
				}
				hkRequireSame(t, fx, before, "BeforeModify of a tracked entry")
				if got := steps.Steps(); len(got) != 0 {
					t.Fatalf("steps = %v, want none", got)
				}
				if fx.Undo.Writes() != writes || fx.Undo.Syncs() != syncs {
					t.Fatalf("undo log saw %d writes and %d syncs, want %d and %d", fx.Undo.Writes(), fx.Undo.Syncs(), writes, syncs)
				}
				if got := hkRemaining(budget); got != rem {
					t.Fatalf("Remaining = %d, want %d: a tracked entry takes nothing", got, rem)
				}
			})
		}
	}
}

// TestHookModifyConcurrentOneEntry pins Requirement 13 criterion 12 under -race: many goroutines that call
// BeforeModify for one entry produce one Pre_Image, one record and one take, and all return nil.
func TestHookModifyConcurrentOneEntry(t *testing.T) {
	const limit, size, workers = 1000, 100, 8
	budget := quota.New(limit)
	fx := hkNew(t, budget)
	addFile(t, fx.Project, "f", hkBytes(size, 1), 0o640)
	steps := recordSteps(t)
	before := hkTake(t, fx)

	start := make(chan struct{})
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = fx.J.BeforeModify("f")
		}()
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Errorf("goroutine %d: BeforeModify(f) = %v", i, err)
		}
	}
	hkRequireWrites(t, fx, 1)
	hkRequireRecords(t, fx, hkFileRec(undoKindModify, "f", 0o640, size, 1))
	if got := hkPreNames(t, fx); !slices.Equal(got, []string{"000001"}) {
		t.Fatalf("pre/ holds %v, want exactly one Pre_Image", got)
	}
	if got := hkRemaining(budget); got != limit-size {
		t.Fatalf("Remaining = %d, want %d: one take", got, limit-size)
	}
	if got := steps.Steps(); len(got) != 6 {
		t.Fatalf("steps = %v, want the six steps of one save", got)
	}
	hkRequireProjectSame(t, fx, before, "concurrent BeforeModify")
}

// TestHookConcurrentModifyAndRemove pins Requirement 13 criterion 12 and Requirement 16 criterion 1 for mixed calls on
// one entry: whichever order the lock gives them, every record is a whole line, every record has its Pre_Image
// complete, and pre/ holds nothing else. Each BeforeRemove saves, so four remove records are certain.
func TestHookConcurrentModifyAndRemove(t *testing.T) {
	const limit, size, each = 100000, 100, 4
	budget := quota.New(limit)
	fx := hkNew(t, budget)
	addFile(t, fx.Project, "f", hkBytes(size, 1), 0o640)
	before := hkTake(t, fx)

	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, 2*each)
	for range each {
		for _, call := range []func() error{
			func() error { return fx.J.BeforeModify("f") },
			func() error { return fx.J.BeforeRemove("f") },
		} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				errs <- call()
			}()
		}
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("a concurrent hook returned %v", err)
		}
	}

	recs := readUndo(t, fx.J)
	removes := 0
	for _, r := range recs {
		if r.Kind == undoKindRemove {
			removes++
		}
	}
	if removes != each {
		t.Fatalf("%d remove records, want %d: %s", removes, each, hkRecsString(recs))
	}
	hkRequireWrites(t, fx, len(recs))
	hkRequirePreMatchRecords(t, fx)
	if got := hkRemaining(budget); got != int64(limit-size*len(recs)) {
		t.Fatalf("Remaining = %d, want %d: one take per record", got, limit-size*len(recs))
	}
	hkRequireProjectSame(t, fx, before, "concurrent hooks")
}

// TestHookPreImageNumberExhausted covers the fail-closed branch for a Pre_Image number that cannot be used: 0 and the
// largest uint64 are refused before anything is taken or created. The last usable number is used once. A directory
// needs no number and still saves.
func TestHookPreImageNumberExhausted(t *testing.T) {
	setNext := func(fx *journalFixture, n uint64) {
		fx.J.mu.Lock()
		fx.J.nextPre = n
		fx.J.mu.Unlock()
	}
	for _, n := range []uint64{0, math.MaxUint64} {
		t.Run(fmt.Sprintf("next number %d", n), func(t *testing.T) {
			budget := quota.New(100)
			fx := hkNew(t, budget)
			addFile(t, fx.Project, "f", hkBytes(10, 1), 0o600)
			addDir(t, fx.Project, "d", 0o750)
			setNext(fx, n)
			before := hkTake(t, fx)
			if err := fx.J.BeforeModify("f"); !errors.Is(err, errNoPreNumber) {
				t.Fatalf("BeforeModify(f) = %v, want errNoPreNumber", err)
			}
			hkRequireSame(t, fx, before, "BeforeModify")
			if got := hkRemaining(budget); got != 100 {
				t.Fatalf("Remaining = %d, want 100: nothing is taken without a number", got)
			}
			hkRequireState(t, fx, "f", stateNone)
			if err := fx.J.BeforeModify("d"); err != nil {
				t.Fatalf("BeforeModify(d) = %v, want success: a directory needs no Pre_Image number", err)
			}
		})
	}

	t.Run("the last usable number", func(t *testing.T) {
		fx := hkNew(t, nil)
		addFile(t, fx.Project, "f", hkBytes(10, 1), 0o600)
		addFile(t, fx.Project, "g", hkBytes(10, 2), 0o600)
		const last = uint64(math.MaxUint64 - 1)
		setNext(fx, last)
		if err := fx.J.BeforeModify("f"); err != nil {
			t.Fatalf("BeforeModify(f) = %v", err)
		}
		hkRequireRecords(t, fx, hkFileRec(undoKindModify, "f", 0o600, 10, last))
		hkRequirePreMatchRecords(t, fx)
		before := hkTake(t, fx)
		if err := fx.J.BeforeModify("g"); !errors.Is(err, errNoPreNumber) {
			t.Fatalf("BeforeModify(g) = %v, want errNoPreNumber", err)
		}
		hkRequireSame(t, fx, before, "BeforeModify after the last number")
	})
}

// TestHookUnencodableRecordWritesNothing covers the encoder's refusal (Decision D-3): a symlink target or a rename
// path that is not valid UTF-8, or a rename path that is empty, makes the hook return an error before anything is
// written. The Journal is not latched, nothing changes, and the next valid call succeeds.
func TestHookUnencodableRecordWritesNothing(t *testing.T) {
	fx := hkNew(t, nil)
	addSymlink(t, fx.Project, "bad", "\xff\xfe")
	addFile(t, fx.Project, "ok", []byte("ok"), 0o600)
	before := hkTake(t, fx)
	calls := []struct {
		name string
		call func() error
	}{
		{"BeforeModify of a symlink with a target that is not UTF-8", func() error { return fx.J.BeforeModify("bad") }},
		{"BeforeRemove of a symlink with a target that is not UTF-8", func() error { return fx.J.BeforeRemove("bad") }},
		{"Renamed with a source that is not UTF-8", func() error { return fx.J.Renamed("\xff", "b") }},
		{"Renamed with an empty source", func() error { return fx.J.Renamed("", "b") }},
		{"Renamed with an empty target", func() error { return fx.J.Renamed("a", "") }},
	}
	for _, c := range calls {
		err := c.call()
		if !errors.Is(err, errUndoEncode) {
			t.Errorf("%s = %v, want an error wrapping errUndoEncode", c.name, err)
		}
	}
	hkRequireSame(t, fx, before, "refused records")
	hkRequireWrites(t, fx, 0)
	hkRequireState(t, fx, "bad", stateNone)
	if err := fx.J.BeforeModify("ok"); err != nil {
		t.Fatalf("BeforeModify(ok) after the refusals = %v, want success: an encoding failure does not latch", err)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 14: BeforeRemove and BeforeRename
// ---------------------------------------------------------------------------------------------------------------------

// TestHookRemoveSavesEveryType pins Requirement 14 criterion 1 for a file, a directory and a symlink: a remove record
// with the same fields a modify record carries, one Write, one fsync, and the Entry_State dropped afterwards. It holds
// also when the Entry_State is saved, because the removal needs a record that recreates the entry: the entry is saved
// again, with a Pre_Image of its own. The project is not changed by the hook.
func TestHookRemoveSavesEveryType(t *testing.T) {
	for _, e := range hkEntries() {
		for _, prior := range []string{"none", "saved"} {
			t.Run(e.typ+"/state "+prior, func(t *testing.T) {
				const limit = 1000
				budget := quota.New(limit)
				fx := hkNew(t, budget)
				e.add(t, fx.Project)
				var want []undoRecord
				pre := uint64(1)
				if prior == "saved" {
					if err := fx.J.BeforeModify("e"); err != nil {
						t.Fatalf("BeforeModify(e) = %v", err)
					}
					want = append(want, e.rec(undoKindModify, 1))
					pre = 2
				}
				before := hkTake(t, fx)

				if err := fx.J.BeforeRemove("e"); err != nil {
					t.Fatalf("BeforeRemove(e) = %v", err)
				}
				want = append(want, e.rec(undoKindRemove, pre))
				hkRequireRecords(t, fx, want...)
				hkRequireWrites(t, fx, len(want))
				if got := fx.Undo.Syncs(); got != len(want) {
					t.Fatalf("undo log saw %d Sync calls, want %d", got, len(want))
				}
				if got := hkRemaining(budget); got != int64(limit)-e.size*int64(len(want)) {
					t.Fatalf("Remaining = %d, want %d", got, int64(limit)-e.size*int64(len(want)))
				}
				hkRequirePreMatchRecords(t, fx)
				hkRequireState(t, fx, "e", stateNone)
				hkRequireProjectSame(t, fx, before, "BeforeRemove")
			})
		}
	}

	t.Run("a saved file is saved again with the bytes it has now", func(t *testing.T) {
		fx := hkNew(t, nil)
		host := addFile(t, fx.Project, "f", []byte("first-bytes"), 0o640)
		if err := fx.J.BeforeModify("f"); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(host, []byte("second"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := fx.J.BeforeRemove("f"); err != nil {
			t.Fatal(err)
		}
		hkRequireRecords(t, fx,
			hkFileRec(undoKindModify, "f", 0o640, 11, 1),
			hkFileRec(undoKindRemove, "f", 0o640, 6, 2))
		if got := hkPreBytes(t, fx, 1); string(got) != "first-bytes" {
			t.Fatalf("Pre_Image 1 = %q, want the first bytes", got)
		}
		if got := hkPreBytes(t, fx, 2); string(got) != "second" {
			t.Fatalf("Pre_Image 2 = %q, want the bytes of the removal", got)
		}
	})
}

// TestHookRemoveOfCreatedAndAbsent pins Requirement 14 criteria 2 and 3: BeforeRemove of an entry whose Entry_State is
// created returns nil and creates no Pre_Image and no record, takes nothing, and drops the state; so does a path at
// which nothing exists, also below a missing directory. Nothing is created in the Session_Dir or the project.
func TestHookRemoveOfCreatedAndAbsent(t *testing.T) {
	for _, h := range []hkHook{hkSaveHooks[1], hkSaveHooks[2]} {
		t.Run(h.name+"/created entries", func(t *testing.T) {
			budget := quota.New(100)
			fx := hkNew(t, budget)
			addFile(t, fx.Project, "f", []byte("x"), 0o600)
			addFile(t, fx.Project, "d/x", []byte("x"), 0o600)
			for _, p := range []string{"f", "d", "d/x"} {
				if err := fx.J.Created(p); err != nil {
					t.Fatalf("Created(%s) = %v", p, err)
				}
			}
			steps := recordSteps(t)
			before := hkTake(t, fx)
			writes, syncs := fx.Undo.Writes(), fx.Undo.Syncs()

			for _, p := range []string{"f", "d"} {
				if err := h.call(fx.J, p); err != nil {
					t.Fatalf("%s(%s) = %v, want nil", h.name, p, err)
				}
			}
			hkRequireSame(t, fx, before, h.name+" of created entries")
			if got := steps.Steps(); len(got) != 0 {
				t.Fatalf("steps = %v, want none", got)
			}
			if fx.Undo.Writes() != writes || fx.Undo.Syncs() != syncs {
				t.Fatalf("undo log saw %d writes and %d syncs, want %d and %d", fx.Undo.Writes(), fx.Undo.Syncs(), writes, syncs)
			}
			if got := hkRemaining(budget); got != 100 {
				t.Fatalf("Remaining = %d, want 100", got)
			}
			if got := dumpState(fx.J); len(got) != 0 {
				t.Fatalf("Entry_State = %v, want it dropped for the entry and everything below it", got)
			}
		})

		t.Run(h.name+"/absent paths", func(t *testing.T) {
			budget := quota.New(100)
			fx := hkNew(t, budget)
			addDir(t, fx.Project, "a", 0o755)
			steps := recordSteps(t)
			before := hkTake(t, fx)
			for _, p := range []string{"nope", "a/b", "a/b/c", "nope/deeper"} {
				if err := h.call(fx.J, p); err != nil {
					t.Fatalf("%s(%q) = %v, want nil for a path at which nothing exists", h.name, p, err)
				}
			}
			hkRequireSame(t, fx, before, h.name+" of absent paths")
			if got := steps.Steps(); len(got) != 0 {
				t.Fatalf("steps = %v, want none", got)
			}
			hkRequireWrites(t, fx, 0)
			if got := hkRemaining(budget); got != 100 {
				t.Fatalf("Remaining = %d, want 100", got)
			}
		})
	}
}

// TestHookRemoveDropsStateOfSubtree pins Requirement 14 criterion 4: after a nil return the state of the entry and of
// everything below it is dropped, for an entry that exists and for one that is already gone, and the state of a
// sibling whose name shares the prefix is kept. A later BeforeModify of an entry below saves it again.
func TestHookRemoveDropsStateOfSubtree(t *testing.T) {
	t.Run("existing directory", func(t *testing.T) {
		budget := quota.New(1000)
		fx := hkNew(t, budget)
		for _, p := range []string{"d/a", "d/sub/b", "d/c", "dx/k", "e/z"} {
			addFile(t, fx.Project, p, []byte("data"), 0o600)
		}
		for _, p := range []string{"d/a", "d/sub/b", "d", "dx/k", "e/z"} {
			if err := fx.J.BeforeModify(p); err != nil {
				t.Fatalf("BeforeModify(%s) = %v", p, err)
			}
		}
		if err := fx.J.Created("d/c"); err != nil {
			t.Fatal(err)
		}
		want := map[string]entryState{"d": stateSaved, "d/a": stateSaved, "d/sub/b": stateSaved, "d/c": stateCreated, "dx/k": stateSaved, "e/z": stateSaved}
		if got := dumpState(fx.J); !maps.Equal(got, want) {
			t.Fatalf("Entry_State before = %v, want %v", got, want)
		}

		if err := fx.J.BeforeRemove("d"); err != nil {
			t.Fatalf("BeforeRemove(d) = %v", err)
		}
		want = map[string]entryState{"dx/k": stateSaved, "e/z": stateSaved}
		if got := dumpState(fx.J); !maps.Equal(got, want) {
			t.Fatalf("Entry_State after BeforeRemove(d) = %v, want %v", got, want)
		}
		rem := hkRemaining(budget)
		if err := fx.J.BeforeModify("d/a"); err != nil {
			t.Fatalf("BeforeModify(d/a) = %v", err)
		}
		if got := hkRemaining(budget); got != rem-4 {
			t.Fatalf("Remaining = %d, want %d: the entry below was saved again", got, rem-4)
		}
	})

	t.Run("entry that is already gone", func(t *testing.T) {
		fx := hkNew(t, nil)
		addFile(t, fx.Project, "g/x", []byte("data"), 0o600)
		for _, p := range []string{"g", "g/x"} {
			if err := fx.J.Created(p); err != nil {
				t.Fatalf("Created(%s) = %v", p, err)
			}
		}
		if err := os.RemoveAll(filepath.Join(fx.Project, "g")); err != nil {
			t.Fatal(err)
		}
		if err := fx.J.BeforeRemove("g"); err != nil {
			t.Fatalf("BeforeRemove(g) = %v", err)
		}
		if got := dumpState(fx.J); len(got) != 0 {
			t.Fatalf("Entry_State = %v, want it dropped although the entry was absent", got)
		}
	})
}

// TestHookRenameEqualsRemoveOfTarget pins Requirement 14 criterion 5: BeforeRename(src, dst) behaves exactly as
// BeforeRemove(dst), whatever src is (absent, malformed, equal to dst), for success, for each error, and for every
// kind of target. Two identical fixtures take the two calls, and the result, the undo log, pre/, the project tree, the
// Entry_State and the budget must match. Each case also states what the call must do, so two identically wrong hooks
// cannot pass.
func TestHookRenameEqualsRemoveOfTarget(t *testing.T) {
	files := func(t *testing.T, fx *journalFixture) {
		addFile(t, fx.Project, "a", []byte("AAAA"), 0o600)
		addFile(t, fx.Project, "b", []byte("BBBBBB"), 0o640)
	}
	tests := []struct {
		name     string
		setup    func(t *testing.T, fx *journalFixture)
		src, dst string
		wantRec  string // path of the one remove record the call must append; "" for none
		wantKind string // hkKinds of the result
	}{
		{"file target, other source", files, "a", "b", "b", "nil"},
		{"source equals target", files, "b", "b", "b", "nil"},
		{"absent target", files, "a", "missing", "", "nil"},
		{"absent source and target", nil, "x", "y", "", "nil"},
		{"absent source equal to target", nil, "x", "x", "", "nil"},
		{"directory target with a saved child", func(t *testing.T, fx *journalFixture) {
			addFile(t, fx.Project, "d/k", []byte("k"), 0o600)
			if err := fx.J.BeforeModify("d/k"); err != nil {
				t.Fatal(err)
			}
		}, "a", "d", "d", "nil"},
		{"symlink target", func(t *testing.T, fx *journalFixture) {
			addSymlink(t, fx.Project, "l", "a")
		}, "a", "l", "l", "nil"},
		{"created target", func(t *testing.T, fx *journalFixture) {
			files(t, fx)
			if err := fx.J.Created("b"); err != nil {
				t.Fatal(err)
			}
		}, "a", "b", "", "nil"},
		{"saved target", func(t *testing.T, fx *journalFixture) {
			files(t, fx)
			if err := fx.J.BeforeModify("b"); err != nil {
				t.Fatal(err)
			}
		}, "a", "b", "b", "nil"},
		{"source is not examined: dot-dot", files, "../x", "b", "b", "nil"},
		{"source is not examined: empty", files, "", "b", "b", "nil"},
		{"source is not examined: absolute", files, "/abs", "b", "b", "nil"},
		{"source is not examined: NUL", files, "a\x00b", "b", "b", "nil"},
		{"source is not examined: a FIFO", func(t *testing.T, fx *journalFixture) {
			files(t, fx)
			addFifo(t, fx.Project, "p", 0o600)
		}, "p", "b", "b", "nil"},
		{"target escapes", files, "a", "../x", "", "capfs.ErrEscapes"},
		{"target is empty", files, "a", "", "", "capfs.ErrInvalidPath"},
		{"target below a symlink", func(t *testing.T, fx *journalFixture) {
			addFile(t, fx.Project, "dir/f", []byte("f"), 0o600)
			addSymlink(t, fx.Project, "link", "dir")
		}, "a", "link/f", "", "capfs.ErrSymlink"},
		{"target is a FIFO", func(t *testing.T, fx *journalFixture) {
			files(t, fx)
			addFifo(t, fx.Project, "p", 0o600)
		}, "a", "p", "", "ErrUnsupportedType"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			build := func() (*journalFixture, *quota.Budget) {
				budget := quota.New(1000)
				fx := hkNew(t, budget)
				hkUnblockFifos(t, fx, "p")
				if tc.setup != nil {
					tc.setup(t, fx)
				}
				return fx, budget
			}
			a, budgetA := build()
			b, budgetB := build()
			baseA := len(readUndo(t, a.J))

			errA := callWithin(t, guardTimeout, func() error { return a.J.BeforeRename(tc.src, tc.dst) })
			errB := callWithin(t, guardTimeout, func() error { return b.J.BeforeRemove(tc.dst) })

			if got := hkKinds(errA); got != tc.wantKind {
				t.Fatalf("BeforeRename(%q, %q) = %v (%s), want %s", tc.src, tc.dst, errA, got, tc.wantKind)
			}
			if got := hkKinds(errB); got != tc.wantKind {
				t.Fatalf("BeforeRemove(%q) = %v (%s), want %s", tc.dst, errB, got, tc.wantKind)
			}
			recsA := readUndo(t, a.J)
			if !reflect.DeepEqual(recsA, readUndo(t, b.J)) {
				t.Fatalf("records differ: BeforeRename wrote %s, BeforeRemove wrote %s", hkRecsString(recsA), hkRecsString(readUndo(t, b.J)))
			}
			switch added := recsA[baseA:]; {
			case tc.wantRec == "" && len(added) != 0:
				t.Fatalf("appended %s, want no record", hkRecsString(added))
			case tc.wantRec != "" && (len(added) != 1 || added[0].Kind != undoKindRemove || added[0].Path != tc.wantRec):
				t.Fatalf("appended %s, want one remove record of %q", hkRecsString(added), tc.wantRec)
			}
			requireEqualSnapshots(t, "Session_Dir of BeforeRename against BeforeRemove", snapshotSession(t, b.Session), snapshotSession(t, a.Session))
			requireEqualSnapshots(t, "project of BeforeRename against BeforeRemove", snapshotTree(t, b.Project), snapshotTree(t, a.Project))
			if sa, sb := dumpState(a.J), dumpState(b.J); !maps.Equal(sa, sb) {
				t.Fatalf("Entry_State differs: BeforeRename %v, BeforeRemove %v", sa, sb)
			}
			if hkRemaining(budgetA) != hkRemaining(budgetB) {
				t.Fatalf("Remaining differs: BeforeRename %d, BeforeRemove %d", hkRemaining(budgetA), hkRemaining(budgetB))
			}
			if a.Undo.Writes() != b.Undo.Writes() || a.Undo.Syncs() != b.Undo.Syncs() {
				t.Fatalf("undo log calls differ: BeforeRename %d writes %d syncs, BeforeRemove %d writes %d syncs",
					a.Undo.Writes(), a.Undo.Syncs(), b.Undo.Writes(), b.Undo.Syncs())
			}
		})
	}
}

// TestHookRemoveFailsLikeModify pins the last sentence of Requirement 14 criterion 6 for BeforeRemove and
// BeforeRename: a budget refusal returns quota.ErrFull with nothing read, and a path that goes through a symlink
// returns capfs.ErrSymlink and not nil, so a removal cannot slip past the journal by looking absent.
func TestHookRemoveFailsLikeModify(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can open a mode 000 file, so the test could not show that no byte was read")
	}
	for _, h := range hkSaveHooks[1:] {
		t.Run(h.name+"/budget", func(t *testing.T) {
			budget := quota.New(5)
			fx := hkNew(t, budget)
			addFile(t, fx.Project, "f", hkBytes(6, 1), 0o000)
			before := hkTake(t, fx)
			err := h.call(fx.J, "f")
			if !errors.Is(err, quota.ErrFull) || errors.Is(err, fs.ErrPermission) {
				t.Fatalf("%s = %v, want quota.ErrFull and no permission error", h.name, err)
			}
			hkRequireSame(t, fx, before, h.name)
			if got := hkRemaining(budget); got != 5 {
				t.Fatalf("Remaining = %d, want 5", got)
			}
		})
		t.Run(h.name+"/symlink in the path", func(t *testing.T) {
			fx := hkNew(t, nil)
			addFile(t, fx.Project, "dir/f", []byte("f"), 0o600)
			addSymlink(t, fx.Project, "link", "dir")
			before := hkTake(t, fx)
			for _, p := range []string{"link/f", "link/missing"} {
				if err := h.call(fx.J, p); !errors.Is(err, capfs.ErrSymlink) {
					t.Fatalf("%s(%q) = %v, want capfs.ErrSymlink", h.name, p, err)
				}
			}
			hkRequireSame(t, fx, before, h.name)
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 15: Created, Renamed and Entry_State
// ---------------------------------------------------------------------------------------------------------------------

// TestHookCreatedRecordsType pins Requirement 15 criteria 1 and 6 and Requirement 12 criterion 1: Created appends one
// create record with the entry type, with one Write and no fsync, sets the Entry_State to created, and takes nothing
// and creates no Pre_Image. A descriptor that was open on the log before the call reads the record afterwards, because
// the Journal holds no user-space buffer.
func TestHookCreatedRecordsType(t *testing.T) {
	for _, e := range hkEntries() {
		t.Run(e.typ, func(t *testing.T) {
			budget := quota.New(100)
			fx := hkNew(t, budget)
			e.add(t, fx.Project)
			early, err := os.Open(filepath.Join(fx.Session, undoLogName))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { early.Close() })
			steps := recordSteps(t)
			before := hkTake(t, fx)

			if err := fx.J.Created("e"); err != nil {
				t.Fatalf("Created(e) = %v", err)
			}
			hkRequireRecords(t, fx, hkCreateRec("e", e.typ))
			hkRequireWrites(t, fx, 1)
			if got := fx.Undo.Syncs(); got != 0 {
				t.Fatalf("undo log saw %d Sync calls, want 0: Created does not fsync", got)
			}
			read, err := io.ReadAll(early)
			if err != nil || !bytes.Equal(read, fx.Undo.Lines()[0]) {
				t.Fatalf("a descriptor open before the call read %q (err %v), want the record %q", read, err, fx.Undo.Lines()[0])
			}
			hkRequireState(t, fx, "e", stateCreated)
			if got := steps.Steps(); len(got) != 0 {
				t.Fatalf("steps = %v, want none: Created saves nothing", got)
			}
			if got := hkRemaining(budget); got != 100 {
				t.Fatalf("Remaining = %d, want 100", got)
			}
			if got := hkPreNames(t, fx); len(got) != 0 {
				t.Fatalf("pre/ holds %v, want nothing", got)
			}
			hkRequireProjectSame(t, fx, before, "Created")
		})
	}
}

// TestHookRenamedRecordsAndMovesState pins Requirement 15 criteria 3 and 4: Renamed appends one rename record with one
// Write and no fsync, moves the Entry_State of the source and of everything below it to the matching paths below the
// target, and discards the state that the target and everything below it held. A source without state still clears
// the target, and a rename onto itself keeps the state.
func TestHookRenamedRecordsAndMovesState(t *testing.T) {
	t.Run("subtree moves and the target's state is discarded", func(t *testing.T) {
		budget := quota.New(1000)
		fx := hkNew(t, budget)
		for _, p := range []string{"a/x", "a/y", "b/z"} {
			addFile(t, fx.Project, p, []byte("data"), 0o600)
		}
		for _, p := range []string{"a/x", "a", "b/z"} {
			if err := fx.J.BeforeModify(p); err != nil {
				t.Fatalf("BeforeModify(%s) = %v", p, err)
			}
		}
		if err := fx.J.Created("a/y"); err != nil {
			t.Fatal(err)
		}
		writes, syncs := fx.Undo.Writes(), fx.Undo.Syncs()
		before := hkTake(t, fx)
		rem := hkRemaining(budget)

		if err := fx.J.Renamed("a", "b"); err != nil {
			t.Fatalf("Renamed(a, b) = %v", err)
		}
		want := map[string]entryState{"b": stateSaved, "b/x": stateSaved, "b/y": stateCreated}
		if got := dumpState(fx.J); !maps.Equal(got, want) {
			t.Fatalf("Entry_State = %v, want %v", got, want)
		}
		hkRequireWrites(t, fx, writes+1)
		if got := fx.Undo.Syncs(); got != syncs {
			t.Fatalf("undo log saw %d Sync calls, want %d: Renamed does not fsync", got, syncs)
		}
		recs := readUndo(t, fx.J)
		if last := recs[len(recs)-1]; !reflect.DeepEqual(last, hkRenameRec("a", "b")) {
			t.Fatalf("last record = %s, want the rename of a to b", hkRecString(last))
		}
		if got := hkRemaining(budget); got != rem {
			t.Fatalf("Remaining = %d, want %d", got, rem)
		}
		hkRequireProjectSame(t, fx, before, "Renamed")
	})

	t.Run("source without state still clears the target", func(t *testing.T) {
		fx := hkNew(t, nil)
		addFile(t, fx.Project, "b/z", []byte("data"), 0o600)
		if err := fx.J.BeforeModify("b/z"); err != nil {
			t.Fatal(err)
		}
		if err := fx.J.Renamed("nostate", "b"); err != nil {
			t.Fatalf("Renamed = %v", err)
		}
		if got := dumpState(fx.J); len(got) != 0 {
			t.Fatalf("Entry_State = %v, want the target's state discarded", got)
		}
	})

	t.Run("rename onto itself keeps the state", func(t *testing.T) {
		fx := hkNew(t, nil)
		addFile(t, fx.Project, "x", []byte("data"), 0o600)
		if err := fx.J.BeforeModify("x"); err != nil {
			t.Fatal(err)
		}
		if err := fx.J.Renamed("x", "x"); err != nil {
			t.Fatalf("Renamed = %v", err)
		}
		if got, want := dumpState(fx.J), map[string]entryState{"x": stateSaved}; !maps.Equal(got, want) {
			t.Fatalf("Entry_State = %v, want %v", got, want)
		}
	})

	// The stale-state example of Requirement 15 criterion 7: B was saved, and A is renamed over it. B's old state must
	// not survive, so the next BeforeModify of B takes bytes, unless A itself had been saved.
	for _, aSaved := range []bool{false, true} {
		t.Run(fmt.Sprintf("renamed over a saved entry, source saved %t", aSaved), func(t *testing.T) {
			const limit = 1000
			budget := quota.New(limit)
			fx := hkNew(t, budget)
			hostA := addFile(t, fx.Project, "A", []byte("AAAAAAA"), 0o600)
			hostB := addFile(t, fx.Project, "B", []byte("BBB"), 0o600)
			if err := fx.J.BeforeModify("B"); err != nil {
				t.Fatal(err)
			}
			if aSaved {
				if err := fx.J.BeforeModify("A"); err != nil {
					t.Fatal(err)
				}
			}
			if err := fx.J.BeforeRename("A", "B"); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(hostA, hostB); err != nil {
				t.Fatal(err)
			}
			if err := fx.J.Renamed("A", "B"); err != nil {
				t.Fatal(err)
			}
			rem := hkRemaining(budget)
			if err := fx.J.BeforeModify("B"); err != nil {
				t.Fatalf("BeforeModify(B) = %v", err)
			}
			took := rem - hkRemaining(budget)
			switch {
			case aSaved && took != 0:
				t.Fatalf("BeforeModify(B) took %d bytes, want 0: A's saved state moved to B", took)
			case !aSaved && took != 7:
				t.Fatalf("BeforeModify(B) took %d bytes, want 7 (the size of the file now at B): B's old state was stale", took)
			}
		})
	}
}

// TestHookCreatedRenamedMakeNoFsync pins Requirement 15 criterion 5: 1,000 Created calls and 1,000 Renamed calls make
// one Write each and no fsync, neither of the undo log nor of a Pre_Image.
func TestHookCreatedRenamedMakeNoFsync(t *testing.T) {
	const n = 1000
	fx := hkNew(t, nil)
	withSyncFile(t, func(*os.File) error {
		t.Errorf("a Pre_Image fsync ran during Created or Renamed")
		return nil
	})
	for i := range n {
		addFile(t, fx.Project, fmt.Sprintf("files/f%04d", i), nil, 0o600)
	}
	for i := range n {
		if err := fx.J.Created(fmt.Sprintf("files/f%04d", i)); err != nil {
			t.Fatalf("Created #%d = %v", i, err)
		}
	}
	for i := range n {
		if err := fx.J.Renamed(fmt.Sprintf("files/f%04d", i), fmt.Sprintf("moved/f%04d", i)); err != nil {
			t.Fatalf("Renamed #%d = %v", i, err)
		}
	}
	hkRequireWrites(t, fx, 2*n)
	if got := fx.Undo.Syncs(); got != 0 {
		t.Fatalf("undo log saw %d Sync calls, want 0", got)
	}
	if got := len(readUndo(t, fx.J)); got != 2*n {
		t.Fatalf("undo log holds %d records, want %d", got, 2*n)
	}
}

// TestHookCreatedAbsentOrUnsupported pins Requirement 15 criterion 2: Created for a path at which nothing exists
// returns an error that matches fs.ErrNotExist, appends no record and leaves no Entry_State. (A directory, a symlink
// and a file are covered by TestHookCreatedRecordsType, and a FIFO by TestHookRefusesFifoAndSocket.)
func TestHookCreatedAbsentOrUnsupported(t *testing.T) {
	fx := hkNew(t, nil)
	addDir(t, fx.Project, "a", 0o755)
	addSocket(t, fx.Project, "s", 0o600)
	before := hkTake(t, fx)
	for _, p := range []string{"nope", "a/b", "nope/deeper"} {
		err := fx.J.Created(p)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("Created(%q) = %v, want an error matching fs.ErrNotExist", p, err)
		}
		hkRequireState(t, fx, p, stateNone)
	}
	hkRequireSame(t, fx, before, "Created of an absent path")
	hkRequireWrites(t, fx, 0)
	if err := fx.J.Created("s"); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("Created(s) = %v, want ErrUnsupportedType", err)
	}
	hkRequireSame(t, fx, before, "Created of a socket")
	hkRequireWrites(t, fx, 0)
}

// TestHookHostileNamesStayOneLine pins Requirement 12 criteria 1 and 6 through the hooks: a name with a newline, a
// quote, a backslash, a leading dash, a space or non-ASCII text is written as one record line with one Write, and the
// record decodes to the exact name.
func TestHookHostileNamesStayOneLine(t *testing.T) {
	names := []string{"a\nb", "q\"uote", `back\slash`, "-leading-dash", "sp ace", "é-ü", "cr\rlf", "<tag>&"}
	fx := hkNew(t, nil)
	for i, name := range names {
		addFile(t, fx.Project, name, []byte("data"), 0o600)
		addFile(t, fx.Project, "c"+name, []byte("data"), 0o600)
		if err := fx.J.BeforeModify(name); err != nil {
			t.Fatalf("BeforeModify(%q) = %v", name, err)
		}
		if err := fx.J.Created("c" + name); err != nil {
			t.Fatalf("Created(%q) = %v", "c"+name, err)
		}
		lines := fx.Undo.Lines()
		if len(lines) != 2*(i+1) {
			t.Fatalf("after %q the log received %d lines, want %d", name, len(lines), 2*(i+1))
		}
		if got := hkRequireWholeLine(t, lines[2*i]); got.Path != name || got.Kind != undoKindModify {
			t.Fatalf("modify record of %q decodes to path %q kind %s", name, got.Path, got.Kind)
		}
		if got := hkRequireWholeLine(t, lines[2*i+1]); got.Path != "c"+name || got.Kind != undoKindCreate {
			t.Fatalf("create record of %q decodes to path %q kind %s", "c"+name, got.Path, got.Kind)
		}
	}
	hkRequireWrites(t, fx, 2*len(names))
	hkRequirePreMatchRecords(t, fx)
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 16: failure, latch, Close, capfs errors, project untouched
// ---------------------------------------------------------------------------------------------------------------------

// TestHookUndoWriteFailure pins Requirement 16 criterion 2 for a failed Write of the undo log, and the record-write
// part of Requirement 13 criterion 8: every hook returns an error that wraps the cause, the partial Pre_Image is
// removed, nothing reaches the log, the project is unchanged, and the Journal is latched (Requirement 16 criterion 8).
func TestHookUndoWriteFailure(t *testing.T) {
	type row struct {
		name string
		call func(j *Journal) error
	}
	var rows []row
	for _, e := range hkEntries() {
		for _, h := range append(slices.Clone(hkSaveHooks), hkCreated) {
			rows = append(rows, row{h.name + "/" + e.typ, func(j *Journal) error { return h.call(j, "e") }})
		}
	}
	rows = append(rows, row{"Renamed", func(j *Journal) error { return j.Renamed("a", "b") }})
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			fx, budget := hkLatchFixture(t)
			for _, e := range hkEntries() {
				if strings.HasSuffix(r.name, "/"+e.typ) {
					e.add(t, fx.Project)
				}
			}
			before := hkTake(t, fx)
			writes := fx.Undo.Writes()
			hkFailNextWrite(fx)

			err := r.call(fx.J)
			if !errors.Is(err, errInjectedWrite) {
				t.Fatalf("%s = %v, want an error wrapping the write failure", r.name, err)
			}
			if got := fx.Undo.Writes(); got != writes+1 {
				t.Fatalf("undo log saw %d Write calls, want %d", got, writes+1)
			}
			hkRequireSame(t, fx, before, r.name+" with a failed undo write")
			hkRequirePreMatchRecords(t, fx)
			hkRequireLatched(t, fx, budget, errInjectedWrite)
		})
	}

	t.Run("short write leaves a torn line that is ignored", func(t *testing.T) {
		fx, budget := hkLatchFixture(t)
		addFile(t, fx.Project, "e", []byte("file-bytes"), 0o640)
		recs := readUndo(t, fx.J)
		fx.Undo.shortWriteAt(fx.Undo.Writes()+1, 10)

		err := fx.J.BeforeModify("e")
		if !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("BeforeModify(e) = %v, want an error wrapping io.ErrShortWrite", err)
		}
		if got := readUndo(t, fx.J); !reflect.DeepEqual(got, recs) {
			t.Fatalf("records = %s, want the torn line ignored: %s", hkRecsString(got), hkRecsString(recs))
		}
		hkRequirePreMatchRecords(t, fx)
		hkRequireLatched(t, fx, budget, io.ErrShortWrite)
	})
}

// TestHookUndoFsyncFailure pins Requirement 16 criterion 2 for a failed fsync of the undo log, and the latch of
// criterion 8. The record is in the file when its fsync fails, so the hook keeps the Pre_Image that the record names
// and latches the Journal; the error wraps the cause. This differs from the task text, which says the Pre_Image is
// removed: removing it would make every later Rollback fail this record with ErrPreImage (see the file comment).
func TestHookUndoFsyncFailure(t *testing.T) {
	for _, e := range hkEntries() {
		for _, h := range hkSaveHooks {
			t.Run(h.name+"/"+e.typ, func(t *testing.T) {
				fx, budget := hkLatchFixture(t)
				e.add(t, fx.Project)
				recs := readUndo(t, fx.J)
				hkFailNextSync(fx)

				err := h.call(fx.J, "e")
				if !errors.Is(err, errInjectedSync) {
					t.Fatalf("%s = %v, want an error wrapping the fsync failure", h.name, err)
				}
				want := append(slices.Clone(recs), e.rec(hkRecordKind(h.name), 2))
				hkRequireRecords(t, fx, want...)
				hkRequirePreMatchRecords(t, fx)
				if got := fx.Undo.Writes(); got != len(want) {
					t.Fatalf("undo log saw %d Write calls, want %d", got, len(want))
				}
				hkRequireLatched(t, fx, budget, errInjectedSync)
			})
		}
	}
}

// TestHookClosed pins Requirement 16 criterion 5 for the hooks: after Close every hook returns an error that matches
// ErrClosed, also for a malformed path (the closed check comes first), and changes nothing.
func TestHookClosed(t *testing.T) {
	budget := quota.New(100)
	fx := hkNew(t, budget)
	addFile(t, fx.Project, "f", []byte("x"), 0o600)
	if err := fx.J.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	before := hkTake(t, fx)
	calls := []struct {
		name string
		call func() error
	}{
		{"BeforeModify", func() error { return fx.J.BeforeModify("f") }},
		{"BeforeModify malformed", func() error { return fx.J.BeforeModify("") }},
		{"BeforeRemove", func() error { return fx.J.BeforeRemove("f") }},
		{"BeforeRename", func() error { return fx.J.BeforeRename("a", "f") }},
		{"Created", func() error { return fx.J.Created("f") }},
		{"Created malformed", func() error { return fx.J.Created("../x") }},
		{"Renamed", func() error { return fx.J.Renamed("a", "b") }},
	}
	for _, c := range calls {
		if err := c.call(); !errors.Is(err, ErrClosed) {
			t.Errorf("%s on a closed Journal = %v, want ErrClosed", c.name, err)
		}
	}
	hkRequireSame(t, fx, before, "hooks on a closed Journal")
	hkRequireWrites(t, fx, 0)
	if got := hkRemaining(budget); got != 100 {
		t.Fatalf("Remaining = %d, want 100", got)
	}
}

// TestHookCapfsSentinelsStayVisible pins Requirement 16 criterion 6 and the path rules of hooks.go: the sentinels of
// capfs (a symlink in a middle component, "..", an absolute path, an empty path, an empty component, a NUL byte)
// come out of every hook through errors.Is, an error is returned and never nil, and nothing is recorded, saved or
// changed. A path that goes through a symlink is refused also when the entry below it is missing, so no hook can be
// told "absent" through a link.
func TestHookCapfsSentinelsStayVisible(t *testing.T) {
	fx := hkNew(t, quota.New(100))
	addFile(t, fx.Project, "dir/f", []byte("f"), 0o600)
	addSymlink(t, fx.Project, "link", "dir")
	addDir(t, fx.Project, "a", 0o755)
	before := hkTake(t, fx)
	paths := []struct {
		path string
		want error
	}{
		{"link/f", capfs.ErrSymlink},
		{"link/missing", capfs.ErrSymlink},
		{"../x", capfs.ErrEscapes},
		{"a/../../x", capfs.ErrEscapes},
		{"/abs", capfs.ErrEscapes},
		{"", capfs.ErrInvalidPath},
		{"a//b", capfs.ErrInvalidPath},
		{"a/./b", capfs.ErrInvalidPath},
		{"a\x00b", capfs.ErrInvalidPath},
	}
	hooks := append(slices.Clone(hkSaveHooks), hkCreated)
	for _, h := range hooks {
		for _, p := range paths {
			t.Run(fmt.Sprintf("%s/%q", h.name, p.path), func(t *testing.T) {
				err := h.call(fx.J, p.path)
				if !errors.Is(err, p.want) {
					t.Fatalf("%s(%q) = %v, want an error wrapping %v", h.name, p.path, err, p.want)
				}
				hkRequireSame(t, fx, before, h.name)
			})
		}
	}
	hkRequireWrites(t, fx, 0)
	if err := fx.J.BeforeModify("dir/f"); err != nil {
		t.Fatalf("BeforeModify(dir/f) after the refusals = %v, want success: a refused path does not latch", err)
	}
}

// TestHookNeverChangesProject pins Requirement 16 criterion 7: whatever the hooks return, no byte, mode, name or link
// of the project tree changes. The sequence covers every hook on every kind of entry, including a mode 000 file
// (which the hook must not chmod to read it), a read-only directory, a FIFO and a socket.
func TestHookNeverChangesProject(t *testing.T) {
	fx := hkNew(t, nil)
	addAllKinds(t, fx.Project)
	addFile(t, fx.Project, "ro", []byte("read-only"), 0o400)
	addFile(t, fx.Project, "closed", []byte("closed"), 0o000)
	addFile(t, fx.Project, "ro-dir/c", []byte("c"), 0o600)
	addDir(t, fx.Project, "ro-dir", 0o555)
	hkUnblockFifos(t, fx, "p")
	before := hkTake(t, fx)

	type result struct {
		path, hook string
		err        error
	}
	var results []result
	for _, p := range []string{"f", "d", "d/inner", "l", "ro", "ro-dir", "ro-dir/c", "closed", "p", "s"} {
		for _, h := range append(slices.Clone(hkSaveHooks), hkCreated) {
			err := callWithin(t, guardTimeout, func() error { return h.call(fx.J, p) })
			results = append(results, result{p, h.name, err})
		}
	}
	for _, r := range [][2]string{{"f", "g"}, {"ro", "ro2"}} {
		err := callWithin(t, guardTimeout, func() error { return fx.J.Renamed(r[0], r[1]) })
		results = append(results, result{r[0], "Renamed", err})
	}
	for _, r := range results {
		switch {
		case r.path == "p" || r.path == "s":
			if !errors.Is(r.err, ErrUnsupportedType) {
				t.Errorf("%s(%s) = %v, want ErrUnsupportedType", r.hook, r.path, r.err)
			}
		case r.path == "closed" && r.hook != "Created" && os.Geteuid() != 0:
			if !errors.Is(r.err, fs.ErrPermission) {
				t.Errorf("%s(closed) = %v, want a permission error: the hook must not change the mode to read the file", r.hook, r.err)
			}
		default:
			if r.err != nil {
				t.Errorf("%s(%s) = %v, want nil", r.hook, r.path, r.err)
			}
		}
	}
	hkRequireProjectSame(t, fx, before, "the whole sequence of hooks")
	hkRequirePreMatchRecords(t, fx)
}
