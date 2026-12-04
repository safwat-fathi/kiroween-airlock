//go:build darwin

package journal

// Tests of Open and Close (task 7.4): Requirements 11.1 to 11.11, 16.4, 16.5 and, for every IF criterion, 23.5.
//
// Which test covers which criterion (task 12.1 names these in the mutation register):
//
//	11.1   TestOpenCreatesMissingSessionDirAndParentsPrivate
//	11.2   TestOpenCreatesPreDirAndUndoLogPrivate
//	11.3   TestOpenRefusesUnsafeSessionDirAndPreDir, TestOpenRefusesNonRegularUndoLog
//	11.4   TestOpenTruncatesTornFinalLine
//	11.5   TestOpenRejectsUndecodableLineWithErrUndoLog
//	11.6   TestOpenNumbersNextPreImageFromNamesAndRecords, TestOpenRefusesWhenPreImageNumbersAreExhausted
//	11.7   TestOpenPreImageNumberCollisionFailsAndLeavesFileUnchanged
//	11.8   TestOpenRemovesOnlyDiffTempFiles
//	11.9   TestOpenStartsWithNoEntryState
//	11.10  TestCloseLeavesCapfsRootOpen, TestOpenFailureLeavesCapfsRootOpen
//	11.11  TestOpenDoesNotTruncateLogEndingInNewline
//	16.4   TestCloseSyncsClosesAndReturnsNil, TestCloseIgnoresLatchedFailure, TestCloseSyncFailureStillClosesDescriptor
//	16.5   TestCloseSecondCallReturnsErrClosed, TestCloseEveryOtherMethodReturnsErrClosedAndChangesNothing
//	other  TestOpenRejectsNilRootAndEmptySessionDir (a nil root and an empty Session_Dir are errors, before any disk
//	       access), TestOpenFixtureLinesAreCanonicalUndoRecords (guards the literals below)
//
// Every test of a refusal compares a snapshot of everything under the base directory (the project, the Session_Dir,
// pre/, undo.jsonl and every stray name) and a snapshot of the Session_Dir before and after, so "creates or changes
// nothing" is checked and not assumed. Helper names start with op.

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"pgregory.net/rapid"

	"airlock/internal/capfs"
)

// Undo log lines that Open must accept. Each one is canonical, so decodeUndo accepts it and encodeUndo gives it back
// (TestOpenFixtureLinesAreCanonicalUndoRecords checks that).
const (
	opLineCreate    = `{"kind":"create","path":"a","type":"file"}` + "\n"
	opLineRename    = `{"kind":"rename","from":"a","to":"b"}` + "\n"
	opLineModify    = `{"kind":"modify","path":"f","type":"file","mode":420,"size":3,"pre":1}` + "\n"
	opLineRemoveDir = `{"kind":"remove","path":"d","type":"dir","mode":493}` + "\n"
	opLineLink      = `{"kind":"modify","path":"l","type":"symlink","target":"f"}` + "\n"
	opLineEscaped   = `{"kind":"create","path":"a\nb","type":"file"}` + "\n" // the \n is the two characters backslash, n

	// opTorn is the start of a record that was cut off before its terminating newline.
	opTorn = `{"kind":"modify","path":"g","type":"file","mode":4`

	// opLineAfter is the line that Created("c") appends for a regular file c.
	opLineAfter = `{"kind":"create","path":"c","type":"file"}` + "\n"
)

// opLinePre is a modify record of a regular file whose Pre_Image has the number n.
func opLinePre(n uint64) string {
	return fmt.Sprintf(`{"kind":"modify","path":"f","type":"file","mode":420,"size":3,"pre":%d}`+"\n", n)
}

// ---------------------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------------------

// opEnv is a base directory that holds the project (a real Capfs_Root is open on it) and the Session_Dir, as
// siblings. The Session_Dir does not exist until a test or Open makes it.
type opEnv struct {
	base    string
	project string
	session string
	root    *capfs.Root
}

// opNewEnv isolates the environment and builds an opEnv under a fresh t.TempDir().
func opNewEnv(t *testing.T) *opEnv {
	t.Helper()
	isolateEnv(t)
	base := t.TempDir()
	root, project := newRootIn(t, base)
	return &opEnv{base: base, project: project, session: filepath.Join(base, "session"), root: root}
}

// mkSession creates the Session_Dir by hand with mode 0700. Call it before any addFile or addDir below it, because
// those helpers create a missing parent with mode 0755.
func (e *opEnv) mkSession(t *testing.T) {
	t.Helper()
	addDir(t, e.base, "session", 0o700)
}

// mkPre creates pre/ by hand with mode 0700.
func (e *opEnv) mkPre(t *testing.T) {
	t.Helper()
	addDir(t, e.session, preDirName, 0o700)
}

// writeUndo writes undo.jsonl (mode 0600) with exactly data.
func (e *opEnv) writeUndo(t *testing.T, data string) {
	t.Helper()
	addFile(t, e.session, undoLogName, []byte(data), 0o600)
}

// undoBytes returns the bytes of undo.jsonl.
func (e *opEnv) undoBytes(t *testing.T) string {
	t.Helper()
	return opReadFile(t, filepath.Join(e.session, undoLogName))
}

func opReadFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

// opState is a snapshot of everything Open could touch.
type opState struct {
	tree    treeSnapshot    // every entry under the base directory; symlinks are recorded and not followed
	session sessionSnapshot // the Session_Dir: undo.jsonl bytes, pre/ listing, every other name
}

func opCapture(tb rapid.TB, base, session string) opState {
	tb.Helper()
	return opState{tree: snapshotTree(tb, base), session: snapshotSession(tb, session)}
}

func (e *opEnv) capture(tb rapid.TB) opState {
	tb.Helper()
	return opCapture(tb, e.base, e.session)
}

// opRequireUnchanged fails the test when anything under the base directory or in the Session_Dir differs from before.
func opRequireUnchanged(tb rapid.TB, what, base, session string, before opState) {
	tb.Helper()
	after := opCapture(tb, base, session)
	requireEqualSnapshots(tb, what+": the tree under the base directory", before.tree, after.tree)
	requireEqualSnapshots(tb, what+": the Session_Dir", before.session, after.session)
}

func (e *opEnv) requireUnchanged(tb rapid.TB, what string, before opState) {
	tb.Helper()
	opRequireUnchanged(tb, what, e.base, e.session, before)
}

// opOpen opens a Journal on dir with the default permit and an unlimited budget, and closes it at cleanup.
func opOpen(t *testing.T, e *opEnv, dir string) *Journal {
	t.Helper()
	j, err := Open(e.root, dir, defaultPermit(t), nil)
	if err != nil {
		t.Fatalf("Open(%q) = %v, want success", dir, err)
	}
	t.Cleanup(func() {
		if err := j.Close(); err != nil && !errors.Is(err, ErrClosed) {
			t.Logf("opOpen cleanup: %v", err)
		}
	})
	return j
}

// opMustFail calls Open on dir and fails the test unless it returns a nil Journal and an error. It returns the error.
// A Journal that a broken Open returned anyway is closed at cleanup.
func opMustFail(t *testing.T, e *opEnv, dir string) error {
	t.Helper()
	j, err := Open(e.root, dir, defaultPermit(t), nil)
	if j != nil {
		t.Cleanup(func() {
			if err := j.Close(); err != nil && !errors.Is(err, ErrClosed) {
				t.Logf("opMustFail cleanup: %v", err)
			}
		})
	}
	if err == nil {
		t.Fatalf("Open(%q) succeeded, want an error", dir)
	}
	if j != nil {
		t.Fatalf("Open(%q) returned a Journal together with the error %v", dir, err)
	}
	return err
}

// opNextPre returns the number that the next Pre_Image gets, under the Journal lock.
func opNextPre(j *Journal) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.nextPre
}

// opSetUmask sets the process umask for the rest of t and restores the old one at cleanup, on every path.
func opSetUmask(t *testing.T, mask int) {
	t.Helper()
	old := syscall.Umask(mask)
	t.Cleanup(func() { syscall.Umask(old) })
}

// opUmasks are the umasks under which Open must still create 0700 directories and a 0600 undo log.
var opUmasks = []int{0o022, 0o077, 0o000}

// opRequireEntry fails the test unless path is a kind with exactly the permission bits perm (not following a symlink).
func opRequireEntry(t *testing.T, path, kind string, perm os.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Errorf("%s: %v", path, err)
		return
	}
	if got := kindOf(fi.Mode()); got != kind {
		t.Errorf("%s is a %s, want a %s", path, got, kind)
	}
	if got := fi.Mode().Perm(); got != perm {
		t.Errorf("%s has mode %04o, want %04o", path, got, perm)
	}
}

// opRawFile returns the *os.File that Open opened for undo.jsonl, before any wrapper hides it.
func opRawFile(t *testing.T, j *Journal) *os.File {
	t.Helper()
	j.mu.Lock()
	defer j.mu.Unlock()
	f, ok := j.undo.(*os.File)
	if !ok {
		t.Fatalf("the undo descriptor is a %T, want the *os.File that Open opened", j.undo)
	}
	return f
}

// opRequireClosedFile fails the test unless f has been closed. It only calls Stat, which changes nothing.
func opRequireClosedFile(t *testing.T, f *os.File) {
	t.Helper()
	if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Stat of the undo descriptor after Close = %v, want os.ErrClosed (the descriptor is still open)", err)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The literals above
// ---------------------------------------------------------------------------------------------------------------------

func TestOpenFixtureLinesAreCanonicalUndoRecords(t *testing.T) {
	for _, line := range []string{opLineCreate, opLineRename, opLineModify, opLineRemoveDir, opLineLink, opLineEscaped, opLineAfter, opLinePre(7)} {
		rec, err := decodeUndo([]byte(line))
		if err != nil {
			t.Errorf("decodeUndo(%q) = %v, want a valid record", line, err)
			continue
		}
		if back, err := encodeUndo(rec); err != nil || string(back) != line {
			t.Errorf("encodeUndo(decodeUndo(%q)) = %q, %v, want the same line", line, back, err)
		}
	}
	if _, err := decodeUndo([]byte(opTorn + "\n")); err == nil {
		t.Errorf("the torn record %q decodes once a newline follows it, so it is not torn", opTorn)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.1 and 11.2: what Open creates
// ---------------------------------------------------------------------------------------------------------------------

// Requirement 11.1: a missing Session_Dir and every missing parent get mode 0700, whatever the umask.
func TestOpenCreatesMissingSessionDirAndParentsPrivate(t *testing.T) {
	for _, mask := range opUmasks {
		t.Run(fmt.Sprintf("umask %03o", mask), func(t *testing.T) {
			e := opNewEnv(t)
			opSetUmask(t, mask)
			session := filepath.Join(e.base, "state", "airlock", "0123abcd", "session")
			before := snapshotTree(t, e.project)

			j := opOpen(t, e, session)

			for _, rel := range []string{"state", "state/airlock", "state/airlock/0123abcd", "state/airlock/0123abcd/session"} {
				opRequireEntry(t, filepath.Join(e.base, rel), kindDir, 0o700)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			requireEqualSnapshots(t, "the project", before, snapshotTree(t, e.project))
		})
	}
}

// Requirement 11.2: pre/ is 0700 and undo.jsonl is 0600 and empty, for a Session_Dir that Open made and for one that
// already existed without them, under every umask.
func TestOpenCreatesPreDirAndUndoLogPrivate(t *testing.T) {
	for _, mask := range opUmasks {
		for _, existing := range []bool{false, true} {
			name := fmt.Sprintf("umask %03o, Session_Dir %s", mask, map[bool]string{false: "created by Open", true: "already there (0700)"}[existing])
			t.Run(name, func(t *testing.T) {
				e := opNewEnv(t)
				opSetUmask(t, mask)
				if existing {
					e.mkSession(t)
				}
				opOpen(t, e, e.session)

				opRequireEntry(t, e.session, kindDir, 0o700)
				opRequireEntry(t, filepath.Join(e.session, preDirName), kindDir, 0o700)
				opRequireEntry(t, filepath.Join(e.session, undoLogName), kindFile, 0o600)
				if got := e.undoBytes(t); got != "" {
					t.Errorf("a new undo.jsonl holds %q, want it empty", got)
				}
				if kids, err := os.ReadDir(filepath.Join(e.session, preDirName)); err != nil || len(kids) != 0 {
					t.Errorf("a new pre/ holds %v (err %v), want it empty", kids, err)
				}
			})
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.3: unsafe Session_Dir and pre/
// ---------------------------------------------------------------------------------------------------------------------

// makeUnsafe builds the entry at path as one of the unsafe kinds. fill puts the bait into the directory: what a
// careless Open would truncate, remove or create there. For "symlink" the directory is a separate mode 0700 directory
// under the base, so that a symlink that is followed leads to a directory that would pass every other check.
func (e *opEnv) makeUnsafe(t *testing.T, path, kind string, mode os.FileMode, fill func(dir string)) {
	t.Helper()
	parent, name := filepath.Dir(path), filepath.Base(path)
	switch kind {
	case "file":
		addFile(t, parent, name, []byte("not a directory"), 0o600)
	case "symlink":
		target := filepath.Join(e.base, "elsewhere")
		addDir(t, e.base, "elsewhere", 0o700)
		fill(target)
		// A symlink gets mode 0777 minus the umask. Under umask 077 that is 0700, so the symlink grants nothing to
		// group or other, and only the "not a directory" rule can refuse it: a check of the permission bits alone
		// would let it through.
		func() {
			old := syscall.Umask(0o077)
			defer syscall.Umask(old)
			addSymlink(t, parent, name, target)
		}()
		fi, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("fixture: the symlink %s has mode %v, want no bits for group or other", path, fi.Mode())
		}
	case "dir":
		addDir(t, parent, name, 0o700)
		fill(path)
		addDir(t, parent, name, mode) // only sets the mode of the existing directory
	default:
		t.Fatalf("makeUnsafe: unknown kind %q", kind)
	}
}

// Requirement 11.3 and 23.5: a Session_Dir or a pre/ that is not a directory (a symlink to a directory is not one) or
// that grants anything to group or other makes Open return an error, and nothing is created or changed. The bait is
// an undo log with a torn tail (a careless Open truncates it), a stale diff-old file (it removes it) and, where pre/ is
// not the unsafe entry, no pre/ (it creates one).
func TestOpenRefusesUnsafeSessionDirAndPreDir(t *testing.T) {
	unsafe := []struct {
		name string
		kind string
		mode os.FileMode
	}{
		{"regular file", "file", 0},
		{"symlink to a directory", "symlink", 0},
		{"mode 0755", "dir", 0o755},
		{"mode 0750", "dir", 0o750},
		{"mode 0701", "dir", 0o701},
		{"mode 0770", "dir", 0o770},
	}
	for _, where := range []string{"Session_Dir", "pre"} {
		for _, u := range unsafe {
			t.Run(where+" is a "+u.name, func(t *testing.T) {
				e := opNewEnv(t)
				bait := func(dir string) {
					addFile(t, dir, undoLogName, []byte(opLineCreate+opTorn), 0o600)
					addFile(t, dir, "diff-old", []byte("stale"), 0o600)
				}
				if where == "Session_Dir" {
					e.makeUnsafe(t, e.session, u.kind, u.mode, bait)
				} else {
					e.mkSession(t)
					bait(e.session)
					e.makeUnsafe(t, filepath.Join(e.session, preDirName), u.kind, u.mode, func(dir string) {
						addFile(t, dir, preName(2), []byte("a pre-image"), 0o600)
					})
				}
				addFile(t, e.project, "f", []byte("project file"), 0o644)
				before := e.capture(t)

				err := opMustFail(t, e, e.session)

				t.Logf("Open: %v", err)
				e.requireUnchanged(t, "after a refused Open", before)
			})
		}
	}
}

// An undo.jsonl that is not a regular file is an error before anything is created or changed. A FIFO must not be
// opened (the call runs under a time limit), and a symlink must not be followed or created through.
func TestOpenRefusesNonRegularUndoLog(t *testing.T) {
	kinds := []struct {
		name  string
		build func(t *testing.T, e *opEnv)
	}{
		{"directory", func(t *testing.T, e *opEnv) {
			addDir(t, e.session, undoLogName, 0o700)
			addFile(t, e.session, undoLogName+"/inner", []byte("x"), 0o600)
		}},
		{"symlink to a regular file", func(t *testing.T, e *opEnv) {
			outside := addFile(t, e.base, "outside.jsonl", []byte(opLineCreate), 0o600)
			addSymlink(t, e.session, undoLogName, outside)
		}},
		{"symlink to a missing file", func(t *testing.T, e *opEnv) {
			addSymlink(t, e.session, undoLogName, filepath.Join(e.base, "outside-missing.jsonl"))
		}},
		{"FIFO", func(t *testing.T, e *opEnv) { addFifo(t, e.session, undoLogName, 0o600) }},
	}
	for _, k := range kinds {
		t.Run(k.name, func(t *testing.T) {
			e := opNewEnv(t)
			e.mkSession(t)
			addFile(t, e.session, "diff-old", []byte("stale"), 0o600)
			k.build(t, e)
			before := e.capture(t)

			permit := defaultPermit(t)
			err := callWithin(t, guardTimeout, func() error {
				j, err := Open(e.root, e.session, permit, nil)
				if j != nil {
					j.Close() //nolint:errcheck // only reached by a broken Open, which fails below
				}
				return err
			})

			if err == nil {
				t.Fatalf("Open succeeded on an undo.jsonl that is a %s, want an error", k.name)
			}
			e.requireUnchanged(t, "after a refused Open", before)
		})
	}
}

// A nil root and an empty Session_Dir are errors before any disk access. The empty Session_Dir case runs in an empty
// working directory, because an Open that joins "" with undo.jsonl would create the log there.
func TestOpenRejectsNilRootAndEmptySessionDir(t *testing.T) {
	t.Run("nil root, Session_Dir absent", func(t *testing.T) {
		e := opNewEnv(t)
		before := e.capture(t)
		j, err := Open(nil, e.session, defaultPermit(t), nil)
		if err == nil || j != nil {
			t.Fatalf("Open(nil, ...) = %v, %v, want a nil Journal and an error", j, err)
		}
		e.requireUnchanged(t, "after Open with a nil root", before)
		if _, err := os.Lstat(e.session); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("Lstat(Session_Dir) = %v, want fs.ErrNotExist", err)
		}
	})
	t.Run("nil root, Session_Dir with a torn log", func(t *testing.T) {
		e := opNewEnv(t)
		e.mkSession(t)
		e.writeUndo(t, opLineCreate+opTorn)
		addFile(t, e.session, "diff-old", []byte("stale"), 0o600)
		before := e.capture(t)
		j, err := Open(nil, e.session, defaultPermit(t), nil)
		if err == nil || j != nil {
			t.Fatalf("Open(nil, ...) = %v, %v, want a nil Journal and an error", j, err)
		}
		e.requireUnchanged(t, "after Open with a nil root", before)
	})
	t.Run("empty Session_Dir", func(t *testing.T) {
		e := opNewEnv(t)
		cwd := t.TempDir()
		t.Chdir(cwd)
		beforeCwd := snapshotTree(t, cwd)
		beforeEnv := e.capture(t)
		j, err := Open(e.root, "", defaultPermit(t), nil)
		if err == nil || j != nil {
			t.Fatalf("Open(root, \"\") = %v, %v, want a nil Journal and an error", j, err)
		}
		requireEqualSnapshots(t, "the working directory", beforeCwd, snapshotTree(t, cwd))
		e.requireUnchanged(t, "after Open with an empty Session_Dir", beforeEnv)
	})
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.4, 11.5 and 11.11: the undo log at Open
// ---------------------------------------------------------------------------------------------------------------------

// Requirement 11.4: a final line without a terminating newline is cut off, and the next record starts on a new line.
func TestOpenTruncatesTornFinalLine(t *testing.T) {
	cases := []struct {
		name string
		kept string // what must remain
		torn string // the final line without a newline
	}{
		{"a partial record after valid lines", opLineCreate + opLineRename, `{"kind":"cre`},
		{"a whole record that lacks its newline", opLineCreate, `{"kind":"create","path":"b","type":"dir"}`},
		{"a log that holds only a torn line", "", `{"kind":"create","pa`},
		{"a tail that is not JSON and not UTF-8", opLineModify, "\x00\xff\xfe not json"},
		{"a torn record that names a Pre_Image", opLineModify, opTorn + `0,"size":1,"pre":50`},
		{"one lone byte", opLineRemoveDir + opLineLink, "{"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := opNewEnv(t)
			e.mkSession(t)
			e.writeUndo(t, tc.kept+tc.torn)
			addFile(t, e.project, "c", []byte("c"), 0o644)
			projectBefore := snapshotTree(t, e.project)

			j := opOpen(t, e, e.session)

			if got := e.undoBytes(t); got != tc.kept {
				t.Fatalf("undo.jsonl after Open = %q, want %q (the last complete line)", got, tc.kept)
			}
			opRequireEntry(t, filepath.Join(e.session, undoLogName), kindFile, 0o600)

			if err := j.Created("c"); err != nil {
				t.Fatal(err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			if got, want := e.undoBytes(t), tc.kept+opLineAfter; got != want {
				t.Fatalf("undo.jsonl after the next record = %q, want %q", got, want)
			}
			if got, want := len(readUndoDir(t, e.session)), strings.Count(tc.kept, "\n")+1; got != want {
				t.Errorf("undo.jsonl decodes to %d records, want %d", got, want)
			}
			requireEqualSnapshots(t, "the project", projectBefore, snapshotTree(t, e.project))
		})
	}
}

// Requirement 11.11: a log that ends in a newline is not truncated. The bytes stay the same, the modification time
// stays the same (a truncate call to the same size may change it), and the next record follows the last line.
func TestOpenDoesNotTruncateLogEndingInNewline(t *testing.T) {
	cases := []struct{ name, log string }{
		{"several lines", opLineCreate + opLineRename + opLineModify + opLineRemoveDir + opLineLink},
		{"one line", opLineCreate},
		{"a path with an escaped newline", opLineEscaped},
		{"an empty log", ""},
	}
	old := time.Unix(1_600_000_000, 0)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := opNewEnv(t)
			e.mkSession(t)
			e.writeUndo(t, tc.log)
			addFile(t, e.project, "c", []byte("c"), 0o644)
			logPath := filepath.Join(e.session, undoLogName)
			if err := os.Chtimes(logPath, old, old); err != nil {
				t.Fatal(err)
			}

			j := opOpen(t, e, e.session)

			if got := e.undoBytes(t); got != tc.log {
				t.Fatalf("undo.jsonl after Open = %q, want it unchanged (%q)", got, tc.log)
			}
			fi, err := os.Lstat(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if !fi.ModTime().Equal(old) {
				t.Errorf("modification time of undo.jsonl after Open = %v, want %v: the file was written or truncated", fi.ModTime(), old)
			}
			if err := j.Created("c"); err != nil {
				t.Fatal(err)
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			if got, want := e.undoBytes(t), tc.log+opLineAfter; got != want {
				t.Fatalf("undo.jsonl after the next record = %q, want %q", got, want)
			}
		})
	}
}

// Requirement 11.5 and 23.5: a complete line that does not decode makes Open return ErrUndoLog, whatever follows it,
// and nothing changes: undo.jsonl keeps its bytes (a torn tail included), pre/ is not created, a Diff_Temp_File is not
// removed. The error names the line number and no text of the line.
func TestOpenRejectsUndecodableLineWithErrUndoLog(t *testing.T) {
	const marker = "SECRET-MARKER-7c1e"
	bad := []struct{ name, line string }{
		{"invalid JSON, cut off", `{"kind":"create","path":"` + marker + `"` + "\n"},
		{"invalid JSON, not an object", marker + " is not json\n"},
		{"an empty line", "\n"},
		{"unknown field", `{"kind":"create","path":"` + marker + `","type":"file","extra":1}` + "\n"},
		{"unknown kind", `{"kind":"chmod","path":"` + marker + `","type":"file"}` + "\n"},
		{"missing kind", `{"path":"` + marker + `","type":"file"}` + "\n"},
		{"missing required key: type of a create", `{"kind":"create","path":"` + marker + `"}` + "\n"},
		{"missing required key: pre of a file", `{"kind":"modify","path":"` + marker + `","type":"file","mode":420,"size":3}` + "\n"},
		{"missing required key: mode of a directory", `{"kind":"remove","path":"` + marker + `","type":"dir"}` + "\n"},
		{"missing required key: target of a symlink", `{"kind":"modify","path":"` + marker + `","type":"symlink"}` + "\n"},
		{"missing required key: to of a rename", `{"kind":"rename","from":"` + marker + `"}` + "\n"},
	}
	layouts := []struct {
		name    string
		content func(bad string) string
		line    int  // the 1-based number of the bad line
		withPre bool // pre/ exists and holds a Pre_Image
	}{
		{"bad first line", func(b string) string { return b + opLineCreate }, 1, false},
		{"bad third line, a valid line and a torn tail after it", func(b string) string {
			return opLineCreate + opLineModify + b + opLineRename + opTorn
		}, 3, true},
	}
	for _, b := range bad {
		for _, l := range layouts {
			t.Run(b.name+", "+l.name, func(t *testing.T) {
				e := opNewEnv(t)
				e.mkSession(t)
				content := l.content(b.line)
				e.writeUndo(t, content)
				addFile(t, e.session, "diff-old", []byte("stale"), 0o600)
				if l.withPre {
					e.mkPre(t)
					addFile(t, e.session, "pre/"+preName(1), []byte("pre"), 0o600)
				}
				addFile(t, e.project, "f", []byte("project file"), 0o644)
				before := e.capture(t)

				err := opMustFail(t, e, e.session)

				if !errors.Is(err, ErrUndoLog) {
					t.Fatalf("Open = %v, want an error wrapping ErrUndoLog", err)
				}
				if want := fmt.Sprintf("line %d", l.line); !strings.Contains(err.Error(), want) {
					t.Errorf("error %q does not name %q", err, want)
				}
				if strings.Contains(err.Error(), marker) {
					t.Errorf("error %q carries text from the log line", err)
				}
				if got := e.undoBytes(t); got != content {
					t.Errorf("undo.jsonl after the failed Open = %q, want it byte-identical (%q)", got, content)
				}
				e.requireUnchanged(t, "after a refused Open", before)
			})
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.6: Pre_Image numbering
// ---------------------------------------------------------------------------------------------------------------------

// opPreName is one name to put in pre/ before Open.
type opPreName struct {
	name string
	kind string // "file" (the default), "dir" or "symlink"
}

func (e *opEnv) addPreEntry(t *testing.T, p opPreName) {
	t.Helper()
	rel := preDirName + "/" + p.name
	switch p.kind {
	case "dir":
		addDir(t, e.session, rel, 0o700)
	case "symlink":
		addSymlink(t, e.session, rel, "no-such-target")
	default:
		addFile(t, e.session, rel, []byte("pre-image "+p.name), 0o600)
	}
}

func opFiles(names ...string) []opPreName {
	out := make([]opPreName, len(names))
	for i, n := range names {
		out[i] = opPreName{name: n}
	}
	return out
}

// Requirement 11.6: the next Pre_Image is one more than the largest number in a name of six or more ASCII digits in
// pre/ or in the pre field of a record. Every other name is ignored and not deleted. The check goes through the real
// save: BeforeModify creates the Pre_Image at the number, with mode 0600, and its record carries the number.
func TestOpenNumbersNextPreImageFromNamesAndRecords(t *testing.T) {
	cases := []struct {
		name  string
		noPre bool // pre/ does not exist before Open
		names []opPreName
		undo  string
		want  uint64
	}{
		{"names and a record of the task", false, opFiles("000007", "1234567", "12345", "abc", ".DS_Store"), opLinePre(9), 1234568},
		{"the record is the largest", false, opFiles("000007"), opLinePre(9), 10},
		{"the record is the largest and pre/ is absent", true, nil, opLinePre(9), 10},
		{"the largest record is not the last", false, nil, opLinePre(3) + opLinePre(12) + opLinePre(5), 13},
		{"a name is the largest", false, opFiles("000011"), opLinePre(4), 12},
		{"a name of five digits is not counted", false, opFiles("000007", "99999"), "", 8},
		{"only names of fewer than six digits", false, opFiles("12345", "1", "000", "99999"), "", 1},
		{"names that are not six ASCII digits", false, opFiles("000005", "00000a", "12345a6", "000012.bak", "١٢٣٤٥٦", "-000099", "+000099", "0x01234", ".000099"), "", 6},
		{"leading zeros beyond six digits count", false, opFiles("0000000000000000000099"), "", 100},
		{"a digit string above the largest uint64 is ignored", false, opFiles("000005", "99999999999999999999"), "", 6},
		{"a directory and a symlink count", false, []opPreName{{"000050", "dir"}, {"000060", "symlink"}}, "", 61},
		{"an empty pre/ and an empty log", false, nil, "", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := opNewEnv(t)
			e.mkSession(t)
			if tc.undo != "" {
				e.writeUndo(t, tc.undo)
			}
			if !tc.noPre {
				e.mkPre(t)
				for _, p := range tc.names {
					e.addPreEntry(t, p)
				}
			}
			addFile(t, e.project, "f", []byte("payload"), 0o640)
			projectBefore := snapshotTree(t, e.project)
			sessionBefore := snapshotSession(t, e.session)

			j := opOpen(t, e, e.session)
			if got := opNextPre(j); got != tc.want {
				t.Fatalf("the next Pre_Image number after Open is %d, want %d", got, tc.want)
			}
			if err := j.BeforeModify("f"); err != nil {
				t.Fatal(err)
			}

			prePath := filepath.Join(e.session, preDirName, preName(tc.want))
			opRequireEntry(t, prePath, kindFile, 0o600)
			if got := opReadFile(t, prePath); got != "payload" {
				t.Errorf("Pre_Image %s holds %q, want the bytes of f", preName(tc.want), got)
			}
			recs := readUndo(t, j)
			last := recs[len(recs)-1]
			if last.Kind != undoKindModify || last.Pre == nil || *last.Pre != tc.want || last.Size == nil || *last.Size != 7 || last.Mode == nil || *last.Mode != 0o640 {
				t.Errorf("the record of the save is %+v, want a modify record with pre %d, size 7 and mode 0640", last, tc.want)
			}
			// Nothing in pre/ was deleted or changed, and the only new name is the Pre_Image.
			sessionAfter := snapshotSession(t, e.session)
			opRequirePreListing(t, sessionBefore.Pre, sessionAfter.Pre, preName(tc.want))
			requireEqualSnapshots(t, "the project", projectBefore, snapshotTree(t, e.project))
		})
	}
}

// opRequirePreListing fails the test unless after is before plus the one name added.
func opRequirePreListing(t *testing.T, before, after map[string]sessionFile, added string) {
	t.Helper()
	got, ok := after[added]
	if !ok {
		t.Fatalf("pre/ has no %s after the save: %v", added, opKeys(after))
	}
	want := maps.Clone(before)
	if want == nil {
		want = map[string]sessionFile{}
	}
	want[added] = got
	var diffs []string
	diffFiles("pre/", want, after, func(format string, args ...any) { diffs = append(diffs, fmt.Sprintf(format, args...)) })
	if len(diffs) > 0 {
		t.Fatalf("pre/ changed beyond the new Pre_Image %s:\n  %s", added, strings.Join(diffs, "\n  "))
	}
}

func opKeys(m map[string]sessionFile) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Open refuses to hand out a number that would wrap: the largest uint64 as a name or as a record's pre field is an
// error and changes nothing, and one below it is accepted.
func TestOpenRefusesWhenPreImageNumbersAreExhausted(t *testing.T) {
	largest := strconv.FormatUint(math.MaxUint64, 10)
	below := strconv.FormatUint(math.MaxUint64-1, 10)

	t.Run("name in pre/", func(t *testing.T) {
		e := opNewEnv(t)
		e.mkSession(t)
		e.writeUndo(t, opLineCreate)
		e.mkPre(t)
		e.addPreEntry(t, opPreName{name: largest})
		before := e.capture(t)
		err := opMustFail(t, e, e.session)
		if !errors.Is(err, errPreNumbersExhausted) {
			t.Fatalf("Open = %v, want errPreNumbersExhausted", err)
		}
		e.requireUnchanged(t, "after a refused Open", before)
	})
	t.Run("pre field of a record", func(t *testing.T) {
		e := opNewEnv(t)
		e.mkSession(t)
		e.writeUndo(t, opLinePre(math.MaxUint64))
		e.mkPre(t)
		before := e.capture(t)
		err := opMustFail(t, e, e.session)
		if !errors.Is(err, errPreNumbersExhausted) {
			t.Fatalf("Open = %v, want errPreNumbersExhausted", err)
		}
		e.requireUnchanged(t, "after a refused Open", before)
	})
	t.Run("one below the largest is accepted", func(t *testing.T) {
		e := opNewEnv(t)
		e.mkSession(t)
		e.mkPre(t)
		e.addPreEntry(t, opPreName{name: below})
		j := opOpen(t, e, e.session)
		if got := opNextPre(j); got != math.MaxUint64 {
			t.Fatalf("next number = %d, want %d", got, uint64(math.MaxUint64))
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.7: a Pre_Image is created exclusively
// ---------------------------------------------------------------------------------------------------------------------

// Requirement 11.7 and 23.5: when a file already has the name of the next Pre_Image, the save fails with an error that
// wraps fs.ErrExist and that file is left as it was, bytes and mode, or, for a symlink, as it was and with nothing
// written through it. No record is appended and the entry has no state. The failure does not latch: after the squatter
// is removed the same save succeeds at the same number.
func TestOpenPreImageNumberCollisionFailsAndLeavesFileUnchanged(t *testing.T) {
	squatters := []struct {
		name  string
		build func(t *testing.T, e *opEnv, rel string) // makes the entry at rel (below the Session_Dir)
	}{
		{"regular file", func(t *testing.T, e *opEnv, rel string) { addFile(t, e.session, rel, []byte("precious"), 0o640) }},
		{"symlink to an existing file", func(t *testing.T, e *opEnv, rel string) {
			outside := addFile(t, e.base, "outside.txt", []byte("outside"), 0o644)
			addSymlink(t, e.session, rel, outside)
		}},
		{"symlink to a missing file", func(t *testing.T, e *opEnv, rel string) {
			addSymlink(t, e.session, rel, filepath.Join(e.base, "outside-missing.txt"))
		}},
	}
	for _, s := range squatters {
		t.Run(s.name, func(t *testing.T) {
			e := opNewEnv(t)
			j := opOpen(t, e, e.session)
			n := opNextPre(j)
			if n != 1 {
				t.Fatalf("a new Journal numbers its first Pre_Image %d, want 1", n)
			}
			rel := preDirName + "/" + preName(n)
			s.build(t, e, rel)
			addFile(t, e.project, "f", []byte("payload"), 0o644)
			before := e.capture(t)

			err := j.BeforeModify("f")

			if err == nil || !errors.Is(err, fs.ErrExist) {
				t.Fatalf("BeforeModify = %v, want an error wrapping fs.ErrExist", err)
			}
			e.requireUnchanged(t, "after the collision", before)
			if got := stateOf(j, "f"); got != stateNone {
				t.Errorf("the state of f after the failed save is %v, want none", got)
			}
			if got := opNextPre(j); got != n {
				t.Errorf("the next number after the failed save is %d, want %d", got, n)
			}

			if err := os.Remove(filepath.Join(e.session, filepath.FromSlash(rel))); err != nil {
				t.Fatal(err)
			}
			if err := j.BeforeModify("f"); err != nil {
				t.Fatalf("BeforeModify after the squatter was removed = %v, want success (the failure must not latch)", err)
			}
			if got := opReadFile(t, filepath.Join(e.session, filepath.FromSlash(rel))); got != "payload" {
				t.Errorf("Pre_Image %s holds %q, want the bytes of f", preName(n), got)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.8: Diff_Temp_Files
// ---------------------------------------------------------------------------------------------------------------------

// Requirement 11.8: Open removes the regular files named diff-* in the Session_Dir and nothing else. A diff-* symlink
// (and what it points to), directory (and what it holds) and FIFO stay, so do names without the diff- prefix, and so
// does a diff-* file in pre/. The call runs under a time limit because the Session_Dir holds a FIFO.
func TestOpenRemovesOnlyDiffTempFiles(t *testing.T) {
	e := opNewEnv(t)
	e.mkSession(t)
	e.mkPre(t)
	e.writeUndo(t, opLineCreate)
	outside := addFile(t, e.base, "outside.txt", []byte("outside"), 0o644)

	removed := []string{"diff-1", "diff-2.txt"}
	addFile(t, e.session, "diff-1", []byte("temporary one"), 0o600)
	addFile(t, e.session, "diff-2.txt", []byte("temporary two"), 0o400)
	addSymlink(t, e.session, "diff-link", outside)
	addDir(t, e.session, "diff-dir", 0o700)
	addFile(t, e.session, "diff-dir/inner", []byte("inner"), 0o600)
	addFifo(t, e.session, "diff-fifo", 0o600)
	for _, name := range []string{"diff", "xdiff-1", "Diff-upper", "rolled-back.jsonl", "notes.txt", "pre/diff-3"} {
		addFile(t, e.session, name, []byte("keep "+name), 0o600)
	}
	before := e.capture(t)

	permit := defaultPermit(t)
	var j *Journal
	err := callWithin(t, guardTimeout, func() error {
		var err error
		j, err = Open(e.root, e.session, permit, nil)
		return err
	})
	if err != nil {
		t.Fatalf("Open = %v", err)
	}
	t.Cleanup(func() { j.Close() }) //nolint:errcheck // cleanup of a Journal the test is done with

	want := maps.Clone(before.tree)
	for _, name := range removed {
		if _, ok := want["session/"+name]; !ok {
			t.Fatalf("fixture: %s is missing from the snapshot", name)
		}
		delete(want, "session/"+name)
		if _, err := os.Lstat(filepath.Join(e.session, name)); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s after Open: %v, want it removed", name, err)
		}
	}
	requireEqualSnapshots(t, "the tree after Open (only the diff-* regular files are gone)", want, snapshotTree(t, e.base))
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.9: Entry_State is in memory only
// ---------------------------------------------------------------------------------------------------------------------

// Requirement 11.9: a Journal opened on an existing Session_Dir has no Entry_State. The first BeforeModify of an
// entry that the earlier Journal had saved saves it again, with the next number, and BeforeRemove of an entry that
// the earlier Journal had seen created saves it too.
func TestOpenStartsWithNoEntryState(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{})
	addFile(t, fx.Project, "f", []byte("old-f"), 0o644)
	addFile(t, fx.Project, "g", []byte("old-g"), 0o644)
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Created("g"); err != nil {
		t.Fatal(err)
	}
	if got, want := dumpState(fx.J), (map[string]entryState{"f": stateSaved, "g": stateCreated}); !maps.Equal(got, want) {
		t.Fatalf("the state of the first Journal is %v, want %v", got, want)
	}
	if got := len(readUndo(t, fx.J)); got != 2 {
		t.Fatalf("%d records after the first Journal's calls, want 2", got)
	}

	j := fx.reopen(t, journalOpts{})

	if got := dumpState(j); len(got) != 0 {
		t.Fatalf("the state of a reopened Journal is %v, want empty", got)
	}
	if err := j.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	recs := readUndo(t, j)
	if len(recs) != 3 || recs[2].Kind != undoKindModify || recs[2].Path != "f" || recs[2].Pre == nil || *recs[2].Pre != 2 {
		t.Fatalf("records after the first BeforeModify of the reopened Journal: %+v, want a third record, a modify of f with pre 2", recs)
	}
	if got := opReadFile(t, filepath.Join(fx.Session, preDirName, preName(2))); got != "old-f" {
		t.Errorf("Pre_Image 2 holds %q, want the bytes of f", got)
	}
	if err := j.BeforeRemove("g"); err != nil {
		t.Fatal(err)
	}
	recs = readUndo(t, j)
	if len(recs) != 4 || recs[3].Kind != undoKindRemove || recs[3].Path != "g" || recs[3].Pre == nil || *recs[3].Pre != 3 {
		t.Fatalf("records after BeforeRemove of g on the reopened Journal: %+v, want a fourth record, a remove of g with pre 3", recs)
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 11.10: the Capfs_Root belongs to the caller
// ---------------------------------------------------------------------------------------------------------------------

// opRequireRootWorks fails the test unless root still serves reads and writes below the project.
func opRequireRootWorks(t *testing.T, root *capfs.Root, project string) {
	t.Helper()
	fi, err := root.Stat("f")
	if err != nil || fi.Size() != 4 {
		t.Fatalf("Root.Stat(f) = %v, %v, want the file of 4 bytes (the Root was closed?)", fi, err)
	}
	f, err := root.OpenFile("f", os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("Root.OpenFile(f) = %v", err)
	}
	data, rerr := io.ReadAll(f)
	f.Close()
	if rerr != nil || string(data) != "data" {
		t.Fatalf("read through the Root = %q, %v, want %q", data, rerr, "data")
	}
	if err := root.Mkdir("made-through-root", 0o755); err != nil {
		t.Fatalf("Root.Mkdir = %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(project, "made-through-root")); err != nil || !fi.IsDir() {
		t.Fatalf("the directory made through the Root is missing on the host: %v, %v", fi, err)
	}
}

// Requirement 11.10: Close does not close the Capfs_Root, and a second Close does not either.
func TestCloseLeavesCapfsRootOpen(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{})
	addFile(t, fx.Project, "f", []byte("data"), 0o644)
	if err := fx.J.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Close(); !errors.Is(err, ErrClosed) {
		t.Fatalf("second Close = %v, want ErrClosed", err)
	}

	opRequireRootWorks(t, fx.Root, fx.Project)

	if err := fx.Root.Close(); err != nil {
		t.Fatalf("the first Close of the Root = %v, want nil: the Journal closed it", err)
	}
	if err := fx.Root.Close(); !errors.Is(err, capfs.ErrClosed) {
		t.Fatalf("the second Close of the Root = %v, want capfs.ErrClosed", err)
	}
}

// Requirement 11.10: an Open that fails does not close the Root either.
func TestOpenFailureLeavesCapfsRootOpen(t *testing.T) {
	e := opNewEnv(t)
	addFile(t, e.project, "f", []byte("data"), 0o644)
	e.mkSession(t)
	e.writeUndo(t, "not json\n")
	if err := opMustFail(t, e, e.session); !errors.Is(err, ErrUndoLog) {
		t.Fatalf("Open = %v, want ErrUndoLog", err)
	}
	opRequireRootWorks(t, e.root, e.project)
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 16.4: Close
// ---------------------------------------------------------------------------------------------------------------------

// opOrderUndo records the order of the Sync and Close calls that reach the undo descriptor.
type opOrderUndo struct {
	undoFile
	mu    sync.Mutex
	calls []string
}

func (o *opOrderUndo) note(call string) {
	o.mu.Lock()
	o.calls = append(o.calls, call)
	o.mu.Unlock()
}

func (o *opOrderUndo) Sync() error  { o.note("sync"); return o.undoFile.Sync() }
func (o *opOrderUndo) Close() error { o.note("close"); return o.undoFile.Close() }

// take returns the calls so far and forgets them.
func (o *opOrderUndo) take() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	out := o.calls
	o.calls = nil
	return out
}

// Requirement 16.4: Close on an open Journal fsyncs undo.jsonl, then closes the descriptor, and returns nil. The
// records written before it are in the file.
func TestCloseSyncsClosesAndReturnsNil(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{})
	addFile(t, fx.Project, "f", []byte("data"), 0o644)
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	raw := opRawFile(t, fx.J)
	order := &opOrderUndo{undoFile: raw}
	fx.J.mu.Lock()
	fx.J.undo = order
	fx.J.mu.Unlock()

	if err := fx.J.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}

	if got := order.take(); !reflect.DeepEqual(got, []string{"sync", "close"}) {
		t.Errorf("calls that reached the undo descriptor during Close = %v, want [sync close]", got)
	}
	opRequireClosedFile(t, raw)
	if got := readUndoDir(t, fx.Session); len(got) != 1 || got[0].Path != "f" {
		t.Errorf("undo.jsonl after Close decodes to %+v, want the one record of f", got)
	}
}

// Close returns nil for a Journal whose log latched a write failure: the latch stops changes and is not reported by
// Close, and the descriptor still gets closed.
func TestCloseIgnoresLatchedFailure(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{})
	addFile(t, fx.Project, "f", []byte("data"), 0o644)
	raw := opRawFile(t, fx.J)
	cu := wrapUndo(fx.J, true)
	cu.failWriteAt(1)
	if err := fx.J.Created("f"); !errors.Is(err, errInjectedWrite) {
		t.Fatalf("Created = %v, want the injected write failure", err)
	}
	if err := fx.J.BeforeModify("f"); err == nil {
		t.Fatal("BeforeModify after a failed write succeeded, want the latch to refuse it")
	}

	if err := fx.J.Close(); err != nil {
		t.Fatalf("Close of a latched Journal = %v, want nil", err)
	}
	if cu.Closes() != 1 {
		t.Errorf("the descriptor was closed %d times, want 1", cu.Closes())
	}
	opRequireClosedFile(t, raw)
}

// When the fsync in Close fails, Close still closes the descriptor, marks the Journal closed, and returns an error
// that wraps the cause.
func TestCloseSyncFailureStillClosesDescriptor(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{})
	raw := opRawFile(t, fx.J)
	cu := wrapUndo(fx.J, true)
	cu.failSyncAt(1)

	err := fx.J.Close()

	if !errors.Is(err, errInjectedSync) {
		t.Fatalf("Close = %v, want an error wrapping the injected sync failure", err)
	}
	if cu.Closes() != 1 {
		t.Errorf("the descriptor was closed %d times, want 1", cu.Closes())
	}
	opRequireClosedFile(t, raw)
	if err := fx.J.Close(); !errors.Is(err, ErrClosed) {
		t.Errorf("second Close = %v, want ErrClosed", err)
	}
	if cu.Closes() != 1 {
		t.Errorf("the second Close closed the descriptor again (%d closes)", cu.Closes())
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Requirement 16.5: a closed Journal
// ---------------------------------------------------------------------------------------------------------------------

// Requirement 16.5: Close on a closed Journal returns ErrClosed and syncs and closes nothing, however often it is
// called.
func TestCloseSecondCallReturnsErrClosed(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{wrap: true})
	if err := fx.J.Close(); err != nil {
		t.Fatal(err)
	}
	syncs, closes := fx.Undo.Syncs(), fx.Undo.Closes()
	if syncs != 1 || closes != 1 {
		t.Fatalf("the first Close made %d syncs and %d closes, want 1 and 1", syncs, closes)
	}
	before := opCapture(t, fx.Base, fx.Session)

	for i := 2; i <= 3; i++ {
		if err := fx.J.Close(); !errors.Is(err, ErrClosed) {
			t.Fatalf("Close number %d = %v, want an error for which errors.Is(err, ErrClosed) holds", i, err)
		}
	}

	if fx.Undo.Syncs() != syncs || fx.Undo.Closes() != closes {
		t.Errorf("a repeated Close reached the descriptor: %d syncs and %d closes, want %d and %d", fx.Undo.Syncs(), fx.Undo.Closes(), syncs, closes)
	}
	opRequireUnchanged(t, "after a repeated Close", fx.Base, fx.Session, before)
}

// Requirement 16.5 and 23.5: every method of a closed Journal other than Close returns an error wrapping ErrClosed and
// changes nothing: not the project, undo.jsonl, pre/, nor the Entry_State. The methods are found by reflection, so a
// method added later (Diff, Rollback) is held to the same rule without an edit here: each string argument is the path
// of an existing file, and any other argument is its zero value. A method with no error result fails the test, so
// that a change of shape is noticed.
func TestCloseEveryOtherMethodReturnsErrClosedAndChangesNothing(t *testing.T) {
	isolateEnv(t)
	fx := newJournal(t, journalOpts{})
	addFile(t, fx.Project, "f", []byte("old"), 0o644)
	addFile(t, fx.Project, "g", []byte("old"), 0o644)
	if err := fx.J.BeforeModify("f"); err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Created("g"); err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Close(); err != nil {
		t.Fatal(err)
	}
	before := opCapture(t, fx.Base, fx.Session)
	stateBefore := dumpState(fx.J)

	jv := reflect.ValueOf(fx.J)
	errType := reflect.TypeOf((*error)(nil)).Elem()
	var tested []string
	for i := 0; i < jv.NumMethod(); i++ {
		name := jv.Type().Method(i).Name
		if name == "Close" {
			continue
		}
		m := jv.Method(i)
		mt := m.Type()
		if mt.NumOut() == 0 || mt.Out(mt.NumOut()-1) != errType {
			t.Errorf("method %s has no error result; extend this test to say what a closed Journal returns", name)
			continue
		}
		nargs := mt.NumIn()
		if mt.IsVariadic() {
			nargs--
		}
		args := make([]reflect.Value, nargs)
		for k := range args {
			if mt.In(k).Kind() == reflect.String {
				args[k] = reflect.ValueOf("f").Convert(mt.In(k))
			} else {
				args[k] = reflect.Zero(mt.In(k))
			}
		}

		outs := m.Call(args)
		err, _ := outs[len(outs)-1].Interface().(error)
		tested = append(tested, name)
		if !errors.Is(err, ErrClosed) {
			t.Errorf("%s on a closed Journal = %v, want an error wrapping ErrClosed", name, err)
		}
		opRequireUnchanged(t, name+" on a closed Journal", fx.Base, fx.Session, before)
		if got := dumpState(fx.J); !maps.Equal(got, stateBefore) {
			t.Errorf("%s on a closed Journal changed the Entry_State: %v -> %v", name, stateBefore, got)
		}
	}
	for _, must := range []string{"BeforeModify", "BeforeRemove", "BeforeRename", "Created", "Renamed"} {
		found := false
		for _, name := range tested {
			found = found || name == must
		}
		if !found {
			t.Errorf("the method %s was not exercised; tested: %v", must, tested)
		}
	}
	t.Logf("methods checked on a closed Journal: %v", tested)
}
