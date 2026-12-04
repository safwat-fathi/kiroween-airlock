//go:build darwin

package journal

// Unit tests of Rollback (task 9.3): Requirements 15.8, 17.2 to 17.11, 18.1 to 18.6, 18.9 and, for every IF criterion,
// 23.5.
//
// Which test covers which criterion (task 12.2 names these in the mutation register):
//
//	15.8   TestRollbackModifyRenameOverModifyRestoresBothFiles
//	17.2   TestRollbackRestoresFileBytesAndMode, TestRollbackTypeReplacement
//	17.3   TestRollbackDirectoryModeExactUnderUmask
//	17.4   TestRollbackRestoresSymlink
//	17.5   TestRollbackUndoesCreate
//	17.6   TestRollbackRenameGuard
//	17.7   TestRollbackDirectoryModeExactUnderUmask, TestRollbackFileModeExactUnderUmask
//	17.8   TestRollbackOverridesOwnerWriteAndRestoresRecordedBits, TestRollbackReadOnlyDirectory
//	17.9   TestRollbackCreateOfDirectoryWithUnknownChildFailsAndKeepsChild, TestRollbackTypeReplacement
//	17.10  TestRollbackRefusesPathsThatCapfsRejects, TestRollbackRefusesSymlinkInMiddleComponent
//	17.11  TestRollbackPreImageMissingOrWrongSize
//	18.1   TestRollbackJoinedErrorsNameEveryLine
//	18.2   TestRollbackRetire
//	18.3   TestRollbackFailureKeepsLogAndRolledBackLog, TestRollbackCreateOfDirectoryWithUnknownChildFailsAndKeepsChild
//	18.4   TestRollbackRetire
//	18.5   TestRollbackMissingOrEmptyLog
//	18.6   TestRollbackRetire (the second call), TestRollbackMissingOrEmptyLog
//	18.9   TestRollbackRetire (the next record goes to a new log)
//	other  TestRollbackMissingParentsAreMade (the rule that rollback.go adds for a directory that a record needs and
//	       that Requirement 14 criterion 2 let disappear), TestRollbackRepeatAfterUnwritableParent (Requirement 18
//	       criteria 7 and 8, directed), TestRollbackUndecodableLine, TestRollbackIgnoresTornFinalLine,
//	       TestRollbackClearsEntryState, TestRollbackOverrideFailureRestoresFoundBits (Decision D-1)
//
// Deviation from the task text, with the reason. The task text lists "an empty path" among the paths that fail their
// step with an error wrapping a capfs sentinel. decodeUndo refuses an empty path (Requirement 12 criterion 3), so
// Rollback returns ErrUndoLog for such a line before it runs any step. TestRollbackRefusesPathsThatCapfsRejects asserts
// ErrUndoLog and an untouched project for that line, and the capfs sentinels for the other four shapes (absolute, "..",
// an empty component, a NUL byte).
//
// Every test of a failure also asserts Requirement 23 criterion 5: it takes a snapshot of everything under the base
// directory (the project, a sibling directory outside it, the Session_Dir with undo.jsonl and pre/) before the call and
// compares it after. Helper names start with rb.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"airlock/internal/capfs"
)

// ---------------------------------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------------------------------

// rbNew isolates the environment and builds a journalFixture whose undo descriptor is wrapped with the real fsync, with
// a sibling directory "outside" (a file "outside/f" holding "outside") that no step may change.
func rbNew(t *testing.T) *journalFixture {
	t.Helper()
	isolateEnv(t)
	fx := newJournal(t, journalOpts{wrap: true})
	addFile(t, fx.Base, "outside/f", []byte("outside"), 0o644)
	return fx
}

// rbOps applies steps the way p9fs will call the Journal: the hook, the Capfs_Root operation, then Created or Renamed.
type rbOps struct {
	t  *testing.T
	fx *journalFixture
}

func rbOn(t *testing.T, fx *journalFixture) rbOps { return rbOps{t, fx} }

func (o rbOps) must(what string, err error) {
	o.t.Helper()
	if err != nil {
		o.t.Fatalf("%s: %v", what, err)
	}
}

// write replaces the bytes of path (BeforeModify, then open with O_TRUNC and write).
func (o rbOps) write(path, data string) {
	o.t.Helper()
	o.must("BeforeModify("+path+")", o.fx.J.BeforeModify(path))
	f, err := o.fx.Root.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	o.must("open "+path, err)
	_, err = f.WriteString(data)
	o.must("write "+path, err)
	o.must("close "+path, f.Close())
}

// chmod changes the permission bits of path (BeforeModify, then Chmod).
func (o rbOps) chmod(path string, mode os.FileMode) {
	o.t.Helper()
	o.must("BeforeModify("+path+")", o.fx.J.BeforeModify(path))
	o.must("chmod "+path, o.fx.Root.Chmod(path, mode))
}

func (o rbOps) remove(path string) {
	o.t.Helper()
	o.must("BeforeRemove("+path+")", o.fx.J.BeforeRemove(path))
	o.must("remove "+path, o.fx.Root.Remove(path))
}

func (o rbOps) rename(src, dst string) {
	o.t.Helper()
	o.must("BeforeRename", o.fx.J.BeforeRename(src, dst))
	o.must("rename "+src, o.fx.Root.Rename(src, dst))
	o.must("Renamed", o.fx.J.Renamed(src, dst))
}

// create makes a regular file with the bytes data (open with O_EXCL, Created, then the bytes).
func (o rbOps) create(path, data string) {
	o.t.Helper()
	f, err := o.fx.Root.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	o.must("create "+path, err)
	o.must("Created("+path+")", o.fx.J.Created(path))
	_, err = f.WriteString(data)
	o.must("write "+path, err)
	o.must("close "+path, f.Close())
}

func (o rbOps) mkdir(path string) {
	o.t.Helper()
	o.must("mkdir "+path, o.fx.Root.Mkdir(path, 0o755))
	o.must("Created("+path+")", o.fx.J.Created(path))
}

func (o rbOps) symlink(target, path string) {
	o.t.Helper()
	o.must("symlink "+path, o.fx.Root.Symlink(target, path))
	o.must("Created("+path+")", o.fx.J.Created(path))
}

// rbBase takes the snapshot that every failing Rollback must leave alone: everything under the base directory.
func rbBase(t *testing.T, fx *journalFixture) treeSnapshot {
	t.Helper()
	return snapshotTree(t, fx.Base)
}

// rbRequireBase fails the test unless everything under the base directory is as the snapshot says.
func rbRequireBase(t *testing.T, fx *journalFixture, what string, want treeSnapshot) {
	t.Helper()
	requireEqualSnapshots(t, what, want, snapshotTree(t, fx.Base))
}

// rbRollbackRestores calls Rollback, requires a nil error and requires the project to equal pre.
func rbRollbackRestores(t *testing.T, fx *journalFixture, pre treeSnapshot) {
	t.Helper()
	if err := fx.J.Rollback(); err != nil {
		t.Fatalf("Rollback = %v, want nil", err)
	}
	requireEqualSnapshots(t, "the project after Rollback", pre, snapshotTree(t, fx.Project))
}

// rbLine returns the undo log line for rec.
func rbLine(t *testing.T, rec undoRecord) string {
	t.Helper()
	b, err := encodeUndo(rec)
	if err != nil {
		t.Fatalf("encodeUndo(%+v) = %v", rec, err)
	}
	return string(b)
}

// rbAppendLog appends lines to undo.jsonl through a descriptor of its own, as a hand-written log. The Journal's own
// descriptor is O_APPEND too, so its next record would go after them.
func rbAppendLog(t *testing.T, fx *journalFixture, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(fx.Session, undoLogName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatalf("open undo.jsonl: %v", err)
	}
	if _, err := f.WriteString(strings.Join(lines, "")); err != nil {
		f.Close()
		t.Fatalf("append to undo.jsonl: %v", err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close undo.jsonl: %v", err)
	}
}

// rbUndoBytes returns the bytes of undo.jsonl.
func rbUndoBytes(t *testing.T, fx *journalFixture) string {
	t.Helper()
	return opReadFile(t, filepath.Join(fx.Session, undoLogName))
}

func rbRolledBackPath(fx *journalFixture) string { return filepath.Join(fx.Session, rolledBackLogName) }

// rbRequireNoRolledBack fails the test when rolled-back.jsonl exists.
func rbRequireNoRolledBack(t *testing.T, fx *journalFixture) {
	t.Helper()
	if _, err := os.Lstat(rbRolledBackPath(fx)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Lstat(rolled-back.jsonl) = %v, want it not to exist", err)
	}
}

// rbWritePre writes Pre_Image number n by hand, in pre/.
func rbWritePre(t *testing.T, fx *journalFixture, n uint64, data string) {
	t.Helper()
	addFile(t, filepath.Join(fx.Session, preDirName), preName(n), []byte(data), 0o600)
}

// rbFailRollback calls Rollback, requires an error, and requires that nothing under the base directory changed, that
// undo.jsonl is byte-identical and that rolled-back.jsonl was not created. It returns the error.
func rbFailRollback(t *testing.T, fx *journalFixture) error {
	t.Helper()
	undo := rbUndoBytes(t, fx)
	_, hadRolledBack := os.Lstat(rbRolledBackPath(fx))
	err := fx.J.Rollback()
	if err == nil {
		t.Fatalf("Rollback = nil, want an error")
	}
	if got := rbUndoBytes(t, fx); got != undo {
		t.Fatalf("undo.jsonl changed after a failed Rollback:\nbefore %q\nafter  %q", undo, got)
	}
	if _, err := os.Lstat(rbRolledBackPath(fx)); (err == nil) != (hadRolledBack == nil) {
		t.Fatalf("rolled-back.jsonl existence changed after a failed Rollback")
	}
	return err
}

// rbFailRollbackNoChange is rbFailRollback for a failure that changes no byte under the base directory at all.
func rbFailRollbackNoChange(t *testing.T, fx *journalFixture) error {
	t.Helper()
	before := rbBase(t, fx)
	err := rbFailRollback(t, fx)
	rbRequireBase(t, fx, "everything under the base directory after a failed Rollback", before)
	return err
}

// ---------------------------------------------------------------------------------------------------------------------
// Record kinds and entry types (Requirement 17 criteria 2 to 5)
// ---------------------------------------------------------------------------------------------------------------------

// TestRollbackRestoresFileBytesAndMode pins Requirement 17 criterion 2: a modify or remove record of a regular file
// brings back the Pre_Image bytes and the recorded permission bits. The file is changed in bytes and in bits, and one
// more is removed.
func TestRollbackRestoresFileBytesAndMode(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "f", []byte("original bytes"), 0o640)
	addFile(t, fx.Project, "d/g", []byte("removed one"), 0o600)
	addFile(t, fx.Project, "empty", nil, 0o644)
	pre := snapshotTree(t, fx.Project)

	o := rbOn(t, fx)
	o.write("f", "changed")
	o.chmod("f", 0o600)
	o.write("empty", "no longer empty")
	o.remove("d/g")

	rbRollbackRestores(t, fx, pre)
}

// TestRollbackTypeReplacement pins Requirement 17 criteria 2, 3 and 4 for an entry of another type at the path: the
// entry is removed without recursion and the recorded entry is made. A directory that is not empty is not removed
// (Requirement 17 criterion 9): the step fails with ENOTEMPTY, the children stay, and nothing else is changed by it.
func TestRollbackTypeReplacement(t *testing.T) {
	type tc struct {
		name  string
		build func(t *testing.T, fx *journalFixture) // the starting entry at "p"
		other func(t *testing.T, fx *journalFixture) // what stands at "p" when Rollback runs
	}
	file := func(t *testing.T, fx *journalFixture) { addFile(t, fx.Project, "p", []byte("pre-image bytes"), 0o640) }
	dir := func(t *testing.T, fx *journalFixture) { addDir(t, fx.Project, "p", 0o750) }
	link := func(t *testing.T, fx *journalFixture) { addSymlink(t, fx.Project, "p", "elsewhere") }
	cases := []tc{
		{"file replaced by a symlink", func(t *testing.T, fx *journalFixture) {
			file(t, fx)
			addFile(t, fx.Project, "target", []byte("target bytes"), 0o644)
		}, func(t *testing.T, fx *journalFixture) { addSymlink(t, fx.Project, "p", "target") }},
		{"file replaced by an empty directory", file, func(t *testing.T, fx *journalFixture) { addDir(t, fx.Project, "p", 0o755) }},
		{"directory replaced by a file", dir, func(t *testing.T, fx *journalFixture) { addFile(t, fx.Project, "p", []byte("x"), 0o644) }},
		{"directory replaced by a symlink", dir, func(t *testing.T, fx *journalFixture) { addSymlink(t, fx.Project, "p", "target") }},
		{"symlink replaced by a file", link, func(t *testing.T, fx *journalFixture) { addFile(t, fx.Project, "p", []byte("x"), 0o644) }},
		{"symlink replaced by an empty directory", link, func(t *testing.T, fx *journalFixture) { addDir(t, fx.Project, "p", 0o755) }},
		{"symlink replaced by another symlink", link, func(t *testing.T, fx *journalFixture) { addSymlink(t, fx.Project, "p", "other") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fx := rbNew(t)
			c.build(t, fx)
			pre := snapshotTree(t, fx.Project)
			rbOn(t, fx).remove("p") // the record
			c.other(t, fx)          // the entry of another type, put there without a hook
			rbRollbackRestores(t, fx, pre)
			if c.name == "file replaced by a symlink" {
				// The symlink was removed and not followed: the file it pointed at is unchanged.
				if got := opReadFile(t, filepath.Join(fx.Project, "target")); got != "target bytes" {
					t.Fatalf("the target of the replaced symlink holds %q, want %q", got, "target bytes")
				}
			}
		})
	}

	t.Run("a directory that holds a child is not removed", func(t *testing.T) {
		fx := rbNew(t)
		addFile(t, fx.Project, "p", []byte("pre-image bytes"), 0o640)
		rbOn(t, fx).remove("p")
		addDir(t, fx.Project, "p", 0o755)
		addFile(t, fx.Project, "p/child", []byte("child bytes"), 0o644)

		err := rbFailRollbackNoChange(t, fx)
		if !errors.Is(err, syscall.ENOTEMPTY) {
			t.Fatalf("Rollback = %v, want an error wrapping ENOTEMPTY", err)
		}
	})
}

// TestRollbackDirectoryModeExactUnderUmask pins Requirement 17 criteria 3 and 7 for directories: the restored directory
// has exactly the recorded permission bits whatever the process umask, because Mkdir is followed by Chmod. The record
// is a remove (the directory is made again) and a modify (the directory exists and only its bits change). The mutant
// that drops the Chmod after Mkdir fails the 0777 and 0775 rows under umask 077 and 022.
func TestRollbackDirectoryModeExactUnderUmask(t *testing.T) {
	for _, mask := range []int{0o077, 0o022, 0o027, 0o000} {
		for _, mode := range []os.FileMode{0o777, 0o775, 0o755, 0o750, 0o700, 0o705} {
			t.Run(fmt.Sprintf("umask %03o mode %04o", mask, mode), func(t *testing.T) {
				fx := rbNew(t)
				addDir(t, fx.Project, "gone", mode)
				addDir(t, fx.Project, "kept", mode)
				pre := snapshotTree(t, fx.Project)

				o := rbOn(t, fx)
				o.remove("gone")
				o.chmod("kept", 0o700)
				opSetUmask(t, mask)
				rbRollbackRestores(t, fx, pre)
			})
		}
	}
}

// TestRollbackFileModeExactUnderUmask pins Requirement 17 criterion 7 for files: a file that Rollback makes again, and
// one that it overwrites, ends with exactly the recorded bits under every umask.
func TestRollbackFileModeExactUnderUmask(t *testing.T) {
	for _, mask := range []int{0o077, 0o022, 0o277, 0o000} {
		for _, mode := range []os.FileMode{0o666, 0o664, 0o644, 0o640, 0o600, 0o444, 0o400, 0o755} {
			t.Run(fmt.Sprintf("umask %03o mode %04o", mask, mode), func(t *testing.T) {
				fx := rbNew(t)
				addFile(t, fx.Project, "gone", []byte("gone bytes"), mode)
				addFile(t, fx.Project, "kept", []byte("kept bytes"), mode)
				pre := snapshotTree(t, fx.Project)

				o := rbOn(t, fx)
				o.remove("gone")
				o.chmod("kept", 0o600)
				o.write("kept", "changed")
				opSetUmask(t, mask)
				rbRollbackRestores(t, fx, pre)
			})
		}
	}
}

// TestRollbackRestoresSymlink pins Requirement 17 criterion 4: a removed symlink comes back with its target; a symlink
// that holds the recorded target is left alone (same inode); a symlink with another target is replaced.
func TestRollbackRestoresSymlink(t *testing.T) {
	fx := rbNew(t)
	addSymlink(t, fx.Project, "removed", "some/target")
	addSymlink(t, fx.Project, "touched", "kept/target")
	addSymlink(t, fx.Project, "retargeted", "old/target")
	addSymlink(t, fx.Project, "dangling-dotdot", "../project/x")
	pre := snapshotTree(t, fx.Project)
	inode := func() uint64 {
		fi, err := os.Lstat(filepath.Join(fx.Project, "touched"))
		if err != nil {
			t.Fatal(err)
		}
		return fi.Sys().(*syscall.Stat_t).Ino
	}
	before := inode()

	o := rbOn(t, fx)
	o.remove("removed")
	o.must("BeforeModify(touched)", fx.J.BeforeModify("touched")) // a record with nothing changed after it
	o.must("BeforeModify(retargeted)", fx.J.BeforeModify("retargeted"))
	o.must("unlink", os.Remove(filepath.Join(fx.Project, "retargeted"))) // the guest cannot retarget a link: replace it
	addSymlink(t, fx.Project, "retargeted", "new/target")
	o.remove("dangling-dotdot")

	rbRollbackRestores(t, fx, pre)
	if got := inode(); got != before {
		t.Fatalf("the symlink that already held the recorded target was replaced (inode %d, was %d)", got, before)
	}
}

// TestRollbackUndoesCreate pins Requirement 17 criterion 5: a create record removes the entry, and an entry that is
// already gone is success.
func TestRollbackUndoesCreate(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "keep", []byte("keep"), 0o644)
	pre := snapshotTree(t, fx.Project)

	o := rbOn(t, fx)
	o.create("new-file", "bytes")
	o.mkdir("new-dir")
	o.create("new-dir/inner", "inner bytes")
	o.symlink("keep", "new-link")
	o.create("already-gone", "bytes")
	o.remove("already-gone") // a created entry: no record, and the entry is absent when Rollback runs
	o.mkdir("empty-gone")
	o.remove("empty-gone")

	rbRollbackRestores(t, fx, pre)
}

// TestRollbackCreateOfDirectoryWithUnknownChildFailsAndKeepsChild pins Requirement 17 criterion 9 and 18 criterion 3:
// Rollback removes only what a create record names and never recursively. A directory that holds a child that no
// record names fails its step with ENOTEMPTY, the child stays, and the log is kept. Once the child is gone a second
// Rollback succeeds. The mutant that removes the children first (ReadDir and Remove) loses the child here.
func TestRollbackCreateOfDirectoryWithUnknownChildFailsAndKeepsChild(t *testing.T) {
	fx := rbNew(t)
	pre := snapshotTree(t, fx.Project)
	rbOn(t, fx).mkdir("d")
	addFile(t, fx.Project, "d/unknown", []byte("not in the journal"), 0o600)

	err := rbFailRollbackNoChange(t, fx)
	if !errors.Is(err, syscall.ENOTEMPTY) {
		t.Fatalf("Rollback = %v, want an error wrapping ENOTEMPTY", err)
	}
	if !strings.Contains(err.Error(), "line 1 (create \"d\")") {
		t.Fatalf("Rollback error %q does not name line 1 and the create record of d", err)
	}
	if got := opReadFile(t, filepath.Join(fx.Project, "d", "unknown")); got != "not in the journal" {
		t.Fatalf("the unknown child holds %q after the failed step", got)
	}

	if err := os.Remove(filepath.Join(fx.Project, "d", "unknown")); err != nil {
		t.Fatal(err)
	}
	rbRollbackRestores(t, fx, pre)
}

// ---------------------------------------------------------------------------------------------------------------------
// Renames (Requirement 17 criterion 6, Requirement 15 criterion 8)
// ---------------------------------------------------------------------------------------------------------------------

// TestRollbackRenameGuard pins Requirement 17 criterion 6: a rename goes back only when the source is absent and the
// target exists. In the other three states of the pair nothing changes for the record. The mutant that renames without
// the guard changes the tree in the rows where the source exists or the target is absent.
func TestRollbackRenameGuard(t *testing.T) {
	rec := hkRenameRec("a", "b")
	for _, c := range []struct {
		name       string
		aExists    bool
		bExists    bool
		backAgain  bool // the rename goes back
		wantBytesA string
	}{
		{"source absent and target exists: renamed back", false, true, true, "b bytes"},
		{"source exists and target exists: nothing changes", true, true, false, "a bytes"},
		{"source absent and target absent: nothing changes", false, false, false, ""},
		{"source exists and target absent: nothing changes", true, false, false, "a bytes"},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := rbNew(t)
			if c.aExists {
				addFile(t, fx.Project, "a", []byte("a bytes"), 0o644)
			}
			if c.bExists {
				addFile(t, fx.Project, "b", []byte("b bytes"), 0o644)
			}
			rbAppendLog(t, fx, rbLine(t, rec))
			want := snapshotTree(t, fx.Project)
			if c.backAgain {
				want["a"] = want["b"]
				delete(want, "b")
			}
			rbRollbackRestores(t, fx, want)
			if c.wantBytesA != "" {
				if got := opReadFile(t, filepath.Join(fx.Project, "a")); got != c.wantBytesA {
					t.Fatalf("a holds %q, want %q", got, c.wantBytesA)
				}
			}
		})
	}

	t.Run("a directory with children goes back whole", func(t *testing.T) {
		fx := rbNew(t)
		addDir(t, fx.Project, "d", 0o750)
		addFile(t, fx.Project, "d/x", []byte("x"), 0o600)
		addFile(t, fx.Project, "d/sub/y", []byte("y"), 0o644)
		pre := snapshotTree(t, fx.Project)
		rbOn(t, fx).rename("d", "moved")
		rbRollbackRestores(t, fx, pre)
	})
}

// TestRollbackModifyRenameOverModifyRestoresBothFiles pins Requirement 15 criterion 8: modify P, rename R over P,
// modify P again. The first save of P holds P's original bytes, and the rename moves P's state to the entry that now
// stands there, so the second modify saves R's bytes. Rollback restores P and R to their original bytes and bits.
func TestRollbackModifyRenameOverModifyRestoresBothFiles(t *testing.T) {
	for _, withState := range []bool{true, false} {
		t.Run(fmt.Sprintf("R was modified first: %v", withState), func(t *testing.T) {
			fx := rbNew(t)
			addFile(t, fx.Project, "P", []byte("P original"), 0o640)
			addFile(t, fx.Project, "R", []byte("R original"), 0o600)
			pre := snapshotTree(t, fx.Project)

			o := rbOn(t, fx)
			if withState {
				o.write("R", "R changed first") // R is saved, and the state moves with it
			}
			o.write("P", "P changed")
			o.rename("R", "P")
			o.write("P", "P changed again")

			rbRollbackRestores(t, fx, pre)
			if got := opReadFile(t, filepath.Join(fx.Project, "P")); got != "P original" {
				t.Fatalf("P holds %q, want %q", got, "P original")
			}
			if got := opReadFile(t, filepath.Join(fx.Project, "R")); got != "R original" {
				t.Fatalf("R holds %q, want %q", got, "R original")
			}
		})
	}
}

// TestRollbackMissingParentsAreMade pins the rule that rollback.go adds for Requirement 14 criterion 2: a directory
// that the session created disappears with no record (BeforeRemove and BeforeRename write nothing for a created entry),
// but an older record can still name a path below it. The step makes the absent directories above its path, and the
// older create record of the directory removes them again, so Requirement 17 criterion 12 holds.
//
// Case 1: a child is moved out of a created directory, and the directory is removed. Case 2: a file is moved into a
// created directory, removed there (a record that holds its bytes), and the directory is removed. Case 3: a created
// directory is replaced by a rename of another directory over it. Case 4: two levels of created directories vanish.
// Each is undone twice: the second call finds a retired log and changes nothing.
func TestRollbackMissingParentsAreMade(t *testing.T) {
	t.Run("a child moved out of a created directory", func(t *testing.T) {
		fx := rbNew(t)
		pre := snapshotTree(t, fx.Project)
		o := rbOn(t, fx)
		o.mkdir("a")
		o.create("a/x", "x bytes")
		o.rename("a/x", "y")
		o.remove("a")
		rbRollbackRestores(t, fx, pre)
		rbRollbackRestores(t, fx, pre)
	})
	t.Run("a file moved into a created directory and removed there", func(t *testing.T) {
		fx := rbNew(t)
		addFile(t, fx.Project, "f", []byte("f original"), 0o640)
		pre := snapshotTree(t, fx.Project)
		o := rbOn(t, fx)
		o.mkdir("a")
		o.rename("f", "a/f")
		o.remove("a/f") // saved: the file came from outside the session
		o.remove("a")
		rbRollbackRestores(t, fx, pre)
		rbRollbackRestores(t, fx, pre)
	})
	t.Run("a created directory replaced by a rename of another directory", func(t *testing.T) {
		fx := rbNew(t)
		addDir(t, fx.Project, "b", 0o755)
		addFile(t, fx.Project, "b/old", []byte("old"), 0o644)
		pre := snapshotTree(t, fx.Project)
		o := rbOn(t, fx)
		o.mkdir("a")
		o.create("a/x", "x bytes")
		o.rename("a/x", "b/moved")
		o.rename("b", "a")
		rbRollbackRestores(t, fx, pre)
		rbRollbackRestores(t, fx, pre)
	})
	t.Run("two levels of created directories", func(t *testing.T) {
		fx := rbNew(t)
		pre := snapshotTree(t, fx.Project)
		o := rbOn(t, fx)
		o.mkdir("a")
		o.mkdir("a/b")
		o.create("a/b/x", "x bytes")
		o.rename("a/b/x", "out")
		o.remove("a/b")
		o.remove("a")
		rbRollbackRestores(t, fx, pre)
		rbRollbackRestores(t, fx, pre)
	})
	t.Run("a parent that exists but cannot be written still fails the step", func(t *testing.T) {
		fx := rbNew(t)
		addDir(t, fx.Project, "d", 0o755)
		addFile(t, fx.Project, "d/f", []byte("bytes"), 0o644)
		pre := snapshotTree(t, fx.Project)
		rbOn(t, fx).remove("d/f")
		if err := os.Chmod(filepath.Join(fx.Project, "d"), 0o500); err != nil {
			t.Fatal(err)
		}
		err := rbFailRollbackNoChange(t, fx)
		if !errors.Is(err, syscall.EACCES) {
			t.Fatalf("Rollback = %v, want an error wrapping EACCES", err)
		}
		if err := os.Chmod(filepath.Join(fx.Project, "d"), 0o755); err != nil {
			t.Fatal(err)
		}
		rbRollbackRestores(t, fx, pre)
	})
}

// ---------------------------------------------------------------------------------------------------------------------
// Permissions (Requirement 17 criteria 7, 8 and 14; Decision D-1)
// ---------------------------------------------------------------------------------------------------------------------

// TestRollbackOverridesOwnerWriteAndRestoresRecordedBits pins Requirement 17 criteria 8 and 14: a file whose current
// bits forbid writing is made writable for the restore, and ends with exactly the recorded bits.
func TestRollbackOverridesOwnerWriteAndRestoresRecordedBits(t *testing.T) {
	for _, c := range []struct{ recorded, current os.FileMode }{
		{0o644, 0o444}, {0o600, 0o400}, {0o640, 0o000}, {0o755, 0o555}, {0o444, 0o444}, {0o400, 0o400},
	} {
		t.Run(fmt.Sprintf("recorded %04o current %04o", c.recorded, c.current), func(t *testing.T) {
			fx := rbNew(t)
			addFile(t, fx.Project, "f", []byte("original"), c.recorded)
			pre := snapshotTree(t, fx.Project)

			o := rbOn(t, fx)
			o.must("BeforeModify", fx.J.BeforeModify("f")) // saves the recorded bits and bytes
			o.must("chmod", fx.Root.Chmod("f", 0o600))
			f, err := fx.Root.OpenFile("f", os.O_WRONLY|os.O_TRUNC, 0)
			o.must("open", err)
			_, err = f.WriteString("changed")
			o.must("write", err)
			o.must("close", f.Close())
			o.must("chmod", fx.Root.Chmod("f", c.current)) // the bits forbid writing when Rollback runs

			rbRollbackRestores(t, fx, pre)
		})
	}
}

// TestRollbackReadOnlyDirectory pins Requirement 17 criterion 8 for directories: a read-only directory that was
// removed comes back with its recorded bits (Mkdir, then Chmod), and one that exists gets them with a Chmod.
func TestRollbackReadOnlyDirectory(t *testing.T) {
	fx := rbNew(t)
	addDir(t, fx.Project, "gone", 0o555)
	addDir(t, fx.Project, "kept", 0o500)
	pre := snapshotTree(t, fx.Project)

	o := rbOn(t, fx)
	o.remove("gone")
	o.chmod("kept", 0o755)
	rbRollbackRestores(t, fx, pre)
}

// TestRollbackOverrideFailureRestoresFoundBits pins Decision D-1: when a part of the step that follows the permission
// override fails (here the fsync of the restored bytes), the step makes one best-effort Chmod back to the bits it
// found, so the entry is left as it was found, the error wraps the cause, and the log is kept. A repeated Rollback
// then restores the file and the recorded bits.
func TestRollbackOverrideFailureRestoresFoundBits(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "f", []byte("original"), 0o644)
	pre := snapshotTree(t, fx.Project)

	o := rbOn(t, fx)
	o.write("f", "changed")
	o.must("chmod", fx.Root.Chmod("f", 0o444)) // found by Rollback: no owner-write

	var fail atomic.Bool
	fail.Store(true)
	withSyncFile(t, func(*os.File) error {
		if fail.Load() {
			return errInjected
		}
		return nil
	})
	err := rbFailRollback(t, fx)
	if !errors.Is(err, errInjected) {
		t.Fatalf("Rollback = %v, want an error wrapping the injected fsync failure", err)
	}
	fi, serr := os.Lstat(filepath.Join(fx.Project, "f"))
	if serr != nil {
		t.Fatal(serr)
	}
	if got := fi.Mode().Perm(); got != 0o444 {
		t.Fatalf("after the failed step f has mode %04o, want the bits it was found with (0444)", got)
	}

	fail.Store(false)
	rbRollbackRestores(t, fx, pre)
}

// ---------------------------------------------------------------------------------------------------------------------
// Refusals (Requirement 17 criteria 10 and 11)
// ---------------------------------------------------------------------------------------------------------------------

// TestRollbackRefusesPathsThatCapfsRejects pins Requirement 17 criterion 10: a record whose path the Capfs_Root rejects
// fails its step with an error that wraps the Capfs_Root sentinel and changes nothing outside the root. The paths are an
// absolute path (which names a file that exists outside the project), a ".." path that reaches the sibling directory, a
// path with an empty component, a "." component and a NUL byte, in every record kind and in both paths of a rename.
// The sibling file "outside/f" and everything else under the base directory is compared before and after.
func TestRollbackRefusesPathsThatCapfsRejects(t *testing.T) {
	fx := rbNew(t)
	rbWritePre(t, fx, 1, "pre") // a Pre_Image of 3 bytes for the file records, so only the path is wrong
	absOutside := filepath.Join(fx.Base, "outside", "f")
	paths := []struct {
		name, path string
		want       error
	}{
		{"absolute", absOutside, capfs.ErrEscapes},
		{"dotdot", "../outside/f", capfs.ErrEscapes},
		{"dotdot in the middle", "a/../../outside/f", capfs.ErrEscapes},
		{"empty component", "a//b", capfs.ErrInvalidPath},
		{"dot component", "./a", capfs.ErrInvalidPath},
		{"NUL byte", "a\x00b", capfs.ErrInvalidPath},
	}
	build := map[string]func(p string) undoRecord{
		"create":         func(p string) undoRecord { return hkCreateRec(p, undoTypeFile) },
		"modify file":    func(p string) undoRecord { return hkFileRec(undoKindModify, p, 0o644, 3, 1) },
		"remove file":    func(p string) undoRecord { return hkFileRec(undoKindRemove, p, 0o644, 3, 1) },
		"modify dir":     func(p string) undoRecord { return hkDirRec(undoKindModify, p, 0o755) },
		"remove dir":     func(p string) undoRecord { return hkDirRec(undoKindRemove, p, 0o755) },
		"modify symlink": func(p string) undoRecord { return hkLinkRec(undoKindModify, p, "target") },
		"remove symlink": func(p string) undoRecord { return hkLinkRec(undoKindRemove, p, "target") },
		"rename from":    func(p string) undoRecord { return hkRenameRec(p, "to") },
		"rename to":      func(p string) undoRecord { return hkRenameRec("from", p) },
	}
	for kind, mk := range build {
		for _, p := range paths {
			t.Run(kind+"/"+p.name, func(t *testing.T) {
				fx := rbNew(t)
				rbWritePre(t, fx, 1, "pre")
				addFile(t, fx.Project, "to", []byte("to bytes"), 0o644) // makes the rename rows reach their second lookup
				rbAppendLog(t, fx, rbLine(t, mk(p.path)))
				err := rbFailRollbackNoChange(t, fx)
				if !errors.Is(err, p.want) {
					t.Fatalf("Rollback = %v, want an error wrapping %v", err, p.want)
				}
				if got := opReadFile(t, filepath.Join(fx.Base, "outside", "f")); got != "outside" {
					t.Fatalf("outside/f holds %q after Rollback", got)
				}
			})
		}
	}

	t.Run("empty path", func(t *testing.T) {
		fx := rbNew(t)
		rbAppendLog(t, fx, `{"kind":"create","path":"","type":"file"}`+"\n")
		if err := rbFailRollbackNoChange(t, fx); !errors.Is(err, ErrUndoLog) {
			t.Fatalf("Rollback = %v, want an error wrapping ErrUndoLog (decodeUndo refuses an empty path)", err)
		}
	})
}

// TestRollbackRefusesSymlinkInMiddleComponent pins Requirement 17 criterion 10 for a symlink: a record whose path goes
// through a symlink fails with capfs.ErrSymlink, even though the errno underneath is ENOTDIR, which would otherwise mean
// "absent". What the symlink points at is not touched.
func TestRollbackRefusesSymlinkInMiddleComponent(t *testing.T) {
	for _, mk := range []struct {
		name string
		rec  undoRecord
	}{
		{"create", hkCreateRec("l/f", undoTypeFile)},
		{"remove dir", hkDirRec(undoKindRemove, "l/d", 0o755)},
		{"remove symlink", hkLinkRec(undoKindRemove, "l/s", "t")},
		{"rename", hkRenameRec("l/a", "l/b")},
	} {
		t.Run(mk.name, func(t *testing.T) {
			fx := rbNew(t)
			addDir(t, fx.Base, "outside/dir", 0o755)
			addFile(t, fx.Base, "outside/dir/f", []byte("outside file"), 0o644)
			addFile(t, fx.Base, "outside/dir/b", []byte("outside b"), 0o644)
			addSymlink(t, fx.Project, "l", "../outside/dir")
			rbAppendLog(t, fx, rbLine(t, mk.rec))
			if err := rbFailRollbackNoChange(t, fx); !errors.Is(err, capfs.ErrSymlink) {
				t.Fatalf("Rollback = %v, want an error wrapping capfs.ErrSymlink", err)
			}
		})
	}
}

// TestRollbackPreImageMissingOrWrongSize pins Requirement 17 criterion 11: a Pre_Image that is missing, or whose size
// differs from the record, fails the step with ErrPreImage before anything at the path changes. The mutant that drops
// the size comparison restores a file from a short Pre_Image here.
func TestRollbackPreImageMissingOrWrongSize(t *testing.T) {
	for _, c := range []struct {
		name     string
		breakPre func(t *testing.T, fx *journalFixture, pre string)
	}{
		{"missing", func(t *testing.T, fx *journalFixture, pre string) {
			if err := os.Remove(pre); err != nil {
				t.Fatal(err)
			}
		}},
		{"shorter", func(t *testing.T, fx *journalFixture, pre string) {
			if err := os.Truncate(pre, 3); err != nil {
				t.Fatal(err)
			}
		}},
		{"longer", func(t *testing.T, fx *journalFixture, pre string) {
			if err := os.WriteFile(pre, []byte("original bytes and more"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{"empty", func(t *testing.T, fx *journalFixture, pre string) {
			if err := os.Truncate(pre, 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"a directory", func(t *testing.T, fx *journalFixture, pre string) {
			if err := os.Remove(pre); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(pre, 0o700); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		for _, kind := range []string{"modify", "remove"} {
			t.Run(c.name+"/"+kind, func(t *testing.T) {
				fx := rbNew(t)
				addFile(t, fx.Project, "f", []byte("original"), 0o640)
				o := rbOn(t, fx)
				if kind == "modify" {
					o.write("f", "changed")
				} else {
					o.remove("f")
					addFile(t, fx.Project, "f", []byte("a file made without a hook"), 0o600)
				}
				c.breakPre(t, fx, filepath.Join(fx.Session, preDirName, preName(1)))

				err := rbFailRollbackNoChange(t, fx)
				if !errors.Is(err, ErrPreImage) {
					t.Fatalf("Rollback = %v, want an error wrapping ErrPreImage", err)
				}
				if strings.Contains(err.Error(), "original") {
					t.Fatalf("Rollback error %q carries file content", err)
				}
			})
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Failure, Retire and the log (Requirement 18)
// ---------------------------------------------------------------------------------------------------------------------

// TestRollbackJoinedErrorsNameEveryLine pins Requirement 18 criterion 1: a failed step does not stop the older steps,
// and Rollback returns the step errors joined with errors.Join, newest record first, each stating the line number of its
// record and wrapping its cause. The bytes of the files whose step did not fail are restored.
func TestRollbackJoinedErrorsNameEveryLine(t *testing.T) {
	fx := rbNew(t)
	for _, n := range []string{"f1", "f2", "f3", "f4"} {
		addFile(t, fx.Project, n, []byte("original "+n), 0o644)
	}
	o := rbOn(t, fx)
	for _, n := range []string{"f1", "f2", "f3", "f4"} {
		o.write(n, "changed "+n)
	}
	// Lines 1 and 3 name Pre_Images 1 and 3: take them away.
	for _, n := range []uint64{1, 3} {
		if err := os.Remove(filepath.Join(fx.Session, preDirName, preName(n))); err != nil {
			t.Fatal(err)
		}
	}

	err := rbFailRollback(t, fx)
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		t.Fatalf("Rollback error %T does not join its step errors", err)
	}
	steps := joined.Unwrap()
	if len(steps) != 2 {
		t.Fatalf("Rollback joined %d errors, want 2: %v", len(steps), err)
	}
	for i, want := range []string{"line 3 (modify \"f3\")", "line 1 (modify \"f1\")"} {
		if !strings.Contains(steps[i].Error(), want) || !errors.Is(steps[i], ErrPreImage) {
			t.Errorf("step error %d = %q, want it to contain %q and wrap ErrPreImage", i, steps[i], want)
		}
	}
	// The older steps ran: f4 and f2 are back, f1 and f3 keep what the guest wrote.
	for n, want := range map[string]string{"f1": "changed f1", "f2": "original f2", "f3": "changed f3", "f4": "original f4"} {
		if got := opReadFile(t, filepath.Join(fx.Project, n)); got != want {
			t.Errorf("%s holds %q, want %q", n, got, want)
		}
	}
}

// TestRollbackFailureKeepsLogAndRolledBackLog pins Requirement 18 criterion 3: when a step fails, undo.jsonl is
// byte-identical, rolled-back.jsonl is not created, and an earlier rolled-back.jsonl is not changed. The state of the
// entries is cleared all the same (the tree changed).
func TestRollbackFailureKeepsLogAndRolledBackLog(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "f", []byte("original"), 0o644)
	addFile(t, fx.Project, "g", []byte("original g"), 0o644)
	o := rbOn(t, fx)
	o.write("f", "changed")
	o.write("g", "changed g")
	if err := os.Remove(filepath.Join(fx.Session, preDirName, preName(1))); err != nil {
		t.Fatal(err)
	}

	t.Run("no earlier rolled-back.jsonl", func(t *testing.T) {
		if err := rbFailRollback(t, fx); !errors.Is(err, ErrPreImage) {
			t.Fatalf("Rollback = %v, want ErrPreImage", err)
		}
		rbRequireNoRolledBack(t, fx)
	})
	t.Run("an earlier rolled-back.jsonl is kept as it was", func(t *testing.T) {
		addFile(t, fx.Session, rolledBackLogName, []byte("an earlier log\n"), 0o600)
		if err := rbFailRollback(t, fx); !errors.Is(err, ErrPreImage) {
			t.Fatalf("Rollback = %v, want ErrPreImage", err)
		}
		if got := opReadFile(t, rbRolledBackPath(fx)); got != "an earlier log\n" {
			t.Fatalf("rolled-back.jsonl holds %q after a failed Rollback", got)
		}
	})
}

// TestRollbackRetire pins Requirement 18 criteria 2, 4, 6 and 9: when every step succeeds, undo.jsonl becomes
// rolled-back.jsonl (replacing an earlier one), a new empty undo.jsonl (0600) takes its place, every Pre_Image stays
// and the numbering goes on, a second Rollback returns nil and changes nothing, and the next record goes to the new log.
func TestRollbackRetire(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "f", []byte("original"), 0o644)
	addFile(t, fx.Session, rolledBackLogName, []byte("an earlier log\n"), 0o600)
	pre := snapshotTree(t, fx.Project)
	o := rbOn(t, fx)
	o.write("f", "changed")
	o.create("new", "bytes")
	oldLog := rbUndoBytes(t, fx)
	preListing := snapshotSession(t, fx.Session).Pre

	rbRollbackRestores(t, fx, pre)

	if got := opReadFile(t, rbRolledBackPath(fx)); got != oldLog {
		t.Fatalf("rolled-back.jsonl holds %q, want the retired log %q", got, oldLog)
	}
	opRequireEntry(t, rbRolledBackPath(fx), kindFile, 0o600)
	opRequireEntry(t, filepath.Join(fx.Session, undoLogName), kindFile, 0o600)
	if got := rbUndoBytes(t, fx); got != "" {
		t.Fatalf("the new undo.jsonl holds %q, want it empty", got)
	}
	if got := snapshotSession(t, fx.Session).Pre; fmt.Sprint(got) != fmt.Sprint(preListing) {
		t.Fatalf("pre/ changed by the Retire:\nbefore %v\nafter  %v", preListing, got)
	}

	// A second Rollback: nothing to undo, nothing changes, rolled-back.jsonl keeps the first log.
	before := rbBase(t, fx)
	if err := fx.J.Rollback(); err != nil {
		t.Fatalf("second Rollback = %v, want nil", err)
	}
	rbRequireBase(t, fx, "everything under the base directory after the second Rollback", before)

	// The next record goes to the new log, and the Pre_Image numbering goes on.
	o.write("f", "changed again")
	recs := readUndo(t, fx.J)
	if len(recs) != 1 || recs[0].Pre == nil || *recs[0].Pre != 2 {
		t.Fatalf("records after the Retire = %+v, want one record with Pre_Image 2", recs)
	}
	if got := opReadFile(t, rbRolledBackPath(fx)); got != oldLog {
		t.Fatalf("rolled-back.jsonl changed after the next record: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(fx.Session, preDirName, preName(1))); err != nil {
		t.Fatalf("Pre_Image 1 is gone after the Retire: %v", err)
	}
	if err := fx.J.Rollback(); err != nil {
		t.Fatalf("Rollback after the new record = %v, want nil", err)
	}
	requireEqualSnapshots(t, "the project", pre, snapshotTree(t, fx.Project))
}

// TestRollbackMissingOrEmptyLog pins Requirement 18 criteria 5 and 6: a missing log, an empty log and a log that holds
// only a torn line return nil and change nothing (no Retire, no rolled-back.jsonl). The Journal still works afterwards:
// its descriptor was not replaced.
func TestRollbackMissingOrEmptyLog(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, fx *journalFixture)
	}{
		{"empty", func(t *testing.T, fx *journalFixture) {}},
		{"missing", func(t *testing.T, fx *journalFixture) {
			if err := os.Remove(filepath.Join(fx.Session, undoLogName)); err != nil {
				t.Fatal(err)
			}
		}},
		{"only a torn line", func(t *testing.T, fx *journalFixture) { rbAppendLog(t, fx, opTorn) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			fx := rbNew(t)
			addFile(t, fx.Project, "f", []byte("bytes"), 0o644)
			c.setup(t, fx)
			before := rbBase(t, fx)
			if err := fx.J.Rollback(); err != nil {
				t.Fatalf("Rollback = %v, want nil", err)
			}
			rbRequireBase(t, fx, "everything under the base directory", before)
			rbRequireNoRolledBack(t, fx)
		})
	}
}

// TestRollbackUndecodableLine pins Requirement 11 criterion 5 for Rollback: a complete line that does not decode
// returns ErrUndoLog and changes nothing, even when older valid records name steps that would have run.
func TestRollbackUndecodableLine(t *testing.T) {
	for _, line := range []string{
		"not json\n",
		`{"kind":"create","path":"a","type":"file","extra":1}` + "\n",
		`{"kind":"unknown","path":"a"}` + "\n",
		`{"kind":"modify","path":"a","type":"file"}` + "\n",
		`{"kind":"create","path":"a","type":"file"} trailing` + "\n",
	} {
		t.Run(strings.TrimSpace(line), func(t *testing.T) {
			fx := rbNew(t)
			rbOn(t, fx).create("made", "bytes") // an older, valid record
			rbAppendLog(t, fx, line)
			err := rbFailRollbackNoChange(t, fx)
			if !errors.Is(err, ErrUndoLog) {
				t.Fatalf("Rollback = %v, want an error wrapping ErrUndoLog", err)
			}
			if !strings.Contains(err.Error(), "line 2") {
				t.Fatalf("Rollback error %q does not name line 2", err)
			}
		})
	}
}

// TestRollbackIgnoresTornFinalLine pins the rule of task 9.1: a torn final line is ignored, because the hook that wrote
// it returned an error and the operation never ran. The complete records are undone and retired.
func TestRollbackIgnoresTornFinalLine(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "f", []byte("original"), 0o644)
	pre := snapshotTree(t, fx.Project)
	rbOn(t, fx).write("f", "changed")
	rbAppendLog(t, fx, opTorn)
	oldLog := rbUndoBytes(t, fx)

	rbRollbackRestores(t, fx, pre)
	if got := opReadFile(t, rbRolledBackPath(fx)); got != oldLog {
		t.Fatalf("rolled-back.jsonl holds %q, want the whole retired log %q", got, oldLog)
	}
}

// TestRollbackClearsEntryState pins the state rule of Rollback: after a Rollback that ran a step, whether or not it
// succeeded, the Entry_State is empty, so the next BeforeModify saves again. A stale saved flag would leave the next
// change without a record.
func TestRollbackClearsEntryState(t *testing.T) {
	for _, fail := range []bool{false, true} {
		t.Run(fmt.Sprintf("failed %v", fail), func(t *testing.T) {
			fx := rbNew(t)
			addFile(t, fx.Project, "f", []byte("original"), 0o644)
			addFile(t, fx.Project, "g", []byte("original g"), 0o644)
			o := rbOn(t, fx)
			o.write("f", "changed")
			o.create("c", "bytes")
			if fail {
				o.write("g", "changed g")
				if err := os.Remove(filepath.Join(fx.Session, preDirName, preName(2))); err != nil {
					t.Fatal(err)
				}
			}
			err := fx.J.Rollback()
			if (err != nil) != fail {
				t.Fatalf("Rollback = %v, want failure %v", err, fail)
			}
			for _, p := range []string{"f", "c", "g"} {
				if got := stateOf(fx.J, p); got != stateNone {
					t.Errorf("state of %q after Rollback = %v, want none", p, got)
				}
			}
			before := len(readUndo(t, fx.J))
			o.must("BeforeModify(f)", fx.J.BeforeModify("f"))
			if got := len(readUndo(t, fx.J)); got != before+1 {
				t.Fatalf("BeforeModify(f) after Rollback made %d records, want 1", got-before)
			}
		})
	}
}

// TestRollbackRepeatAfterUnwritableParent pins Requirement 18 criteria 7 and 8, directed: the parent directory of one
// step is made unwritable on the host, the first Rollback returns a joined error with the line number and leaves
// undo.jsonl byte-identical, and after the cause is removed a second Rollback restores the same tree as an
// uninterrupted one and retires the log. A third changes nothing.
func TestRollbackRepeatAfterUnwritableParent(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "ok", []byte("ok original"), 0o644)
	addFile(t, fx.Project, "d/gone", []byte("gone bytes"), 0o600)
	addFile(t, fx.Project, "d/mod", []byte("mod original"), 0o640)
	pre := snapshotTree(t, fx.Project)

	o := rbOn(t, fx)
	o.write("ok", "changed")
	o.remove("d/gone")
	o.write("d/mod", "changed")
	o.create("d/new", "bytes")
	if err := os.Chmod(filepath.Join(fx.Project, "d"), 0o500); err != nil {
		t.Fatal(err)
	}

	err := rbFailRollback(t, fx)
	if !errors.Is(err, syscall.EACCES) {
		t.Fatalf("Rollback = %v, want an error wrapping EACCES", err)
	}
	for _, want := range []string{"line 4 (create \"d/new\")", "line 2 (remove \"d/gone\")"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("Rollback error %q does not contain %q", err, want)
		}
	}
	if err := os.Chmod(filepath.Join(fx.Project, "d"), 0o755); err != nil {
		t.Fatal(err)
	}
	rbRollbackRestores(t, fx, pre)
	rbRequireRetired(t, fx)

	before := rbBase(t, fx)
	if err := fx.J.Rollback(); err != nil {
		t.Fatalf("third Rollback = %v, want nil", err)
	}
	rbRequireBase(t, fx, "everything under the base directory after the third Rollback", before)
}

// rbRequireRetired fails unless the log was retired: rolled-back.jsonl exists and the new undo.jsonl is empty.
func rbRequireRetired(t *testing.T, fx *journalFixture) {
	t.Helper()
	if _, err := os.Lstat(rbRolledBackPath(fx)); err != nil {
		t.Fatalf("rolled-back.jsonl is missing after a successful Rollback: %v", err)
	}
	if got := rbUndoBytes(t, fx); got != "" {
		t.Fatalf("undo.jsonl holds %q after a successful Rollback, want it empty", got)
	}
}

// TestRollbackOnClosedJournal pins the closed rule for Rollback: it returns an error wrapping ErrClosed and changes
// nothing.
func TestRollbackOnClosedJournal(t *testing.T) {
	fx := rbNew(t)
	addFile(t, fx.Project, "f", []byte("original"), 0o644)
	rbOn(t, fx).write("f", "changed")
	if err := fx.J.Close(); err != nil {
		t.Fatal(err)
	}
	before := rbBase(t, fx)
	if err := fx.J.Rollback(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Rollback on a closed Journal = %v, want ErrClosed", err)
	}
	rbRequireBase(t, fx, "everything under the base directory", before)
}
