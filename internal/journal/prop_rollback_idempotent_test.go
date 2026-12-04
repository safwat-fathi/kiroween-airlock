//go:build darwin

package journal

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"pgregory.net/rapid"
)

// Property 31 interrupts a Rollback and repeats it. After the generator's steps the check picks a directory that the
// undo steps will have to write to (the directory above a path that a record names, as the project has it now) and
// makes it unwritable on the host with chmod 0500. That is the injection of Requirement 18 criterion 8: the parent of
// an entry is never overridden, so a step that needs to change an entry in it fails.
//
// When the first Rollback fails, which means the injection affected a step, the check requires:
//
//   - a joined error whose text names the undo.jsonl line of a failed record;
//   - undo.jsonl byte-identical and no rolled-back.jsonl created;
//   - after the host puts the mode of the directory back, a second Rollback that returns nil, a tree equal to the
//     starting tree, and a retired log (rolled-back.jsonl holds the first log, undo.jsonl is empty);
//   - a third Rollback that returns nil and changes neither the project nor the Session_Dir.
//
// A first Rollback that succeeds (no step needed to write in the directory) must have restored the starting tree. The
// property fails when no run injected a failure that affected a step.

// idemDirs returns the directories that the steps of Rollback may have to write to, which exist in the final tree:
// the parent of every path that a record names, in ascending order. The project directory is ".".
func idemDirs(run *opsRun) []string {
	set := map[string]bool{}
	add := func(p string) {
		if p == "" {
			return
		}
		parent := goParent(p)
		if e, ok := run.Model[parent]; ok && e.Kind == kindDir {
			set[parent] = true
		}
	}
	for _, r := range run.Records {
		add(r.Path)
		add(r.From)
		add(r.To)
	}
	dirs := make([]string, 0, len(set))
	for d := range set {
		dirs = append(dirs, d)
	}
	slices.Sort(dirs)
	return dirs
}

// idemRestoreMode puts the mode of the directory with the given inode back, wherever it is now: a Rollback may have
// renamed it, or removed it (the entry is then gone and there is nothing to put back). A directory whose mode is no
// longer 0500 was changed by a step (a modify record of the directory sets its recorded bits), and is left as that step
// made it. The generator never makes a directory of mode 0500. It walks the project with the host's own calls, which a
// test may use on its fixture.
func idemRestoreMode(tb rapid.TB, project string, ino uint64, perm os.FileMode) {
	tb.Helper()
	var found string
	err := filepath.WalkDir(project, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if fi, ierr := d.Info(); ierr == nil && fi.Sys().(*syscall.Stat_t).Ino == ino && fi.Mode().Perm() == 0o500 {
				found = path
				return filepath.SkipAll
			}
		}
		return nil
	})
	if err != nil {
		tb.Fatalf("look for the directory that was made unwritable: %v", err)
	}
	if found == "" {
		return
	}
	if err := os.Chmod(found, perm); err != nil {
		tb.Fatalf("restore the mode of the directory that was made unwritable: %v", err)
	}
}

// **Validates: Requirements 18.1, 18.3, 18.6, 18.7, 18.8**
//
// Feature: quota-audit-journal, Property 31: Rollback is idempotent across an interrupted attempt
func TestProp31RollbackIsIdempotentAcrossAnInterruptedAttempt(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var affected, unaffected, noDir int
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})
		dirs := idemDirs(run)
		if len(dirs) == 0 {
			noDir++
			if err := fx.J.Rollback(); err != nil {
				rt.Fatalf("Rollback = %v\n%s", err, run.Describe())
			}
			return
		}
		dir := rapid.SampledFrom(dirs).Draw(rt, "unwritableDir")
		abs := fx.Project
		if dir != "." {
			abs = filepath.Join(fx.Project, filepath.FromSlash(dir))
		}
		fi, err := os.Lstat(abs)
		if err != nil {
			rt.Fatalf("lstat %q: %v", dir, err)
		}
		ino, perm := fi.Sys().(*syscall.Stat_t).Ino, run.Model[dir].Perm
		if err := os.Chmod(abs, 0o500); err != nil {
			rt.Fatalf("chmod 0500 %q: %v", dir, err)
		}
		undo := rbReadUndo(rt, fx)
		sessionBefore := snapshotSession(rt, fx.Session)

		firstErr := fx.J.Rollback()
		if firstErr == nil {
			// No step needed to change anything in that directory.
			unaffected++
			idemRestoreMode(rt, fx.Project, ino, perm)
			if msg := equalSnapshots(run.Pre, snapshotTree(rt, fx.Project)); msg != "" {
				rt.Fatalf("a Rollback that returned nil left the tree different (injection in %q):\n%s\n%s", dir, msg, run.Describe())
			}
			return
		}
		affected++
		if !strings.Contains(firstErr.Error(), "undo.jsonl line ") {
			rt.Fatalf("Rollback error %q does not name an undo.jsonl line", firstErr)
		}
		requireEqualSnapshots(rt, "the Session_Dir after a failed Rollback", sessionBefore, snapshotSession(rt, fx.Session))

		// The cause is removed: the host puts the mode of the directory back, when the directory is still there.
		idemRestoreMode(rt, fx.Project, ino, perm)
		if err := fx.J.Rollback(); err != nil {
			rt.Fatalf("second Rollback after the injection in %q was removed = %v\nfirst error: %v\n%s", dir, err, firstErr, run.Describe())
		}
		if msg := equalSnapshots(run.Pre, snapshotTree(rt, fx.Project)); msg != "" {
			rt.Fatalf("the second Rollback did not restore the starting tree (injection in %q; A is the starting tree, B the tree after it):\n%s\n%s", dir, msg, run.Describe())
		}
		if got := rbReadFile(rt, rbRolledBackPath(fx)); got != undo {
			rt.Fatalf("rolled-back.jsonl does not hold the log that the second Rollback retired")
		}
		if got := rbReadUndo(rt, fx); got != "" {
			rt.Fatalf("undo.jsonl holds %q after the second Rollback, want it empty", got)
		}

		tree, session := snapshotTree(rt, fx.Project), snapshotSession(rt, fx.Session)
		if err := fx.J.Rollback(); err != nil {
			rt.Fatalf("third Rollback = %v, want nil", err)
		}
		requireEqualSnapshots(rt, "the project after the third Rollback", tree, snapshotTree(rt, fx.Project))
		requireEqualSnapshots(rt, "the Session_Dir after the third Rollback", session, snapshotSession(rt, fx.Session))
	})
	t.Logf("injections that affected a step: %d; that did not: %d; runs with no directory to pick: %d", affected, unaffected, noDir)
	if affected == 0 {
		t.Errorf("no run injected a failure that affected a step (%d runs were not affected, %d had no directory to pick)", unaffected, noDir)
	}
}

// rbReadUndo returns the bytes of undo.jsonl for a rapid check.
func rbReadUndo(tb rapid.TB, fx *journalFixture) string {
	tb.Helper()
	return rbReadFile(tb, filepath.Join(fx.Session, undoLogName))
}

// rbReadFile is opReadFile for a rapid check.
func rbReadFile(tb rapid.TB, path string) string {
	tb.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}
