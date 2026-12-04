//go:build darwin

package journal

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"airlock/internal/capfs"
	"airlock/internal/policy"
)

// Unit tests of Diff (task 11.7). The fixtures are real: a Capfs_Root on a temporary project, the hooks called the way
// p9fs calls them, and the real /usr/bin/diff except where a test sets diffToolPath to the stand-in of difftool_test.go.
//
// Criteria: 18.9 (TestDiffAfterRetire), 19.2 (TestDiffModified), 19.3 (TestDiffAdded), 19.4 (TestDiffRemoved), 19.5
// (TestDiffTypeChanged), 19.6 (TestDiffModeChanged, TestDiffModifiedWithModeChange), 19.7 and 19.8
// (TestDiffRenamedFile, TestDiffRenamedDirectory, TestDiffRenamedAncestorWithModifiedChild), 19.9
// (TestDiffNetZero, TestDiffRenameOver), 19.10 (TestDiffSymlinkIsNeverFollowed, TestDiffFifoIsNeverOpened), 19.11
// (TestDiffMissingOrEmptyLog), 20.3 and 20.6 (TestDiffSideOverTheCap), 20.4 (every test that runs the tool),
// 20.10 (TestDiffSymlinkSwappedIntoAMiddleComponent), 20.12 (TestDiffChangesNothing), 20.13 and 20.14
// (TestDiffOrigEqualsPathWithoutRename), 20.15 (TestDiffModified), 16.1 and 16.3 (TestDiffRunsOnALatchedJournal),
// 21.1 and 21.8 (TestDiffSummarizeMode).

// dfNew isolates the environment and builds a journalFixture that does not fsync the undo log or the Pre_Images.
func dfNew(t *testing.T, opts ...journalOpts) *journalFixture {
	t.Helper()
	isolateEnv(t)
	noSync(t)
	o := journalOpts{noUndoSync: true}
	if len(opts) > 0 {
		o = opts[0]
		o.noUndoSync = true
	}
	return newJournal(t, o)
}

// dfWant is the identity of an expected item. An empty Orig means the same as Path.
type dfWant struct {
	Kind       Kind
	Path, Orig string
}

// dfItems returns the items of entries and fails the test on a Summary.
func dfItems(t *testing.T, entries []Entry) []Item {
	t.Helper()
	var items []Item
	for _, e := range entries {
		it, ok := e.(Item)
		if !ok {
			t.Fatalf("entry %v is not an Item", e)
		}
		items = append(items, it)
	}
	return items
}

// dfDiff calls Diff with a nil-error requirement and returns the items.
func dfDiff(t *testing.T, fx *journalFixture) []Item {
	t.Helper()
	entries, err := fx.J.Diff(DiffOptions{})
	if err != nil {
		t.Fatalf("Diff = %v, want nil", err)
	}
	return dfItems(t, entries)
}

// dfRequire fails unless items are exactly want, in order, by kind, current path and original path.
func dfRequire(t *testing.T, items []Item, want ...dfWant) {
	t.Helper()
	var got []dfWant
	for _, it := range items {
		got = append(got, dfWant{it.Kind, it.Path, it.Orig})
	}
	w := make([]dfWant, len(want))
	for i, x := range want {
		if x.Orig == "" {
			x.Orig = x.Path
		}
		w[i] = x
	}
	if len(got) != len(w) {
		t.Fatalf("Diff returned %d items, want %d:\n got %v\nwant %v", len(got), len(w), got, w)
	}
	for i := range w {
		if got[i] != w[i] {
			t.Fatalf("item %d = %v, want %v\n got %v\nwant %v", i, got[i], w[i], got, w)
		}
	}
}

// dfRequireText fails unless the text of the item at path contains every one of subs.
func dfRequireText(t *testing.T, items []Item, path string, subs ...string) Item {
	t.Helper()
	for _, it := range items {
		if it.Path != path {
			continue
		}
		for _, s := range subs {
			if !strings.Contains(it.Text, s) {
				t.Fatalf("text of %q = %q, want it to contain %q", path, it.Text, s)
			}
		}
		return it
	}
	t.Fatalf("no item at %q", path)
	return Item{}
}

func TestDiffMissingOrEmptyLog(t *testing.T) {
	fx := dfNew(t)
	if got, err := fx.J.Diff(DiffOptions{}); got != nil || err != nil {
		t.Fatalf("Diff of an empty log = %v, %v, want nil, nil", got, err)
	}
	if got, err := fx.J.Diff(DiffOptions{Summarize: true}); got != nil || err != nil {
		t.Fatalf("Diff(Summarize) of an empty log = %v, %v, want nil, nil", got, err)
	}
	if err := os.Remove(filepath.Join(fx.Session, undoLogName)); err != nil {
		t.Fatal(err)
	}
	if got, err := fx.J.Diff(DiffOptions{}); got != nil || err != nil {
		t.Fatalf("Diff with no log = %v, %v, want nil, nil", got, err)
	}
	if err := fx.J.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := fx.J.Diff(DiffOptions{}); !errors.Is(err, ErrClosed) {
		t.Fatalf("Diff on a closed Journal = %v, want ErrClosed", err)
	}
}

func TestDiffModified(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "a.txt", []byte("one\ntwo\nthree\n"), 0o644)
	rbOn(t, fx).write("a.txt", "one\n2\nthree\n")
	items := dfDiff(t, fx)
	dfRequire(t, items, dfWant{Kind: KindModified, Path: "a.txt"})
	it := dfRequireText(t, items, "a.txt", "-two\n", "+2\n")
	if !strings.HasPrefix(it.Text, "--- old\n+++ new\n@@") {
		t.Fatalf("text = %q, want the labels old and new in the header", it.Text)
	}
	// No path in the header lines (Requirement 20 criterion 15), and none of the Diff_Temp_File names.
	header := strings.SplitN(it.Text, "@@", 2)[0]
	for _, bad := range []string{"a.txt", diffTempPrefix, fx.Session, fx.Project} {
		if strings.Contains(header, bad) {
			t.Fatalf("the header %q holds %q", header, bad)
		}
	}
	if it.Truncated {
		t.Fatalf("Truncated is set for a small diff")
	}
	requireNoTemps(t, fx.Session)
}

func TestDiffAdded(t *testing.T) {
	fx := dfNew(t)
	ops := rbOn(t, fx)
	ops.create("n.txt", "hello\n")
	ops.mkdir("sub")
	ops.symlink("../elsewhere", "ln")
	items := dfDiff(t, fx)
	dfRequire(t, items,
		dfWant{Kind: KindAdded, Path: "ln"},
		dfWant{Kind: KindAdded, Path: "n.txt"},
		dfWant{Kind: KindAdded, Path: "sub"},
	)
	dfRequireText(t, items, "n.txt", "--- old\n+++ new\n", "+hello\n")
	dfRequireText(t, items, "sub", "directory")
	dfRequireText(t, items, "ln", "../elsewhere")
	requireNoTemps(t, fx.Session)
}

func TestDiffRemoved(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "f", []byte("bytes"), 0o640)
	addDir(t, fx.Project, "d", 0o750)
	addSymlink(t, fx.Project, "l", "f")
	ops := rbOn(t, fx)
	ops.remove("f")
	ops.remove("d")
	ops.remove("l")
	items := dfDiff(t, fx)
	dfRequire(t, items,
		dfWant{Kind: KindRemoved, Path: "d"},
		dfWant{Kind: KindRemoved, Path: "f"},
		dfWant{Kind: KindRemoved, Path: "l"},
	)
	dfRequireText(t, items, "f", "file", "0640")
	dfRequireText(t, items, "d", "directory", "0750")
	dfRequireText(t, items, "l", "symlink", "f")
}

func TestDiffTypeChanged(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "to-dir", []byte("x"), 0o644)
	addFile(t, fx.Project, "to-link", []byte("x"), 0o644)
	addFile(t, fx.Project, "to-fifo", []byte("x"), 0o644)
	addDir(t, fx.Project, "dir-to-file", 0o755)
	ops := rbOn(t, fx)
	ops.remove("to-dir")
	ops.mkdir("to-dir")
	ops.remove("to-link")
	ops.symlink("target", "to-link")
	ops.remove("dir-to-file")
	ops.create("dir-to-file", "now a file")
	// A FIFO is made on the host, as no hook of the journal may create one.
	ops.remove("to-fifo")
	mkfifo(t, filepath.Join(fx.Project, "to-fifo"), 0o600)
	var items []Item
	if err := callWithin(t, guardTimeout, func() error {
		items = dfDiff(t, fx)
		return nil
	}); err != nil {
		t.Fatalf("Diff did not return in time (it opened the FIFO?): %v", err)
	}
	dfRequire(t, items,
		dfWant{Kind: KindTypeChanged, Path: "dir-to-file"},
		dfWant{Kind: KindTypeChanged, Path: "to-dir"},
		dfWant{Kind: KindTypeChanged, Path: "to-fifo"},
		dfWant{Kind: KindTypeChanged, Path: "to-link"},
	)
	dfRequireText(t, items, "to-dir", "file -> directory", "mode 0644 -> ")
	dfRequireText(t, items, "to-link", "file -> symlink")
	dfRequireText(t, items, "to-fifo", "file -> fifo")
	dfRequireText(t, items, "dir-to-file", "directory -> file")
}

func TestDiffFifoIsNeverOpened(t *testing.T) {
	fx := dfNew(t)
	ops := rbOn(t, fx)
	// A file that the session created and the host then replaced with a FIFO: absent at the start, a FIFO now.
	ops.create("q", "was a file")
	if err := os.Remove(filepath.Join(fx.Project, "q")); err != nil {
		t.Fatal(err)
	}
	mkfifo(t, filepath.Join(fx.Project, "q"), 0o640)
	var items []Item
	if err := callWithin(t, guardTimeout, func() error {
		items = dfDiff(t, fx)
		return nil
	}); err != nil {
		t.Fatalf("Diff did not return in time: %v", err)
	}
	dfRequire(t, items, dfWant{Kind: KindAdded, Path: "q"})
	dfRequireText(t, items, "q", "fifo")
}

func TestDiffModeChanged(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "f", []byte("same"), 0o644)
	addDir(t, fx.Project, "d", 0o755)
	ops := rbOn(t, fx)
	ops.chmod("f", 0o600)
	ops.chmod("d", 0o700)
	items := dfDiff(t, fx)
	dfRequire(t, items, dfWant{Kind: KindModeChanged, Path: "d"}, dfWant{Kind: KindModeChanged, Path: "f"})
	dfRequireText(t, items, "f", "0644", "0600")
	dfRequireText(t, items, "d", "0755", "0700")
}

func TestDiffModifiedWithModeChange(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "f", []byte("old\n"), 0o644)
	ops := rbOn(t, fx)
	ops.write("f", "new\n")
	ops.chmod("f", 0o600)
	items := dfDiff(t, fx)
	dfRequire(t, items, dfWant{Kind: KindModified, Path: "f"})
	it := dfRequireText(t, items, "f", "-old\n", "+new\n")
	first, _, _ := strings.Cut(it.Text, "\n")
	if !strings.Contains(first, "0644") || !strings.Contains(first, "0600") {
		t.Fatalf("first line %q does not state both permission values", first)
	}
}

func TestDiffRenamedFile(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "a", []byte("keep"), 0o644)
	rbOn(t, fx).rename("a", "b")
	items := dfDiff(t, fx)
	dfRequire(t, items, dfWant{Kind: KindRenamed, Path: "b", Orig: "a"})
}

func TestDiffRenamedDirectory(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "d/x", []byte("1"), 0o644)
	addFile(t, fx.Project, "d/sub/y", []byte("2"), 0o644)
	rbOn(t, fx).rename("d", "e")
	items := dfDiff(t, fx)
	dfRequire(t, items, dfWant{Kind: KindRenamed, Path: "e", Orig: "d"})
}

func TestDiffRenamedAncestorWithModifiedChild(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "d/x", []byte("one\n"), 0o644)
	addFile(t, fx.Project, "d/y", []byte("untouched"), 0o644)
	ops := rbOn(t, fx)
	ops.rename("d", "e")
	ops.write("e/x", "two\n")
	items := dfDiff(t, fx)
	dfRequire(t, items,
		dfWant{Kind: KindRenamed, Path: "e", Orig: "d"},
		dfWant{Kind: KindModified, Path: "e/x", Orig: "d/x"},
	)
	dfRequireText(t, items, "e/x", "-one\n", "+two\n")
}

func TestDiffNetZero(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "m", []byte("bytes"), 0o644)
	addFile(t, fx.Project, "r", []byte("again"), 0o644)
	addFile(t, fx.Project, "mv", []byte("moved"), 0o644)
	addDir(t, fx.Project, "dm", 0o755)
	ops := rbOn(t, fx)
	// Created, then removed.
	ops.create("tmp", "x")
	ops.remove("tmp")
	// Modified, then restored to the same bytes and bits.
	ops.write("m", "changed")
	ops.chmod("m", 0o600)
	ops.write("m", "bytes")
	ops.chmod("m", 0o644)
	// Removed, then recreated with the same bytes and bits.
	ops.remove("r")
	f, err := fx.Root.OpenFile("r", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := fx.J.Created("r"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("again"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := fx.Root.Chmod("r", 0o644); err != nil {
		t.Fatal(err)
	}
	// Renamed away and back.
	ops.rename("mv", "mv2")
	ops.rename("mv2", "mv")
	// A directory mode changed and changed back.
	ops.chmod("dm", 0o700)
	ops.chmod("dm", 0o755)
	if items := dfDiff(t, fx); len(items) != 0 {
		t.Fatalf("Diff of net-zero changes = %v, want none", items)
	}
	if len(readUndo(t, fx.J)) == 0 {
		t.Fatalf("the log is empty, so the test checked nothing")
	}
}

func TestDiffRenameOver(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "p", []byte("pee\n"), 0o644)
	addFile(t, fx.Project, "r", []byte("are\n"), 0o644)
	rbOn(t, fx).rename("r", "p")
	items := dfDiff(t, fx)
	// P is modified (it was not absent before) and R is removed. The two are not merged into a rename.
	dfRequire(t, items, dfWant{Kind: KindModified, Path: "p"}, dfWant{Kind: KindRemoved, Path: "r"})
	dfRequireText(t, items, "p", "-pee\n", "+are\n")
}

func TestDiffSymlinkIsNeverFollowed(t *testing.T) {
	fx := dfNew(t)
	// The target holds bytes that must never appear, and cannot be opened: a read of it would fail.
	addFile(t, fx.Project, "big", []byte("SECRET-TARGET-BYTES"), 0o000)
	addFifo(t, fx.Project, "pipe", 0o600)
	ops := rbOn(t, fx)
	ops.symlink("big", "to-big")
	ops.symlink("pipe", "to-pipe")
	var items []Item
	if err := callWithin(t, guardTimeout, func() error {
		items = dfDiff(t, fx)
		return nil
	}); err != nil {
		t.Fatalf("Diff did not return in time: %v", err)
	}
	dfRequire(t, items, dfWant{Kind: KindAdded, Path: "to-big"}, dfWant{Kind: KindAdded, Path: "to-pipe"})
	dfRequireText(t, items, "to-big", "big")
	dfRequireText(t, items, "to-pipe", "pipe")
	for _, it := range items {
		if strings.Contains(it.Text, "SECRET-TARGET-BYTES") {
			t.Fatalf("the text of %q holds the bytes of the target: %q", it.Path, it.Text)
		}
	}

	// A symlink whose target changed is a modification that states the target and never reads it.
	addSymlink(t, fx.Project, "old-link", "first")
	ops.remove("old-link")
	ops.symlink("second", "old-link")
	items = dfDiff(t, fx)
	dfRequireText(t, items, "old-link", "first", "second")
	for _, it := range items {
		if it.Path == "old-link" && it.Kind != KindModified {
			t.Fatalf("a retargeted symlink is %q, want modified", it.Kind)
		}
	}
}

func TestDiffSymlinkSwappedIntoAMiddleComponent(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "d/f", []byte("before"), 0o644)
	addFile(t, fx.Project, "ok", []byte("fine"), 0o644)
	addFile(t, fx.Base, "elsewhere/f", []byte("OUTSIDE"), 0o644)
	ops := rbOn(t, fx)
	ops.write("d/f", "after")
	ops.write("ok", "fine!")
	// The host swaps the directory for a symlink after the records were made.
	if err := os.Rename(filepath.Join(fx.Project, "d"), filepath.Join(fx.Project, "d-moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(fx.Base, "elsewhere"), filepath.Join(fx.Project, "d")); err != nil {
		t.Fatal(err)
	}
	entries, err := fx.J.Diff(DiffOptions{})
	if !errors.Is(err, capfs.ErrSymlink) {
		t.Fatalf("Diff error = %v, want one that wraps capfs.ErrSymlink", err)
	}
	items := dfItems(t, entries)
	dfRequire(t, items, dfWant{Kind: KindNotCompared, Path: "d/f"}, dfWant{Kind: KindModified, Path: "ok"})
	if strings.Contains(items[0].Text, "OUTSIDE") {
		t.Fatalf("the text reads through the symlink: %q", items[0].Text)
	}
	requireNoTemps(t, fx.Session)
}

func TestDiffPathBehindASymlinkThatWasAbsentAtTheStart(t *testing.T) {
	fx := dfNew(t)
	ops := rbOn(t, fx)
	ops.mkdir("d")
	ops.create("d/f", "created by the session")
	// The session removes what it made and puts a symlink where the directory was: the tree differs at "d" only.
	ops.remove("d/f")
	ops.remove("d")
	ops.symlink("elsewhere", "d")
	entries, err := fx.J.Diff(DiffOptions{})
	if err != nil {
		t.Fatalf("Diff = %v, want nil: d/f was absent at the start and is absent now", err)
	}
	dfRequire(t, dfItems(t, entries), dfWant{Kind: KindAdded, Path: "d"})
}

func TestDiffSideOverTheCap(t *testing.T) {
	fx := dfNew(t)
	rec := filepath.Join(t.TempDir(), "record.json")
	withStandIn(t)
	addFile(t, fx.Project, "big", []byte("record "+rec+"\n"), 0o644)
	addFile(t, fx.Project, "small", []byte("record "+rec+"\n"), 0o644)
	ops := rbOn(t, fx)
	over := strings.Repeat("x", diffSideCap+1)
	ops.write("big", over)
	ops.write("small", "other")
	// A file over the cap that was written back with the same bytes is not a difference at all.
	addFile(t, fx.Project, "same-big", []byte(over), 0o644)
	ops.write("same-big", over)
	items := dfDiff(t, fx)
	dfRequire(t, items, dfWant{Kind: KindNotCompared, Path: "big"}, dfWant{Kind: KindModified, Path: "small"})
	dfRequireText(t, items, "big", "larger")
	// The tool ran once, for "small" only: the record file names the bytes of the old side of that run.
	raw, err := os.ReadFile(rec)
	if err != nil {
		t.Fatalf("the tool did not run for the small file: %v", err)
	}
	if strings.Contains(string(raw), "xxxxxxxx") {
		t.Fatalf("the tool saw the over-cap bytes")
	}
	requireNoTemps(t, fx.Session)
}

func TestDiffToolFailureIsNotComparedWithAnError(t *testing.T) {
	for name, set := range map[string]func(t *testing.T){
		"cannot start": func(t *testing.T) { withDiffTool(t, filepath.Join(t.TempDir(), "missing")) },
		"exit 2":       func(t *testing.T) { withStandIn(t) },
	} {
		t.Run(name, func(t *testing.T) {
			fx := dfNew(t)
			addFile(t, fx.Project, "a", []byte("exit 2\n"), 0o644)
			addFile(t, fx.Project, "b", []byte("exit 2\n"), 0o644)
			set(t)
			ops := rbOn(t, fx)
			ops.write("a", "changed")
			ops.mkdir("dir") // an item that needs no tool run
			entries, err := fx.J.Diff(DiffOptions{})
			if err == nil {
				t.Fatalf("Diff error = nil, want an error")
			}
			items := dfItems(t, entries)
			dfRequire(t, items, dfWant{Kind: KindNotCompared, Path: "a"}, dfWant{Kind: KindAdded, Path: "dir"})
			if items[0].Text == "" {
				t.Fatalf("the not-compared item has no reason")
			}
			if strings.Contains(err.Error(), standInStderr) {
				t.Fatalf("the tool's stderr is in the error: %v", err)
			}
			requireNoTemps(t, fx.Session)
		})
	}
}

func TestDiffMissingPreImageIsNotComparedWithAnError(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "a", []byte("original bytes"), 0o644)
	rbOn(t, fx).write("a", "x")
	recs := readUndo(t, fx.J)
	if err := os.Remove(filepath.Join(fx.Session, preDirName, preName(*recs[0].Pre))); err != nil {
		t.Fatal(err)
	}
	entries, err := fx.J.Diff(DiffOptions{})
	if !errors.Is(err, ErrPreImage) {
		t.Fatalf("Diff error = %v, want one that wraps ErrPreImage", err)
	}
	dfRequire(t, dfItems(t, entries), dfWant{Kind: KindNotCompared, Path: "a"})
}

func TestDiffChangesNothing(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "a", []byte("one\n"), 0o644)
	addFile(t, fx.Project, "d/x", []byte("x"), 0o644)
	ops := rbOn(t, fx)
	ops.write("a", "two\n")
	ops.rename("d", "e")
	ops.create("new", "n")
	beforeTree, beforeSession := snapshotTree(t, fx.Base), snapshotSession(t, fx.Session)
	for _, opts := range []DiffOptions{{}, {Summarize: true}} {
		if _, err := fx.J.Diff(opts); err != nil {
			t.Fatalf("Diff(%+v) = %v", opts, err)
		}
		requireEqualSnapshots(t, "the project and its siblings", beforeTree, snapshotTree(t, fx.Base))
		requireEqualSnapshots(t, "the Session_Dir", beforeSession, snapshotSession(t, fx.Session))
	}
}

func TestDiffOrigEqualsPathWithoutRename(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "a", []byte("1"), 0o644)
	addFile(t, fx.Project, "b", []byte("1"), 0o644)
	addFile(t, fx.Project, "c", []byte("1"), 0o644)
	addDir(t, fx.Project, "d", 0o755)
	ops := rbOn(t, fx)
	ops.write("a", "2")
	ops.remove("b")
	ops.chmod("c", 0o600)
	ops.chmod("d", 0o700)
	ops.create("e", "new")
	ops.symlink("t", "f")
	items := dfDiff(t, fx)
	if len(items) != 6 {
		t.Fatalf("Diff returned %d items, want 6: %v", len(items), items)
	}
	for _, it := range items {
		if it.Path == "" || it.Orig == "" || it.Path != it.Orig {
			t.Fatalf("item %+v: Path and Orig must both be set and equal when no rename moved the entry", it)
		}
	}
}

func TestDiffAfterRetire(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "a", []byte("one"), 0o644)
	ops := rbOn(t, fx)
	ops.write("a", "two")
	if items := dfDiff(t, fx); len(items) != 1 {
		t.Fatalf("Diff before Rollback = %v, want one item", items)
	}
	if err := fx.J.Rollback(); err != nil {
		t.Fatalf("Rollback = %v", err)
	}
	if got, err := fx.J.Diff(DiffOptions{}); got != nil || err != nil {
		t.Fatalf("Diff after a Retire = %v, %v, want nil, nil", got, err)
	}
	// The next hook writes to the new log, and Diff reports from there on.
	ops.write("a", "three")
	dfRequire(t, dfDiff(t, fx), dfWant{Kind: KindModified, Path: "a"})
}

func TestDiffRunsOnALatchedJournal(t *testing.T) {
	fx := dfNew(t)
	addFile(t, fx.Project, "a", []byte("one"), 0o644)
	addFile(t, fx.Project, "b", []byte("one"), 0o644)
	ops := rbOn(t, fx)
	ops.write("a", "two")
	hkFailNextWrite(fx)
	if err := fx.J.BeforeModify("b"); err == nil {
		t.Fatalf("BeforeModify with a failing write = nil, want an error")
	}
	if err := fx.J.BeforeModify("b"); err == nil {
		t.Fatalf("the Journal did not latch")
	}
	dfRequire(t, dfDiff(t, fx), dfWant{Kind: KindModified, Path: "a"})
}

func TestDiffSummarizeMode(t *testing.T) {
	permit, err := policy.Parse([]byte("package_outputs = [\"node_modules\", \"vendor\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	fx := dfNew(t, journalOpts{permit: &permit})
	withStandIn(t)
	recIn := filepath.Join(t.TempDir(), "in-tree.json")
	recOut := filepath.Join(t.TempDir(), "outside.json")
	addFile(t, fx.Project, "node_modules/m/index.js", []byte("record "+recIn+"\n"), 0o644)
	addFile(t, fx.Project, "src/a.go", []byte("record "+recOut+"\n"), 0o644)
	ops := rbOn(t, fx)
	ops.write("node_modules/m/index.js", "changed")
	ops.create("node_modules/n.js", "n")
	ops.mkdir("a")
	ops.create("a/vendor-x", "v") // not a tree: the name is vendor-x
	ops.write("src/a.go", "changed")

	// Off: an item for every entry, and the tool runs for both modified files.
	entries, err := fx.J.Diff(DiffOptions{})
	if err != nil {
		t.Fatalf("Diff = %v", err)
	}
	items := dfItems(t, entries)
	dfRequire(t, items,
		dfWant{Kind: KindAdded, Path: "a"},
		dfWant{Kind: KindAdded, Path: "a/vendor-x"},
		dfWant{Kind: KindModified, Path: "node_modules/m/index.js"},
		dfWant{Kind: KindAdded, Path: "node_modules/n.js"},
		dfWant{Kind: KindModified, Path: "src/a.go"},
	)
	for _, rec := range []string{recIn, recOut} {
		if _, err := os.Stat(rec); err != nil {
			t.Fatalf("the tool did not run with Summarize off: %v", err)
		}
		_ = os.Remove(rec)
	}

	// On: one Summary for the tree, the other items unchanged, and no tool run for an entry in the tree.
	entries, err = fx.J.Diff(DiffOptions{Summarize: true})
	if err != nil {
		t.Fatalf("Diff(Summarize) = %v", err)
	}
	var got []string
	for _, e := range entries {
		switch v := e.(type) {
		case Summary:
			if v.Tree != "node_modules" || v.Added != 1 || v.Other != 1 || v.Removed != 0 || v.Renamed != 0 {
				t.Fatalf("summary = %+v", v)
			}
			got = append(got, "summary:"+v.Tree)
		case Item:
			got = append(got, string(v.Kind)+":"+v.Path)
		}
	}
	want := []string{"added:a", "added:a/vendor-x", "summary:node_modules", "modified:src/a.go"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("entries = %v, want %v", got, want)
	}
	if _, err := os.Stat(recIn); err == nil {
		t.Fatalf("the tool ran for an entry inside a Package_Output_Tree")
	}
	if _, err := os.Stat(recOut); err != nil {
		t.Fatalf("the tool did not run for an entry outside the tree: %v", err)
	}
	requireNoTemps(t, fx.Session)
}
