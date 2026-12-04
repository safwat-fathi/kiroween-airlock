//go:build darwin

package journal

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"reflect"
	"sort"
	"strings"
	"syscall"
	"testing"

	"pgregory.net/rapid"

	"airlock/internal/capfs"
	"airlock/internal/quota"
)

// Property 22 checks Requirement 14.5: BeforeRename(src, dst) behaves exactly as BeforeRemove(dst) alone, whatever src
// is, also when src equals dst or src does not exist.
//
// Each check builds one tree description (1 to 12 entries, 1 to 3 levels deep: files with content, directories with
// children, symlinks, and now and then a FIFO) and materialises it twice, in two separate base directories. Twin A and
// twin B each get their own Journal with the same permit and an equal fresh budget: nil, or quota.New(limit) with one
// limit and two separate Budget values. A run of 1 to 20 operations then goes to both twins. A "rename" operation calls
// A.BeforeRename(src, dst) and B.BeforeRemove(dst). An "other" operation (BeforeModify or Created) goes to both twins
// unchanged and varies the Entry_State, so that a rename lands on entries that are none, saved or created, and on
// directories with states below them. The project is never changed by a hook, so which paths exist is known from the
// tree description for the whole check.
//
// After every operation the test requires:
//
//   - the two errors fall in the same class: both nil, or both wrap the same set of sentinels (quota.ErrFull,
//     ErrUnsupportedType, fs.ErrNotExist, the capfs sentinels, ENOTDIR); an error that matches no sentinel must have
//     the same text once the name of the hook is ignored;
//   - the two session snapshots are equal (undo.jsonl bytes and the pre/ listing: names, sizes and SHA-256 of the
//     bytes), and so are the decoded records, which the two twins write with identical relative paths;
//   - the two state tries (dumpState) are equal;
//   - the two budgets report the same Remaining and the same limited flag;
//   - the number of Write and Sync calls on the undo descriptor and of Pre_Image fsyncs is the same;
//   - both project trees are unchanged since the start (and so equal to each other).
//
// The comparison alone would pass if both hooks did nothing. So, for a rename, the test also checks twin A against
// Requirement 14: a nil return appends exactly one remove record for dst when dst exists and its state is not created,
// and no record otherwise, and leaves no state at dst or below it; an error appends no record.
//
// The run counts the cases that the property depends on and fails when one was never reached. Every name here starts
// with "br", so it cannot collide with the other test files of the package.

// brKind is the type of a tree entry.
type brKind int

const (
	brFile brKind = iota
	brDir
	brSymlink
	brFifo
)

// brEntry is one entry of a generated tree.
type brEntry struct {
	path   string      // slash-separated, relative to the project
	kind   brKind      //
	data   []byte      // brFile
	mode   os.FileMode // brFile and brDir
	target string      // brSymlink: a relative target, never followed
}

// brTree is a generated tree. The parent of an entry always comes before it in entries.
type brTree struct {
	entries []brEntry
	idx     map[string]int // path -> index in entries
	kids    map[string]int // directory path -> number of direct children
}

func (t *brTree) get(path string) (brEntry, bool) {
	i, ok := t.idx[path]
	if !ok {
		return brEntry{}, false
	}
	return t.entries[i], true
}

// paths returns the paths of the entries whose kind passes keep, in tree order.
func (t *brTree) paths(keep func(brKind) bool) []string {
	var out []string
	for _, e := range t.entries {
		if keep(e.kind) {
			out = append(out, e.path)
		}
	}
	return out
}

func brJoin(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}

// brNames is the alphabet of tree names. The names of absent entries come from brAbsentNames, so an absent path never
// collides with an entry. All names are lower-case ASCII, because APFS is case-insensitive.
var (
	brNames       = []string{"a", "b", "c", "d", "e", "f"}
	brAbsentNames = []string{"x", "y", "z"}
)

// brInvalidPaths are paths that capfs refuses with its own sentinel. Both twins must refuse them the same way, and a
// rename must ignore an invalid src.
var brInvalidPaths = []string{"", "..", "../x", "/x", "a//b", "a/./b", "a/..", "a\x00b"}

// brDrawTree draws a tree of 1 to 12 entries that are at most 3 components deep.
func brDrawTree(rt *rapid.T) *brTree {
	tree := &brTree{idx: map[string]int{}, kids: map[string]int{}}
	dirs := []string{""} // directories that may take children; "" is the project root
	kindGen := rapid.SampledFrom([]brKind{
		brFile, brFile, brFile, brFile, brFile, brFile, brFile, brFile,
		brDir, brDir, brDir, brDir, brDir,
		brSymlink, brSymlink, brSymlink,
		brFifo, brFifo,
	})
	fileMode := rapid.SampledFrom([]os.FileMode{0o600, 0o640, 0o644, 0o444})
	dirMode := rapid.SampledFrom([]os.FileMode{0o700, 0o750, 0o755})
	dataGen := rapid.OneOf(
		rapid.Just([]byte{}),
		rapid.SliceOfN(rapid.Byte(), 1, 40),
		rapid.SliceOfN(rapid.Byte(), 1, 40),
	)
	targetGen := rapid.SampledFrom([]string{"a", "b/c", "../a", "missing", "d/e"})

	n := rapid.IntRange(1, 12).Draw(rt, "entry count")
	for i := 0; i < n; i++ {
		parent := dirs[rapid.IntRange(0, len(dirs)-1).Draw(rt, "parent")]
		var free []string
		for _, name := range brNames {
			if _, used := tree.idx[brJoin(parent, name)]; !used {
				free = append(free, name)
			}
		}
		if len(free) == 0 {
			continue
		}
		e := brEntry{path: brJoin(parent, rapid.SampledFrom(free).Draw(rt, "name")), kind: kindGen.Draw(rt, "kind")}
		switch e.kind {
		case brFile:
			e.data, e.mode = dataGen.Draw(rt, "data"), fileMode.Draw(rt, "file mode")
		case brDir:
			e.mode = dirMode.Draw(rt, "dir mode")
			if strings.Count(e.path, "/")+1 < 3 {
				dirs = append(dirs, e.path)
			}
		case brSymlink:
			e.target = targetGen.Draw(rt, "symlink target")
		}
		tree.idx[e.path] = len(tree.entries)
		tree.entries = append(tree.entries, e)
		tree.kids[parent]++
	}
	return tree
}

// brMaterialise builds tree below project.
func brMaterialise(tb rapid.TB, project string, tree *brTree) {
	tb.Helper()
	for _, e := range tree.entries {
		switch e.kind {
		case brFile:
			addFile(tb, project, e.path, e.data, e.mode)
		case brDir:
			addDir(tb, project, e.path, e.mode)
		case brSymlink:
			addSymlink(tb, project, e.path, e.target)
		case brFifo:
			addFifo(tb, project, e.path, 0o600)
		}
	}
}

// brDrawLimit draws the budget limit of both twins. 0 means unlimited (quota.New returns nil). A limited budget is
// either tight (one copy of some file fits and two do not, so a second save of that file is refused) or drawn around the
// total size of the files, so that ErrFull comes up within a run of a few operations.
func brDrawLimit(rt *rapid.T, tree *brTree) int64 {
	total := 0
	var sizes []int
	for _, e := range tree.entries {
		if e.kind == brFile {
			total += len(e.data)
			if len(e.data) > 0 {
				sizes = append(sizes, len(e.data))
			}
		}
	}
	switch rapid.IntRange(0, 4).Draw(rt, "budget kind") {
	case 0, 1:
		return 0
	case 2:
		if len(sizes) > 0 {
			s := sizes[rapid.IntRange(0, len(sizes)-1).Draw(rt, "tight file")]
			return int64(rapid.IntRange(s, 2*s-1).Draw(rt, "tight limit"))
		}
		return int64(rapid.IntRange(1, 16).Draw(rt, "small limit"))
	case 3:
		return int64(rapid.IntRange(1, total+8).Draw(rt, "limit near the total"))
	default:
		return int64(rapid.IntRange(1, 2*total+40).Draw(rt, "large limit"))
	}
}

// brStatePaths returns the paths that j holds a state for, in byte order, so that a draw from them replays.
func brStatePaths(j *Journal) []string {
	m := dumpState(j)
	out := make([]string, 0, len(m))
	for p := range m {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// brHasStateBelow reports whether j holds a state for a path below dir.
func brHasStateBelow(j *Journal, dir string) bool {
	for p := range dumpState(j) {
		if strings.HasPrefix(p, dir+"/") {
			return true
		}
	}
	return false
}

// brDrawPath draws a path and the name of the category it came from. withState are the paths that currently hold an
// Entry_State. same, when not empty, makes the category "same" available, which returns same (a src equal to dst).
func brDrawPath(rt *rapid.T, label string, tree *brTree, withState []string, same string) (path, cat string) {
	cats := []string{"existing", "existing", "existing", "existing", "existing", "absent", "absent", "invalid"}
	var nested []string
	for _, p := range withState {
		if strings.Contains(p, "/") {
			nested = append(nested, p)
		}
	}
	blockers := tree.paths(func(k brKind) bool { return k != brDir })
	if len(withState) > 0 {
		cats = append(cats, "state", "state", "state", "state")
	}
	if len(nested) > 0 {
		cats = append(cats, "ancestor", "ancestor")
	}
	if len(blockers) > 0 {
		cats = append(cats, "through")
	}
	if same != "" {
		cats = append(cats, "same", "same", "same", "same")
	}
	cat = rapid.SampledFrom(cats).Draw(rt, label+" category")

	switch cat {
	case "existing":
		return tree.entries[rapid.IntRange(0, len(tree.entries)-1).Draw(rt, label+" entry")].path, cat
	case "state":
		return rapid.SampledFrom(withState).Draw(rt, label+" state path"), cat
	case "ancestor":
		comps := strings.Split(rapid.SampledFrom(nested).Draw(rt, label+" nested state path"), "/")
		return strings.Join(comps[:rapid.IntRange(1, len(comps)-1).Draw(rt, label+" ancestor depth")], "/"), cat
	case "through":
		// A path below a symlink (capfs refuses it with ErrSymlink) or below a file or FIFO (ENOTDIR).
		return rapid.SampledFrom(blockers).Draw(rt, label+" blocker") + "/x", cat
	case "invalid":
		return rapid.SampledFrom(brInvalidPaths).Draw(rt, label+" invalid path"), cat
	case "same":
		return same, cat
	default: // "absent"
		parents := append([]string{""}, tree.paths(func(k brKind) bool { return k == brDir })...)
		p := brJoin(rapid.SampledFrom(parents).Draw(rt, label+" parent"), rapid.SampledFrom(brAbsentNames).Draw(rt, label+" absent name"))
		if rapid.IntRange(0, 3).Draw(rt, label+" deeper") == 0 {
			p = brJoin(p, "y") // the parent is absent too
		}
		return p, "absent"
	}
}

// brSentinels are the error classes that the two twins must agree on.
var brSentinels = []struct {
	name   string
	target error
}{
	{"ErrFull", quota.ErrFull},
	{"ErrUnsupportedType", ErrUnsupportedType},
	{"ErrNotExist", fs.ErrNotExist},
	{"ErrSymlink", capfs.ErrSymlink},
	{"ErrEscapes", capfs.ErrEscapes},
	{"ErrInvalidPath", capfs.ErrInvalidPath},
	{"ErrClosed", ErrClosed},
	{"ErrPreImage", ErrPreImage},
	{"ENOTDIR", syscall.ENOTDIR},
	{"EACCES", syscall.EACCES},
}

// brErrClass names the class of err: "nil", the sentinels it wraps joined with "+", or "other".
func brErrClass(err error) string {
	if err == nil {
		return "nil"
	}
	var names []string
	for _, s := range brSentinels {
		if errors.Is(err, s.target) {
			names = append(names, s.name)
		}
	}
	if len(names) == 0 {
		return "other"
	}
	return strings.Join(names, "+")
}

// brErrText is the text of err with the name of the hook removed, for errors that match no sentinel.
func brErrText(err error) string {
	return strings.ReplaceAll(err.Error(), "before rename", "before remove")
}

// brUndoType maps a tree kind to the entry type of an undo record.
func brUndoType(k brKind) string {
	switch k {
	case brFile:
		return undoTypeFile
	case brDir:
		return undoTypeDir
	case brSymlink:
		return undoTypeSymlink
	default:
		return ""
	}
}

// brRequiredCoverage are the cases that the run must reach at least once.
var brRequiredCoverage = []string{
	"src == dst",
	"src absent",
	"dst absent",
	"dst file",
	"dst symlink",
	"dst directory with children",
	"dst FIFO refused",
	"dst below a symlink refused",
	"dst created state: no record",
	"dst saved state: saved again",
	"dst subtree held state",
	"ErrFull",
}

// brOpKind is the kind of one generated operation.
type brOpKind int

const (
	brRename brOpKind = iota
	brModify
	brCreated
)

// Feature: quota-audit-journal, Property 22: BeforeRename is BeforeRemove of the target
//
// **Validates: Requirements 14.5**
func TestProp22BeforeRenameIsBeforeRemove(t *testing.T) {
	isolateEnv(t)
	sc := noSync(t)
	outer := t.TempDir()
	cov := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		tree := brDrawTree(rt)
		limit := brDrawLimit(rt, tree)
		budA, budB := quota.New(limit), quota.New(limit)
		a := newJournalIn(rt, freshDir(rt, outer), journalOpts{budget: budA, noUndoSync: true})
		b := newJournalIn(rt, freshDir(rt, outer), journalOpts{budget: budB, noUndoSync: true})
		brMaterialise(rt, a.Project, tree)
		brMaterialise(rt, b.Project, tree)
		initial := snapshotTree(rt, a.Project)
		requireEqualSnapshots(rt, "project of twin B against twin A at the start", initial, snapshotTree(rt, b.Project))

		var trail []string
		fatal := func(format string, args ...any) {
			rt.Helper()
			rt.Fatalf("%s\noperations so far:\n  %s", fmt.Sprintf(format, args...), strings.Join(trail, "\n  "))
		}

		opGen := rapid.SampledFrom([]brOpKind{brRename, brRename, brRename, brRename, brRename, brRename, brModify, brModify, brCreated, brCreated})
		nOps := rapid.IntRange(1, 20).Draw(rt, "operation count")
		recsBefore := readUndo(rt, a.J)

		for i := 0; i < nOps; i++ {
			withState := brStatePaths(a.J)
			var (
				errA, errB     error
				dA, dB         int
				src, dst, desc string
				srcCat, dstCat string
				entry          brEntry
				exists         bool
				stateBefore    entryState
				heldBelow      bool
				isRename       bool
			)

			switch opGen.Draw(rt, "operation") {
			case brRename:
				isRename = true
				dst, dstCat = brDrawPath(rt, "dst", tree, withState, "")
				src, srcCat = brDrawPath(rt, "src", tree, withState, dst)
				entry, exists = tree.get(dst)
				stateBefore = stateOf(a.J, dst)
				heldBelow = brHasStateBelow(a.J, dst)
				desc = fmt.Sprintf("BeforeRename(%q, %q) on A, BeforeRemove(%q) on B  [src %s, dst %s, dst state %d]", src, dst, dst, srcCat, dstCat, stateBefore)

				n0 := sc.Count()
				errA = callWithin(rt, guardTimeout, func() error { return a.J.BeforeRename(src, dst) })
				dA = sc.Count() - n0
				n1 := sc.Count()
				errB = callWithin(rt, guardTimeout, func() error { return b.J.BeforeRemove(dst) })
				dB = sc.Count() - n1
			case brModify:
				p, cat := brDrawPath(rt, "path", tree, withState, "")
				desc = fmt.Sprintf("BeforeModify(%q) on both  [%s]", p, cat)
				n0 := sc.Count()
				errA = callWithin(rt, guardTimeout, func() error { return a.J.BeforeModify(p) })
				dA = sc.Count() - n0
				n1 := sc.Count()
				errB = callWithin(rt, guardTimeout, func() error { return b.J.BeforeModify(p) })
				dB = sc.Count() - n1
			default:
				p, cat := brDrawPath(rt, "path", tree, withState, "")
				desc = fmt.Sprintf("Created(%q) on both  [%s]", p, cat)
				n0 := sc.Count()
				errA = callWithin(rt, guardTimeout, func() error { return a.J.Created(p) })
				dA = sc.Count() - n0
				n1 := sc.Count()
				errB = callWithin(rt, guardTimeout, func() error { return b.J.Created(p) })
				dB = sc.Count() - n1
			}
			trail = append(trail, fmt.Sprintf("%d: %s -> A %s %v, B %s %v", i+1, desc, brErrClass(errA), errA, brErrClass(errB), errB))

			// The two twins must agree on everything that is observable.
			if ca, cb := brErrClass(errA), brErrClass(errB); ca != cb {
				fatal("the errors fall in different classes: A %s (%v), B %s (%v)", ca, errA, cb, errB)
			} else if ca == "other" && brErrText(errA) != brErrText(errB) {
				fatal("the errors that match no sentinel differ: A %q, B %q", errA, errB)
			}
			if dA != dB {
				fatal("pre-image fsyncs: A made %d, B made %d", dA, dB)
			}
			sessA, sessB := snapshotSession(rt, a.Session), snapshotSession(rt, b.Session)
			if msg := equalSnapshots(sessA, sessB); msg != "" {
				fatal("the undo log or pre/ differ (A against B):\n%s", msg)
			}
			recsA, recsB := readUndo(rt, a.J), readUndo(rt, b.J)
			if !reflect.DeepEqual(recsA, recsB) {
				fatal("the decoded undo records differ:\n   A %+v\n   B %+v", recsA, recsB)
			}
			stA, stB := dumpState(a.J), dumpState(b.J)
			if !maps.Equal(stA, stB) {
				fatal("the state tries differ:\n   A %v\n   B %v", stA, stB)
			}
			remA, limA := budA.Remaining()
			remB, limB := budB.Remaining()
			if remA != remB || limA != limB {
				fatal("the budgets differ: A %d (limited %v), B %d (limited %v)", remA, limA, remB, limB)
			}
			if a.Undo.Writes() != b.Undo.Writes() || a.Undo.Syncs() != b.Undo.Syncs() {
				fatal("calls on the undo descriptor differ: A %d writes and %d syncs, B %d writes and %d syncs",
					a.Undo.Writes(), a.Undo.Syncs(), b.Undo.Writes(), b.Undo.Syncs())
			}
			if msg := equalSnapshots(initial, snapshotTree(rt, a.Project)); msg != "" {
				fatal("the project of twin A changed:\n%s", msg)
			}
			if msg := equalSnapshots(initial, snapshotTree(rt, b.Project)); msg != "" {
				fatal("the project of twin B changed:\n%s", msg)
			}

			if isRename {
				// Guard against two twins that both do nothing: twin A must also meet Requirement 14.
				added := recsA[len(recsBefore):]
				switch {
				case errA != nil:
					if len(added) != 0 {
						fatal("BeforeRename returned an error but appended %d records", len(added))
					}
				case exists && stateBefore != stateCreated:
					if len(added) != 1 || added[0].Kind != undoKindRemove || added[0].Path != dst || added[0].Type != brUndoType(entry.kind) {
						fatal("BeforeRename of an existing entry that is not created must append one remove record for %q; got %+v", dst, added)
					}
				default:
					if len(added) != 0 {
						fatal("BeforeRename of an absent or created entry must append no record; got %+v", added)
					}
				}
				if errA == nil && (stateOf(a.J, dst) != stateNone || brHasStateBelow(a.J, dst)) {
					fatal("BeforeRename returned nil but %q or an entry below it still holds a state", dst)
				}

				count := func(name string, cond bool) {
					if cond {
						cov[name]++
					}
				}
				count("src == dst", src == dst)
				count("src absent", srcCat == "absent")
				count("dst absent", dstCat == "absent" && !exists)
				count("dst file", exists && entry.kind == brFile && errA == nil)
				count("dst symlink", exists && entry.kind == brSymlink && errA == nil)
				count("dst directory with children", exists && entry.kind == brDir && tree.kids[dst] > 0 && errA == nil)
				count("dst FIFO refused", exists && entry.kind == brFifo && errors.Is(errA, ErrUnsupportedType))
				count("dst below a symlink refused", dstCat == "through" && errors.Is(errA, capfs.ErrSymlink))
				count("dst created state: no record", exists && stateBefore == stateCreated && errA == nil)
				count("dst saved state: saved again", exists && stateBefore == stateSaved && errA == nil)
				count("dst subtree held state", heldBelow && errA == nil)
				count("ErrFull", errors.Is(errA, quota.ErrFull))
			}
			recsBefore = recsA
		}
	})

	for _, k := range brRequiredCoverage {
		if cov[k] == 0 {
			t.Errorf("the run never reached %q; coverage: %v", k, cov)
		}
	}
}
