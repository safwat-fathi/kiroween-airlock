//go:build darwin

package journal

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
	"pgregory.net/rapid"

	"airlock/internal/quota"
)

// Property 24 checks the stale-state rule of Requirement 15.7: when entry A is renamed over entry B, B does not keep
// the Entry_State it held before. After the rename the entry at B is A's file, and it is tracked exactly when A was.
// The next BeforeModify of B therefore takes bytes from the Pre_Image_Budget exactly when A's Entry_State before the
// rename was none, whatever B's state was (none, saved or created).
//
// A check builds a fresh journal with a limited budget and one scenario. Two kinds of scenario run:
//
//	file target       A and B are regular files of 1 to 512 bytes (same size or not) at random paths: siblings, or in
//	                  different directories, one to three components deep.
//	directory target  A and B are directories. B holds up to four files (x, y, s/x, s/y) in the states none, saved
//	                  or created, and a state of its own. A holds files with the same names, each in a state of its
//	                  own. B's files are then removed from the disk behind the journal's back, so that the state
//	                  trie still holds their states (the stale state) and B is an empty directory that the real
//	                  rename(2) can replace. A then moves over B.
//
// The sequence is either the production one, BeforeRename(A, B), then os.Rename, then Renamed(A, B), or Renamed alone
// after os.Rename. BeforeRename is BeforeRemove of B, so it saves B's old bytes in a fresh Pre_Image when B is a file
// and is not created, and then drops B's state, and the test checks that drop before the rename happens: through the
// state dump always, and in half of the full sequences through a BeforeModify of B between BeforeRename and the
// rename, which must save B's old bytes again because B is untracked by then. Renamed then moves A's state to B.
//
// After the rename the test calls BeforeModify for B (and, for a directory, for every file A brought along) and
// observes through the budget's Remaining, the pre/ listing and the undo log whether it saved:
//
//   - A was saved or created: Remaining does not change, no Pre_Image is made and no record is appended;
//   - A was none: Remaining drops by the size of the file now at B, a new Pre_Image holds the bytes now at B (A's
//     old bytes, not B's), and one modify record names B.
//
// A model of the Entry_State of every path, written here with maps and without the trie, predicts the state after
// every call and the budget's Remaining. The test compares dumpState and Remaining with it after every step. A
// replaced directory's stale children must be gone: BeforeModify of one that A does not bring along must fail with
// fs.ErrNotExist (it examines the entry) instead of returning nil because of a leftover state.
//
// The coverage table counts the cases the property depends on and fails when one was never reached. Every name here
// starts with "ss".

const (
	ssBudget  = 1 << 20 // limited, so Remaining is observable, and far above what one check spends
	ssMaxData = 512     // largest file in the file scenario
	ssMaxKid  = 64      // largest file in the directory scenario
)

var (
	// ssNames is the alphabet of path components: lower-case ASCII, because APFS is case-insensitive.
	ssNames = []string{"a", "b", "c"}

	// ssKidPool holds the files a directory may carry. "s" is always a directory, never a file.
	ssKidPool = []string{"x", "y", "s/x", "s/y"}

	ssStates      = []entryState{stateNone, stateSaved, stateCreated}
	ssStaleStates = []entryState{stateNone, stateSaved, stateSaved, stateCreated} // B's files: saved is the focus
	ssSrcStates   = []entryState{stateNone, stateNone, stateSaved, stateCreated}  // A's files: none is the focus
)

// ssName names an entry state in a message.
func ssName(st entryState) string {
	switch st {
	case stateNone:
		return "none"
	case stateSaved:
		return "saved"
	case stateCreated:
		return "created"
	default:
		return fmt.Sprintf("entryState(%d)", st)
	}
}

// ssFmt renders a state dump with sorted keys.
func ssFmt(m map[string]entryState) string {
	keys := slices.Sorted(maps.Keys(m))
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%q:%s", k, ssName(m[k]))
	}
	return "{" + strings.Join(parts, " ") + "}"
}

// ssRec renders an undo record in a message.
func ssRec(r undoRecord) string {
	s := fmt.Sprintf("{%s %q type=%q", r.Kind, r.Path, r.Type)
	if r.From != "" || r.To != "" {
		s += fmt.Sprintf(" from=%q to=%q", r.From, r.To)
	}
	if r.Size != nil {
		s += fmt.Sprintf(" size=%d", *r.Size)
	}
	if r.Pre != nil {
		s += fmt.Sprintf(" pre=%d", *r.Pre)
	}
	return s + "}"
}

func ssRecs(rs []undoRecord) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = ssRec(r)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// ssUnder reports whether p is root or a path below it.
func ssUnder(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

// ---------------------------------------------------------------------------------------------------------------------
// The model
// ---------------------------------------------------------------------------------------------------------------------

// ssModel is what the journal must hold: the Entry_State of every path that has one, and the budget's Remaining. It
// follows the rules of Requirements 13.9, 14.1, 14.2, 14.4 and 15.4 with a flat map, so it shares no code with the
// trie.
type ssModel struct {
	st        map[string]entryState // none is omitted
	remaining int64
}

// dropUnder forgets the state of root and of every path below it.
func (m *ssModel) dropUnder(root string) {
	for p := range m.st {
		if ssUnder(p, root) {
			delete(m.st, p)
		}
	}
}

// modify models BeforeModify of an existing entry of the given size and reports whether it saves.
func (m *ssModel) modify(path string, size int64) (saves bool) {
	if m.st[path] != stateNone {
		return false
	}
	m.remaining -= size
	m.st[path] = stateSaved
	return true
}

// created models Created of an existing entry.
func (m *ssModel) created(path string) { m.st[path] = stateCreated }

// beforeRemove models BeforeRemove (and so BeforeRename) of an existing entry of the given size. It saves unless the
// entry is created, and it drops the state of the entry and of everything below it.
func (m *ssModel) beforeRemove(path string, size int64) (saves bool) {
	saves = m.st[path] != stateCreated
	if saves {
		m.remaining -= size
	}
	m.dropUnder(path)
	return saves
}

// renamed models Renamed: the state at dst+rel becomes what src+rel held, and whatever dst and below held is gone.
func (m *ssModel) renamed(src, dst string) {
	moved := map[string]entryState{}
	for p, s := range m.st {
		if ssUnder(p, src) {
			moved[dst+p[len(src):]] = s
		}
	}
	m.dropUnder(src)
	m.dropUnder(dst)
	maps.Copy(m.st, moved)
}

// ---------------------------------------------------------------------------------------------------------------------
// One check's environment
// ---------------------------------------------------------------------------------------------------------------------

// ssEntry is a file or a directory of a scenario. data is the file's bytes at the time of the call that uses it.
type ssEntry struct {
	path string
	data []byte
	dir  bool
}

// size is what a save of the entry takes from the budget: the length of a file, and nothing for a directory.
func (e ssEntry) size() int64 {
	if e.dir {
		return 0
	}
	return int64(len(e.data))
}

func (e ssEntry) typ() string {
	if e.dir {
		return undoTypeDir
	}
	return undoTypeFile
}

// saveWant is the record that a save of kind modify or remove appends: a file also gets a Pre_Image with its bytes.
func (e ssEntry) saveWant(kind string) ssWant {
	w := ssWant{kind: kind, path: e.path, typ: e.typ()}
	if !e.dir {
		w.pre, w.hasPre = e.data, true
	}
	return w
}

func (e ssEntry) createdWant() ssWant {
	return ssWant{kind: undoKindCreate, path: e.path, typ: e.typ()}
}

// ssWant is one undo record that a call must append. hasPre says that the record names a new Pre_Image that holds
// exactly pre.
type ssWant struct {
	kind, path, typ, from, to string
	pre                       []byte
	hasPre                    bool
}

// ssMark is the undo log length and the pre/ listing at one moment.
type ssMark struct {
	recs int
	pre  []string
}

type ssEnv struct {
	rt     *rapid.T
	fx     *journalFixture
	budget *quota.Budget
	m      ssModel
}

func (e *ssEnv) abs(rel string) string { return filepath.Join(e.fx.Project, filepath.FromSlash(rel)) }

func (e *ssEnv) preNames() []string {
	e.rt.Helper()
	entries, err := os.ReadDir(filepath.Join(e.fx.Session, preDirName))
	if err != nil {
		e.rt.Fatalf("list pre/: %v", err)
	}
	names := make([]string, len(entries))
	for i, ent := range entries {
		names[i] = ent.Name()
	}
	return names
}

func (e *ssEnv) mark() ssMark {
	e.rt.Helper()
	return ssMark{recs: len(readUndo(e.rt, e.fx.J)), pre: e.preNames()}
}

// expect requires that since before the undo log gained exactly the records in want, in order, that each Pre_Image
// they name is the next number and holds the bytes stated, and that pre/ gained exactly those files.
func (e *ssEnv) expect(before ssMark, what string, want ...ssWant) {
	rt := e.rt
	rt.Helper()
	recs := readUndo(rt, e.fx.J)
	if len(recs) < before.recs {
		rt.Fatalf("%s: the undo log shrank from %d to %d records", what, before.recs, len(recs))
	}
	got := recs[before.recs:]
	if len(got) != len(want) {
		rt.Fatalf("%s appended %d undo records %s, want %d", what, len(got), ssRecs(got), len(want))
	}
	wantPre := slices.Clone(before.pre)
	for i, w := range want {
		r := got[i]
		if r.Kind != w.kind || r.Path != w.path || r.Type != w.typ || r.From != w.from || r.To != w.to {
			rt.Fatalf("%s: record %d is %s, want kind %q path %q type %q from %q to %q",
				what, i, ssRec(r), w.kind, w.path, w.typ, w.from, w.to)
		}
		if !w.hasPre {
			if r.Pre != nil || r.Size != nil {
				rt.Fatalf("%s: record %d is %s, want no Pre_Image and no size", what, i, ssRec(r))
			}
			continue
		}
		num := uint64(len(wantPre) + 1)
		if r.Pre == nil || *r.Pre != num || r.Size == nil || *r.Size != uint64(len(w.pre)) {
			rt.Fatalf("%s: record %d is %s, want Pre_Image %d and size %d", what, i, ssRec(r), num, len(w.pre))
		}
		data, err := os.ReadFile(filepath.Join(e.fx.Session, preDirName, preName(num)))
		if err != nil {
			rt.Fatalf("%s: read pre/%s: %v", what, preName(num), err)
		}
		if !bytes.Equal(data, w.pre) {
			rt.Fatalf("%s: pre/%s holds %d bytes %q, want the %d bytes %q of %q",
				what, preName(num), len(data), preview(string(data)), len(w.pre), preview(string(w.pre)), w.path)
		}
		wantPre = append(wantPre, preName(num))
	}
	if names := e.preNames(); !slices.Equal(names, wantPre) {
		rt.Fatalf("%s: pre/ holds %q, want %q", what, names, wantPre)
	}
}

// check compares the journal's Entry_State of every path, and the budget's Remaining, with the model.
func (e *ssEnv) check(what string) {
	rt := e.rt
	rt.Helper()
	if got := dumpState(e.fx.J); !maps.Equal(got, e.m.st) {
		rt.Fatalf("%s: Entry_State is %s, want %s", what, ssFmt(got), ssFmt(e.m.st))
	}
	n, limited := e.budget.Remaining()
	if !limited || n != e.m.remaining {
		rt.Fatalf("%s: budget Remaining = %d (limited %v), want %d", what, n, limited, e.m.remaining)
	}
}

// apply brings ent, which exists, into state st with the hook that produces it.
func (e *ssEnv) apply(ent ssEntry, st entryState) {
	rt := e.rt
	rt.Helper()
	if st == stateNone {
		return
	}
	what := fmt.Sprintf("setting %q to %s", ent.path, ssName(st))
	before := e.mark()
	switch st {
	case stateSaved:
		if err := e.fx.J.BeforeModify(ent.path); err != nil {
			rt.Fatalf("%s: BeforeModify = %v", what, err)
		}
		if !e.m.modify(ent.path, ent.size()) {
			rt.Fatalf("%s: the model says the entry is already tracked", what)
		}
		e.expect(before, what, ent.saveWant(undoKindModify))
	case stateCreated:
		if err := e.fx.J.Created(ent.path); err != nil {
			rt.Fatalf("%s: Created = %v", what, err)
		}
		e.m.created(ent.path)
		e.expect(before, what, ent.createdWant())
	default:
		rt.Fatalf("%s: unknown state", what)
	}
	e.check(what)
}

// beforeRename is the first half of the production sequence. It saves B's old bytes in a fresh Pre_Image when B is a
// file that is not created, and it drops B's state at once, which the test checks before the rename happens.
func (e *ssEnv) beforeRename(a, b ssEntry) {
	rt := e.rt
	rt.Helper()
	before := e.mark()
	if err := e.fx.J.BeforeRename(a.path, b.path); err != nil {
		rt.Fatalf("BeforeRename(%q, %q) = %v", a.path, b.path, err)
	}
	var want []ssWant
	if e.m.beforeRemove(b.path, b.size()) {
		want = append(want, b.saveWant(undoKindRemove))
	}
	e.expect(before, "BeforeRename", want...)
	e.check("after BeforeRename")
	if got := stateOf(e.fx.J, b.path); got != stateNone {
		rt.Fatalf("after BeforeRename the target %q holds state %s, want none", b.path, ssName(got))
	}
}

// rename does the real rename on the disk, then Renamed, and checks that B now holds what A held.
func (e *ssEnv) rename(a, b ssEntry, aState entryState) {
	rt := e.rt
	rt.Helper()
	// os.Rename refuses to replace an existing directory (it returns EEXIST before it calls rename(2)), so a directory
	// goes through unix.Rename, which is the plain system call.
	var err error
	if a.dir {
		err = unix.Rename(e.abs(a.path), e.abs(b.path))
	} else {
		err = os.Rename(e.abs(a.path), e.abs(b.path))
	}
	if err != nil {
		rt.Fatalf("rename(%q, %q) = %v", a.path, b.path, err)
	}
	if _, err := os.Lstat(e.abs(a.path)); !errors.Is(err, fs.ErrNotExist) {
		rt.Fatalf("after the rename %q still exists (Lstat err %v)", a.path, err)
	}
	if !a.dir {
		if data, err := os.ReadFile(e.abs(b.path)); err != nil || !bytes.Equal(data, a.data) {
			rt.Fatalf("after the rename %q holds %d bytes (err %v), want the %d bytes of %q", b.path, len(data), err, len(a.data), a.path)
		}
	}
	before := e.mark()
	if err := e.fx.J.Renamed(a.path, b.path); err != nil {
		rt.Fatalf("Renamed(%q, %q) = %v", a.path, b.path, err)
	}
	e.m.renamed(a.path, b.path)
	e.expect(before, "Renamed", ssWant{kind: undoKindRename, from: a.path, to: b.path})
	e.check("after Renamed")
	if got := stateOf(e.fx.J, b.path); got != aState {
		rt.Fatalf("after Renamed the target %q holds state %s, want %s, which %q held before", b.path, ssName(got), ssName(aState), a.path)
	}
	if got := stateOf(e.fx.J, a.path); got != stateNone {
		rt.Fatalf("after Renamed the source %q still holds state %s, want none", a.path, ssName(got))
	}
}

// observeModify calls BeforeModify for ent, which exists, and requires through Remaining, the pre/ listing and the
// undo log that it saved exactly when wantSave: a save takes ent.size() bytes, makes one Pre_Image that holds ent.data
// and appends one modify record; no save changes none of the three. wantSave comes from the scenario (what A's state
// was before the rename), and the model must agree with it.
func (e *ssEnv) observeModify(ent ssEntry, wantSave bool, what string) {
	rt := e.rt
	rt.Helper()
	if modelSaves := e.m.st[ent.path] == stateNone; modelSaves != wantSave {
		rt.Fatalf("%s: the test is inconsistent: the scenario says save %v, the model holds state %s for %q",
			what, wantSave, ssName(e.m.st[ent.path]), ent.path)
	}
	remBefore, _ := e.budget.Remaining()
	before := e.mark()
	stateBefore := stateOf(e.fx.J, ent.path)
	if err := e.fx.J.BeforeModify(ent.path); err != nil {
		rt.Fatalf("%s: BeforeModify(%q) = %v", what, ent.path, err)
	}
	remAfter, _ := e.budget.Remaining()
	took := remBefore - remAfter
	if wantSave {
		if took != ent.size() {
			rt.Fatalf("%s: BeforeModify(%q) took %d bytes from the budget, want %d: the entry was untracked at the rename of its source, so it must be saved",
				what, ent.path, took, ent.size())
		}
		e.m.modify(ent.path, ent.size())
		e.expect(before, what, ent.saveWant(undoKindModify))
		if got := stateOf(e.fx.J, ent.path); got != stateSaved {
			rt.Fatalf("%s: after the save %q holds state %s, want saved", what, ent.path, ssName(got))
		}
	} else {
		if took != 0 {
			rt.Fatalf("%s: BeforeModify(%q) took %d bytes from the budget, want 0: the entry's source was tracked, so the entry must be tracked too (the journal held state %s for it)",
				what, ent.path, took, ssName(stateBefore))
		}
		e.expect(before, what)
		if got := stateOf(e.fx.J, ent.path); got != stateBefore {
			rt.Fatalf("%s: BeforeModify(%q) changed the state from %s to %s", what, ent.path, ssName(stateBefore), ssName(got))
		}
	}
	e.check(what)
}

// observeMissing calls BeforeModify for a path at which nothing exists. A hook that finds a leftover state for it
// returns nil at once; one that finds none examines the entry and fails with fs.ErrNotExist. Either way it takes no
// bytes and appends no record.
func (e *ssEnv) observeMissing(path, what string) {
	rt := e.rt
	rt.Helper()
	remBefore, _ := e.budget.Remaining()
	before := e.mark()
	err := e.fx.J.BeforeModify(path)
	if !errors.Is(err, fs.ErrNotExist) {
		rt.Fatalf("%s: BeforeModify(%q) = %v, want an error wrapping fs.ErrNotExist: the state this path held under the replaced directory must be gone",
			what, path, err)
	}
	if remAfter, _ := e.budget.Remaining(); remAfter != remBefore {
		rt.Fatalf("%s: BeforeModify(%q) took %d bytes and failed", what, path, remBefore-remAfter)
	}
	e.expect(before, what)
	e.check(what)
}

// ---------------------------------------------------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------------------------------------------------

// ssDrawPaths draws two paths of one to three components. Neither is equal to or below the other, so both can exist
// and the rename is legal. A related pair is repaired by moving B to a top-level name that A cannot have.
func ssDrawPaths(rt *rapid.T) (a, b []string) {
	a = rapid.SliceOfN(rapid.SampledFrom(ssNames), 1, 3).Draw(rt, "pathA")
	b = rapid.SliceOfN(rapid.SampledFrom(ssNames), 1, 3).Draw(rt, "pathB")
	n := min(len(a), len(b))
	if slices.Equal(a[:n], b[:n]) {
		b = slices.Clone(b)
		b[0] = "z"
	}
	return a, b
}

// ssBytes draws n bytes whose first byte is marker, so a file of A and a file of B never hold equal bytes.
func ssBytes(rt *rapid.T, label string, n int, marker byte) []byte {
	d := rapid.SliceOfN(rapid.Byte(), n, n).Draw(rt, label)
	d[0] = marker
	return d
}

// ssKid is one file below a directory of the directory scenario.
type ssKid struct {
	ent ssEntry
	rel string
	st  entryState
}

// ssDrawKids draws the files below root: each name of the pool is present with probability 3/4, with 1 to ssMaxKid
// bytes and a state drawn from states.
func ssDrawKids(rt *rapid.T, label, root string, marker byte, states []entryState) []ssKid {
	var kids []ssKid
	for _, rel := range ssKidPool {
		if rapid.IntRange(0, 3).Draw(rt, label+"-has-"+rel) == 0 {
			continue
		}
		n := rapid.IntRange(1, ssMaxKid).Draw(rt, label+"-size-"+rel)
		kids = append(kids, ssKid{
			ent: ssEntry{path: root + "/" + rel, data: ssBytes(rt, label+"-data-"+rel, n, marker)},
			rel: rel,
			st:  rapid.SampledFrom(states).Draw(rt, label+"-state-"+rel),
		})
	}
	return kids
}

// ---------------------------------------------------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------------------------------------------------

// ssCoverage counts, over a run, the cases that the property depends on.
type ssCoverage struct {
	checks, fileChecks, dirChecks int
	full, renamedOnly             int
	cells                         [3][3]int // file scenario: [B's state][A's state] before the rename
	fullSavedTarget               int       // BeforeRename saved the target's old bytes in a fresh Pre_Image
	probes                        int       // BeforeModify of the target between BeforeRename and the rename
	sameSize, diffSize            int
	sameParent, diffParent        int
	observedSave, observedNoSave  int // BeforeModify of a renamed-over entry
	dirSavedKids                  int // a directory target whose files held saved states when it was replaced
	dirStaleKidSaved              int // a replaced file that was saved, whose source was none: BeforeModify saved it
	dirStaleKidAbsent             int // a saved file of the target that A did not bring: its state is gone
}

// require fails the test for every case that no check reached.
func (c *ssCoverage) require(t *testing.T) {
	t.Helper()
	t.Logf("checks %d (file target %d, directory target %d), full BeforeRename sequence %d, Renamed only %d",
		c.checks, c.fileChecks, c.dirChecks, c.full, c.renamedOnly)
	t.Logf("file target, [B state][A state] (none, saved, created): %v", c.cells)
	t.Logf("BeforeRename saved the target %d, probed the target after it %d, same size %d, different size %d, same parent %d, different parent %d",
		c.fullSavedTarget, c.probes, c.sameSize, c.diffSize, c.sameParent, c.diffParent)
	t.Logf("BeforeModify of a renamed-over entry saved %d, did not save %d", c.observedSave, c.observedNoSave)
	t.Logf("directory target: saved children %d, stale child saved again %d, stale child absent from A %d",
		c.dirSavedKids, c.dirStaleKidSaved, c.dirStaleKidAbsent)
	for _, g := range []struct {
		name string
		n    int
	}{
		{"B stale-saved with A untracked (the stale-state reset)", c.cells[stateSaved][stateNone]},
		{"B stale-saved with A saved", c.cells[stateSaved][stateSaved]},
		{"B untracked with A created", c.cells[stateNone][stateCreated]},
		{"B untracked with A untracked", c.cells[stateNone][stateNone]},
		{"the full BeforeRename sequence", c.full},
		{"Renamed without BeforeRename", c.renamedOnly},
		{"BeforeRename saving the target's old bytes", c.fullSavedTarget},
		{"a BeforeModify of the target between BeforeRename and the rename", c.probes},
		{"files of the same size", c.sameSize},
		{"files of different sizes", c.diffSize},
		{"sibling paths", c.sameParent},
		{"paths in different directories", c.diffParent},
		{"a BeforeModify that saved", c.observedSave},
		{"a BeforeModify that did not save", c.observedNoSave},
		{"a directory target with saved children", c.dirSavedKids},
		{"a replaced saved file whose source was untracked", c.dirStaleKidSaved},
	} {
		if g.n == 0 {
			t.Errorf("no generated case reached %s", g.name)
		}
	}
}

// ssFileScenario renames file A over file B.
func ssFileScenario(rt *rapid.T, e *ssEnv, full bool, cov *ssCoverage) {
	aComps, bComps := ssDrawPaths(rt)
	na := rapid.IntRange(1, ssMaxData).Draw(rt, "sizeA")
	nb := na
	if !rapid.Bool().Draw(rt, "sameSize") {
		nb = rapid.IntRange(1, ssMaxData).Draw(rt, "sizeB")
	}
	a := ssEntry{path: strings.Join(aComps, "/"), data: ssBytes(rt, "dataA", na, 'A')}
	b := ssEntry{path: strings.Join(bComps, "/"), data: ssBytes(rt, "dataB", nb, 'B')}
	stA := rapid.SampledFrom(ssStates).Draw(rt, "stateA")
	stB := rapid.SampledFrom(ssStates).Draw(rt, "stateB")

	addFile(rt, e.fx.Project, a.path, a.data, 0o644)
	addFile(rt, e.fx.Project, b.path, b.data, 0o644)
	e.apply(b, stB)
	e.apply(a, stA)

	if full {
		e.beforeRename(a, b)
		if stB != stateCreated {
			cov.fullSavedTarget++
		}
		if rapid.Bool().Draw(rt, "probeTarget") {
			// BeforeRename dropped B's state, whatever it was, so B is untracked until the rename is recorded: a
			// BeforeModify now saves B's old bytes again. This watches the drop through the budget.
			e.observeModify(b, true, "BeforeModify of the target between BeforeRename and the rename")
			cov.probes++
		}
	}
	e.rename(a, b, stA)

	// The entry at B is A's file now. It is saved afresh exactly when A was untracked.
	wantSave := stA == stateNone
	e.observeModify(ssEntry{path: b.path, data: a.data}, wantSave, "BeforeModify of the renamed-over file")

	cov.fileChecks++
	cov.cells[stB][stA]++
	if wantSave {
		cov.observedSave++
	} else {
		cov.observedNoSave++
	}
	if na == nb {
		cov.sameSize++
	} else {
		cov.diffSize++
	}
	if slices.Equal(aComps[:len(aComps)-1], bComps[:len(bComps)-1]) {
		cov.sameParent++
	} else {
		cov.diffParent++
	}
}

// ssDirScenario renames directory A over the empty directory B whose files' states are stale.
func ssDirScenario(rt *rapid.T, e *ssEnv, full bool, cov *ssCoverage) {
	aComps, bComps := ssDrawPaths(rt)
	a := ssEntry{path: strings.Join(aComps, "/"), dir: true}
	b := ssEntry{path: strings.Join(bComps, "/"), dir: true}
	stA := rapid.SampledFrom(ssStates).Draw(rt, "stateA")
	stB := rapid.SampledFrom(ssStates).Draw(rt, "stateB")

	addDir(rt, e.fx.Project, b.path, 0o755)
	bKids := ssDrawKids(rt, "bKid", b.path, 'B', ssStaleStates)
	for _, k := range bKids {
		addFile(rt, e.fx.Project, k.ent.path, k.ent.data, 0o644)
	}
	addDir(rt, e.fx.Project, a.path, 0o755)
	aKids := ssDrawKids(rt, "aKid", a.path, 'A', ssSrcStates)
	for _, k := range aKids {
		addFile(rt, e.fx.Project, k.ent.path, k.ent.data, 0o644)
	}

	for _, k := range bKids {
		e.apply(k.ent, k.st)
	}
	e.apply(b, stB)
	for _, k := range aKids {
		e.apply(k.ent, k.st)
	}
	e.apply(a, stA)

	// B's files leave the disk without a hook, so the trie keeps their states: the stale state of a replaced subtree.
	// B is then an empty directory, which a real rename can replace. A hook-driven removal would drop the states.
	staleSaved := 0
	for _, k := range bKids {
		if err := os.Remove(e.abs(k.ent.path)); err != nil {
			rt.Fatalf("emptying the target: %v", err)
		}
		if k.st == stateSaved {
			staleSaved++
		}
	}
	if err := os.Remove(e.abs(b.path + "/s")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		rt.Fatalf("emptying the target: %v", err)
	}
	e.check("after emptying the target behind the journal")

	if full {
		e.beforeRename(a, b)
		if rapid.Bool().Draw(rt, "probeTarget") {
			// The same watch as in the file scenario, for the directory and for the files that left B's disk but
			// not the trie: BeforeRename dropped all of their states, so the directory is saved afresh and each
			// file is examined and found missing.
			e.observeModify(b, true, "BeforeModify of the target directory between BeforeRename and the rename")
			for _, k := range bKids {
				e.observeMissing(k.ent.path, "BeforeModify of the removed file "+k.ent.path+" between BeforeRename and the rename")
			}
			cov.probes++
		}
	}
	e.rename(a, b, stA)

	aHas := map[string]bool{}
	for _, k := range aKids {
		aHas[k.rel] = true
		if got := stateOf(e.fx.J, b.path+"/"+k.rel); got != k.st {
			rt.Fatalf("after Renamed %q holds state %s, want %s, which %q held", b.path+"/"+k.rel, ssName(got), ssName(k.st), k.ent.path)
		}
	}
	bBefore := map[string]entryState{}
	for _, k := range bKids {
		bBefore[k.rel] = k.st
	}

	// Each file that A brought is saved afresh exactly when its source was untracked.
	for _, k := range aKids {
		moved := ssEntry{path: b.path + "/" + k.rel, data: k.ent.data}
		wantSave := k.st == stateNone
		e.observeModify(moved, wantSave, "BeforeModify of the moved file "+moved.path)
		if wantSave {
			cov.observedSave++
			if bBefore[k.rel] == stateSaved {
				cov.dirStaleKidSaved++
			}
		} else {
			cov.observedNoSave++
		}
	}
	// Each saved file of B that A did not bring left its state behind in the trie before the rename, and not after.
	for _, k := range bKids {
		if aHas[k.rel] {
			continue
		}
		path := b.path + "/" + k.rel
		if got := stateOf(e.fx.J, path); got != stateNone {
			rt.Fatalf("after Renamed the replaced file %q still holds state %s, want none", path, ssName(got))
		}
		e.observeMissing(path, "BeforeModify of the replaced file "+path)
		if k.st == stateSaved {
			cov.dirStaleKidAbsent++
		}
	}
	// The directory itself is a directory entry: saved afresh exactly when A's directory was untracked.
	e.observeModify(ssEntry{path: b.path, dir: true}, stA == stateNone, "BeforeModify of the replaced directory")

	cov.dirChecks++
	if staleSaved > 0 {
		cov.dirSavedKids++
	}
}

// **Validates: Requirements 15.7**
//
// Feature: quota-audit-journal, Property 24: Renaming over a saved entry resets its stale-state cost
func TestProp24RenamingOverSavedEntryResetsStaleStateCost(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var cov ssCoverage
	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		rt.Cleanup(func() { os.RemoveAll(dir) }) // registered first, so it runs after the fixture's own cleanup
		budget := quota.New(ssBudget)
		fx := newJournalIn(rt, dir, journalOpts{noUndoSync: true, budget: budget})
		e := &ssEnv{rt: rt, fx: fx, budget: budget, m: ssModel{st: map[string]entryState{}, remaining: ssBudget}}

		full := rapid.Bool().Draw(rt, "fullSequence")
		if full {
			cov.full++
		} else {
			cov.renamedOnly++
		}
		cov.checks++
		if rapid.IntRange(0, 3).Draw(rt, "directoryTarget") == 0 {
			ssDirScenario(rt, e, full, &cov)
		} else {
			ssFileScenario(rt, e, full, &cov)
		}
	})
	cov.require(t)
}
