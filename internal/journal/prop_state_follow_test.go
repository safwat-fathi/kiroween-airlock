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

	"pgregory.net/rapid"

	"airlock/internal/quota"
)

// Property 23 checks that the Entry_State of an entry follows the entry through BeforeRemove and Renamed, scoped to
// Requirements 14.4 and 15.4:
//
//   - a BeforeRemove that returns nil drops the state of the entry and of every entry below it (14.4);
//   - a Renamed(src, dst) moves the state of src and of every entry below it to the matching path below dst, and
//     discards every state that dst or an entry below it held. src and everything below it then hold nothing, and a
//     missing source still drops dst (15.4).
//
// The test builds a small tree on disk (2 to 12 entries, 1 to 3 levels deep, names from a small lower-case alphabet in
// which "a", "ab" and "a2" share prefixes) and drives a Journal through 1 to 30 operations: BeforeModify, Created,
// BeforeRemove, a real rename (os.Rename in the project, then Renamed), Renamed with the same path twice, Renamed with
// a source that does not exist, the creation of a new file that the Journal is not told about, and a "tree" step that
// saves a directory and some of its children. Renamed touches nothing on disk, so the test performs the rename itself.
// A rename that the operating system refuses is skipped.
//
// The test keeps an independent MODEL: a map from path to state (saved or created). The model is computed from the old
// map in one step, as the design words it: a remove deletes the key and every key below it (component-wise: p and
// p+"/"+anything, never a sibling that merely shares a string prefix), and a rename deletes every key at or below src
// and at or below dst, and then sets dst+rel to what src+rel held before. After every operation the test requires that
// the Journal's trie (dumpState) equals the model and that stateOf agrees for every path ever seen.
//
// It also checks what the state is for. Each call is observed through the budget, the pre/ listing, undo.jsonl and the
// Write and Sync counts of the undo descriptor, and the effect must be exactly the one that the model's state predicts:
// a BeforeModify of an entry that the model holds as saved or created takes nothing, copies nothing and appends
// nothing, so a state that followed a rename is visible as a save that does not happen, and a state that was dropped is
// visible as a save that does. BeforeModify of the old path of a renamed entry returns an error wrapping fs.ErrNotExist
// while the path is absent, and saves again once a new file stands there. A hook never changes the project.
//
// The coverage table counts, across the run, each case that the property depends on, and the test fails when one of
// them was never reached. Every name here starts with "sf", so it cannot collide with the other test files of the
// package.

// sfNames is the alphabet of path components. "a", "ab" and "a2" share a string prefix, and so do "b" and "bc", which
// puts siblings that a string-prefix match would confuse into most trees.
var sfNames = []string{"a", "ab", "a2", "b", "bc", "c"}

// sfState is the model's Entry_State. It is the model's own type, so a change to the constants of state.go cannot
// change what the test expects.
type sfState uint8

const (
	sfNone sfState = iota
	sfSaved
	sfCreated
)

func (s sfState) String() string {
	switch s {
	case sfNone:
		return "none"
	case sfSaved:
		return "saved"
	case sfCreated:
		return "created"
	default:
		return fmt.Sprintf("sfState(%d)", uint8(s))
	}
}

// sfFromJournal maps the Journal's entryState to the model's. A value the model does not know gives a state that equals
// no model state, so it shows up as a difference.
func sfFromJournal(s entryState) sfState {
	switch s {
	case stateNone:
		return sfNone
	case stateSaved:
		return sfSaved
	case stateCreated:
		return sfCreated
	default:
		return sfState(255)
	}
}

// sfBelow reports whether k is p or lies below p, component by component. "ab" is not below "a".
func sfBelow(k, p string) bool { return k == p || strings.HasPrefix(k, p+"/") }

// sfJoin joins a parent path ("" for the project root) and a name.
func sfJoin(parent, name string) string {
	if parent == "" {
		return name
	}
	return parent + "/" + name
}

// sfParent returns the parent path of p, "" for a top-level path.
func sfParent(p string) string {
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return ""
}

// sfHasPrefixSibling reports whether some state is held by a path that starts with the bytes of p but is neither p nor
// below it, for example "ab" or "a2" for p "a". A match that compared strings would treat that path as part of p.
func sfHasPrefixSibling(st map[string]sfState, p string) bool {
	for k := range st {
		if k != p && strings.HasPrefix(k, p) && !strings.HasPrefix(k, p+"/") {
			return true
		}
	}
	return false
}

// sfModel is what the Journal's state trie must hold after each call.
type sfModel struct {
	st   map[string]sfState // saved and created entries only
	via  map[string]bool    // the state of this path arrived through Renamed
	gone map[string]string  // path -> how it lost its state: remove-self, remove-anc, rename-src or rename-dst
}

func newSfModel() *sfModel {
	return &sfModel{st: map[string]sfState{}, via: map[string]bool{}, gone: map[string]string{}}
}

// set gives p the state s, which is saved or created.
func (m *sfModel) set(p string, s sfState) {
	m.st[p] = s
	delete(m.via, p)
	delete(m.gone, p)
}

// below returns the paths strictly below p that hold a state, in order.
func (m *sfModel) below(p string) []string {
	var out []string
	for k := range m.st {
		if k != p && sfBelow(k, p) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// remove is BeforeRemove(p) for a call that returned nil (Requirement 14.4): p and everything below it lose their state.
func (m *sfModel) remove(p string) {
	for k := range m.st {
		if !sfBelow(k, p) {
			continue
		}
		delete(m.st, k)
		delete(m.via, k)
		if k == p {
			m.gone[k] = "remove-self"
		} else {
			m.gone[k] = "remove-anc"
		}
	}
}

// rename is Renamed(src, dst) (Requirement 15.4). It reads the old map, removes everything at or below src and at or
// below dst, and then sets dst+rel to what src+rel held. src == dst changes nothing.
func (m *sfModel) rename(src, dst string) {
	if src == dst {
		return
	}
	old := maps.Clone(m.st)
	for k := range old {
		switch {
		case sfBelow(k, src):
			m.gone[k] = "rename-src"
		case sfBelow(k, dst):
			m.gone[k] = "rename-dst"
		default:
			continue
		}
		delete(m.st, k)
		delete(m.via, k)
	}
	for k, s := range old {
		if sfBelow(k, src) {
			nk := dst + k[len(src):]
			m.st[nk] = s
			m.via[nk] = true
			delete(m.gone, nk)
		}
	}
}

// sfDisk is what the test knows about one entry of the project: its kind and, for a file, its size.
type sfDisk struct {
	kind string // kindFile, kindDir or kindSymlink
	size int64
}

// sfWalk lists every entry below project without following a symlink. It uses package os on the test's own temporary
// directory, as the fixture builders do.
func sfWalk(tb rapid.TB, project string) map[string]sfDisk {
	tb.Helper()
	out := map[string]sfDisk{}
	var walk func(abs, rel string)
	walk = func(abs, rel string) {
		entries, err := os.ReadDir(abs)
		if err != nil {
			tb.Fatalf("sfWalk: %v", err)
		}
		for _, e := range entries {
			child := sfJoin(rel, e.Name())
			childAbs := filepath.Join(abs, e.Name())
			fi, err := os.Lstat(childAbs)
			if err != nil {
				tb.Fatalf("sfWalk: %v", err)
			}
			d := sfDisk{kind: kindOf(fi.Mode())}
			if d.kind == kindFile {
				d.size = fi.Size()
			}
			out[child] = d
			if d.kind == kindDir {
				walk(childAbs, child)
			}
		}
	}
	walk(project, "")
	return out
}

// sfLook is the result of looking a path up the way capfs does.
type sfLook int

const (
	sfPresent sfLook = iota // the entry exists and every directory above it is a real directory
	sfMissing               // nothing is there: capfs reports ENOENT, which wraps fs.ErrNotExist
	sfBlocked               // a component above the path is a file or a symlink: capfs refuses with another error
)

func (l sfLook) String() string {
	switch l {
	case sfPresent:
		return "present"
	case sfMissing:
		return "missing"
	default:
		return "blocked"
	}
}

// sfLookup finds p in the walk of the project. The first component above p that is absent gives sfMissing and the first
// that is not a directory gives sfBlocked, as a capfs walk from the root would meet them.
func sfLookup(disk map[string]sfDisk, p string) (sfDisk, sfLook) {
	comps := strings.Split(p, "/")
	for i := 1; i < len(comps); i++ {
		d, ok := disk[strings.Join(comps[:i], "/")]
		if !ok {
			return sfDisk{}, sfMissing
		}
		if d.kind != kindDir {
			return sfDisk{}, sfBlocked
		}
	}
	d, ok := disk[p]
	if !ok {
		return sfDisk{}, sfMissing
	}
	return d, sfPresent
}

// sfNode is one entry of a generated tree.
type sfNode struct {
	path string
	kind string
	size int
	fill byte
}

// sfGenTree draws a tree of 2 to 12 entries, implied parent directories included. A path is 1 to 3 components of
// sfNames. A leaf is a file, a directory (often empty) or a symlink, and nothing is ever placed below a file or a
// symlink. The result lists parents before children.
func sfGenTree(rt *rapid.T) []sfNode {
	target := rapid.IntRange(2, 12).Draw(rt, "entries")
	kinds := map[string]string{}
	nodes := map[string]*sfNode{}
	add := func(p, kind string) {
		kinds[p] = kind
		n := &sfNode{path: p, kind: kind}
		if kind == kindFile {
			n.size = rapid.IntRange(0, 40).Draw(rt, "size")
			n.fill = rapid.Byte().Draw(rt, "fill")
		}
		nodes[p] = n
	}
	depthGen := rapid.SampledFrom([]int{1, 1, 1, 2, 2, 3})
	kindGen := rapid.SampledFrom([]string{kindFile, kindFile, kindFile, kindDir, kindDir, kindSymlink})
	for attempt := 0; attempt < 40 && len(kinds) < target; attempt++ {
		depth := depthGen.Draw(rt, "depth")
		comps := make([]string, depth)
		for i := range comps {
			comps[i] = rapid.SampledFrom(sfNames).Draw(rt, "name")
		}
		leaf := strings.Join(comps, "/")
		if _, taken := kinds[leaf]; taken {
			continue
		}
		var missing []string
		ok := true
		for i := 1; i < depth; i++ {
			q := strings.Join(comps[:i], "/")
			switch k, have := kinds[q]; {
			case !have:
				missing = append(missing, q)
			case k != kindDir:
				ok = false
			}
		}
		if !ok || len(kinds)+len(missing)+1 > 12 {
			continue
		}
		for _, q := range missing {
			add(q, kindDir)
		}
		add(leaf, kindGen.Draw(rt, "kind"))
	}
	for _, p := range []string{"a", "b"} { // a tree has at least two entries
		if len(kinds) < 2 {
			if _, taken := kinds[p]; !taken {
				add(p, kindFile)
			}
		}
	}
	out := make([]sfNode, 0, len(nodes))
	for _, p := range slices.Sorted(maps.Keys(nodes)) {
		out = append(out, *nodes[p])
	}
	return out
}

// sfOp is one step of the generated sequence.
type sfOp int

const (
	sfOpModify  sfOp = iota // BeforeModify
	sfOpCreated             // Created
	sfOpRemove              // BeforeRemove
	sfOpRename              // os.Rename, then Renamed
	sfOpSelf                // Renamed(p, p)
	sfOpMissing             // Renamed with a source that does not exist
	sfOpMake                // a new file on disk that the Journal is not told about
	sfOpTree                // BeforeModify or Created for a directory and some entries below it
	sfOpOver                // a rename over an existing entry that holds the state saved
)

// sfOpTable holds each step with the weight that it gets in the draw.
var sfOpTable = []sfOp{
	sfOpModify, sfOpModify, sfOpModify,
	sfOpCreated, sfOpCreated,
	sfOpRemove, sfOpRemove, sfOpRemove,
	sfOpRename, sfOpRename, sfOpRename, sfOpRename, sfOpRename, sfOpRename,
	sfOpOver, sfOpOver,
	sfOpSelf,
	sfOpMissing, sfOpMissing,
	sfOpMake, sfOpMake,
	sfOpTree, sfOpTree,
}

// sfRequiredCoverage are the cases that the run must reach at least once.
var sfRequiredCoverage = []string{
	"rename/saved-file",                // 15.4: a saved file moves with its entry
	"rename/saved-dir-with-saved-kids", // 15.4: a saved directory and its saved children move together
	"rename/over-saved-target",         // 15.4: the state of a replaced target is discarded
	"rename/self",                      // Renamed(p, p) changes nothing
	"rename/missing-src-drops-dst",     // 15.4: a missing source still drops the target
	"remove/dir-with-saved-kids",       // 14.4: the children of a removed directory lose their state
	"remove/created",                   // 14.4: a created entry loses its state
	"prefix-sibling/remove",            // a remove leaves "ab" and "a2" alone when it drops "a"
	"prefix-sibling/rename",            // a rename leaves them alone too
	"modify/saved-by-rename/noop",      // the state that followed a rename spares the save
	"modify/old-path-absent",           // the old path of a renamed entry is gone
	"modify/resave-old-path",           // a new file at the old path is saved again
	"modify/resave-former-child",       // a child of a removed directory is saved again
}

// sfWant is the result that a call must have.
type sfWant int

const (
	sfWantOK       sfWant = iota // nil
	sfWantNotExist               // an error wrapping fs.ErrNotExist
	sfWantErr                    // any error
)

// sfObs is what the test can see of a Journal from outside the hooks.
type sfObs struct {
	recs      int   // records that undo.jsonl decodes to
	writes    int   // Write calls on the undo descriptor
	syncs     int   // Sync calls on the undo descriptor
	pre       int   // files in pre/
	remaining int64 // the budget's Remaining
}

// sfEffect is what a call that returns nil must change.
type sfEffect struct {
	rec   bool       // one record, written with one Write
	fsync bool       // and one fsync of the undo log
	pre   bool       // and one new Pre_Image
	take  int64      // bytes taken from the budget
	want  undoRecord // the record: Kind, Path, Type, From and To are compared
}

// sfRun is the state of one check.
type sfRun struct {
	rt       *rapid.T
	fx       *journalFixture
	budget   *quota.Budget
	cov      map[string]int
	m        *sfModel
	disk     map[string]sfDisk
	universe map[string]bool // every path that ever existed
	hot      []string        // the paths of the latest rename, which the next operations like to pick
	from     map[string]bool // paths that were the source of a rename
	trail    []string
	skipped  int
}

func (r *sfRun) note(format string, args ...any) {
	r.trail = append(r.trail, fmt.Sprintf(format, args...))
}

func (r *sfRun) fatalf(format string, args ...any) {
	r.rt.Helper()
	r.rt.Fatalf("%s\noperations so far:\n  %s", fmt.Sprintf(format, args...), strings.Join(r.trail, "\n  "))
}

func (r *sfRun) abs(p string) string { return filepath.Join(r.fx.Project, filepath.FromSlash(p)) }

// refresh reads the project again after the test changed it.
func (r *sfRun) refresh() {
	r.rt.Helper()
	r.disk = sfWalk(r.rt, r.fx.Project)
	for p := range r.disk {
		r.universe[p] = true
	}
}

func (r *sfRun) existing() []string { return slices.Sorted(maps.Keys(r.disk)) }

// dirs lists the project root ("") and every directory in it.
func (r *sfRun) dirs() []string {
	out := []string{""}
	for _, p := range r.existing() {
		if r.disk[p].kind == kindDir {
			out = append(out, p)
		}
	}
	return out
}

// absent lists the paths that existed once and are not there now.
func (r *sfRun) absent() []string {
	var out []string
	for p := range r.universe {
		if _, ok := r.disk[p]; !ok {
			out = append(out, p)
		}
	}
	slices.Sort(out)
	return out
}

func (r *sfRun) stateful() []string { return slices.Sorted(maps.Keys(r.m.st)) }

// statefulExisting lists the paths that hold a state in the model and exist on disk.
func (r *sfRun) statefulExisting() []string {
	var out []string
	for _, p := range r.stateful() {
		if _, ok := r.disk[p]; ok {
			out = append(out, p)
		}
	}
	return out
}

// stateParents lists the existing directories that have an entry with a state below them.
func (r *sfRun) stateParents() []string {
	var out []string
	for _, p := range r.existing() {
		if r.disk[p].kind == kindDir && len(r.m.below(p)) > 0 {
			out = append(out, p)
		}
	}
	return out
}

// hasChild reports whether the directory p holds an entry.
func (r *sfRun) hasChild(p string) bool {
	for q := range r.disk {
		if strings.HasPrefix(q, p+"/") {
			return true
		}
	}
	return false
}

// pool returns list, or the existing paths when list is empty.
func (r *sfRun) pool(list []string) []string {
	if len(list) == 0 {
		return r.existing()
	}
	return list
}

// pickPath draws the path of a BeforeModify, Created or BeforeRemove: an existing path, any path that ever existed, a
// path that holds a state, a directory with states below it, a path that shares a string prefix with a path that holds
// a state, or a path that is gone. After a rename a third of the draws come from the paths of that rename.
func (r *sfRun) pickPath(label string) string {
	rt := r.rt
	if len(r.hot) > 0 && rapid.IntRange(0, 2).Draw(rt, label+" hot") == 0 {
		return rapid.SampledFrom(r.hot).Draw(rt, label)
	}
	var list []string
	switch rapid.IntRange(0, 7).Draw(rt, label+" pool") {
	case 0, 1:
		list = r.existing()
	case 2:
		list = slices.Sorted(maps.Keys(r.universe))
	case 3, 4:
		list = r.stateful()
	case 5:
		list = r.stateParents()
	case 6:
		list = r.prefixTargets()
	default:
		list = r.absent()
	}
	return rapid.SampledFrom(r.pool(list)).Draw(rt, label)
}

// prefixTargets lists the existing paths whose bytes start another path that holds a state, such as "a" when "ab"
// holds one.
func (r *sfRun) prefixTargets() []string {
	var out []string
	for _, p := range r.existing() {
		if sfHasPrefixSibling(r.m.st, p) {
			out = append(out, p)
		}
	}
	return out
}

// pickSrc draws the source of a rename: an existing path, one that holds a state, or a directory with states below it.
func (r *sfRun) pickSrc() string {
	var list []string
	switch rapid.IntRange(0, 5).Draw(r.rt, "src pool") {
	case 0, 1:
		list = r.existing()
	case 2:
		list = r.statefulExisting()
	case 3:
		list = r.prefixTargets()
	default:
		list = r.stateParents()
	}
	return rapid.SampledFrom(r.pool(list)).Draw(r.rt, "src")
}

// pickFresh draws a path that does not exist, in a directory that is not at or below src, so that a rename to it is
// allowed whatever src is.
func (r *sfRun) pickFresh(src string) string {
	var cands []string
	for _, parent := range r.dirs() {
		if sfBelow(parent, src) {
			continue
		}
		for _, name := range sfNames {
			if p := sfJoin(parent, name); r.disk[p].kind == "" {
				cands = append(cands, p)
			}
		}
	}
	if len(cands) == 0 {
		return "yy"
	}
	return rapid.SampledFrom(cands).Draw(r.rt, "fresh target")
}

// pickOver draws a rename over an existing entry that holds the state saved, from an entry that holds none: both are
// directories (the target empty) or neither is. ok is false when the project has no such pair.
func (r *sfRun) pickOver() (src, dst string, ok bool) {
	var dsts []string
	for _, p := range r.statefulExisting() {
		if r.m.st[p] != sfSaved || (r.disk[p].kind == kindDir && r.hasChild(p)) {
			continue
		}
		dsts = append(dsts, p)
	}
	if len(dsts) == 0 {
		return "", "", false
	}
	dst = rapid.SampledFrom(dsts).Draw(r.rt, "over target")
	var srcs []string
	for _, p := range r.existing() {
		if r.m.st[p] == sfNone && !sfBelow(p, dst) && !sfBelow(dst, p) && (r.disk[p].kind == kindDir) == (r.disk[dst].kind == kindDir) {
			srcs = append(srcs, p)
		}
	}
	if len(srcs) == 0 {
		return "", "", false
	}
	return rapid.SampledFrom(srcs).Draw(r.rt, "over source"), dst, true
}

// pickDst draws the target of a rename: a name in a directory (existing or new), an existing path, an existing path
// that holds a state, a new name next to the source, or a path that does not exist.
func (r *sfRun) pickDst(src string) string {
	rt := r.rt
	switch rapid.IntRange(0, 7).Draw(rt, "dst mode") {
	case 6, 7:
		return r.pickFresh(src)
	case 0, 1:
		parent := rapid.SampledFrom(r.dirs()).Draw(rt, "dst parent")
		return sfJoin(parent, rapid.SampledFrom(sfNames).Draw(rt, "dst name"))
	case 2:
		return rapid.SampledFrom(r.existing()).Draw(rt, "dst existing")
	case 3, 4:
		return rapid.SampledFrom(r.pool(r.statefulExisting())).Draw(rt, "dst stateful")
	default:
		return sfJoin(sfParent(src), rapid.SampledFrom(sfNames).Draw(rt, "dst sibling"))
	}
}

// lookup finds p on disk.
func (r *sfRun) lookup(p string) (sfDisk, sfLook) { return sfLookup(r.disk, p) }

func sfTypeOf(kind string) string {
	switch kind {
	case kindDir:
		return undoTypeDir
	case kindSymlink:
		return undoTypeSymlink
	default:
		return undoTypeFile
	}
}

// saveEffect is the effect of a save of the entry d at p: one record and one fsync, and for a regular file one
// Pre_Image and the size taken from the budget.
func (r *sfRun) saveEffect(kind, p string, d sfDisk) sfEffect {
	e := sfEffect{rec: true, fsync: true, want: undoRecord{Kind: kind, Path: p, Type: sfTypeOf(d.kind)}}
	if d.kind == kindFile {
		e.pre = true
		e.take = d.size
	}
	return e
}

// observe reads the Journal's observable state.
func (r *sfRun) observe() sfObs {
	rt := r.rt
	rt.Helper()
	n, _ := r.budget.Remaining()
	pre, err := os.ReadDir(filepath.Join(r.fx.Session, preDirName))
	if err != nil {
		rt.Fatalf("list pre/: %v", err)
	}
	return sfObs{
		recs: len(readUndo(rt, r.fx.J)), writes: r.fx.Undo.Writes(), syncs: r.fx.Undo.Syncs(), pre: len(pre), remaining: n,
	}
}

// call runs fn and checks its result and its effect: a call that returns an error must change nothing, and one that
// returns nil must change exactly what eff says. A hook must never change the project.
func (r *sfRun) call(want sfWant, eff sfEffect, fn func() error) {
	rt := r.rt
	rt.Helper()
	before := r.observe()
	err := fn()
	switch want {
	case sfWantOK:
		if err != nil {
			r.fatalf("returned %v, want nil", err)
		}
	case sfWantNotExist:
		if !errors.Is(err, fs.ErrNotExist) {
			r.fatalf("returned %v, want an error wrapping fs.ErrNotExist", err)
		}
	default:
		if err == nil {
			r.fatalf("returned nil, want an error")
		}
	}
	after := r.observe()
	exp := before
	if want == sfWantOK && eff.rec {
		exp.recs++
		exp.writes++
		if eff.fsync {
			exp.syncs++
		}
		if eff.pre {
			exp.pre++
		}
		exp.remaining -= eff.take
	}
	if after != exp {
		r.fatalf("the effect of the call differs from the model's:\n   journal %+v\n   model   %+v\n   (before %+v)", after, exp, before)
	}
	if want == sfWantOK && eff.rec {
		recs := readUndo(rt, r.fx.J)
		got, w := recs[len(recs)-1], eff.want
		if got.Kind != w.Kind || got.Path != w.Path || got.Type != w.Type || got.From != w.From || got.To != w.To {
			r.fatalf("the new record is %+v, want kind %q path %q type %q from %q to %q", got, w.Kind, w.Path, w.Type, w.From, w.To)
		}
	}
	if fresh := sfWalk(rt, r.fx.Project); !maps.Equal(fresh, r.disk) {
		r.fatalf("the call changed the project:\n   before %v\n   after  %v", r.disk, fresh)
	}
}

// compare requires the Journal's trie to equal the model, in the dump and path by path.
func (r *sfRun) compare() {
	r.rt.Helper()
	got := map[string]sfState{}
	for p, s := range dumpState(r.fx.J) {
		got[p] = sfFromJournal(s)
	}
	if !maps.Equal(got, r.m.st) {
		r.fatalf("Entry_State of the journal differs from the model:\n   journal %v\n   model   %v", got, r.m.st)
	}
	for _, p := range slices.Sorted(maps.Keys(r.universe)) {
		if g, w := sfFromJournal(stateOf(r.fx.J, p)), r.m.st[p]; g != w {
			r.fatalf("stateOf(%q) = %v, model %v", p, g, w)
		}
	}
}

func (r *sfRun) opModify(p string) {
	r.rt.Helper()
	st := r.m.st[p]
	d, look := r.lookup(p)
	r.note("BeforeModify(%q): state %s, %s on disk", p, st, look)
	fn := func() error { return r.fx.J.BeforeModify(p) }
	switch {
	case st != sfNone:
		if st == sfSaved && r.m.via[p] {
			r.cov["modify/saved-by-rename/noop"]++
		}
		r.call(sfWantOK, sfEffect{}, fn)
	case look == sfPresent:
		switch r.m.gone[p] {
		case "rename-src":
			r.cov["modify/resave-old-path"]++
		case "remove-anc":
			r.cov["modify/resave-former-child"]++
		}
		r.call(sfWantOK, r.saveEffect(undoKindModify, p, d), fn)
		r.m.set(p, sfSaved)
	case look == sfMissing:
		if r.from[p] {
			r.cov["modify/old-path-absent"]++
		}
		r.call(sfWantNotExist, sfEffect{}, fn)
	default:
		r.call(sfWantErr, sfEffect{}, fn)
	}
	r.compare()
}

func (r *sfRun) opCreated(p string) {
	r.rt.Helper()
	d, look := r.lookup(p)
	r.note("Created(%q): state %s, %s on disk", p, r.m.st[p], look)
	fn := func() error { return r.fx.J.Created(p) }
	switch look {
	case sfPresent:
		r.call(sfWantOK, sfEffect{rec: true, want: undoRecord{Kind: undoKindCreate, Path: p, Type: sfTypeOf(d.kind)}}, fn)
		r.m.set(p, sfCreated)
	case sfMissing:
		r.call(sfWantNotExist, sfEffect{}, fn)
	default:
		r.call(sfWantErr, sfEffect{}, fn)
	}
	r.compare()
}

func (r *sfRun) opRemove(p string) {
	r.rt.Helper()
	st := r.m.st[p]
	d, look := r.lookup(p)
	r.note("BeforeRemove(%q): state %s, %d states below, %s on disk", p, st, len(r.m.below(p)), look)
	fn := func() error { return r.fx.J.BeforeRemove(p) }

	// What the call does: a created entry and a missing entry are dropped with no record, a present entry is saved
	// first, and an entry that capfs refuses leaves everything as it was.
	var eff sfEffect
	ok := true
	switch {
	case st == sfCreated:
	case look == sfPresent:
		eff = r.saveEffect(undoKindRemove, p, d)
	case look == sfMissing:
	default:
		ok = false
	}
	if !ok {
		r.call(sfWantErr, sfEffect{}, fn)
		r.compare()
		return
	}

	if st == sfCreated {
		r.cov["remove/created"]++
	}
	if look == sfPresent && d.kind == kindDir {
		for _, k := range r.m.below(p) {
			if r.m.st[k] == sfSaved {
				r.cov["remove/dir-with-saved-kids"]++
				break
			}
		}
	}
	if sfHasPrefixSibling(r.m.st, p) {
		r.cov["prefix-sibling/remove"]++
	}
	r.call(sfWantOK, eff, fn)
	kids := r.m.below(p)
	r.m.remove(p)
	r.compare()

	// A child of a removed directory lost its state, so the next BeforeModify for it saves it again.
	if len(kids) > 0 && rapid.Bool().Draw(r.rt, "modify a former child") {
		r.opModify(rapid.SampledFrom(kids).Draw(r.rt, "former child"))
	}
}

// opRename renames src to dst on disk and then calls Renamed. A pair that the operating system refuses is skipped.
func (r *sfRun) opRename(src, dst string) {
	r.rt.Helper()
	if src == dst || sfBelow(dst, src) || sfBelow(src, dst) {
		r.skipped++
		return
	}
	if parent := sfParent(dst); parent != "" && r.disk[parent].kind != kindDir {
		r.skipped++
		return
	}
	srcDisk, ok := r.disk[src]
	if !ok {
		r.skipped++
		return
	}
	_, dstExisted := r.disk[dst]
	if err := os.Rename(r.abs(src), r.abs(dst)); err != nil {
		r.skipped++
		return
	}
	r.note("rename %q -> %q: source state %s, target state %s, %d states below the source", src, dst, r.m.st[src], r.m.st[dst], len(r.m.below(src)))

	srcState := r.m.st[src]
	if srcState == sfSaved && srcDisk.kind == kindFile {
		r.cov["rename/saved-file"]++
	}
	if srcState == sfSaved && srcDisk.kind == kindDir {
		for _, k := range r.m.below(src) {
			if r.m.st[k] == sfSaved {
				r.cov["rename/saved-dir-with-saved-kids"]++
				break
			}
		}
	}
	if dstExisted && r.m.st[dst] == sfSaved && srcState == sfNone {
		r.cov["rename/over-saved-target"]++
	}
	if sfHasPrefixSibling(r.m.st, src) || sfHasPrefixSibling(r.m.st, dst) {
		r.cov["prefix-sibling/rename"]++
	}

	r.refresh()
	r.call(sfWantOK, sfEffect{rec: true, want: undoRecord{Kind: undoKindRename, From: src, To: dst}}, func() error {
		return r.fx.J.Renamed(src, dst)
	})
	r.m.rename(src, dst)
	r.from[src] = true
	r.hot = []string{src, dst}
	for _, p := range r.existing() {
		if strings.HasPrefix(p, dst+"/") {
			r.hot = append(r.hot, p)
		}
	}
	r.compare()

	// Probe what the state is for: the new path, one entry below it, and the old path and one entry below that.
	if rapid.IntRange(0, 2).Draw(r.rt, "probe") == 0 {
		r.opModify(dst)
		if kids := r.hot[2:]; len(kids) > 0 {
			r.opModify(rapid.SampledFrom(kids).Draw(r.rt, "probe child"))
		}
		r.opModify(src)
		var old []string
		for p := range r.universe {
			if strings.HasPrefix(p, src+"/") {
				old = append(old, p)
			}
		}
		slices.Sort(old)
		if len(old) > 0 {
			r.opModify(rapid.SampledFrom(old).Draw(r.rt, "probe old child"))
		}
		// A new file at the old path has no state, so it is saved again.
		if rapid.Bool().Draw(r.rt, "probe new file") && r.makeAt(src) {
			r.opModify(src)
		}
	}
}

// makeAt creates a new file at p, which the Journal is not told about, when p is absent and its parent is a directory.
// It reports whether it did.
func (r *sfRun) makeAt(p string) bool {
	r.rt.Helper()
	if _, here := r.disk[p]; here {
		return false
	}
	if parent := sfParent(p); parent != "" && r.disk[parent].kind != kindDir {
		return false
	}
	data := bytes.Repeat([]byte{'n'}, rapid.IntRange(0, 16).Draw(r.rt, "make size"))
	if err := os.WriteFile(r.abs(p), data, 0o644); err != nil {
		r.fatalf("make %q: %v", p, err)
	}
	r.note("make %q (%d bytes), not reported to the Journal", p, len(data))
	r.refresh()
	return true
}

// opSelf calls Renamed(p, p) for an existing path: it appends a record and moves nothing.
func (r *sfRun) opSelf(p string) {
	r.rt.Helper()
	r.note("Renamed(%q, %q): state %s", p, p, r.m.st[p])
	r.cov["rename/self"]++
	r.call(sfWantOK, sfEffect{rec: true, want: undoRecord{Kind: undoKindRename, From: p, To: p}}, func() error {
		return r.fx.J.Renamed(p, p)
	})
	r.m.rename(p, p)
	r.compare()
}

// opMissing calls Renamed with a source that does not exist: nothing moves, and the target loses its state.
func (r *sfRun) opMissing() {
	r.rt.Helper()
	rt := r.rt
	var src string
	if gone := r.absent(); len(gone) > 0 && rapid.IntRange(0, 2).Draw(rt, "missing source gone") != 0 {
		src = rapid.SampledFrom(gone).Draw(rt, "missing source")
	} else {
		src = rapid.SampledFrom([]string{"zz", "zz/y"}).Draw(rt, "missing source")
	}
	var dst string
	if st := r.stateful(); len(st) > 0 && rapid.Bool().Draw(rt, "missing target stateful") {
		dst = rapid.SampledFrom(st).Draw(rt, "missing target")
	} else {
		dst = rapid.SampledFrom(slices.Sorted(maps.Keys(r.universe))).Draw(rt, "missing target")
	}
	r.note("Renamed(%q, %q) with a missing source: target state %s, %d states below it", src, dst, r.m.st[dst], len(r.m.below(dst)))
	if _, here := r.disk[src]; here {
		r.fatalf("test bug: the missing source %q exists", src)
	}
	if r.m.st[dst] != sfNone || len(r.m.below(dst)) > 0 {
		r.cov["rename/missing-src-drops-dst"]++
	}
	r.call(sfWantOK, sfEffect{rec: true, want: undoRecord{Kind: undoKindRename, From: src, To: dst}}, func() error {
		return r.fx.J.Renamed(src, dst)
	})
	r.m.rename(src, dst)
	r.compare()
}

// opMake creates a new file that the Journal is not told about, often where a renamed entry used to be, and then often
// calls BeforeModify for it.
func (r *sfRun) opMake() {
	r.rt.Helper()
	rt := r.rt
	var p string
	var old []string
	for _, q := range slices.Sorted(maps.Keys(r.from)) {
		if _, here := r.disk[q]; !here {
			old = append(old, q)
		}
	}
	if len(old) > 0 && rapid.Bool().Draw(rt, "make at old path") {
		p = rapid.SampledFrom(old).Draw(rt, "old path")
	} else {
		parent := rapid.SampledFrom(r.dirs()).Draw(rt, "make parent")
		p = sfJoin(parent, rapid.SampledFrom(sfNames).Draw(rt, "make name"))
	}
	if _, here := r.disk[p]; here {
		return
	}
	if !r.makeAt(p) {
		return
	}
	if rapid.Bool().Draw(rt, "make then modify") {
		r.opModify(p)
	}
}

// opTree saves or creates a directory and then some of the entries below it, so that a later rename or remove of the
// directory meets a subtree of states.
func (r *sfRun) opTree() {
	r.rt.Helper()
	rt := r.rt
	var dirs []string
	for _, p := range r.existing() {
		if r.disk[p].kind == kindDir {
			dirs = append(dirs, p)
		}
	}
	if len(dirs) == 0 {
		return
	}
	d := rapid.SampledFrom(dirs).Draw(rt, "tree dir")
	if rapid.IntRange(0, 5).Draw(rt, "tree dir created") == 0 {
		r.opCreated(d)
	} else {
		r.opModify(d)
	}
	for _, p := range r.existing() {
		if !strings.HasPrefix(p, d+"/") {
			continue
		}
		switch rapid.IntRange(0, 4).Draw(rt, "tree child") {
		case 0:
			r.opCreated(p)
		case 1, 2:
			r.opModify(p)
		}
	}
	// Rename the directory with its subtree of states.
	if rapid.IntRange(0, 2).Draw(rt, "tree rename") == 0 {
		r.opRename(d, r.pickFresh(d))
	}
}

// Feature: quota-audit-journal, Property 23: Entry_State follows the entry through remove and rename
//
// **Validates: Requirements 14.4, 15.4**
func TestProp23StateFollowsEntry(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	cov := map[string]int{}
	var checks, ops, skipped int

	rapid.Check(t, func(rt *rapid.T) {
		base := freshDir(rt, outer)
		budget := quota.New(1 << 30)
		fx := newJournalIn(rt, base, journalOpts{budget: budget, noUndoSync: true})
		for _, n := range sfGenTree(rt) {
			switch n.kind {
			case kindDir:
				addDir(rt, fx.Project, n.path, 0o755)
			case kindSymlink:
				addSymlink(rt, fx.Project, n.path, "t")
			default:
				addFile(rt, fx.Project, n.path, bytes.Repeat([]byte{n.fill}, n.size), 0o644)
			}
		}
		r := &sfRun{
			rt: rt, fx: fx, budget: budget, cov: cov, m: newSfModel(),
			universe: map[string]bool{}, from: map[string]bool{},
		}
		r.refresh()
		r.note("start: %d entries %v", len(r.disk), r.existing())
		r.compare()

		n := rapid.IntRange(1, 30).Draw(rt, "operations")
		for i := 0; i < n; i++ {
			existing := r.existing()
			if len(existing) == 0 {
				break
			}
			ops++
			switch rapid.SampledFrom(sfOpTable).Draw(rt, "op") {
			case sfOpModify:
				r.opModify(r.pickPath("modify path"))
			case sfOpCreated:
				r.opCreated(r.pickPath("created path"))
			case sfOpRemove:
				r.opRemove(r.pickPath("remove path"))
			case sfOpRename:
				src := r.pickSrc()
				r.opRename(src, r.pickDst(src))
			case sfOpSelf:
				r.opSelf(rapid.SampledFrom(existing).Draw(rt, "self path"))
			case sfOpMissing:
				r.opMissing()
			case sfOpMake:
				r.opMake()
			case sfOpOver:
				if src, dst, ok := r.pickOver(); ok {
					r.opRename(src, dst)
				}
			default:
				r.opTree()
			}
		}
		checks++
		skipped += r.skipped
	})

	t.Logf("%d checks, %d operations drawn, %d renames refused by the operating system; coverage %v", checks, ops, skipped, cov)
	for _, k := range sfRequiredCoverage {
		if cov[k] == 0 {
			t.Errorf("the run never reached %s; coverage: %v", k, cov)
		}
	}
}
