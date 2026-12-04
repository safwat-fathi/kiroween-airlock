package journal

import (
	"fmt"
	"math/rand"
	"runtime/debug"
	"sort"
	"strings"
	"testing"
)

// Tests for the entry-state trie in state.go. They map to the requirements as follows.
//
//	11.9  Entry_State lives in memory only and starts empty: TestStateZeroValueIsUsable,
//	      TestStateResetClearsEverything, TestStateTreesDoNotShareState.
//	14.4  A removal drops the entry and everything below it: the get, set and drop tests, the pruning tests,
//	      TestStateDropRemovesSubtreeOnly and TestStateDropSiblingPrefixNames.
//	15.4  A rename moves the subtree and discards the target's old subtree: every TestStateMove* test.
//
// TestStateExhaustive*, TestStateOddPaths*, TestStateVeryLongPath and TestStateRandomizedDifferential cover 14.4
// and 15.4 together. Every helper here starts with "st" so that it cannot collide with another test file.

const (
	stS = stateSaved
	stC = stateCreated
)

// stStates maps a path to the state it holds. A path that is absent holds stateNone.
type stStates = map[string]entryState

func stName(s entryState) string {
	switch s {
	case stateNone:
		return "none"
	case stateSaved:
		return "saved"
	case stateCreated:
		return "created"
	}
	return fmt.Sprintf("entryState(%d)", uint8(s))
}

func stSortedKeys(m stStates) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func stFormat(m stStates) string {
	if len(m) == 0 {
		return "{}"
	}
	parts := make([]string, 0, len(m))
	for _, k := range stSortedKeys(m) {
		parts = append(parts, fmt.Sprintf("%q=%s", k, stName(m[k])))
	}
	return "{" + strings.Join(parts, " ") + "}"
}

func stEqual(a, b stStates) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func stCopy(m stStates) stStates {
	out := make(stStates, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// stDel returns a copy of m without the listed keys. It panics on a key that m lacks, so a typo in a table cannot
// turn an expectation into a no-op.
func stDel(m stStates, keys ...string) stStates {
	out := stCopy(m)
	for _, k := range keys {
		if _, ok := out[k]; !ok {
			panic(fmt.Sprintf("stDel: %q is not in %s", k, stFormat(m)))
		}
		delete(out, k)
	}
	return out
}

// stBuild returns a trie that holds exactly the states in m, built with set in sorted key order.
func stBuild(m stStates) *stateTree {
	tr := new(stateTree)
	for _, k := range stSortedKeys(m) {
		tr.set(k, m[k])
	}
	return tr
}

// stRepeatPath returns a path of n components, each equal to comp.
func stRepeatPath(comp string, n int) string {
	return strings.Repeat(comp+"/", n-1) + comp
}

// stSnapshot lists every reachable node that holds a state, by path. It walks with an explicit stack and builds a
// path string for every node, so it is for small tries only.
func stSnapshot(tr *stateTree) stStates {
	type item struct {
		n      *stateNode
		path   string
		isRoot bool
	}
	out := stStates{}
	stack := []item{{n: &tr.root, isRoot: true}}
	for len(stack) > 0 {
		it := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !it.isRoot && it.n.st != stateNone {
			out[it.path] = it.n.st
		}
		for key, kid := range it.n.kids {
			p := key
			if !it.isRoot {
				p = it.path + "/" + key
			}
			stack = append(stack, item{n: kid, path: p})
		}
	}
	return out
}

// stCheckShape walks the whole trie with an explicit stack and fails when it is not pruned: the root carries a
// state, a child is nil or reachable twice, a state is out of range, a non-root node is empty (no state and no
// child), or a kids map is non-nil and empty. It returns the number of non-root nodes.
func stCheckShape(t *testing.T, what string, tr *stateTree) int {
	t.Helper()
	if tr.root.st != stateNone {
		t.Fatalf("%s: the root carries state %s", what, stName(tr.root.st))
	}
	if tr.root.kids != nil && len(tr.root.kids) == 0 {
		t.Fatalf("%s: the root holds a non-nil empty kids map", what)
	}
	seen := map[*stateNode]bool{}
	stack := []*stateNode{&tr.root}
	count := 0
	for len(stack) > 0 {
		n := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		for key, kid := range n.kids {
			switch {
			case kid == nil:
				t.Fatalf("%s: nil child under component %q", what, key)
			case kid == &tr.root || seen[kid]:
				t.Fatalf("%s: node under component %q is reachable twice (shared or cyclic)", what, key)
			case kid.st > stateCreated:
				t.Fatalf("%s: node under component %q holds out-of-range state %d", what, key, kid.st)
			case kid.st == stateNone && len(kid.kids) == 0:
				t.Fatalf("%s: empty node under component %q is still reachable", what, key)
			case kid.kids != nil && len(kid.kids) == 0:
				t.Fatalf("%s: node under component %q holds a non-nil empty kids map", what, key)
			}
			seen[kid] = true
			count++
			stack = append(stack, kid)
		}
	}
	return count
}

// stCompare checks that tr is pruned and holds exactly the states in want.
func stCompare(t *testing.T, what string, tr *stateTree, want stStates) {
	t.Helper()
	stCheckShape(t, what, tr)
	if got := stSnapshot(tr); !stEqual(got, want) {
		t.Fatalf("%s: states differ\n got  %s\n want %s", what, stFormat(got), stFormat(want))
	}
}

// stCheckGets checks that get returns want[p] (stateNone for an absent key) for every probe.
func stCheckGets(t *testing.T, what string, tr *stateTree, want stStates, probes []string) {
	t.Helper()
	for _, p := range probes {
		if got, exp := tr.get(p), want[p]; got != exp {
			t.Fatalf("%s: get(%q) = %s, want %s\n trie %s", what, p, stName(got), stName(exp), stFormat(stSnapshot(tr)))
		}
	}
}

// stProbes lists the paths that get is checked on: every key, every component prefix of a key, and for every key the
// near misses that a prefix-matching lookup would confuse with it (the key plus one byte, the key plus a component,
// the key minus its last byte). The extra paths are added as given.
func stProbes(want stStates, extra []string) []string {
	set := map[string]bool{}
	for _, p := range extra {
		set[p] = true
	}
	for k := range want {
		set[k] = true
		set[k+"x"] = true
		set[k+"/zz"] = true
		if k != "" {
			set[k[:len(k)-1]] = true
		}
		for i := 0; i < len(k); i++ {
			if k[i] == '/' {
				set[k[:i]] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// stAssertTree checks the shape, the exact states, and get on every probe. extra names paths that held a state
// before the call and must now report want.
func stAssertTree(t *testing.T, what string, tr *stateTree, want stStates, extra ...string) {
	t.Helper()
	stCompare(t, what, tr, want)
	stCheckGets(t, what, tr, want, stProbes(want, extra))
}

// stCase is one row of a table: a starting set of states, an action, and the exact states that must remain.
type stCase struct {
	name string
	init stStates
	do   func(tr *stateTree)
	want stStates
}

func stRunCases(t *testing.T, cases []stCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tr := stBuild(tc.init)
			stAssertTree(t, "setup", tr, tc.init)
			tc.do(tr)
			stAssertTree(t, "after", tr, tc.want, stSortedKeys(tc.init)...)
		})
	}
}

func stSetOp(p string, st entryState) func(*stateTree) { return func(tr *stateTree) { tr.set(p, st) } }
func stDropOp(p string) func(*stateTree)               { return func(tr *stateTree) { tr.drop(p) } }
func stMoveOp(src, dst string) func(*stateTree)        { return func(tr *stateTree) { tr.move(src, dst) } }

func stDoAll(ops ...func(*stateTree)) func(*stateTree) {
	return func(tr *stateTree) {
		for _, op := range ops {
			op(tr)
		}
	}
}

// stCount returns the number of non-root nodes after checking that the trie is pruned.
func stCount(t *testing.T, tr *stateTree) int {
	t.Helper()
	return stCheckShape(t, "count", tr)
}

// stUnder reports whether k is p or lies below p, comparing whole components: k is below p exactly when k is p or
// starts with p+"/". It returns what follows p ("" or a string that starts with "/"), so p+rel rebuilds k. This holds
// for every string, including ones with empty components, because a path is the "/"-join of its components.
func stUnder(p, k string) (rel string, ok bool) {
	if k == p {
		return "", true
	}
	if strings.HasPrefix(k, p+"/") {
		return k[len(p):], true
	}
	return "", false
}

// stModelSet is the model of set: an out-of-range value is stored as none, and descendants are left alone.
func stModelSet(m stStates, p string, st entryState) {
	if st == stateSaved || st == stateCreated {
		m[p] = st
		return
	}
	delete(m, p)
}

// stModelDrop is the model of drop: p and every path below it lose their state.
func stModelDrop(m stStates, p string) {
	for k := range m {
		if _, ok := stUnder(p, k); ok {
			delete(m, k)
		}
	}
}

// stModelMove is the model of move, written as the closed form of Requirement 15.4. For every rel, the state at
// dst+rel afterwards is the state at src+rel before. A path below src that is not below dst loses its state. A path
// below dst that no src+rel maps to loses its state. Every other path keeps its state. src == dst changes nothing.
func stModelMove(old stStates, src, dst string) stStates {
	out := make(stStates, len(old))
	for k, v := range old {
		_, inSrc := stUnder(src, k)
		_, inDst := stUnder(dst, k)
		if !inSrc && !inDst {
			out[k] = v
		}
	}
	for k, v := range old {
		if rel, ok := stUnder(src, k); ok {
			out[dst+rel] = v
		}
	}
	return out
}

// stOp is one operation that the model and the trie both apply.
type stOp struct {
	kind string // "set", "drop" or "move"
	a, b string // a is the path (set, drop) or the source (move); b is the destination
	st   entryState
}

func (o stOp) String() string {
	switch o.kind {
	case "set":
		return fmt.Sprintf("set(%q, %s)", o.a, stName(o.st))
	case "drop":
		return fmt.Sprintf("drop(%q)", o.a)
	}
	return fmt.Sprintf("move(%q, %q)", o.a, o.b)
}

func (o stOp) onTree(tr *stateTree) {
	switch o.kind {
	case "set":
		tr.set(o.a, o.st)
	case "drop":
		tr.drop(o.a)
	case "move":
		tr.move(o.a, o.b)
	default:
		panic("stOp: unknown kind " + o.kind)
	}
}

func (o stOp) onModel(m stStates) stStates {
	switch o.kind {
	case "set":
		stModelSet(m, o.a, o.st)
	case "drop":
		stModelDrop(m, o.a)
	case "move":
		return stModelMove(m, o.a, o.b)
	default:
		panic("stOp: unknown kind " + o.kind)
	}
	return m
}

// stOddPaths are paths that capfs refuses before a hook reaches the trie, or that are only unusual. The trie must
// hold each one as an exact byte string and must never panic on one. None of them is a path of stCleanTree or an
// ancestor of one.
var stOddPaths = []string{
	"", "/", "//", "///", "a/", "/a", "a//b", "a/b/", "k/", "k//", "/k/", "a\x00b", "\x00", "a/\x00/b", "\x00/", " ",
	"a/ /b", "..", "a/..", "./a", "a/./b", "e\u0301", "\u00e9", "A", "K", "a\n", `a\b`, "a%2fb",
}

// stCleanTree is a small well-formed trie that the odd-path tests must leave alone.
func stCleanTree() stStates {
	return stStates{"a": stS, "a/b": stC, "a/b/c": stS, "k": stC}
}

// Requirement 11.9: a Journal starts with no Entry_State, so the zero stateTree is an empty, usable trie.
func TestStateZeroValueIsUsable(t *testing.T) {
	var tr stateTree
	for _, p := range append([]string{"a", "a/b", "a/b/c", "x/y/z"}, stOddPaths...) {
		if got := tr.get(p); got != stateNone {
			t.Fatalf("zero trie: get(%q) = %s, want none", p, stName(got))
		}
	}
	// None of these has anything to act on, so none may create a node or allocate a map.
	for _, p := range append([]string{"a", "a/b/c"}, stOddPaths...) {
		tr.drop(p)
		tr.set(p, stateNone)
		tr.set(p, entryState(200))
		tr.move(p, p)
		tr.move(p, "dst/"+p)
		tr.move("src/"+p, p)
	}
	if n := stCheckShape(t, "zero trie after no-ops", &tr); n != 0 {
		t.Fatalf("zero trie after no-ops holds %d nodes, want 0", n)
	}
	if tr.root.kids != nil {
		t.Fatal("no-ops on the zero trie allocated a kids map on the root")
	}
	tr.set("a/b", stC)
	stAssertTree(t, "set on the zero trie", &tr, stStates{"a/b": stC})
}

// stOwner stands in for Journal: it holds the trie as a plain field, which Open leaves at its zero value and which a
// reset assigns stateTree{} to.
type stOwner struct{ state stateTree }

// Requirement 11.9: assigning stateTree{} drops every state at once, and the trie is usable afterwards.
func TestStateResetClearsEverything(t *testing.T) {
	full := stStates{"a": stS, "a/b": stC, "a/b/c": stS, "a/b2": stC, "ab": stS, "z/y/x": stC, "": stS, "/a": stC}
	j := &stOwner{}
	for _, k := range stSortedKeys(full) {
		j.state.set(k, full[k])
	}
	stAssertTree(t, "populated", &j.state, full)

	j.state = stateTree{}
	stAssertTree(t, "after reset", &j.state, stStates{}, stSortedKeys(full)...)
	if n := stCount(t, &j.state); n != 0 {
		t.Fatalf("after reset the trie holds %d nodes, want 0", n)
	}
	if j.state.root.kids != nil {
		t.Fatal("after reset the root still has a kids map")
	}
	j.state.set("a/b", stS)
	stAssertTree(t, "set after reset", &j.state, stStates{"a/b": stS})
}

// Requirement 11.9: a new trie starts empty whatever another trie holds.
func TestStateTreesDoNotShareState(t *testing.T) {
	x, y := new(stateTree), new(stateTree)
	x.set("a/b", stS)
	x.set("c", stC)
	stAssertTree(t, "second trie", y, stStates{}, "a", "a/b", "c")
	y.set("a/b", stC)
	y.drop("c")
	stAssertTree(t, "first trie after changes to the second", x, stStates{"a/b": stS, "c": stC})
	stAssertTree(t, "second trie after its own change", y, stStates{"a/b": stC})
}

// Requirement 14.4 (get and set are what drop and move build on): nested paths, overwrites, and set of none.
func TestStateGetSetNestedPaths(t *testing.T) {
	stRunCases(t, []stCase{
		{"set top level", stStates{}, stSetOp("a", stS), stStates{"a": stS}},
		{"set nested", stStates{}, stSetOp("a/b", stC), stStates{"a/b": stC}},
		{"set three levels with different states", stStates{},
			stDoAll(stSetOp("a", stS), stSetOp("a/b", stC), stSetOp("a/b/c", stS)),
			stStates{"a": stS, "a/b": stC, "a/b/c": stS}},
		{"set three levels deepest first", stStates{},
			stDoAll(stSetOp("a/b/c", stS), stSetOp("a/b", stC), stSetOp("a", stS)),
			stStates{"a": stS, "a/b": stC, "a/b/c": stS}},
		{"overwrite saved with created", stStates{"a/b": stS}, stSetOp("a/b", stC), stStates{"a/b": stC}},
		{"overwrite created with saved", stStates{"a/b": stC}, stSetOp("a/b", stS), stStates{"a/b": stS}},
		{"set the same state again", stStates{"a/b": stS}, stSetOp("a/b", stS), stStates{"a/b": stS}},
		{"set an ancestor leaves the descendant", stStates{"a/b/c": stS}, stSetOp("a", stC),
			stStates{"a": stC, "a/b/c": stS}},
		{"set a descendant leaves the ancestor", stStates{"a": stS}, stSetOp("a/b/c", stC),
			stStates{"a": stS, "a/b/c": stC}},
		{"set a sibling leaves the sibling", stStates{"a/b": stS}, stSetOp("a/c", stC),
			stStates{"a/b": stS, "a/c": stC}},
		{"set none removes a leaf", stStates{"a/b": stS}, stSetOp("a/b", stateNone), stStates{}},
		{"set none on a missing path", stStates{"a": stS}, stSetOp("a/b/c", stateNone), stStates{"a": stS}},
		{"set none keeps a stateful parent", stStates{"a": stS, "a/b": stC}, stSetOp("a/b", stateNone),
			stStates{"a": stS}},
		{"set none keeps the descendants", stStates{"a": stS, "a/b": stC, "a/b/c": stS}, stSetOp("a/b", stateNone),
			stStates{"a": stS, "a/b/c": stS}},
		{"set none on a stateless interior node does nothing", stStates{"a/b/c": stS}, stSetOp("a/b", stateNone),
			stStates{"a/b/c": stS}},
		{"set none keeps a sibling branch", stStates{"a/b/c": stS, "a/b/d": stC}, stSetOp("a/b/c", stateNone),
			stStates{"a/b/d": stC}},
		{"set none keeps a stateful ancestor", stStates{"a": stS, "a/b/c": stC}, stSetOp("a/b/c", stateNone),
			stStates{"a": stS}},
		{"set none stops at a stateful node in the middle of a chain",
			stStates{"a/b": stS, "a/b/c/d": stC}, stSetOp("a/b/c/d", stateNone), stStates{"a/b": stS}},
		{"set none then set again", stStates{"a/b": stS},
			stDoAll(stSetOp("a/b", stateNone), stSetOp("a/b", stC)), stStates{"a/b": stC}},
	})
}

// Requirement 14.4: get compares whole components. A path that merely starts with, or is started by, a stored path
// has no state, and operations on one name never touch a sibling whose name shares its prefix.
func TestStateGetIsExactComponent(t *testing.T) {
	tr := stBuild(stStates{"a/bc": stS, "a/b2": stC, "ab": stS})
	for _, tc := range []struct {
		path string
		want entryState
	}{
		{"a/bc", stS}, {"a/b2", stC}, {"ab", stS},
		{"a", stateNone}, {"a/b", stateNone}, {"a/bcd", stateNone}, {"a/bc/d", stateNone}, {"a/b/c", stateNone},
		{"abc", stateNone}, {"ab/", stateNone}, {"a/", stateNone}, {"/a/bc", stateNone}, {"A/BC", stateNone},
		{"", stateNone}, {"a/b2/", stateNone}, {"b", stateNone},
	} {
		if got := tr.get(tc.path); got != tc.want {
			t.Errorf("get(%q) = %s, want %s", tc.path, stName(got), stName(tc.want))
		}
	}
	// A state for a/b is a different entry from a/bc and a/b2: dropping one leaves the others.
	tr.set("a/b", stS)
	tr.drop("a/bc")
	stAssertTree(t, "after set a/b and drop a/bc", tr, stStates{"a/b": stS, "a/b2": stC, "ab": stS})
	tr.set("a/b", stateNone)
	stAssertTree(t, "after set a/b none", tr, stStates{"a/b2": stC, "ab": stS})
}

// Requirement 14.4: setting a deep path creates a node for each ancestor, and none of them holds a state.
func TestStateSetDoesNotCreateAncestorState(t *testing.T) {
	tr := new(stateTree)
	tr.set("a/b/c", stC)
	if n := stCount(t, tr); n != 3 {
		t.Fatalf("set(a/b/c) left %d nodes, want 3", n)
	}
	a := tr.root.kids["a"]
	b := a.kids["b"]
	c := b.kids["c"]
	if a.st != stateNone || b.st != stateNone || c.st != stC {
		t.Fatalf("states a=%s b=%s c=%s, want none none created", stName(a.st), stName(b.st), stName(c.st))
	}
	stAssertTree(t, "after set a/b/c", tr, stStates{"a/b/c": stC})
	for _, p := range []string{"a", "a/b", "a/b/c/d", "b", "a/c"} {
		if got := tr.get(p); got != stateNone {
			t.Errorf("get(%q) = %s, want none", p, stName(got))
		}
	}
}

// A value other than saved or created is stored as none: it adds no node, and on an entry that holds a state it
// clears that state, as set(p, stateNone) does.
func TestStateSetOutOfRangeStoresNone(t *testing.T) {
	for _, v := range []entryState{3, 4, 17, 127, 128, 254, 255} {
		t.Run(fmt.Sprintf("value %d", uint8(v)), func(t *testing.T) {
			tr := new(stateTree)
			tr.set("a/b", v)
			stAssertTree(t, "on an empty trie", tr, stStates{}, "a", "a/b")
			if n := stCount(t, tr); n != 0 {
				t.Fatalf("set(a/b, %d) on an empty trie left %d nodes, want 0", v, n)
			}

			tr = stBuild(stStates{"a/b": stS, "a/b/c": stC})
			tr.set("a/b", v)
			stAssertTree(t, "on a saved entry with a child", tr, stStates{"a/b/c": stC}, "a/b")

			tr = stBuild(stStates{"a/b": stC})
			tr.set("a/b", v)
			stAssertTree(t, "on a created leaf", tr, stStates{}, "a/b")
			if n := stCount(t, tr); n != 0 {
				t.Fatalf("set(a/b, %d) on a created leaf left %d nodes, want 0", v, n)
			}
		})
	}
}

// stDropBase is a trie with siblings that share a prefix (a/b, a/b2, a/bc, ab), a stateless chain (z/y/x), and states
// at several depths.
func stDropBase() stStates {
	return stStates{
		"a": stS, "a/b": stC, "a/b/c": stS, "a/b/c/d": stC, "a/x": stS, "a/b2": stS, "a/bc": stC,
		"ab": stC, "z/y/x": stS,
	}
}

// Requirement 14.4: drop removes the node and every descendant, and nothing else.
func TestStateDropRemovesSubtreeOnly(t *testing.T) {
	base := stDropBase()
	cases := []stCase{
		{"drop a leaf", base, stDropOp("a/b/c/d"), stDel(base, "a/b/c/d")},
		{"drop an interior node", base, stDropOp("a/b/c"), stDel(base, "a/b/c", "a/b/c/d")},
		{"drop a node with a deep subtree", base, stDropOp("a/b"), stDel(base, "a/b", "a/b/c", "a/b/c/d")},
		{"drop a top-level node", base, stDropOp("a"),
			stDel(base, "a", "a/b", "a/b/c", "a/b/c/d", "a/x", "a/b2", "a/bc")},
		{"drop a sibling", base, stDropOp("a/x"), stDel(base, "a/x")},
		{"drop a/bc", base, stDropOp("a/bc"), stDel(base, "a/bc")},
		{"drop a/b2", base, stDropOp("a/b2"), stDel(base, "a/b2")},
		{"drop ab, which a extends", base, stDropOp("ab"), stDel(base, "ab")},
		{"drop the top of a stateless chain", base, stDropOp("z"), stDel(base, "z/y/x")},
		{"drop the middle of a stateless chain", base, stDropOp("z/y"), stDel(base, "z/y/x")},
		{"drop the end of a stateless chain", base, stDropOp("z/y/x"), stDel(base, "z/y/x")},
		{"drop the same path twice", base, stDoAll(stDropOp("a/b"), stDropOp("a/b")),
			stDel(base, "a/b", "a/b/c", "a/b/c/d")},
		{"drop a path then the node above it", base, stDoAll(stDropOp("a/b/c"), stDropOp("a/b")),
			stDel(base, "a/b", "a/b/c", "a/b/c/d")},
	}
	// Paths with no node change nothing: below a leaf, beside a stored name, through a missing component, empty.
	for _, p := range []string{"q", "a/q", "a/b/c/d/e", "a/b/c/d/e/f", "a/b/", "", "z/y/x/w", "ab/c", "z/y/xx", "a/bcd", "A"} {
		cases = append(cases, stCase{"drop missing " + fmt.Sprintf("%q", p), base, stDropOp(p), base})
	}
	stRunCases(t, cases)
}

// Requirement 14.4: names that share a prefix are different entries. Dropping one leaves the others whole.
func TestStateDropSiblingPrefixNames(t *testing.T) {
	base := stStates{
		"a": stS, "a/b": stS, "a/b/x": stC, "a/b/xy": stS, "a/bc": stC, "a/bc/y": stS, "a/b2": stS,
		"ab": stC, "ab/q": stS,
	}
	stRunCases(t, []stCase{
		{"drop a/b", base, stDropOp("a/b"), stDel(base, "a/b", "a/b/x", "a/b/xy")},
		{"drop a/b/x keeps a/b/xy", base, stDropOp("a/b/x"), stDel(base, "a/b/x")},
		{"drop a/bc", base, stDropOp("a/bc"), stDel(base, "a/bc", "a/bc/y")},
		{"drop a/b2", base, stDropOp("a/b2"), stDel(base, "a/b2")},
		{"drop ab", base, stDropOp("ab"), stDel(base, "ab", "ab/q")},
		{"drop a keeps ab", base, stDropOp("a"),
			stDel(base, "a", "a/b", "a/b/x", "a/b/xy", "a/bc", "a/bc/y", "a/b2")},
		{"drop an absent a/b beside a/bc and a/b2", stStates{"a/bc": stC, "a/b2": stS, "ab": stC},
			stDropOp("a/b"), stStates{"a/bc": stC, "a/b2": stS, "ab": stC}},
		{"drop ab beside abc and a", stStates{"a": stS, "ab": stS, "abc": stC}, stDropOp("ab"),
			stStates{"a": stS, "abc": stC}},
		{"drop a beside ab and abc", stStates{"a": stS, "ab": stS, "abc": stC}, stDropOp("a"),
			stStates{"ab": stS, "abc": stC}},
	})
}

// Requirement 14.4: after drop or set(none) no empty node stays reachable. The counts are exact, so a chain that is
// not unlinked, or a map that is not released, fails here as well as in the shape check that every table runs.
func TestStatePrunesAfterDropAndSetNone(t *testing.T) {
	t.Run("drop the only entry removes the whole chain", func(t *testing.T) {
		tr := stBuild(stStates{"a/b/c": stS})
		if n := stCount(t, tr); n != 3 {
			t.Fatalf("before: %d nodes, want 3", n)
		}
		tr.drop("a/b/c")
		if n := stCount(t, tr); n != 0 || tr.root.kids != nil {
			t.Fatalf("after drop: %d nodes, root kids nil = %v, want 0 and true", n, tr.root.kids == nil)
		}
	})
	t.Run("set none on the only entry removes the whole chain", func(t *testing.T) {
		tr := stBuild(stStates{"a/b/c": stS})
		tr.set("a/b/c", stateNone)
		if n := stCount(t, tr); n != 0 || tr.root.kids != nil {
			t.Fatalf("after set none: %d nodes, root kids nil = %v, want 0 and true", n, tr.root.kids == nil)
		}
	})
	t.Run("drop one of two branches keeps the shared chain", func(t *testing.T) {
		tr := stBuild(stStates{"a/b/c": stS, "a/b/d": stC})
		tr.drop("a/b/c")
		if n := stCount(t, tr); n != 3 {
			t.Fatalf("after drop of a/b/c: %d nodes, want 3 (a, a/b, a/b/d)", n)
		}
		tr.set("a/b/d", stateNone)
		if n := stCount(t, tr); n != 0 {
			t.Fatalf("after set none of a/b/d: %d nodes, want 0", n)
		}
	})
	t.Run("drop the last child of a stateful node releases its map", func(t *testing.T) {
		tr := stBuild(stStates{"a": stS, "a/b/c": stC})
		tr.drop("a/b/c")
		if n := stCount(t, tr); n != 1 {
			t.Fatalf("%d nodes, want 1 (a)", n)
		}
		if a := tr.root.kids["a"]; a == nil || a.st != stS || a.kids != nil {
			t.Fatalf("node a = %+v, want state saved and a nil kids map", a)
		}
	})
	t.Run("set none on a node leaves its children, then dropping the last child prunes it", func(t *testing.T) {
		tr := stBuild(stStates{"a/b": stS, "a/b/c": stC})
		tr.set("a/b", stateNone)
		if n := stCount(t, tr); n != 3 {
			t.Fatalf("after set none of a/b: %d nodes, want 3", n)
		}
		tr.drop("a/b/c")
		if n := stCount(t, tr); n != 0 || tr.root.kids != nil {
			t.Fatalf("after drop of a/b/c: %d nodes, root kids nil = %v, want 0 and true", n, tr.root.kids == nil)
		}
	})
	t.Run("operations on missing paths create no node", func(t *testing.T) {
		tr := stBuild(stStates{"a": stS})
		for _, p := range []string{"q", "q/r/s", "a/b/c", "a/", ""} {
			tr.drop(p)
			tr.set(p, stateNone)
			tr.move(p, p)
			tr.move(p, "q/r/s")
			tr.move("q/r/s", p)
		}
		tr.move("q", "z/y")
		if n := stCount(t, tr); n != 1 {
			t.Fatalf("%d nodes after operations on missing paths, want 1 (a)", n)
		}
		stAssertTree(t, "after operations on missing paths", tr, stStates{"a": stS})
	})
}

// Requirement 15.4: the state at src+rel moves to dst+rel for every rel, and src+rel is empty afterwards.
func TestStateMoveSubtree(t *testing.T) {
	stRunCases(t, []stCase{
		{"leaf to a new top-level name", stStates{"a": stS}, stMoveOp("a", "b"), stStates{"b": stS}},
		{"created leaf keeps created", stStates{"a": stC}, stMoveOp("a", "b"), stStates{"b": stC}},
		{"subtree to a new top-level name",
			stStates{"a/x": stS, "a/x/y": stC, "a/z": stC}, stMoveOp("a/x", "b"),
			stStates{"b": stS, "b/y": stC, "a/z": stC}},
		{"to a new nested path creates no state on the new ancestors",
			stStates{"a": stS, "a/k": stC}, stMoveOp("a", "p/q/r"), stStates{"p/q/r": stS, "p/q/r/k": stC}},
		{"stateless source with states below",
			stStates{"a/x/y": stC}, stMoveOp("a/x", "b"), stStates{"b/y": stC}},
		{"under a stateful node that stays",
			stStates{"p": stS, "a": stC}, stMoveOp("a", "p/q"), stStates{"p": stS, "p/q": stC}},
		{"beside the siblings of the destination",
			stStates{"p": stS, "p/s": stC, "a/b": stS}, stMoveOp("a/b", "p/t"),
			stStates{"p": stS, "p/s": stC, "p/t": stS}},
		{"the stateful parent of the source stays",
			stStates{"a": stS, "a/b": stC, "a/b/c": stS}, stMoveOp("a/b", "d"),
			stStates{"a": stS, "d": stC, "d/c": stS}},
		{"the source chain is pruned", stStates{"a/b/c": stS}, stMoveOp("a/b/c", "d"), stStates{"d": stS}},
		{"rename in place under one parent",
			stStates{"a/x": stS, "a/x/y": stC}, stMoveOp("a/x", "a/w"), stStates{"a/w": stS, "a/w/y": stC}},
		{"a deep source to a shallow destination",
			stStates{"a/b/c/d": stS}, stMoveOp("a/b/c/d", "e"), stStates{"e": stS}},
		{"a shallow source to a deep destination",
			stStates{"e": stS, "e/f": stC}, stMoveOp("e", "a/b/c/d"), stStates{"a/b/c/d": stS, "a/b/c/d/f": stC}},
		{"two moves in a row",
			stStates{"a": stS, "a/k": stC}, stDoAll(stMoveOp("a", "b"), stMoveOp("b/k", "c")),
			stStates{"b": stS, "c": stC}},
		{"a sibling branch of the source is untouched",
			stStates{"a/b/c": stS, "a/b/d": stC}, stMoveOp("a/b/c", "e"), stStates{"a/b/d": stC, "e": stS}},
	})
}

// Requirement 15.4: when the source has no node, nothing arrives, and the destination subtree is still dropped,
// because the rename replaced it.
func TestStateMoveMissingSourceDropsDestination(t *testing.T) {
	stRunCases(t, []stCase{
		{"the destination and its subtree are dropped",
			stStates{"b": stS, "b/c": stC, "a": stS}, stMoveOp("x", "b"), stStates{"a": stS}},
		{"neither exists", stStates{"a": stS}, stMoveOp("x", "y"), stStates{"a": stS}},
		{"the source is missing below an existing node",
			stStates{"a": stS, "b": stC}, stMoveOp("a/q", "b"), stStates{"a": stS}},
		{"the source is below a leaf", stStates{"a": stS, "b": stC}, stMoveOp("a/x/y", "b"), stStates{"a": stS}},
		{"the source only shares a string prefix with a stored name",
			stStates{"ab": stS, "b": stC}, stMoveOp("a", "b"), stStates{"ab": stS}},
		{"the destination is a missing path", stStates{"a": stS}, stMoveOp("x", "a/y/z"), stStates{"a": stS}},
		{"the destination is a stateless interior node",
			stStates{"b/c": stS, "a": stC}, stMoveOp("x", "b"), stStates{"a": stC}},
		{"the destination chain is pruned", stStates{"p/q/r": stS}, stMoveOp("x", "p/q/r"), stStates{}},
		{"only the destination subtree goes",
			stStates{"p": stS, "p/q": stC, "p/q/r": stS, "p/s": stC}, stMoveOp("x", "p/q"),
			stStates{"p": stS, "p/s": stC}},
	})
}

// Requirement 15.4: a target that already holds states loses them all, including the states of its children, and
// takes the source's states instead (the stale-state rule of Requirement 15.7 rests on this).
func TestStateMoveOntoExistingTarget(t *testing.T) {
	stRunCases(t, []stCase{
		{"the target's own state and children are discarded",
			stStates{"s": stC, "s/new": stS, "d": stS, "d/old": stC, "d/old/deeper": stS, "d/keep": stS},
			stMoveOp("s", "d"), stStates{"d": stC, "d/new": stS}},
		{"a source with only its own state still clears the target's children",
			stStates{"s": stS, "d": stC, "d/c": stS}, stMoveOp("s", "d"), stStates{"d": stS}},
		{"a source with no own state clears the target's own state",
			stStates{"s/x": stC, "d": stS}, stMoveOp("s", "d"), stStates{"d/x": stC}},
		{"a created target is replaced by a saved source",
			stStates{"s": stS, "d": stC}, stMoveOp("s", "d"), stStates{"d": stS}},
		{"a saved target is replaced by a created source",
			stStates{"s": stC, "d": stS}, stMoveOp("s", "d"), stStates{"d": stC}},
		{"the target's ancestors and siblings stay",
			stStates{"p": stC, "p/d": stS, "p/d/e": stC, "p/o": stS, "s": stC}, stMoveOp("s", "p/d"),
			stStates{"p": stC, "p/d": stC, "p/o": stS}},
		{"a stateless target subtree is dropped too",
			stStates{"s": stS, "d/c/e": stC}, stMoveOp("s", "d"), stStates{"d": stS}},
		{"a source that carries nothing but a deep state",
			stStates{"s/a/b": stC, "d": stS, "d/a": stC, "d/z": stS}, stMoveOp("s", "d"), stStates{"d/a/b": stC}},
	})
}

// Requirement 15.4: moving a path onto itself changes nothing, whatever it holds.
func TestStateMoveOntoItself(t *testing.T) {
	stRunCases(t, []stCase{
		{"a leaf", stStates{"a": stS}, stMoveOp("a", "a"), stStates{"a": stS}},
		{"a subtree", stStates{"a": stS, "a/b": stC, "a/b/c": stS}, stMoveOp("a", "a"),
			stStates{"a": stS, "a/b": stC, "a/b/c": stS}},
		{"a stateless interior node", stStates{"a/b/c": stS}, stMoveOp("a/b", "a/b"), stStates{"a/b/c": stS}},
		{"a deep node with siblings", stStates{"a/b": stS, "a/c": stC, "a/b/d": stC}, stMoveOp("a/b", "a/b"),
			stStates{"a/b": stS, "a/c": stC, "a/b/d": stC}},
		{"a missing path", stStates{"z": stS}, stMoveOp("q/r", "q/r"), stStates{"z": stS}},
		{"a path that starts with a stored name", stStates{"a": stS, "ab": stC}, stMoveOp("ab", "ab"),
			stStates{"a": stS, "ab": stC}},
	})
}

// Requirement 15.4: a destination below the source. The subtree is detached first, so what the source held lands on
// the destination, what the destination held lands one level further down, and the old source node holds nothing.
func TestStateMoveIntoOwnDescendant(t *testing.T) {
	stRunCases(t, []stCase{
		{"into a child",
			stStates{"a": stS, "a/x": stC, "a/x/y": stS}, stMoveOp("a", "a/x"),
			stStates{"a/x": stS, "a/x/x": stC, "a/x/x/y": stS}},
		{"into a grandchild that is missing",
			stStates{"a": stS, "a/b": stC}, stMoveOp("a", "a/b/c"), stStates{"a/b/c": stS, "a/b/c/b": stC}},
		{"a stateless source", stStates{"a/x": stC}, stMoveOp("a", "a/b"), stStates{"a/b/x": stC}},
		{"into a descendant that does not exist", stStates{"a": stS}, stMoveOp("a", "a/q/r"),
			stStates{"a/q/r": stS}},
		{"bystanders stay",
			stStates{"a": stS, "a/x": stC, "k": stS, "a2": stC}, stMoveOp("a", "a/x"),
			stStates{"a/x": stS, "a/x/x": stC, "k": stS, "a2": stC}},
		{"a deeper source into its own child",
			stStates{"p": stC, "p/a": stS, "p/a/x": stC}, stMoveOp("p/a", "p/a/x"),
			stStates{"p": stC, "p/a/x": stS, "p/a/x/x": stC}},
	})
}

// Requirement 15.4: a destination above the source. The source subtree leaves the trie before the destination is
// dropped, so it becomes the node at the destination, and everything else below the destination is lost.
func TestStateMoveFromDescendantOntoAncestor(t *testing.T) {
	stRunCases(t, []stCase{
		{"from a child",
			stStates{"a": stS, "a/x": stC, "a/x/y": stS, "a/z": stC, "b": stS}, stMoveOp("a/x", "a"),
			stStates{"a": stC, "a/y": stS, "b": stS}},
		{"from a deep descendant",
			stStates{"a": stC, "a/b": stC, "a/b/c": stS, "a/b/c/d": stC, "a/e": stS}, stMoveOp("a/b/c", "a"),
			stStates{"a": stS, "a/d": stC}},
		{"from a stateless descendant",
			stStates{"a": stS, "a/b/c": stC}, stMoveOp("a/b", "a"), stStates{"a/c": stC}},
		{"onto a stateless ancestor with a sibling branch",
			stStates{"a/b/c": stS, "a/b/d": stC}, stMoveOp("a/b/c", "a"), stStates{"a": stS}},
		{"a leaf onto its parent", stStates{"a": stS, "a/b": stC}, stMoveOp("a/b", "a"), stStates{"a": stC}},
		{"onto the grandparent", stStates{"p": stS, "p/a": stC, "p/a/b": stC, "p/z": stC}, stMoveOp("p/a/b", "p"),
			stStates{"p": stC}},
		{"outside entries stay", stStates{"a": stS, "a/x": stC, "k": stC, "a2": stS}, stMoveOp("a/x", "a"),
			stStates{"a": stC, "k": stC, "a2": stS}},
	})
}

// Requirement 15.4: names that share a prefix are different entries. A move touches only the named subtrees.
func TestStateMoveSiblingPrefixNames(t *testing.T) {
	base := stStates{
		"a": stS, "a/b": stS, "a/b/x": stC, "a/bc": stC, "a/bc/y": stS, "a/b2": stS, "ab": stC, "ab/q": stS,
	}
	stRunCases(t, []stCase{
		{"a/b onto a/b2", base, stMoveOp("a/b", "a/b2"),
			stStates{"a": stS, "a/b2": stS, "a/b2/x": stC, "a/bc": stC, "a/bc/y": stS, "ab": stC, "ab/q": stS}},
		{"a/bc onto a/b", base, stMoveOp("a/bc", "a/b"),
			stStates{"a": stS, "a/b": stC, "a/b/y": stS, "a/b2": stS, "ab": stC, "ab/q": stS}},
		{"a/b2 onto a/b", base, stMoveOp("a/b2", "a/b"),
			stStates{"a": stS, "a/b": stS, "a/bc": stC, "a/bc/y": stS, "ab": stC, "ab/q": stS}},
		{"ab onto a", base, stMoveOp("ab", "a"), stStates{"a": stC, "a/q": stS}},
		{"a onto ab", base, stMoveOp("a", "ab"),
			stStates{"ab": stS, "ab/b": stS, "ab/b/x": stC, "ab/bc": stC, "ab/bc/y": stS, "ab/b2": stS}},
		{"a/b away leaves a/bc and a/b2", base, stMoveOp("a/b", "c"),
			stStates{"a": stS, "a/bc": stC, "a/bc/y": stS, "a/b2": stS, "ab": stC, "ab/q": stS, "c": stS, "c/x": stC}},
		{"a missing a/b beside a/bc and a/b2 moves nothing",
			stStates{"a/bc": stC, "a/b2": stS}, stMoveOp("a/b", "d"), stStates{"a/bc": stC, "a/b2": stS}},
		{"a/bc to a fresh name that extends it", base, stMoveOp("a/bc", "a/bcd"),
			stStates{"a": stS, "a/b": stS, "a/b/x": stC, "a/bcd": stC, "a/bcd/y": stS, "a/b2": stS, "ab": stC,
				"ab/q": stS}},
	})
}

// Requirement 15.4: moving a subtree away and back restores it, with every state at its own place.
func TestStateMoveRoundTrip(t *testing.T) {
	init := stStates{"a": stS, "a/b": stC, "a/b/c": stS, "a/d": stC, "k": stC}
	for _, via := range []string{"z", "z/y/x", "a2", "k2/q"} {
		tr := stBuild(init)
		tr.move("a", via)
		tr.move(via, "a")
		stAssertTree(t, "round trip via "+via, tr, init)
	}
	tr := stBuild(init)
	tr.move("a/b", "a/q")
	tr.move("a/q", "a/b")
	stAssertTree(t, "round trip inside a", tr, init)
}

// Requirement 15.4: a move leaves no empty node behind, at the source or at the destination, in any overlap.
func TestStateMovePrunes(t *testing.T) {
	t.Run("a deep source chain is released and a new chain is built", func(t *testing.T) {
		tr := stBuild(stStates{"a/b/c": stS})
		tr.move("a/b/c", "x/y")
		if n := stCount(t, tr); n != 2 {
			t.Fatalf("%d nodes, want 2 (x, x/y)", n)
		}
		if len(tr.root.kids) != 1 || tr.root.kids["x"] == nil {
			t.Fatalf("root kids %v, want only x", tr.root.kids)
		}
	})
	t.Run("the last child of a stateful source parent is released", func(t *testing.T) {
		tr := stBuild(stStates{"a": stS, "a/b": stC})
		tr.move("a/b", "c")
		if n := stCount(t, tr); n != 2 {
			t.Fatalf("%d nodes, want 2 (a, c)", n)
		}
		if a := tr.root.kids["a"]; a == nil || a.kids != nil {
			t.Fatalf("node a = %+v, want a nil kids map", a)
		}
	})
	t.Run("a missing source still prunes the dropped destination chain", func(t *testing.T) {
		tr := stBuild(stStates{"p/q/r": stS})
		tr.move("x", "p/q/r")
		if n := stCount(t, tr); n != 0 || tr.root.kids != nil {
			t.Fatalf("%d nodes, root kids nil = %v, want 0 and true", n, tr.root.kids == nil)
		}
	})
	t.Run("destination above source leaves only the destination", func(t *testing.T) {
		tr := stBuild(stStates{"a/b/c": stS})
		tr.move("a/b/c", "a")
		if n := stCount(t, tr); n != 1 {
			t.Fatalf("%d nodes, want 1 (a)", n)
		}
		stAssertTree(t, "after", tr, stStates{"a": stS}, "a/b", "a/b/c")
	})
	t.Run("destination below source leaves a stateless chain to it", func(t *testing.T) {
		tr := stBuild(stStates{"a": stS})
		tr.move("a", "a/b/c")
		if n := stCount(t, tr); n != 3 {
			t.Fatalf("%d nodes, want 3 (a, a/b, a/b/c)", n)
		}
		if got := tr.get("a"); got != stateNone {
			t.Fatalf("get(a) = %s, want none: the old source node must hold nothing", stName(got))
		}
		stAssertTree(t, "after", tr, stStates{"a/b/c": stS}, "a")
	})
	t.Run("a move onto itself keeps the node count", func(t *testing.T) {
		tr := stBuild(stStates{"a/b/c": stS, "a/d": stC})
		before := stCount(t, tr)
		tr.move("a/b", "a/b")
		tr.move("a", "a")
		tr.move("q", "q")
		if n := stCount(t, tr); n != before {
			t.Fatalf("%d nodes after moves onto themselves, want %d", n, before)
		}
	})
}

// stUniverse is a small set of paths in which every pair stands in some relation: equal, one below the other, siblings
// that share a name prefix, or unrelated. stored paths start with a state in some of the initial trees; missing paths
// never hold one but are still used as operands.
type stUniverse struct {
	name           string
	stored, absent []string
}

var stUniverses = []stUniverse{
	{"clean",
		[]string{"a", "ab", "b", "a/b", "a/bc", "a/b2", "a/b/c", "a/b/cd", "a/bc/d", "a/b/c/d", "b/a", "ab/c"},
		[]string{"zz", "a/zz/q"}},
	{"odd",
		[]string{"", "/", "//", "a", "a/", "a//b", "/a", "a/b", "a/b/", "\x00", "a/\x00"},
		[]string{"b", "a/c//d"}},
}

// stSpread gives every every-th stored path a state, alternating saved and created.
func stSpread(paths []string, every int) stStates {
	m := stStates{}
	for i, p := range paths {
		if i%every == 0 {
			m[p] = []entryState{stS, stC}[(i/every)%2]
		}
	}
	return m
}

// Requirements 14.4 and 15.4: every set, drop and move over a small universe, from a dense and from a sparse starting
// trie, matches the model. The universe includes paths that are equal, nested, prefix-sharing, missing and, in the
// second universe, empty-component paths, so every overlap of source and destination is covered.
func TestStateExhaustiveSmallUniverseAgainstModel(t *testing.T) {
	for _, u := range stUniverses {
		all := append(append([]string{}, u.stored...), u.absent...)
		inits := []struct {
			name string
			m    stStates
		}{
			{"dense", stSpread(u.stored, 1)},
			{"sparse", stSpread(u.stored, 3)},
			{"empty", stStates{}},
		}
		t.Run(u.name, func(t *testing.T) {
			for _, in := range inits {
				var ops []stOp
				for _, p := range all {
					ops = append(ops, stOp{kind: "drop", a: p})
					for _, st := range []entryState{stateNone, stS, stC, 9} {
						ops = append(ops, stOp{kind: "set", a: p, st: st})
					}
					for _, q := range all {
						ops = append(ops, stOp{kind: "move", a: p, b: q})
					}
				}
				for _, op := range ops {
					what := fmt.Sprintf("%s start, %s", in.name, op)
					tr := stBuild(in.m)
					stCompare(t, "setup: "+what, tr, in.m)
					op.onTree(tr)
					want := op.onModel(stCopy(in.m))
					stAssertTree(t, what, tr, want, all...)
				}
			}
		})
	}
}

// Requirements 14.4 and 15.4: a path that capfs would refuse (empty components, a leading or trailing "/", NUL,
// "..", Unicode look-alikes, case variants) is an exact byte path. The trie never panics on one, no string reaches the
// root, and an operation on one leaves the states of well-formed paths alone.
func TestStateOddPathsDoNotAffectCleanPaths(t *testing.T) {
	clean := stCleanTree()
	for _, p := range stOddPaths {
		for c := range clean {
			if _, below := stUnder(p, c); below {
				t.Fatalf("fixture: clean path %q is at or below odd path %q", c, p)
			}
		}
	}
	checkClean := func(t *testing.T, what string, tr *stateTree) {
		t.Helper()
		for c, want := range clean {
			if got := tr.get(c); got != want {
				t.Fatalf("%s: get(%q) = %s, want %s", what, c, stName(got), stName(want))
			}
		}
	}

	t.Run("set get drop", func(t *testing.T) {
		for _, p := range stOddPaths {
			tr := stBuild(clean)
			if got := tr.get(p); got != stateNone {
				t.Fatalf("get(%q) before any set = %s, want none", p, stName(got))
			}
			want := stCopy(clean)
			for _, st := range []entryState{stS, stC} {
				tr.set(p, st)
				want[p] = st
				stAssertTree(t, fmt.Sprintf("set(%q, %s)", p, stName(st)), tr, want)
			}
			tr.drop(p)
			stAssertTree(t, fmt.Sprintf("drop(%q)", p), tr, clean, p)
			tr.set(p, stS)
			tr.set(p, stateNone)
			stAssertTree(t, fmt.Sprintf("set(%q, none)", p), tr, clean, p)
			tr.drop(p)
			tr.move(p, p)
			stAssertTree(t, fmt.Sprintf("drop and move of the absent %q", p), tr, clean, p)
			checkClean(t, p, tr)
		}
	})
	t.Run("move between odd paths", func(t *testing.T) {
		for _, p := range stOddPaths {
			for _, q := range stOddPaths {
				init := stCopy(clean)
				init[p] = stS
				tr := stBuild(init)
				tr.move(p, q)
				what := fmt.Sprintf("move(%q, %q)", p, q)
				stAssertTree(t, what, tr, stModelMove(init, p, q), p, q)
				checkClean(t, what, tr)
			}
		}
	})
	t.Run("the empty string is an ordinary path", func(t *testing.T) {
		tr := new(stateTree)
		tr.set("", stC)
		stAssertTree(t, "set empty", tr, stStates{"": stC}, "/", "a", "//")
		if tr.root.st != stateNone {
			t.Fatalf("set(\"\") changed the root state to %s", stName(tr.root.st))
		}
		tr.drop("")
		stAssertTree(t, "drop empty", tr, stStates{}, "")
	})
}

// Requirements 14.4 and 15.4: every operation is linear in the path length and does not recurse, so a path of 100,000
// components works. The stack limit is lowered to 1 MiB for the test: a recursive implementation needs far more at this
// depth and the runtime then aborts the test binary, which fails the run.
func TestStateVeryLongPath(t *testing.T) {
	const n = 100_000
	defer debug.SetMaxStack(debug.SetMaxStack(1 << 20))

	deep := stRepeatPath("a", n)     // a/a/.../a, n components
	parent := stRepeatPath("a", n-1) // one component shorter
	half := stRepeatPath("a", n/2)   // a prefix of deep
	other := stRepeatPath("b", n)    // n components, none shared with deep
	below := deep + "/a"             // n+1 components

	tr := new(stateTree)
	nodes := func(what string, want int) {
		t.Helper()
		if got := stCheckShape(t, what, tr); got != want {
			t.Fatalf("%s: %d nodes, want %d", what, got, want)
		}
	}
	state := func(what, p string, want entryState) {
		t.Helper()
		if got := tr.get(p); got != want {
			t.Fatalf("%s: get of a path of %d bytes = %s, want %s", what, len(p), stName(got), stName(want))
		}
	}

	tr.set("x", stC)
	tr.set(deep, stS)
	nodes("set deep", n+1)
	state("set deep", deep, stS)
	state("set deep: parent", parent, stateNone)
	state("set deep: half", half, stateNone)
	state("set deep: below", below, stateNone)

	tr.set(deep, stateNone) // the whole stateless chain goes
	nodes("set none on deep", 1)
	state("set none on deep", deep, stateNone)

	tr.set(deep, stS)
	tr.set(half, stC)
	tr.drop(deep) // stops at the stateful node in the middle
	nodes("drop deep below a stateful half", n/2+1)
	state("drop deep below a stateful half", half, stC)
	tr.drop(half)
	nodes("drop half", 1)

	tr.set(deep, stS)
	tr.set(parent, stC)
	tr.move(deep, other) // a deep leaf to a deep, unrelated path
	nodes("move deep to other", n+n)
	state("move deep to other: destination", other, stS)
	state("move deep to other: source", deep, stateNone)
	state("move deep to other: parent", parent, stC)

	tr.move(other, half) // destination above the source: the whole a-chain goes, the leaf lands on half
	nodes("move other onto half", n/2+1)
	state("move other onto half", half, stS)
	state("move other onto half: old parent", parent, stateNone)
	state("move other onto half: source", other, stateNone)

	tr.move(half, deep) // destination below the source: the old source node keeps no state
	nodes("move half to deep", n+1)
	state("move half to deep", deep, stS)
	state("move half to deep: old source", half, stateNone)

	tr.move(deep, deep)
	nodes("move deep onto itself", n+1)
	state("move deep onto itself", deep, stS)

	tr.move("missing", deep) // a missing source still drops the destination
	nodes("move missing onto deep", 1)
	state("untouched sibling", "x", stC)

	// n components, all empty: "/" repeated n-1 times.
	empties := strings.Repeat("/", n-1)
	tr.set(empties, stC)
	nodes("set empties", n+1)
	state("set empties", empties, stC)
	state("set empties: shorter", empties[1:], stateNone)
	tr.drop(empties)
	nodes("drop empties", 1)
	state("untouched sibling after empties", "x", stC)
}

// stPathsOf returns every path of 1 to depth components drawn from comps.
func stPathsOf(comps []string, depth int) []string {
	var all []string
	level := append([]string(nil), comps...)
	for d := 1; d <= depth; d++ {
		all = append(all, level...)
		var next []string
		for _, p := range level {
			for _, c := range comps {
				next = append(next, p+"/"+c)
			}
		}
		level = next
	}
	return all
}

// stRandomOp draws one operation over paths. Sets favour real states and sometimes use an out-of-range value.
func stRandomOp(rng *rand.Rand, paths []string) stOp {
	pick := func() string { return paths[rng.Intn(len(paths))] }
	switch r := rng.Intn(10); {
	case r < 4:
		var st entryState
		switch v := rng.Intn(10); {
		case v < 4:
			st = stS
		case v < 8:
			st = stC
		case v == 8:
			st = stateNone
		default:
			st = entryState(3 + rng.Intn(253))
		}
		return stOp{kind: "set", a: pick(), st: st}
	case r < 6:
		return stOp{kind: "drop", a: pick()}
	}
	return stOp{kind: "move", a: pick(), b: pick()}
}

// Requirements 14.4 and 15.4: seeded random sequences of set, drop and move give the same states as the model after
// every step, and get agrees with the model on every path of the universe at the end of each sequence. The component
// alphabets are small, so sources and destinations often overlap, and one of them has an empty component.
func TestStateRandomizedDifferential(t *testing.T) {
	alphabets := []struct {
		name  string
		comps []string
	}{
		{"clean", []string{"a", "ab", "b", "bc", "b2"}},
		{"odd", []string{"", "a", "ab", "b"}},
	}
	for _, ab := range alphabets {
		paths := stPathsOf(ab.comps, 3)
		t.Run(ab.name, func(t *testing.T) {
			for run := 0; run < 150; run++ {
				rng := rand.New(rand.NewSource(int64(run)*7919 + 17))
				tr := new(stateTree)
				model := stStates{}
				var history []string
				for step := 0; step < 40; step++ {
					op := stRandomOp(rng, paths)
					history = append(history, op.String())
					op.onTree(tr)
					model = op.onModel(model)
					what := fmt.Sprintf("run %d step %d, history %s", run, step, strings.Join(history, " "))
					stCompare(t, what, tr, model)
					stCheckGets(t, what, tr, model, []string{op.a, op.b})
				}
				stCheckGets(t, fmt.Sprintf("run %d end", run), tr, model, paths)
			}
		})
	}
}
