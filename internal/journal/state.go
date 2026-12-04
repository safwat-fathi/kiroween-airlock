package journal

import "strings"

// entryState is what a Journal remembers in memory about one entry (Entry_State, Requirement 15). State only ever
// lets the journal skip a save, so losing it (a restart, a dropped subtree) costs an extra pre-image and never a
// missing one.
type entryState uint8

const (
	// stateNone is the zero value: nothing is remembered about the entry.
	stateNone entryState = iota
	// stateSaved means a pre-image of the entry's baseline has been recorded.
	stateSaved
	// stateCreated means the entry was created while this Journal value was open.
	stateCreated
)

// stateNode is one node of the trie. A path component names the edge from a parent to a child.
//
// Every node that is reachable from a stateTree has st != stateNone or at least one kid. A node that would hold
// neither is unlinked when its last reason to exist goes away, so the trie never keeps unreachable garbage or empty
// chains.
type stateNode struct {
	st   entryState
	kids map[string]*stateNode // keyed by one path component
}

// empty reports whether the node remembers nothing and has nothing below it.
func (n *stateNode) empty() bool { return n.st == stateNone && len(n.kids) == 0 }

// unlink removes the child under key and releases the map when it was the last child.
func (n *stateNode) unlink(key string) {
	delete(n.kids, key)
	if len(n.kids) == 0 {
		n.kids = nil
	}
}

// stateTree is the in-memory Entry_State trie, keyed by path component.
//
// A path is split on "/" into components with no other processing. capfs has already refused an absolute path, "..",
// ".", an empty component and NUL before a hook reaches the trie, so a path normally has no empty component. The trie
// still never panics on one: it holds exact byte paths (Decision D-13), so "a/" or "a//b" or "" is simply a different
// path from "a" or "a/b", and no string addresses the root. A malformed path can therefore never read or write the
// state of a well-formed one, and the only mistake that a malformed path can cause is a missing state, which costs an
// extra pre-image.
//
// The zero stateTree is an empty trie ready for use, and assigning stateTree{} clears it. A stateTree is not safe for
// concurrent use: the Journal's mutex covers it. Every operation takes time linear in the number of components of its
// paths and does not recurse.
type stateTree struct {
	root stateNode // never carries a state: no path addresses it
}

// find walks path. It returns the node at path, or a nil target when the trie holds none.
//
// It also returns the edge (anchor, key) at the top of the longest chain that ends at target and holds nothing else:
// every node strictly between anchor and target has no state and no child other than the next one on the path. When
// target becomes empty, anchor.unlink(key) removes the whole chain, so no empty node stays behind.
func (t *stateTree) find(path string) (target, anchor *stateNode, key string) {
	n := &t.root
	rest := path
	for {
		comp, tail, more := strings.Cut(rest, "/")
		if n == &t.root || n.st != stateNone || len(n.kids) > 1 {
			anchor, key = n, comp
		}
		child := n.kids[comp]
		if child == nil {
			return nil, nil, ""
		}
		if !more {
			return child, anchor, key
		}
		n, rest = child, tail
	}
}

// graft walks path, creating the missing nodes, and returns the node at path.
//
// When leaf is not nil it becomes the node at path, replacing any node already there, so the caller must have
// detached leaf from the trie first. The nodes created on the way hold no state and are never empty, because each one
// gets a child.
func (t *stateTree) graft(path string, leaf *stateNode) *stateNode {
	n := &t.root
	rest, more := path, true
	for more {
		var comp string
		comp, rest, more = strings.Cut(rest, "/")
		child := n.kids[comp]
		switch {
		case leaf != nil && !more:
			child = leaf
		case child == nil:
			child = new(stateNode)
		}
		if n.kids == nil {
			n.kids = make(map[string]*stateNode)
		}
		n.kids[comp] = child
		n = child
	}
	return n
}

// get returns the state of the entry at path. A path with no node, and a node that carries no state of its own
// (because it only leads to states below it), both give stateNone.
func (t *stateTree) get(path string) entryState {
	target, _, _ := t.find(path)
	if target == nil {
		return stateNone
	}
	return target.st
}

// set records st for the entry at path and leaves the states below it alone. A value other than stateSaved or
// stateCreated is stored as stateNone. Setting stateNone clears the state of path and unlinks the node and any chain
// above it that then holds nothing; a node that still has states below it stays.
func (t *stateTree) set(path string, st entryState) {
	if st != stateSaved && st != stateCreated {
		st = stateNone
	}
	if st != stateNone {
		t.graft(path, nil).st = st
		return
	}
	target, anchor, key := t.find(path)
	if target == nil {
		return
	}
	target.st = stateNone
	if len(target.kids) == 0 {
		anchor.unlink(key)
	}
}

// detach removes the node at path together with everything below it, prunes the chain above it that this leaves
// empty, and returns the removed node, or nil when the trie held none.
func (t *stateTree) detach(path string) *stateNode {
	target, anchor, key := t.find(path)
	if target == nil {
		return nil
	}
	anchor.unlink(key)
	return target
}

// drop forgets the state of the entry at path and of every entry below it. A path with no node changes nothing.
func (t *stateTree) drop(path string) {
	t.detach(path)
}

// move re-keys the states after a rename: it detaches the subtree at src, drops the subtree at dst, and attaches the
// detached subtree at dst (Requirements 14.4 and 15.4). Afterwards, for every relative path rel (including the empty
// one), the state at dst+rel is the state that src+rel held before the call, and no state that dst or anything below
// it held before the call survives except through that rule. Entries at or below src that are not at or below dst
// hold nothing afterwards. Entries outside both subtrees are unchanged.
//
// When src has no node, nothing is attached, but dst is still dropped, because a rename replaces the target whether or
// not the source carried any state.
//
// Overlapping paths are defined by the same three steps, which are performed in that order:
//   - src == dst changes nothing.
//   - dst below src (say dst is src+"/x"): the subtree at src is detached first, so dst is no longer in the trie and
//     dropping it is a no-op. The detached subtree then goes in at dst, so what src held is now at dst, what
//     src+"/x" held (the old dst) is now at dst+"/x", and src itself holds nothing.
//   - dst above src: the subtree at src has already left the trie when dst is dropped, so it survives the drop and
//     becomes the node at dst; every other state below dst is lost.
//
// In every case the detached subtree is attached only after it has left the trie, so the trie stays acyclic, and no
// state is lost beyond the dst subtree that the design discards.
func (t *stateTree) move(src, dst string) {
	if src == dst {
		return
	}
	sub := t.detach(src)
	t.drop(dst)
	if sub == nil || sub.empty() {
		return
	}
	t.graft(dst, sub)
}
