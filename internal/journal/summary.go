package journal

import (
	"cmp"
	"slices"
	"strings"

	"airlock/internal/policy"
)

// Kind is the kind of one Diff_Item.
type Kind string

// The kinds of a Diff_Item.
const (
	KindAdded       Kind = "added"
	KindModified    Kind = "modified"
	KindRemoved     Kind = "removed"
	KindRenamed     Kind = "renamed"
	KindModeChanged Kind = "mode-changed"
	KindTypeChanged Kind = "type-changed"
	KindNotCompared Kind = "not-compared"
)

// Entry is one result of Diff: an Item or a Summary. The interface is sealed: only this package can implement it.
type Entry interface {
	// sortPath is the key that Diff orders its results by: the current path of an Item, the tree path of a Summary.
	sortPath() string
}

// Item is one Diff_Item.
//
// Path is the current path of the entry and Orig is its original path. They are two fields and no field joins them
// (Requirement 20 criteria 11 and 14). Orig equals Path unless a rename moved the entry (Requirement 20 criterion 13);
// neither is empty. Text is a unified diff, a one-line description or, for a not-compared item, the reason. The header
// lines of a unified diff are the fixed labels old and new and never hold a path. Truncated is true when Text was cut
// at the cap.
type Item struct {
	Kind      Kind
	Path      string
	Orig      string
	Text      string
	Truncated bool
}

// Summary is one Summary_Line: the changes inside one Package_Output_Tree, counted. Added, Removed and Renamed count
// the items of that kind, and Other counts every other kind.
type Summary struct {
	Tree                           string
	Added, Removed, Renamed, Other int
}

func (i Item) sortPath() string    { return i.Path }
func (s Summary) sortPath() string { return s.Tree }

// Summarize replaces the items inside each Package_Output_Tree with one Summary and leaves every other item as it is.
//
// For an item, policy.Canonical is applied to the whole Path. When it returns an error the item stays individual.
// Otherwise the canonical components are compared with permit.PackageOutputNames(), and the shortest leading run whose
// last component equals one of them is the tree, so the outermost tree wins and node_modules2 does not match
// node_modules. The tree path is the same number of components of the original Path. An item at the tree directory
// itself belongs to that tree. A tree is found from Item.Path, the current path (Decision D-9).
//
// A tree with no item gets no Summary. The Summaries and the remaining items are returned together in ascending byte
// order of the tree path or Path, and an equal key is broken by kind, a Summary first. items is not changed.
func Summarize(items []Item, permit policy.Permit) []Entry {
	names := packageNames(permit)
	sums := map[string]*Summary{}
	out := make([]Entry, 0, len(items))
	for _, it := range items {
		tree, ok := packageTree(it.Path, names)
		if !ok {
			out = append(out, it)
			continue
		}
		s := sums[tree]
		if s == nil {
			s = &Summary{Tree: tree}
			sums[tree] = s
		}
		switch it.Kind {
		case KindAdded:
			s.Added++
		case KindRemoved:
			s.Removed++
		case KindRenamed:
			s.Renamed++
		default:
			s.Other++
		}
	}
	for _, s := range sums {
		out = append(out, *s)
	}
	sortEntries(out)
	return out
}

// individually returns every item as an Entry in the order of Summarize, for a Diff without Summarize_Mode.
func individually(items []Item) []Entry {
	out := make([]Entry, len(items))
	for i, it := range items {
		out[i] = it
	}
	sortEntries(out)
	return out
}

// packageNames returns the Package_Output_Names of permit as a set.
func packageNames(permit policy.Permit) map[string]struct{} {
	list := permit.PackageOutputNames()
	set := make(map[string]struct{}, len(list))
	for _, n := range list {
		set[n] = struct{}{}
	}
	return set
}

// packageTree returns the Package_Output_Tree of path: the shortest leading run of its components whose canonical last
// component is in names, written with the components of path itself. It reports false when no run matches, when path
// is empty, and when Canonical rejects path.
func packageTree(path string, names map[string]struct{}) (string, bool) {
	if len(names) == 0 || path == "" {
		return "", false
	}
	canon, err := policy.Canonical(path)
	if err != nil {
		return "", false
	}
	orig := strings.Split(path, "/")
	comps := strings.Split(canon, "/")
	if len(orig) != len(comps) {
		return "", false
	}
	for k, c := range comps {
		if _, ok := names[c]; ok {
			return strings.Join(orig[:k+1], "/"), true
		}
	}
	return "", false
}

// sortEntries orders entries by sortPath, then by kind (a Summary has the empty kind and so comes first), then by Orig.
// The sort is stable, so entries equal in all three keep their order.
func sortEntries(es []Entry) {
	kindOf := func(e Entry) (Kind, string) {
		if it, ok := e.(Item); ok {
			return it.Kind, it.Orig
		}
		return "", ""
	}
	slices.SortStableFunc(es, func(a, b Entry) int {
		if c := cmp.Compare(a.sortPath(), b.sortPath()); c != 0 {
			return c
		}
		ka, oa := kindOf(a)
		kb, ob := kindOf(b)
		if c := cmp.Compare(ka, kb); c != 0 {
			return c
		}
		return cmp.Compare(oa, ob)
	})
}
