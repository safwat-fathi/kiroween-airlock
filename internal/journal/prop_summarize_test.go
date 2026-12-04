package journal

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 39 checks Summarize against an oracle that finds a tree by lower-casing each component of an ASCII path
// and scanning from the left, which is a different route from the canonical form that Summarize uses. The generator
// draws 1 to 5 package-output names and builds paths from the names, look-alikes of them (a prefix, a suffix, an
// upper-case spelling) and plain names, so that items fall inside, outside and across nested trees.
//
// The property fails when a run set never had an item that matched only by case, an item below two nested trees, an
// item at a tree directory itself, a look-alike that must not match, or a tree that more than one item shared.

type sumCounters struct{ caseOnly, nested, atDir, lookAlike, shared, plain int }

// sumTreeOracle returns the tree of path for the names, scanning the lower-cased components left to right.
func sumTreeOracle(path string, names []string) (string, bool) {
	comps := strings.Split(path, "/")
	for k, c := range comps {
		if slices.Contains(names, strings.ToLower(c)) {
			return strings.Join(comps[:k+1], "/"), true
		}
	}
	return "", false
}

// **Validates: Requirements 21.1, 21.2, 21.3, 21.4, 21.5, 21.6, 21.10**
//
// Feature: quota-audit-journal, Property 39: Summarize groups by the outermost package-output tree and preserves counts
func TestProp39SummarizeGroupsByTheOutermostTree(t *testing.T) {
	pool := []string{"node_modules", "vendor", ".venv", "pkg", "dist", "bower"}
	kinds := []Kind{KindAdded, KindModified, KindRemoved, KindRenamed, KindModeChanged, KindTypeChanged, KindNotCompared}
	var total sumCounters
	rapid.Check(t, func(rt *rapid.T) {
		names := rapid.SliceOfNDistinct(rapid.SampledFrom(pool), 1, 5, func(s string) string { return s }).Draw(rt, "names")
		permit := sumPermit(t, names...)

		comp := rapid.Custom(func(rt *rapid.T) string {
			switch rapid.IntRange(0, 5).Draw(rt, "compClass") {
			case 0, 1:
				return rapid.SampledFrom(names).Draw(rt, "name")
			case 2: // a look-alike that must not match: prefix, suffix or a longer name
				n := rapid.SampledFrom(names).Draw(rt, "base")
				return rapid.SampledFrom([]string{n + "2", "my_" + n, n + "s", "x" + n, n[:len(n)-1]}).Draw(rt, "lookAlike")
			case 3: // the upper-case spelling
				return strings.ToUpper(rapid.SampledFrom(names).Draw(rt, "name"))
			default:
				return rapid.SampledFrom([]string{"src", "a", "b", "lib", "x.js"}).Draw(rt, "plain")
			}
		})
		path := rapid.Custom(func(rt *rapid.T) string {
			return strings.Join(rapid.SliceOfN(comp, 1, 6).Draw(rt, "comps"), "/")
		})
		type spec struct {
			Path string
			Kind Kind
		}
		specs := rapid.SliceOfN(rapid.Custom(func(rt *rapid.T) spec {
			return spec{Path: path.Draw(rt, "path"), Kind: rapid.SampledFrom(kinds).Draw(rt, "kind")}
		}), 0, 30).Draw(rt, "items")

		var items []Item
		wantSums := map[string]*Summary{}
		var wantIndividual []Item
		perTree := map[string]int{}
		for _, s := range specs {
			it := Item{Kind: s.Kind, Path: s.Path, Orig: s.Path, Text: "t"}
			items = append(items, it)
			tree, ok := sumTreeOracle(s.Path, names)
			if !ok {
				wantIndividual = append(wantIndividual, it)
				total.plain++
				if strings.ContainsAny(strings.ToLower(s.Path), "2") || strings.Contains(s.Path, "my_") {
					total.lookAlike++
				}
				continue
			}
			sm := wantSums[tree]
			if sm == nil {
				sm = &Summary{Tree: tree}
				wantSums[tree] = sm
			}
			switch s.Kind {
			case KindAdded:
				sm.Added++
			case KindRemoved:
				sm.Removed++
			case KindRenamed:
				sm.Renamed++
			default:
				sm.Other++
			}
			perTree[tree]++
			if perTree[tree] == 2 {
				total.shared++
			}
			if tree == s.Path {
				total.atDir++
			}
			comps := strings.Split(s.Path, "/")
			if comps[len(comps)-1] != strings.ToLower(comps[len(comps)-1]) || strings.ToLower(tree) != tree {
				total.caseOnly++
			}
			rest := strings.Split(strings.TrimPrefix(s.Path, tree), "/")
			for _, c := range rest {
				if slices.Contains(names, strings.ToLower(c)) {
					total.nested++
					break
				}
			}
		}
		before := slices.Clone(items)

		got := Summarize(items, permit)
		if !reflect.DeepEqual(items, before) {
			rt.Fatalf("Summarize changed its input")
		}

		var gotSums []Summary
		var gotIndividual []Item
		for _, e := range got {
			switch v := e.(type) {
			case Summary:
				gotSums = append(gotSums, v)
			case Item:
				gotIndividual = append(gotIndividual, v)
			default:
				rt.Fatalf("unexpected entry %T", e)
			}
		}
		// One Summary per tree that has an item, with exactly the oracle's counts, and nothing else.
		if len(gotSums) != len(wantSums) {
			rt.Fatalf("%d summaries, want %d: %v", len(gotSums), len(wantSums), got)
		}
		seen := map[string]bool{}
		counted := 0
		for _, s := range gotSums {
			w := wantSums[s.Tree]
			if w == nil || *w != s {
				rt.Fatalf("summary %+v, want %+v", s, w)
			}
			if seen[s.Tree] {
				rt.Fatalf("two summaries for tree %q", s.Tree)
			}
			seen[s.Tree] = true
			counted += s.Added + s.Removed + s.Renamed + s.Other
		}
		// The remaining items are unchanged, and every item is counted exactly once.
		sortItems := func(a, b Item) int {
			if c := strings.Compare(a.Path, b.Path); c != 0 {
				return c
			}
			return strings.Compare(string(a.Kind), string(b.Kind))
		}
		slices.SortStableFunc(wantIndividual, sortItems)
		slices.SortStableFunc(gotIndividual, sortItems)
		if !slices.Equal(gotIndividual, wantIndividual) {
			rt.Fatalf("individual items %v, want %v", gotIndividual, wantIndividual)
		}
		if counted+len(gotIndividual) != len(items) {
			rt.Fatalf("%d counted in summaries and %d individual, want %d together", counted, len(gotIndividual), len(items))
		}
		// Ascending byte order of tree path or Path.
		for i := 1; i < len(got); i++ {
			if got[i-1].sortPath() > got[i].sortPath() {
				rt.Fatalf("entry %d (%q) sorts after entry %d (%q)", i-1, got[i-1].sortPath(), i, got[i].sortPath())
			}
		}

		// With the option off every item is returned individually, in the same order.
		off := individually(items)
		if len(off) != len(items) {
			rt.Fatalf("individually returned %d entries for %d items", len(off), len(items))
		}
		for _, e := range off {
			if _, ok := e.(Item); !ok {
				rt.Fatalf("individually returned a %T", e)
			}
		}
	})
	for name, n := range map[string]int{
		"match by case only": total.caseOnly, "item below two trees": total.nested, "item at a tree directory": total.atDir,
		"item outside every tree": total.plain, "tree with several items": total.shared, "look-alike": total.lookAlike,
	} {
		if n == 0 {
			t.Errorf("no generated item was a %s", name)
		}
	}
}
