//go:build darwin

package journal

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 35 checks renamed-but-unchanged entries. The run uses only rename steps (to names that do not exist), so no
// entry changes except by moving. An oracle follows each starting entry through the steps by identity: it starts at its
// starting path and moves with every rename of itself or of a directory above it.
//
// A moved entry is the root of its move when its parent did not move with it (the parent is somewhere else than above
// the entry's new path) or when its name changed. For a run in which no moved entry's starting path is occupied now and
// no moved entry's new path was a starting path (the paths of the run are not reused, which the property below calls
// clean), Diff must return exactly one renamed item for each root, with Orig the starting path and Path the new path,
// and no item for any other entry, in particular none for an entry below a moved directory. A run that reuses a path
// compares paths, not entries (Decision D-10), so the oracle does not apply to it and the property only requires that
// Diff succeeds.
//
// The property fails when no clean run renamed a directory that held entries, or when no clean run had a moved root.

func TestProp35RenamedButUnchangedEntriesReportOnceAtBothPaths(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var clean, unclean, roots, dirsWithKids int
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{OnlyKinds: []opsKind{opsRename}, NoPermChanges: true, MinSteps: 1})

		// Follow every starting entry through the steps.
		cur := map[string]string{} // starting path -> current path
		var orig []string
		for p := range run.Pre {
			if p != "." {
				cur[p] = p
				orig = append(orig, p)
			}
		}
		sort.Strings(orig)
		for _, st := range run.Steps {
			if st.Kind != opsRename {
				rt.Fatalf("step %v is not a rename", st)
			}
			for p, c := range cur {
				if c == st.Path || strings.HasPrefix(c, st.Path+"/") {
					cur[p] = st.To + c[len(st.Path):]
				}
			}
		}
		allCur := map[string]bool{}
		for _, c := range cur {
			allCur[c] = true
		}
		allOrig := map[string]bool{}
		movedOrig, movedCur := map[string]bool{}, map[string]bool{}
		for _, p := range orig {
			allOrig[p] = true
			if cur[p] != p {
				movedOrig[p], movedCur[cur[p]] = true, true
			}
		}
		isClean := true
		for p := range movedOrig {
			if allCur[p] {
				isClean = false
			}
		}
		for q := range movedCur {
			if allOrig[q] {
				isClean = false
			}
		}

		if !isClean {
			unclean++
			propDiff(rt, fx, DiffOptions{}, run)
			return
		}
		entries, err := fx.J.Diff(DiffOptions{})
		if err != nil {
			rt.Fatalf("Diff = %v\n%s", err, run.Describe())
		}
		clean++

		var want []Item
		for _, p := range orig {
			q := cur[p]
			if q == p {
				continue
			}
			parent := path.Dir(p)
			parentNow := ""
			if parent != "." {
				parentNow = cur[parent]
			}
			newParent := path.Dir(q)
			if newParent == "." {
				newParent = ""
			}
			if parentNow == newParent && path.Base(p) == path.Base(q) {
				continue // moved with its parent: no item of its own (Requirement 19 criterion 8)
			}
			want = append(want, Item{Kind: KindRenamed, Path: q, Orig: p})
			if run.Pre[p].Kind == kindDir && slices.ContainsFunc(orig, func(o string) bool { return strings.HasPrefix(o, p+"/") }) {
				dirsWithKids++
			}
		}
		roots += len(want)
		slices.SortFunc(want, func(a, b Item) int { return strings.Compare(a.Path, b.Path) })

		var got []Item
		for _, e := range entries {
			it := e.(Item)
			got = append(got, Item{Kind: it.Kind, Path: it.Path, Orig: it.Orig})
		}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			rt.Fatalf("Diff returned\n  %v\nwant one renamed item per moved root\n  %v\n%s", got, want, run.Describe())
		}
	})
	if clean == 0 || roots == 0 || dirsWithKids == 0 {
		t.Errorf("%d clean runs (%d unclean), %d moved roots, %d directories with children, want all non-zero", clean, unclean, roots, dirsWithKids)
	}
}
