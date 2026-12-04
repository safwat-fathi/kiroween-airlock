//go:build darwin

package journal

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"airlock/internal/capfs"
)

// Property 33 compares the paths of Diff with a path-by-path comparison of the pre-run snapshot and the current tree.
//
// A merged item (a rename of an entry, Requirement 19 criterion 7) covers two paths, Orig and Path, and both of them
// differ from the baseline: the old name is absent now and the new name was absent at the start. The set of paths
// that the items cover must therefore equal the set of paths whose state changed, and no path may be covered twice.
// The item list is in ascending byte order of the current path. The property fails when no run ended with a changed
// path, no run ended with the tree as it began after steps had run, or no run reported a merged item. A path that was
// present at the start and now lies behind a symlinked directory must be not-compared whenever a run produces one; the
// generator rarely does, so TestDiffSymlinkSwappedIntoAMiddleComponent carries that case.

func TestProp33DiffReportsAChangeExactlyWhenTheTreeDiffers(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var changed, merged, unchangedAfterSteps, below int
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		opts := opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")}
		roundTrips := rapid.IntRange(0, 3).Draw(rt, "roundTripRuns") == 0
		if roundTrips {
			opts.MaxSteps = -1 // only the starting tree, which the round trips below change and restore
		}
		run := runOps(rt, fx, opts)
		if roundTrips {
			exactRoundTrips(rt, run)
		}

		now := snapshotTree(rt, fx.Project)
		want := map[string]bool{}
		for p := range run.Pre {
			if p != "." && run.Pre[p] != now[p] {
				want[p] = true
			}
		}
		for p := range now {
			if p != "." && run.Pre[p] != now[p] {
				want[p] = true
			}
		}

		entries, err := fx.J.Diff(DiffOptions{})
		// The one error that Diff may return is Requirement 20 criterion 10: a path that was present at the start and
		// now lies behind a symlinked directory cannot be read, and its item is not-compared. It is checked below.
		notCompared := 0
		got := map[string]bool{}
		prev := ""
		for i, e := range entries {
			it, ok := e.(Item)
			if !ok {
				rt.Fatalf("entry %d is a %T, want an Item", i, e)
			}
			if it.Kind == KindNotCompared {
				notCompared++
				if _, wasThere := run.Pre[it.Path]; !wasThere && it.Orig == it.Path {
					rt.Fatalf("item %+v is not-compared for a path that was absent at the start\n%s", it, run.Describe())
				}
			}
			// Requirement 20 criterion 10: a path that was present at the start and now lies behind a symlinked
			// directory is not-compared, not an entry of another type.
			if _, wasThere := run.Pre[it.Path]; wasThere && it.Orig == it.Path && exactBehindSymlink(now, it.Path) {
				if it.Kind != KindNotCompared {
					rt.Fatalf("item %+v lies behind a symlinked directory and was present at the start, want not-compared\n%s", it, run.Describe())
				}
			}
			if i > 0 && prev > it.Path {
				rt.Fatalf("item %d (%q) is out of order after %q", i, it.Path, prev)
			}
			prev = it.Path
			covered := []string{it.Path}
			if it.Orig != it.Path {
				covered = append(covered, it.Orig)
				merged++
			}
			for _, p := range covered {
				if got[p] {
					rt.Fatalf("path %q is covered by two items\n%s", p, run.Describe())
				}
				got[p] = true
			}
		}
		switch {
		case notCompared == 0 && err != nil:
			rt.Fatalf("Diff = %v with no not-compared item\n%s", err, run.Describe())
		case notCompared > 0 && !errors.Is(err, capfs.ErrSymlink):
			rt.Fatalf("Diff = %v with %d not-compared items, want an error that wraps capfs.ErrSymlink\n%s", err, notCompared, run.Describe())
		}
		// Every covered path differs from the baseline: no item for a path that did not change.
		for p := range got {
			if !want[p] {
				rt.Fatalf("path %q has an item and is the same as at the start\n  Diff: %s\n  tree: %s\n%s",
					p, exactKeys(got), exactKeys(want), run.Describe())
			}
		}
		// Every path that differs and has no item lies below a moved entry and is only moved with it (Requirement 19
		// criterion 8): the entry at the matching path on the other side of the rename is equal to it.
		for p := range want {
			if got[p] {
				continue
			}
			if !exactMovedWithAncestor(p, entries, run.Pre, now) {
				rt.Fatalf("path %q differs from the baseline and has no item, and no moved ancestor explains it\n  Diff: %s\n  tree: %s\n%s",
					p, exactKeys(got), exactKeys(want), run.Describe())
			}
			below++
		}
		switch {
		case len(want) > 0:
			changed++
		case len(run.Steps) > 0 || roundTrips:
			unchangedAfterSteps++
		}
	})
	for name, n := range map[string]int{
		"a run that ended with a changed path": changed, "a run of changes that ended with the tree as it began": unchangedAfterSteps,
		"a merged rename item": merged, "a path below a moved entry that has no item": below,
	} {
		if n == 0 {
			t.Errorf("no generated run was %s", name)
		}
	}
}

// exactBehindSymlink reports whether a proper ancestor of p is a symlink in tree.
func exactBehindSymlink(tree treeSnapshot, p string) bool {
	for a := parentPath(p); a != ""; a = parentPath(a) {
		if tree[a].Kind == kindSymlink {
			return true
		}
	}
	return false
}

// exactKeys lists the keys of a set in a stable order, for a failure message.
func exactKeys(m map[string]bool) string {
	var keys []string
	for k := range m {
		keys = append(keys, fmt.Sprintf("%q", k))
	}
	sort.Strings(keys)
	return "[" + strings.Join(keys, " ") + "]"
}

// exactMovedWithAncestor reports whether path p, which differs from the baseline and has no item, is explained by a
// merged item (Orig different from Path) above it: p is below the new path and the same entry stood at the matching
// old path at the start, or p is below the old path and the same entry stands now at the matching new path.
func exactMovedWithAncestor(p string, entries []Entry, pre, now treeSnapshot) bool {
	for _, e := range entries {
		it := e.(Item)
		if it.Orig == it.Path {
			continue
		}
		if rest, ok := strings.CutPrefix(p, it.Path+"/"); ok {
			if old, had := pre[it.Orig+"/"+rest]; had && old == now[p] {
				return true
			}
		}
		if rest, ok := strings.CutPrefix(p, it.Orig+"/"); ok {
			if cur, has := now[it.Path+"/"+rest]; has && cur == pre[p] {
				return true
			}
		}
	}
	return false
}

// exactRoundTrips changes entries of the starting tree and puts each one back, through the hooks: a file is modified and
// written back with its bytes and bits, an entry is renamed away and back, an entry is removed and made again with the
// same type, bits, bytes and target, and a new entry is created and removed. The tree ends as it began, so Diff must
// report nothing.
func exactRoundTrips(rt *rapid.T, run *opsRun) {
	fx := run.Fx
	var paths []string
	for _, p := range run.Pre.names() {
		if p != "." {
			paths = append(paths, p)
		}
	}
	must := func(what string, err error) {
		rt.Helper()
		if err != nil {
			rt.Fatalf("%s: %v", what, err)
		}
	}
	for n := range rapid.IntRange(1, 6).Draw(rt, "roundTrips") {
		fresh := fmt.Sprintf("zz-fresh-%d", n)
		choice := 3 // a new entry, created and removed, is all that an empty tree allows
		var p string
		var e treeEntry
		hasKids := false
		if len(paths) > 0 {
			p = rapid.SampledFrom(paths).Draw(rt, "entry")
			e = run.Pre[p]
			for q := range run.Pre {
				if strings.HasPrefix(q, p+"/") {
					hasKids = true
				}
			}
			choice = rapid.IntRange(0, 3).Draw(rt, "roundTrip")
		}
		switch choice {
		case 0: // modify and write back
			if e.Kind != kindFile {
				continue
			}
			must("BeforeModify", fx.J.BeforeModify(p))
			must("chmod", fx.Root.Chmod(p, 0o600))
			f, err := fx.Root.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0)
			must("open", err)
			_, err = f.WriteString("changed bytes")
			must("write", err)
			must("rewind", func() error { _, err := f.Seek(0, 0); return err }())
			must("truncate", f.Truncate(0))
			_, err = f.WriteString(e.Data)
			must("write back", err)
			must("close", f.Close())
			must("chmod back", fx.Root.Chmod(p, e.Perm))
		case 1: // rename away and back
			tmp := fresh
			must("BeforeRename", fx.J.BeforeRename(p, tmp))
			must("rename", fx.Root.Rename(p, tmp))
			must("Renamed", fx.J.Renamed(p, tmp))
			must("BeforeRename back", fx.J.BeforeRename(tmp, p))
			must("rename back", fx.Root.Rename(tmp, p))
			must("Renamed back", fx.J.Renamed(tmp, p))
		case 2: // remove and make again
			if e.Kind == kindDir && hasKids || e.Kind == kindFifo || e.Kind == kindSocket || e.Kind == kindOther {
				continue
			}
			must("BeforeRemove", fx.J.BeforeRemove(p))
			must("remove", fx.Root.Remove(p))
			switch e.Kind {
			case kindFile:
				f, err := fx.Root.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
				must("create", err)
				must("Created", fx.J.Created(p))
				_, err = f.WriteString(e.Data)
				must("write", err)
				must("close", f.Close())
				must("chmod", fx.Root.Chmod(p, e.Perm))
			case kindDir:
				must("mkdir", fx.Root.Mkdir(p, 0o700))
				must("Created", fx.J.Created(p))
				must("chmod", fx.Root.Chmod(p, e.Perm))
			case kindSymlink:
				must("symlink", fx.Root.Symlink(e.Target, p))
				must("Created", fx.J.Created(p))
			}
			// The entry that stood here is back: later round trips may name it again.
		case 3: // create and remove a new entry
			f, err := fx.Root.OpenFile(fresh, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
			must("create", err)
			must("Created", fx.J.Created(fresh))
			must("close", f.Close())
			must("BeforeRemove", fx.J.BeforeRemove(fresh))
			must("remove", fx.Root.Remove(fresh))
		}
	}
	if got := snapshotTree(rt, fx.Project); equalSnapshots(run.Pre, got) != "" {
		rt.Fatalf("the round trips did not restore the tree:\n%s", equalSnapshots(run.Pre, got))
	}
}

// propDiff calls Diff and accepts the one error that a generated run can cause: a path that was present at the start
// and now lies behind a symlinked directory is not-compared and its error wraps capfs.ErrSymlink (Requirement 20
// criterion 10). Any other error fails the check.
func propDiff(rt *rapid.T, fx *journalFixture, opts DiffOptions, run *opsRun) []Entry {
	rt.Helper()
	entries, err := fx.J.Diff(opts)
	if err != nil && !errors.Is(err, capfs.ErrSymlink) {
		rt.Fatalf("Diff(%+v) = %v\n%s", opts, err, run.Describe())
	}
	return entries
}
