//go:build darwin

package journal

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 37 checks the two path fields of every item and the header of every diff text.
//
//   - Path and Orig are both non-empty. When the run made no rename (no rename record), they are equal for every item.
//   - A unified-diff text starts with the two header lines "--- old" and "+++ new" (after the optional first line that
//     states permission bits), and no part of the text names either path, the project directory, the Session_Dir or a
//     Diff_Temp_File.
//
// The property fails when no run had a rename record with a moved item, no run had no rename record, and no item had a
// unified-diff text.

func TestProp37EveryItemNamesBothPathsAndTheTextNeverDoes(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var moved, noRename, diffTexts, renameRuns int
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})
		hasRename := false
		for _, r := range run.Records {
			if r.Kind == undoKindRename {
				hasRename = true
			}
		}
		if hasRename {
			renameRuns++
		} else {
			noRename++
		}

		for _, opts := range []DiffOptions{{}, {Summarize: true}} {
			entries := propDiff(rt, fx, opts, run)
			for _, e := range entries {
				it, ok := e.(Item)
				if !ok {
					continue
				}
				if it.Path == "" || it.Orig == "" {
					rt.Fatalf("item %+v has an empty path field\n%s", it, run.Describe())
				}
				if !hasRename && it.Path != it.Orig {
					rt.Fatalf("item %+v: Path and Orig differ and the run made no rename\n%s", it, run.Describe())
				}
				if it.Path != it.Orig {
					moved++
				}
				for _, bad := range []string{fx.Project, fx.Session, fx.Base, diffTempPrefix} {
					if strings.Contains(it.Text, bad) {
						rt.Fatalf("the text of %+v names %q", it, bad)
					}
				}
				if opts.Summarize {
					continue
				}
				// Paths in the text: the text of a diff may quote the guest's bytes, but its header never holds a path.
				if i := strings.Index(it.Text, "--- old\n"); i >= 0 {
					rest := it.Text[i:]
					if !strings.HasPrefix(rest, "--- old\n+++ new\n") {
						rt.Fatalf("the header of %+v is not the fixed labels: %q", it, rest[:min(len(rest), 40)])
					}
					diffTexts++
					first, _, _ := strings.Cut(it.Text, "\n")
					if i > 0 && !strings.HasPrefix(first, "mode ") {
						rt.Fatalf("the text of %+v has %q before the header", it, it.Text[:i])
					}
				}
			}
		}
	})
	for name, n := range map[string]int{
		"an item that a rename moved": moved, "a run with no rename record": noRename,
		"a run with a rename record": renameRuns, "an item with a unified diff": diffTexts,
	} {
		if n == 0 {
			t.Errorf("no generated case had %s", name)
		}
	}
}
