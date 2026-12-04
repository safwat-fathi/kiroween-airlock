//go:build darwin

package journal

import (
	"testing"

	"pgregory.net/rapid"
)

// Property 36 checks that Diff changes nothing it reads. After a generated run, the bytes of undo.jsonl, the listing of
// pre/ (with sizes and digests) and every other name in the Session_Dir (so no diff-* file is left), and the whole tree
// below the base directory (the project and its siblings) are compared before and after a Diff of each DiffOptions value
// and after a second Diff of the same value. The property fails when no run had a log to read.

func TestProp36DiffNeverChangesWhatItReads(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var withLog, withItems int
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})

		baseBefore, sessionBefore := snapshotTree(rt, fx.Base), snapshotSession(rt, fx.Session)
		if sessionBefore.Undo != "" {
			withLog++
		}
		for _, opts := range []DiffOptions{{Summarize: false}, {Summarize: true}, {Summarize: false}} {
			entries := propDiff(rt, fx, opts, run)
			if len(entries) > 0 {
				withItems++
			}
			requireEqualSnapshots(rt, "the project tree after Diff", baseBefore, snapshotTree(rt, fx.Base))
			requireEqualSnapshots(rt, "the Session_Dir after Diff", sessionBefore, snapshotSession(rt, fx.Session))
		}
	})
	if withLog == 0 || withItems == 0 {
		t.Errorf("%d runs had a log and %d had items, want both non-zero", withLog, withItems)
	}
}
