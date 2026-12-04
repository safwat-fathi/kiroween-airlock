//go:build darwin

package journal

import (
	"errors"
	"io"
	"maps"
	"testing"

	"pgregory.net/rapid"
)

// Property 26 checks the failure latch. A run builds a log with the generator. The property then breaks the next append
// of the undo log, in one of three ways (a write that fails, a write that is cut short and leaves a torn line, an fsync
// that fails), by a hook for an unsaved file. From then on:
//
//   - the hook that failed returns an error that wraps the cause;
//   - every later BeforeModify, BeforeRemove, BeforeRename, Created and Renamed, for paths that exist, paths that do not
//     and paths the run used, returns an error, and the undo log, pre/, the project tree and the count of Write and Sync
//     calls are unchanged;
//   - Diff and Rollback still run on the same Journal. Rollback returns nil and restores the tree (plus the one file the
//     property added). When the log holds a complete record it retires the log and clears the latch, so the next hook
//     succeeds and appends a record. When it holds none, Rollback changes nothing (Requirement 18 criterion 5), and the
//     Journal stays latched.
//
// The property fails when a failure mode was never drawn, or when no run had a record before the failure.

func TestProp26AFailedUndoWriteLatchesEveryLaterMutation(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	modes := []string{"write", "short", "sync"}
	seen := map[string]int{}
	var withRecords, noRetire, withRetire int
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})
		if len(run.Records) > 0 {
			withRecords++
		}
		const trigger = "zz-trigger"
		addFile(rt, fx.Project, trigger, []byte("trigger bytes"), 0o644)
		want := maps.Clone(run.Pre) // what Rollback must restore, plus the file that the property added
		want[trigger] = treeEntry{Kind: kindFile, Perm: 0o644, Data: "trigger bytes"}

		mode := rapid.SampledFrom(modes).Draw(rt, "mode")
		seen[mode]++
		var cause error
		switch mode {
		case "write":
			fx.Undo.failWriteAt(fx.Undo.Writes() + 1)
			cause = errInjectedWrite
		case "short":
			fx.Undo.shortWriteAt(fx.Undo.Writes()+1, 5)
			cause = io.ErrShortWrite
		case "sync":
			fx.Undo.failSyncAt(fx.Undo.Syncs() + 1)
			cause = errInjectedSync
		}
		if err := fx.J.BeforeModify(trigger); !errors.Is(err, cause) {
			rt.Fatalf("BeforeModify with a %s failure = %v, want an error that wraps %v", mode, err, cause)
		}

		// Every later mutation fails and changes nothing.
		paths := []string{trigger, "zz-new", "zz-new/child", "a", "b/a", "ab", "missing/deep/path"}
		for p := range run.Model {
			if p != "." {
				paths = append(paths, p)
			}
		}
		sessionBefore, treeBefore := snapshotSession(rt, fx.Session), snapshotTree(rt, fx.Base)
		writes, syncs := fx.Undo.Writes(), fx.Undo.Syncs()
		for i := 0; i < 12; i++ {
			p := rapid.SampledFrom(paths).Draw(rt, "path")
			q := rapid.SampledFrom(paths).Draw(rt, "otherPath")
			calls := map[string]error{
				"BeforeModify": fx.J.BeforeModify(p),
				"BeforeRemove": fx.J.BeforeRemove(p),
				"BeforeRename": fx.J.BeforeRename(p, q),
				"Created":      fx.J.Created(p),
				"Renamed":      fx.J.Renamed(p, q),
			}
			for name, err := range calls {
				if err == nil {
					rt.Fatalf("%s(%q, %q) on a latched Journal = nil, want an error", name, p, q)
				}
			}
		}
		requireEqualSnapshots(rt, "the Session_Dir while latched", sessionBefore, snapshotSession(rt, fx.Session))
		requireEqualSnapshots(rt, "the project while latched", treeBefore, snapshotTree(rt, fx.Base))
		if fx.Undo.Writes() != writes || fx.Undo.Syncs() != syncs {
			rt.Fatalf("a latched Journal wrote: Writes %d -> %d, Syncs %d -> %d", writes, fx.Undo.Writes(), syncs, fx.Undo.Syncs())
		}

		// Diff and Rollback still run. A Rollback of a log with no complete record retires nothing (Requirement 18
		// criterion 5), so it does not clear the latch; one that retires does (Decision D-7).
		retires := len(readUndo(rt, fx.J)) > 0
		propDiff(rt, fx, DiffOptions{}, run)
		if err := fx.J.Rollback(); err != nil {
			rt.Fatalf("Rollback on a latched Journal = %v\n%s", err, run.Describe())
		}
		requireEqualSnapshots(rt, "the project after Rollback", want, snapshotTree(rt, fx.Project))

		if !retires {
			noRetire++
			if err := fx.J.BeforeModify(trigger); err == nil {
				rt.Fatalf("the latch was cleared by a Rollback that retired nothing")
			}
			return
		}
		// The Retire cleared the latch: the next hook works and writes a record.
		withRetire++
		if err := fx.J.BeforeModify(trigger); err != nil {
			rt.Fatalf("BeforeModify after a Retire = %v, want nil (the latch is cleared)", err)
		}
		if recs := readUndo(rt, fx.J); len(recs) != 1 || recs[0].Path != trigger {
			rt.Fatalf("the new log holds %+v, want one record for %q", recs, trigger)
		}
	})
	for _, m := range modes {
		if seen[m] == 0 {
			t.Errorf("failure mode %q was never drawn", m)
		}
	}
	if withRecords == 0 || noRetire == 0 || withRetire == 0 {
		t.Errorf("%d runs had a record before the failure, %d retired nothing, %d retired the log: want all non-zero", withRecords, noRetire, withRetire)
	}
}
