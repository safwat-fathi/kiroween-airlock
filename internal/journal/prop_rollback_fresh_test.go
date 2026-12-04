//go:build darwin

package journal

import (
	"testing"

	"pgregory.net/rapid"
)

// Property 30 closes the Journal that ran the steps, opens a new one on the same Session_Dir and the same Capfs_Root
// (journalFixture.reopen), and rolls back with it. The new Journal knows nothing but the files in the Session_Dir: its
// Entry_State is empty, and it numbers Pre_Images from what it finds on disk. The project must end as the starting
// tree.
//
// Before the rollback the check also takes the first hook of the new Journal, on a run that has an entry to modify:
// it saves again (the state is empty), which shows the new Journal is not the old one. That record is part of the log
// that Rollback undoes, and the tree must still equal the starting tree.

// **Validates: Requirements 17.13**
//
// Feature: quota-audit-journal, Property 30: A fresh Journal on the same Session_Dir rolls back the same way
func TestProp30FreshJournalRollsBackTheSameWay(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var total opsCounters
	var records, resaved int
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})
		total.Add(run.Counters)
		records += len(run.Records)

		if err := fx.J.Close(); err != nil {
			rt.Fatalf("Close = %v", err)
		}
		j := fx.reopen(rt, journalOpts{noUndoSync: true})
		if got := dumpState(j); len(got) != 0 {
			rt.Fatalf("a fresh Journal holds Entry_State %v, want none", got)
		}

		if rapid.Bool().Draw(rt, "hookFirst") {
			// A save by the fresh Journal for an entry that the old one had already saved, when there is one.
			for _, r := range run.Records {
				if r.Kind != undoKindModify || r.Type != undoTypeFile {
					continue
				}
				if e, ok := run.Model[r.Path]; ok && e.Kind == kindFile {
					before := len(readUndo(rt, j))
					if err := j.BeforeModify(r.Path); err != nil {
						rt.Fatalf("BeforeModify(%q) on the fresh Journal = %v", r.Path, err)
					}
					if got := len(readUndo(rt, j)); got != before+1 {
						rt.Fatalf("the fresh Journal wrote %d records for BeforeModify(%q), want 1: it must save again", got-before, r.Path)
					}
					resaved++
					break
				}
			}
		}

		if err := j.Rollback(); err != nil {
			rt.Fatalf("Rollback on a fresh Journal = %v\n%s", err, run.Describe())
		}
		if msg := equalSnapshots(run.Pre, snapshotTree(rt, fx.Project)); msg != "" {
			rt.Fatalf("a fresh Journal's Rollback did not restore the starting tree (A is the starting tree, B the tree after Rollback):\n%s\n%s", msg, run.Describe())
		}
	})
	if records == 0 || total.Steps == 0 {
		t.Errorf("the runs made %d steps and %d records, want both non-zero", total.Steps, records)
	}
	if total.ModifyRenameOverModify == 0 {
		t.Error("the shape of Requirement 15.8 was never generated")
	}
	if resaved == 0 {
		t.Error("the fresh Journal never saved an entry that the old Journal had saved")
	}
}
