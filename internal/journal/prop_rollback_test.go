//go:build darwin

package journal

import (
	"testing"

	"pgregory.net/rapid"
)

// Property 28 runs the operation-sequence generator of task 9.2 (0 to 40 steps over a generated tree, each step run as
// p9fs will run it: the matching hook, the Capfs_Root operation, then Created or Renamed) and calls Rollback once. The
// project must then hold exactly what snapshotTree recorded before the first step: the same kinds, names, permission
// bits, file bytes and symlink targets, and no extra entry. The comparison is made against the real tree on disk, so
// it does not depend on the generator's replay of the log on its model (Finish), which only proves that the log is
// sufficient.
//
// Half of the checks bias the draw toward rename-over, which makes the shape of Requirement 15.8 (modify P, rename R
// over P, modify P again) and the rename of a directory with children common. The property fails when the shape was
// never generated, so a run that cannot reach it does not pass.

// **Validates: Requirements 17.2, 17.3, 17.4, 17.5, 17.6, 17.9, 17.12, 15.8**
//
// Feature: quota-audit-journal, Property 28: Rollback restores the exact original tree
func TestProp28RollbackRestoresExactOriginalTree(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var total opsCounters
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})
		total.Add(run.Counters)

		if err := fx.J.Rollback(); err != nil {
			rt.Fatalf("Rollback = %v\n%s", err, run.Describe())
		}
		if msg := equalSnapshots(run.Pre, snapshotTree(rt, fx.Project)); msg != "" {
			rt.Fatalf("Rollback did not restore the starting tree (A is the starting tree, B the tree after Rollback):\n%s\n%s", msg, run.Describe())
		}
	})
	if total.ModifyRenameOverModify == 0 {
		t.Error("the shape of Requirement 15.8 (modify P, rename R over P, modify P again) was never generated")
	}
	if total.DirRenamedWithChildren == 0 {
		t.Error("no directory with children was ever renamed")
	}
	if total.Steps == 0 {
		t.Error("no step was ever applied")
	}
}
