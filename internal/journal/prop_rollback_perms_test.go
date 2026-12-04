//go:build darwin

package journal

import (
	"syscall"
	"testing"

	"pgregory.net/rapid"
)

// Property 29 draws the process umask from 0, 022, 027 and 077, sets it before the starting tree is built and the steps
// run, and restores it when the check ends (rapid runs the cleanup after each check, on a pass and on a failure). The
// generator makes files without owner-write and chmod steps, so Rollback must often restore a regular file whose
// current bits forbid writing. After Rollback every permission bit of every entry equals the starting tree, so the
// override of Requirement 17 criterion 8 added the owner-write bit only for the write and the restore ended with
// `mode & 0o777` exactly (Requirement 17 criterion 14). The comparison covers files, directories and the project
// directory itself; symlinks have no bits that a snapshot records.
//
// The property fails when no restore of any check needed the override (opsCounters.NeededOverride, which the
// generator counts exactly by replaying the log), so it cannot pass without ever exercising it.

// permsSetUmask sets the process umask and puts the old one back when the check ends.
func permsSetUmask(rt *rapid.T, mask int) {
	old := syscall.Umask(mask)
	rt.Cleanup(func() { syscall.Umask(old) })
}

// **Validates: Requirements 17.7, 17.8, 17.14**
//
// Feature: quota-audit-journal, Property 29: Rollback restores permission bits exactly, overriding only to write
func TestProp29RollbackRestoresPermissionBitsExactly(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	var total opsCounters
	masks := map[int]int{}
	rapid.Check(t, func(rt *rapid.T) {
		mask := rapid.SampledFrom([]int{0o000, 0o022, 0o027, 0o077}).Draw(rt, "umask")
		permsSetUmask(rt, mask)
		masks[mask]++
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})
		total.Add(run.Counters)

		if err := fx.J.Rollback(); err != nil {
			rt.Fatalf("Rollback under umask %04o = %v\n%s", mask, err, run.Describe())
		}
		after := snapshotTree(rt, fx.Project)
		for _, p := range run.Pre.names() {
			want, got := run.Pre[p], after[p]
			if want.Perm != got.Perm {
				rt.Fatalf("under umask %04o %q has mode %04o after Rollback, want %04o\n%s", mask, p, got.Perm, want.Perm, run.Describe())
			}
		}
		if msg := equalSnapshots(run.Pre, after); msg != "" {
			rt.Fatalf("under umask %04o Rollback did not restore the starting tree:\n%s\n%s", mask, msg, run.Describe())
		}
	})
	if total.NeededOverride == 0 {
		t.Error("no restore ever needed the permission override (a regular file without owner-write at the path)")
	}
	if total.FilesWithoutOwnerWrite == 0 || total.Chmods == 0 {
		t.Errorf("the generator made %d files without owner-write and %d chmod steps, want both non-zero", total.FilesWithoutOwnerWrite, total.Chmods)
	}
	for _, mask := range []int{0o000, 0o022, 0o027, 0o077} {
		if masks[mask] == 0 {
			t.Errorf("umask %04o was never drawn", mask)
		}
	}
}
