//go:build darwin

package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// Property 32 checks that the Retire happens exactly when every step of Rollback succeeds. After the generator's steps
// the check optionally puts an earlier rolled-back.jsonl in the Session_Dir, optionally makes one step fail (it takes
// away the Pre_Image that a record names, which fails that step with ErrPreImage), takes a snapshot of the Session_Dir
// (the listing, the bytes of undo.jsonl and of every other file, the Pre_Image listing) and calls Rollback.
//
//   - A failed Rollback leaves the Session_Dir exactly as it was: undo.jsonl byte-identical, rolled-back.jsonl absent
//     or unchanged, the same listing. After the Pre_Image is put back, a second Rollback succeeds and retires.
//   - A successful Rollback of a log with records leaves undo.jsonl empty (mode 0600), rolled-back.jsonl holding the
//     bytes that undo.jsonl held (replacing an earlier one), and every other name and every Pre_Image as it was. A
//     successful Rollback of an empty log changes nothing and creates no rolled-back.jsonl.
//   - After a Retire the next hook writes its record to the new undo.jsonl, which then holds that one record, and
//     rolled-back.jsonl is not touched by it. (The half of Requirement 18 criterion 9 that says Diff returns no item
//     needs Diff and is tested in task 11.7.)
//
// The property fails when a run never failed a step, never retired, or never had an earlier rolled-back.jsonl in each
// of the two outcomes.

// retireSnapshotAfter returns what the Session_Dir must look like after a Retire, given the snapshot before it and the
// bytes of the log that was retired: undo.jsonl empty, rolled-back.jsonl holding those bytes, the rest unchanged.
func retireSnapshotAfter(before sessionSnapshot, retired string) sessionSnapshot {
	sum := sha256.Sum256([]byte(retired))
	want := before
	want.Undo = ""
	want.Other = maps.Clone(before.Other)
	want.Other[rolledBackLogName] = sessionFile{
		Kind: kindFile, Perm: 0o600, Size: int64(len(retired)), SHA256: hex.EncodeToString(sum[:]), Data: retired,
	}
	return want
}

// **Validates: Requirements 18.2, 18.3, 18.9**
//
// Feature: quota-audit-journal, Property 32: Retire happens exactly when every step succeeds
func TestProp32RetireHappensExactlyWhenEveryStepSucceeds(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	outer := t.TempDir()
	type outcome struct{ failed, retired, emptyLog int }
	var with, without outcome
	rapid.Check(t, func(rt *rapid.T) {
		fx := newOpsFixture(rt, outer)
		run := runOps(rt, fx, opsOpts{BiasRenameOver: rapid.Bool().Draw(rt, "biasRenameOver")})

		earlier := rapid.Bool().Draw(rt, "earlierRolledBack")
		if earlier {
			addFile(rt, fx.Session, rolledBackLogName, []byte(rapid.StringN(0, 64, 256).Draw(rt, "earlierBytes")), 0o600)
		}
		count := &without
		if earlier {
			count = &with
		}

		// A record that names a Pre_Image, for the injected failure.
		var withPre []undoRecord
		for _, r := range run.Records {
			if r.Pre != nil {
				withPre = append(withPre, r)
			}
		}
		fail := len(withPre) > 0 && rapid.Bool().Draw(rt, "injectFailure")
		var preFile string
		var preBytes []byte
		if fail {
			r := rapid.SampledFrom(withPre).Draw(rt, "brokenRecord")
			preFile = filepath.Join(fx.Session, preDirName, preName(*r.Pre))
			var err error
			if preBytes, err = os.ReadFile(preFile); err != nil {
				rt.Fatalf("read Pre_Image: %v", err)
			}
			if err := os.Remove(preFile); err != nil {
				rt.Fatalf("remove Pre_Image: %v", err)
			}
		}

		before := snapshotSession(rt, fx.Session)
		retired := before.Undo

		err := fx.J.Rollback()
		after := snapshotSession(rt, fx.Session)

		if fail {
			count.failed++
			if err == nil {
				rt.Fatalf("Rollback = nil with a missing Pre_Image, want an error\n%s", run.Describe())
			}
			requireEqualSnapshots(rt, "the Session_Dir after a failed Rollback", before, after)
			// The cause is removed: the Pre_Image is back. The repeated Rollback succeeds and retires.
			if err := os.WriteFile(preFile, preBytes, 0o600); err != nil {
				rt.Fatalf("restore the Pre_Image: %v", err)
			}
			before = snapshotSession(rt, fx.Session)
			if err := fx.J.Rollback(); err != nil {
				rt.Fatalf("repeated Rollback = %v\n%s", err, run.Describe())
			}
			after = snapshotSession(rt, fx.Session)
		} else if err != nil {
			rt.Fatalf("Rollback = %v\n%s", err, run.Describe())
		}

		if retired == "" {
			// An empty log: nothing to undo and nothing to retire.
			count.emptyLog++
			requireEqualSnapshots(rt, "the Session_Dir after a Rollback of an empty log", before, after)
			return
		}
		count.retired++
		requireEqualSnapshots(rt, "the Session_Dir after a Retire", retireSnapshotAfter(before, retired), after)
		if after.UndoPerm != 0o600 {
			rt.Fatalf("the new undo.jsonl has mode %04o, want 0600", after.UndoPerm)
		}

		// The next hook writes its record to the new, empty log.
		name := "zz-after-retire"
		if err := fx.Root.Mkdir(name, 0o755); err != nil {
			rt.Fatalf("mkdir %s: %v", name, err)
		}
		if err := fx.J.Created(name); err != nil {
			rt.Fatalf("Created(%s) after a Retire = %v", name, err)
		}
		recs := readUndo(rt, fx.J)
		if len(recs) != 1 || recs[0].Kind != undoKindCreate || recs[0].Path != name {
			rt.Fatalf("the log after a Retire and one hook holds %+v, want the one create record of %s", recs, name)
		}
		if got := snapshotSession(rt, fx.Session); got.Other[rolledBackLogName].Data != retired {
			rt.Fatalf("rolled-back.jsonl changed when the next record was written")
		}
	})
	for name, o := range map[string]outcome{"with an earlier rolled-back.jsonl": with, "without an earlier rolled-back.jsonl": without} {
		if o.failed == 0 || o.retired == 0 {
			t.Errorf("%s: %d runs failed a step and %d retired, want both non-zero", name, o.failed, o.retired)
		}
	}
	if with.emptyLog+without.emptyLog == 0 {
		t.Log("no run had an empty log")
	}
}
