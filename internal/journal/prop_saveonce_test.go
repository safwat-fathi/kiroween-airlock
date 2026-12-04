//go:build darwin

package journal

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"airlock/internal/quota"
)

// Property 19 checks that a tracked entry is saved at most once, scoped to Requirements 13.9 and 14.2:
//
//   - a BeforeModify for an entry whose Entry_State is saved or created takes nothing from the budget, copies nothing
//     and appends no record (13.9);
//   - a BeforeRemove for an entry whose Entry_State is created does the same (14.2).
//
// A BeforeRemove for a saved entry is not part of the property, because Requirement 14.1 requires it to save the entry
// again (the design's wording of Property 19 says otherwise, and the requirement and the task text win). The test
// asserts that this second save happens: the budget drops by the file size, a new Pre_Image number is used and a
// remove record is appended. After every BeforeRemove that returns nil the Entry_State is none (14.4).
//
// The test drives 1 to 8 regular files through a random sequence of 1 to 40 calls of BeforeModify, BeforeRemove and
// Created, and keeps a model of what each call must do. The model holds the state of each path (none, saved, created),
// the budget's Remaining, the sizes of the Pre_Images in number order and the records the Undo_Log must hold. Before
// and after every call the test observes the real journal through the budget, the pre/ listing, undo.jsonl (its size
// and its decoded records), the number of Write and Sync calls on the undo descriptor and the number of Pre_Image
// fsyncs. A call that the model says does nothing (a no-op, or an ErrFull) must leave every one of those observations
// exactly as it was, and every call must leave them equal to the model's. The Entry_State of every path is compared
// with the model after every call.
//
// The hooks never delete a file, so every path exists for the whole check. A BeforeRemove only journals.
//
// The coverage table counts, across the run, each (call, state, outcome) triple that the property depends on, and the
// test fails when one of them was never reached. Every name here starts with "so", so it cannot collide with the other
// test files of the package.

// soOp is a hook call of the generated sequence.
type soOp int

const (
	soOpModify soOp = iota
	soOpRemove
	soOpCreated
)

func (o soOp) String() string {
	switch o {
	case soOpModify:
		return "BeforeModify"
	case soOpRemove:
		return "BeforeRemove"
	case soOpCreated:
		return "Created"
	default:
		return fmt.Sprintf("soOp(%d)", int(o))
	}
}

// soState is the model's Entry_State. It is the model's own type and does not use entryState, so a change to the
// constants of state.go cannot change what the test expects.
type soState int

const (
	soNone soState = iota
	soSaved
	soCreated
)

func (s soState) String() string {
	switch s {
	case soNone:
		return "none"
	case soSaved:
		return "saved"
	case soCreated:
		return "created"
	default:
		return fmt.Sprintf("soState(%d)", int(s))
	}
}

// soFromJournal maps the Journal's entryState to the model's. A value the model does not know gives -1, which equals no
// model state, so it shows up as a difference.
func soFromJournal(s entryState) soState {
	switch s {
	case stateNone:
		return soNone
	case stateSaved:
		return soSaved
	case stateCreated:
		return soCreated
	default:
		return soState(-1)
	}
}

// soEffect is what a call must do.
type soEffect int

const (
	soEffNoop   soEffect = iota // returns nil and takes, copies and records nothing
	soEffSave                   // returns nil, takes the file size, makes one Pre_Image and one durable record
	soEffFull                   // returns quota.ErrFull and changes nothing
	soEffCreate                 // returns nil and appends one lazy create record
)

func (e soEffect) String() string {
	switch e {
	case soEffNoop:
		return "noop"
	case soEffSave:
		return "save"
	case soEffFull:
		return "ErrFull"
	case soEffCreate:
		return "create"
	default:
		return fmt.Sprintf("soEffect(%d)", int(e))
	}
}

// soStep is one generated call: the hook and the index of the file it is called for.
type soStep struct {
	op   soOp
	file int
}

// soCoverKey names the (call, state, outcome) triple of a call. The coverage table counts these.
func soCoverKey(op soOp, st soState, eff soEffect) string {
	return fmt.Sprintf("%s/%s/%s", op, st, eff)
}

// soRequiredCoverage are the triples that the run must reach at least once. The first four are the no-ops and the
// re-save that Property 19 and Requirement 14.1 are about; the rest are the saves and the ErrFull results around them.
var soRequiredCoverage = []string{
	"BeforeModify/saved/noop",    // 13.9: a saved entry is not saved again by BeforeModify
	"BeforeModify/created/noop",  // 13.9: a created entry is not saved by BeforeModify
	"BeforeRemove/created/noop",  // 14.2: a created entry is not saved by BeforeRemove
	"BeforeRemove/saved/save",    // 14.1: a saved entry is saved again by BeforeRemove
	"BeforeModify/none/save",     // the first save
	"BeforeRemove/none/save",     // a remove of an untracked entry
	"BeforeModify/none/ErrFull",  // an over-budget save changes nothing
	"BeforeRemove/none/ErrFull",  // the same through BeforeRemove
	"BeforeRemove/saved/ErrFull", // an over-budget re-save changes nothing and keeps the state saved
	"Created/none/create",        // a create on an untracked entry
	"Created/saved/create",       // a create on a saved entry sets the state created
	"Created/created/create",     // a second create on a created entry
}

// soWantRec is a record that the Undo_Log must hold. detail is true for a save, which carries mode, size and pre, and
// false for a create, which carries none of them.
type soWantRec struct {
	kind   string
	path   string
	detail bool
	mode   uint32
	size   uint64
	pre    uint64
}

// soModel is what the journal must hold after each call.
type soModel struct {
	limited   bool
	remaining int64
	state     map[string]soState
	sizes     map[string]int64  // the size of each file; the hooks never change a file
	modes     map[string]uint32 // the permission bits of each file
	preSizes  []int64           // preSizes[i] is the size of Pre_Image number i+1
	log       []soWantRec       // the records of the Undo_Log, in order
	writes    int               // Write calls on the undo descriptor
	syncs     int               // Sync calls on the undo descriptor
	preSyncs  int               // Pre_Image fsyncs
}

// plan returns the effect that op must have on path in the model's current state. It does not change the model.
func (m *soModel) plan(op soOp, path string) soEffect {
	st := m.state[path]
	fits := !m.limited || m.sizes[path] <= m.remaining
	switch op {
	case soOpModify:
		switch {
		case st != soNone:
			return soEffNoop
		case !fits:
			return soEffFull
		default:
			return soEffSave
		}
	case soOpRemove:
		switch {
		case st == soCreated:
			return soEffNoop
		case !fits:
			return soEffFull
		default:
			return soEffSave
		}
	default:
		return soEffCreate
	}
}

// apply moves the model through a call that had effect eff.
func (m *soModel) apply(op soOp, path string, eff soEffect) {
	switch eff {
	case soEffSave:
		size := m.sizes[path]
		if m.limited {
			m.remaining -= size
		}
		m.preSizes = append(m.preSizes, size)
		kind := undoKindModify
		if op == soOpRemove {
			kind = undoKindRemove
		}
		m.log = append(m.log, soWantRec{
			kind: kind, path: path, detail: true, mode: m.modes[path], size: uint64(size), pre: uint64(len(m.preSizes)),
		})
		m.writes++
		m.syncs++
		m.preSyncs++
	case soEffCreate:
		m.log = append(m.log, soWantRec{kind: undoKindCreate, path: path})
		m.writes++
	}

	switch op {
	case soOpModify:
		if eff == soEffSave {
			m.state[path] = soSaved
		}
	case soOpRemove:
		if eff != soEffFull { // 14.4: every nil return drops the state
			delete(m.state, path)
		}
	case soOpCreated:
		m.state[path] = soCreated
	}
}

// expect returns the observation that the model predicts. The size of undo.jsonl is not modelled, so it is left zero.
func (m *soModel) expect() soObs {
	names := make([]string, 0, len(m.preSizes))
	for i, sz := range m.preSizes {
		names = append(names, fmt.Sprintf("%06d:%d", i+1, sz))
	}
	sort.Strings(names)
	var rem int64
	if m.limited {
		rem = m.remaining
	}
	return soObs{
		remaining: rem, limited: m.limited, pre: strings.Join(names, ","), preCount: len(names),
		records: len(m.log), writes: m.writes, syncs: m.syncs, preSyncs: m.preSyncs,
	}
}

// soObs is what the test can see of a journal from outside the hooks.
type soObs struct {
	remaining int64  // the budget's Remaining; 0 when the budget is unlimited
	limited   bool   // the budget is limited
	pre       string // the pre/ listing as "name:size", sorted and comma-joined
	preCount  int    // the number of files in pre/
	undoBytes int64  // the size of undo.jsonl
	records   int    // the number of records that undo.jsonl decodes to
	writes    int    // Write calls on the undo descriptor
	syncs     int    // Sync calls on the undo descriptor
	preSyncs  int    // Pre_Image fsyncs since the check began
}

// soObserve reads the journal's observable state. base is the Pre_Image fsync count when the check began.
func soObserve(rt *rapid.T, fx *journalFixture, budget *quota.Budget, sc *syncCounter, base int) soObs {
	rt.Helper()
	n, limited := budget.Remaining()
	entries, err := os.ReadDir(filepath.Join(fx.Session, "pre"))
	if err != nil {
		rt.Fatalf("list pre/: %v", err)
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		fi, err := e.Info()
		if err != nil {
			rt.Fatalf("stat pre/%s: %v", e.Name(), err)
		}
		names = append(names, fmt.Sprintf("%s:%d", e.Name(), fi.Size()))
	}
	sort.Strings(names)
	ufi, err := os.Stat(filepath.Join(fx.Session, "undo.jsonl"))
	if err != nil {
		rt.Fatalf("stat undo.jsonl: %v", err)
	}
	return soObs{
		remaining: n, limited: limited, pre: strings.Join(names, ","), preCount: len(names),
		undoBytes: ufi.Size(), records: len(readUndo(rt, fx.J)),
		writes: fx.Undo.Writes(), syncs: fx.Undo.Syncs(), preSyncs: sc.Count() - base,
	}
}

// soDelta checks the change between two observations around one call against what the effect allows, independently of
// the model's totals. It returns "" when the change is allowed.
func soDelta(eff soEffect, size int64, before, after soObs) string {
	var bad []string
	chk := func(ok bool, format string, args ...any) {
		if !ok {
			bad = append(bad, fmt.Sprintf(format, args...))
		}
	}
	switch eff {
	case soEffNoop, soEffFull:
		chk(before == after, "the call must take, copy and record nothing, but the observation went from %+v to %+v", before, after)
	case soEffSave:
		wantRem := before.remaining
		if before.limited {
			wantRem -= size
		}
		chk(after.limited == before.limited && after.remaining == wantRem,
			"Remaining went from %d to %d (limited %v), want exactly the file size %d taken", before.remaining, after.remaining, after.limited, size)
		chk(after.preCount == before.preCount+1, "pre/ went from %d to %d files, want one more", before.preCount, after.preCount)
		chk(after.records == before.records+1, "the log went from %d to %d records, want one more", before.records, after.records)
		chk(after.undoBytes > before.undoBytes, "undo.jsonl did not grow (%d to %d bytes)", before.undoBytes, after.undoBytes)
		chk(after.writes == before.writes+1, "undo writes went from %d to %d, want one more", before.writes, after.writes)
		chk(after.syncs == before.syncs+1, "undo syncs went from %d to %d, want one more", before.syncs, after.syncs)
		chk(after.preSyncs == before.preSyncs+1, "pre-image fsyncs went from %d to %d, want one more", before.preSyncs, after.preSyncs)
	case soEffCreate:
		chk(after.limited == before.limited && after.remaining == before.remaining, "Remaining went from %d to %d, want no change", before.remaining, after.remaining)
		chk(after.pre == before.pre, "pre/ changed from %q to %q", before.pre, after.pre)
		chk(after.records == before.records+1, "the log went from %d to %d records, want one more", before.records, after.records)
		chk(after.undoBytes > before.undoBytes, "undo.jsonl did not grow (%d to %d bytes)", before.undoBytes, after.undoBytes)
		chk(after.writes == before.writes+1, "undo writes went from %d to %d, want one more", before.writes, after.writes)
		chk(after.syncs == before.syncs, "undo syncs went from %d to %d, want no fsync", before.syncs, after.syncs)
		chk(after.preSyncs == before.preSyncs, "pre-image fsyncs went from %d to %d, want none", before.preSyncs, after.preSyncs)
	default:
		bad = append(bad, fmt.Sprintf("unknown effect %v", eff))
	}
	return strings.Join(bad, "; ")
}

// soRecDiff compares one decoded record with the model's. It returns "" when they agree.
func soRecDiff(got undoRecord, want soWantRec) string {
	var bad []string
	if got.Kind != want.kind {
		bad = append(bad, fmt.Sprintf("kind %q, want %q", got.Kind, want.kind))
	}
	if got.Path != want.path {
		bad = append(bad, fmt.Sprintf("path %q, want %q", got.Path, want.path))
	}
	if got.Type != undoTypeFile {
		bad = append(bad, fmt.Sprintf("type %q, want %q", got.Type, undoTypeFile))
	}
	if want.detail {
		if got.Mode == nil || *got.Mode != want.mode {
			bad = append(bad, fmt.Sprintf("mode %v, want %04o", soU32(got.Mode), want.mode))
		}
		if got.Size == nil || *got.Size != want.size {
			bad = append(bad, fmt.Sprintf("size %v, want %d", soU64(got.Size), want.size))
		}
		if got.Pre == nil || *got.Pre != want.pre {
			bad = append(bad, fmt.Sprintf("pre %v, want %d", soU64(got.Pre), want.pre))
		}
	} else if got.Mode != nil || got.Size != nil || got.Pre != nil {
		bad = append(bad, "a create record must carry no mode, size or pre")
	}
	if got.Target != "" || got.From != "" || got.To != "" {
		bad = append(bad, "a record of a file must carry no target, from or to")
	}
	return strings.Join(bad, "; ")
}

func soU32(p *uint32) string {
	if p == nil {
		return "<absent>"
	}
	return fmt.Sprintf("%04o", *p)
}

func soU64(p *uint64) string {
	if p == nil {
		return "<absent>"
	}
	return fmt.Sprintf("%d", *p)
}

// soName returns the name of file i: one lower-case letter, so that the case-insensitive file system of macOS never
// merges two of them.
func soName(i int) string { return string(rune('a' + i)) }

// Feature: quota-audit-journal, Property 19: A tracked entry is saved at most once
//
// **Validates: Requirements 13.9, 14.2**
func TestProp19SavedAtMostOnce(t *testing.T) {
	isolateEnv(t)
	sc := noSync(t)
	outer := t.TempDir()
	cov := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		fx0 := freshDir(rt, outer)

		// The files: 1 to 8 regular files of 0 to 2,048 bytes, biased toward the empty file and toward small ones.
		nFiles := rapid.IntRange(1, 8).Draw(rt, "files")
		sizeGen := rapid.OneOf(rapid.Just(0), rapid.IntRange(1, 32), rapid.IntRange(0, 2048))
		modeGen := rapid.SampledFrom([]os.FileMode{0o600, 0o640, 0o644, 0o444})
		sizes := make([]int, nFiles)
		fills := make([]byte, nFiles)
		modes := make([]os.FileMode, nFiles)
		for i := range sizes {
			sizes[i] = sizeGen.Draw(rt, "size")
			fills[i] = rapid.Byte().Draw(rt, "fill byte")
			modes[i] = modeGen.Draw(rt, "mode")
		}

		// The budget: unlimited, or a limit of 4 to 20,000 bytes. Small limits make ErrFull common. A tight limit sits
		// between one and two copies of one file of 4 bytes or more, so that the file can be saved once and cannot be
		// saved a second time, which is the case of a BeforeRemove for a saved entry that the budget refuses.
		var budget *quota.Budget
		var limit int64
		switch kind := rapid.IntRange(0, 5).Draw(rt, "budget kind"); kind {
		case 0: // nil: unlimited
		case 1:
			limit = int64(rapid.IntRange(4, 64).Draw(rt, "tiny limit"))
		case 2:
			limit = int64(rapid.IntRange(4, 4096).Draw(rt, "small limit"))
		case 3:
			limit = int64(rapid.IntRange(4, 20000).Draw(rt, "large limit"))
		default:
			var big []int
			for _, s := range sizes {
				if s >= 4 {
					big = append(big, s)
				}
			}
			limit = 4
			if len(big) > 0 {
				s := big[rapid.IntRange(0, len(big)-1).Draw(rt, "tight file")]
				limit = int64(rapid.IntRange(s, 2*s-1).Draw(rt, "tight limit"))
			}
		}
		if limit > 0 {
			budget = quota.New(limit)
		}

		fx := newJournalIn(rt, fx0, journalOpts{budget: budget, noUndoSync: true})
		m := &soModel{
			limited: budget != nil, remaining: limit,
			state: map[string]soState{}, sizes: map[string]int64{}, modes: map[string]uint32{},
		}
		for i := range sizes {
			addFile(rt, fx.Project, soName(i), bytes.Repeat([]byte{fills[i]}, sizes[i]), modes[i])
			m.sizes[soName(i)] = int64(sizes[i])
			m.modes[soName(i)] = uint32(modes[i])
		}

		// The calls: 1 to 40 of BeforeModify, BeforeRemove and Created over those files. A call often repeats the
		// file of the one before it, so that a save is followed by a second call for the same entry.
		opGen := rapid.SampledFrom([]soOp{
			soOpModify, soOpModify, soOpModify, soOpRemove, soOpRemove, soOpRemove, soOpCreated, soOpCreated,
		})
		steps := make([]soStep, rapid.IntRange(1, 40).Draw(rt, "call count"))
		for i := range steps {
			steps[i].op = opGen.Draw(rt, "op")
			if i > 0 && rapid.IntRange(0, 2).Draw(rt, "repeat file") == 0 {
				steps[i].file = steps[i-1].file
			} else {
				steps[i].file = rapid.IntRange(0, nFiles-1).Draw(rt, "file")
			}
		}

		base := sc.Count()
		var trail []string
		fail := func(i int, format string, args ...any) {
			rt.Helper()
			rt.Fatalf("call %d of %d (%s): %s\ncalls so far:\n  %s", i+1, len(steps), trail[len(trail)-1],
				fmt.Sprintf(format, args...), strings.Join(trail, "\n  "))
		}

		// compare checks the journal against the model: the observation, the records and the state of every path.
		compare := func(i int, now soObs) {
			rt.Helper()
			want := m.expect()
			want.undoBytes = now.undoBytes
			if now != want {
				fail(i, "the journal and the model disagree:\n   journal %+v\n   model   %+v", now, want)
			}
			recs := readUndo(rt, fx.J)
			if len(recs) != len(m.log) {
				fail(i, "the log holds %d records, the model %d", len(recs), len(m.log))
			}
			for k, r := range recs {
				if d := soRecDiff(r, m.log[k]); d != "" {
					fail(i, "record %d: %s", k+1, d)
				}
			}
			got := map[string]soState{}
			for p, s := range dumpState(fx.J) {
				got[p] = soFromJournal(s)
			}
			if !maps.Equal(got, m.state) {
				fail(i, "Entry_State of the journal %v, model %v", got, m.state)
			}
			for k := 0; k < nFiles; k++ {
				if g, w := soFromJournal(stateOf(fx.J, soName(k))), m.state[soName(k)]; g != w {
					fail(i, "stateOf(%q) = %v, model %v", soName(k), g, w)
				}
			}
		}

		trail = append(trail, "start")
		compare(-1, soObserve(rt, fx, budget, sc, base))

		for i, st := range steps {
			name := soName(st.file)
			stBefore := m.state[name]
			eff := m.plan(st.op, name)
			cov[soCoverKey(st.op, stBefore, eff)]++
			trail = append(trail, fmt.Sprintf("%s(%q) with state %s and %d bytes, remaining %d (limited %v): expect %s",
				st.op, name, stBefore, m.sizes[name], m.remaining, m.limited, eff))

			before := soObserve(rt, fx, budget, sc, base)
			var err error
			switch st.op {
			case soOpModify:
				err = fx.J.BeforeModify(name)
			case soOpRemove:
				err = fx.J.BeforeRemove(name)
			default:
				err = fx.J.Created(name)
			}
			after := soObserve(rt, fx, budget, sc, base)

			if eff == soEffFull {
				if !errors.Is(err, quota.ErrFull) {
					fail(i, "returned %v, want an error wrapping quota.ErrFull", err)
				}
			} else if err != nil {
				fail(i, "returned %v, want nil", err)
			}
			if d := soDelta(eff, m.sizes[name], before, after); d != "" {
				fail(i, "%s", d)
			}

			m.apply(st.op, name, eff)
			compare(i, after)
		}
	})

	for _, k := range soRequiredCoverage {
		if cov[k] == 0 {
			t.Errorf("the run never reached %s; coverage: %v", k, cov)
		}
	}
}
