package audit

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// Property 12 drives the corruption generator of gen_corrupt_test.go: a valid log of 1 to 50 records, damaged in one way
// (a byte flip, a deleted line, two swapped lines, a repeated line, or one line re-rendered as different bytes that decode
// to the same Record). Every damaged log must make Verify return an error that wraps ErrCorrupt and names the line and
// the defect kind the corruption says. Every helper here starts with "tam".
//
// What each defect is caught by, and so which Verify check a mutant of that check fails:
//
//	reRender                 the byte-for-byte canonical comparison (Requirement 9 criterion 6). Without it Verify accepts
//	                         every re-rendering that decodes, chains and hashes (TestGenCorruptReRenderPassesEveryCheckExceptCanonical).
//	deleteLine, swapLines,   the Seq check (criterion 8). A deleted, swapped or repeated line also breaks Prev, but Seq is
//	repeatLine               checked first, so the verdict names "sequence number out of order". With the Seq check removed
//	                         Verify still returns an error, from the Prev check, and the property fails on the kind it names.
//	byteFlip                 the Hash check (criterion 10) for a flip that leaves the line canonical, such as a hex digit of
//	                         the hash or a letter of a path, and the earlier checks for the rest.
//
// The Prev check (criterion 9) is not caught by this property, and removing it does not fail the test. Prev is part of
// the body that Hash covers, so any change to the Prev of a line breaks its Hash, and a Prev that is wrong because a
// neighbouring line was deleted, swapped or repeated is preceded by a Seq defect on the same line. Only a line that is
// forged whole, with a Prev that is not the previous Hash and a Hash recomputed over it, reaches the Prev check alone;
// that is not a single-edit tamper, and criterion 9 is exercised by the Verify unit test rows (task 4.3) and the
// mutation register (task 4.11).

// tamFileEvery is the share of file-backed checks: one check in this many builds its valid log through Create and Append
// in a real file, which costs an fsync for every record that is not an allow (about 50 ms for a log of 50 records under
// -race). The other checks build the same bytes in memory (TestGenCorruptFileLogMatchesMemoryLog shows they are
// identical), so -rapid.checks=1000 stays fast. Every check writes the corrupted log to a real file and calls Verify on
// it.
const tamFileEvery = 10

// tamCase is a corruption whose %#v form, which rapid prints for a failed check, is the one-line String of the corruption
// and not every byte of the log. It adds nothing else.
type tamCase struct{ corruption }

func (c tamCase) GoString() string { return c.corruption.String() }

// tamDraw wraps g so that a failed check prints the corruption through tamCase.GoString. rapid does not print the draws
// made inside a generator, so the wrapper is the only thing it prints.
func tamDraw(g *rapid.Generator[corruption]) *rapid.Generator[tamCase] {
	return rapid.Custom(func(t *rapid.T) tamCase { return tamCase{g.Draw(t, "log")} })
}

// tamCell is a (corruption kind, line position) pair that corruptions can reach.
type tamCell struct {
	kind corruptKind
	pos  linePos
}

// tamCoverage counts what the corruptions of a run reached: every kind, every (kind, position) pair that
// reachablePositions allows for the kind, and every re-rendering form.
type tamCoverage struct {
	kinds map[corruptKind]int
	cells map[tamCell]int
	forms map[reRenderForm]int
}

func newTamCoverage() *tamCoverage {
	return &tamCoverage{
		kinds: map[corruptKind]int{},
		cells: map[tamCell]int{},
		forms: map[reRenderForm]int{},
	}
}

// note counts one corruption: its kind, the position class of every line it touches, and its forms.
func (v *tamCoverage) note(c corruption) {
	v.kinds[c.Kind]++
	for _, p := range c.positions() {
		v.cells[tamCell{c.Kind, p}]++
	}
	for _, f := range c.Forms {
		v.forms[f]++
	}
}

// missing describes every kind, reachable (kind, position) pair and form that has no hit, in a fixed order. It is empty
// when the run reached them all.
func (v *tamCoverage) missing() []string {
	var out []string
	for _, k := range allCorruptKinds {
		if v.kinds[k] == 0 {
			out = append(out, fmt.Sprintf("kind %v", k))
		}
		for _, p := range reachablePositions(k) {
			if v.cells[tamCell{k, p}] == 0 {
				out = append(out, fmt.Sprintf("kind %v at the %v line", k, p))
			}
		}
	}
	for _, f := range allReRenderForms {
		if v.forms[f] == 0 {
			out = append(out, fmt.Sprintf("re-render form %v", f))
		}
	}
	return out
}

// tamCheck is one check of the property. It first proves the unmodified log valid, so that a rejection below is a
// rejection of the corruption and not of the log: Verify must accept Original in full with no torn tail. Then
// requireRejected writes Corrupted and demands an error that wraps ErrCorrupt, no torn tail, WantLine-1 verified records,
// the line number WantLine and, when the corruption fixes it, the defect kind WantKind.
func tamCheck(tb rapid.TB, c corruption, dir string) {
	tb.Helper()
	original := filepath.Join(dir, "original.jsonl")
	// airlock:allow-host-fs the file lives in a test fixture directory under t.TempDir()
	if err := os.WriteFile(original, c.Original, 0o600); err != nil {
		tb.Fatalf("tamCheck: %v", err)
	}
	if records, tornTail, err := Verify(original); err != nil || tornTail || records != c.N {
		tb.Fatalf("Verify rejected the unmodified log: (%d, %v, %v), want (%d, false, nil): %v", records, tornTail, err, c.N, c)
	}
	c.requireRejected(tb, dir)
}

// Property 12 over the generator: drawn corruptions of every kind, at the first line, an interior line and the last line,
// each in every form, are all rejected. Coverage is counted across the whole run, and the test fails when a kind, a
// reachable (kind, position) pair or a form had no hit, so a generator that never produced one cannot pass.
//
// rapid.Check draws 100 checks by default, and with that few a run can miss one of the 14 (kind, position) pairs or 7
// forms by chance, which would fail the test for no fault in Verify. A miss is therefore made up from seeded examples
// (Generator.Example, the ones TestGenCorruptSweepReachesEveryKindPositionAndForm uses), each checked like any other. A
// case that the generator cannot reach is still missed after them, and fails.
//
// **Validates: Requirements 9.6, 9.8, 9.9, 9.10, 9.13, 9.14, 9.15**
//
// Feature: quota-audit-journal, Property 12: Verify detects every tamper to a valid log
func TestProp12VerifyDetectsEveryTamper(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	cov := newTamCoverage()
	memGen, fileGen := genCorruption(""), genCorruption(outer)
	memDraw, fileDraw := tamDraw(memGen), tamDraw(fileGen)
	var inMemory, fileBacked int

	rapid.Check(t, func(rt *rapid.T) {
		// rapid shrinks a drawn integer toward its lowest value, so the in-memory build, which is fast, is the low one: a
		// failing check shrinks to a log built in memory and replays without an fsync per record.
		var c corruption
		if rapid.IntRange(0, tamFileEvery-1).Draw(rt, "file backed") == tamFileEvery-1 {
			fileBacked++
			c = fileDraw.Draw(rt, "corruption").corruption
		} else {
			inMemory++
			c = memDraw.Draw(rt, "corruption").corruption
		}
		cov.note(c)
		tamCheck(rt, c, freshDir(rt, outer))
	})

	if gaps := cov.missing(); len(gaps) > 0 {
		t.Logf("the random run did not reach %d of the cases below; drawing seeded examples until it does", len(gaps))
		for i := 0; i < gcSweepExamples && len(cov.missing()) > 0; i++ {
			c := memGen.Example(gcSweepSeed(i))
			cov.note(c)
			tamCheck(t, c, freshDir(t, outer))
		}
	}
	for _, gap := range cov.missing() {
		t.Errorf("no corruption reached %s", gap)
	}
	t.Logf("%d checks built the log in memory and %d through a file; kinds reached: %v", inMemory, fileBacked, cov.kinds)
}

// TestProp12CoverageCheckCanFail shows the zero-hit rule of Property 12 can fail: an empty tally misses every case, a
// full one misses none, and a full one with a single case removed misses exactly that case. Without it, a tally that
// reported nothing missing would make the coverage rule pass vacuously.
func TestProp12CoverageCheckCanFail(t *testing.T) {
	full := func() *tamCoverage {
		v := newTamCoverage()
		for _, k := range allCorruptKinds {
			v.kinds[k] = 1
			for _, p := range reachablePositions(k) {
				v.cells[tamCell{k, p}] = 1
			}
		}
		for _, f := range allReRenderForms {
			v.forms[f] = 1
		}
		return v
	}

	cells := 0
	for _, k := range allCorruptKinds {
		cells += len(reachablePositions(k))
	}
	if got, want := len(newTamCoverage().missing()), len(allCorruptKinds)+cells+len(allReRenderForms); got != want {
		t.Errorf("an empty tally misses %d cases, want %d", got, want)
	}
	if got := full().missing(); len(got) != 0 {
		t.Errorf("a full tally misses %v, want nothing", got)
	}

	for _, k := range allCorruptKinds {
		v := full()
		v.kinds[k] = 0
		if got, want := v.missing(), fmt.Sprintf("kind %v", k); len(got) != 1 || got[0] != want {
			t.Errorf("a tally without %v misses %q, want [%q]", k, got, want)
		}
		for _, p := range reachablePositions(k) {
			v := full()
			v.cells[tamCell{k, p}] = 0
			if got, want := v.missing(), fmt.Sprintf("kind %v at the %v line", k, p); len(got) != 1 || got[0] != want {
				t.Errorf("a tally without %v at the %v line misses %q, want [%q]", k, p, got, want)
			}
		}
	}
	for _, f := range allReRenderForms {
		v := full()
		v.forms[f] = 0
		if got, want := v.missing(), fmt.Sprintf("re-render form %v", f); len(got) != 1 || got[0] != want {
			t.Errorf("a tally without %v misses %q, want [%q]", f, got, want)
		}
	}

	// note counts the positions of both swapped lines, and a form only for a re-render.
	v := newTamCoverage()
	v.note(corruption{Kind: swapLines, N: 3, Line: 0, Other: 2, Offset: -1})
	v.note(corruption{Kind: reRender, N: 3, Line: 1, Other: -1, Offset: -1, Forms: []reRenderForm{formKeyOrder, formTimeFormat}})
	for cell, want := range map[tamCell]int{
		{swapLines, posFirst}:    1,
		{swapLines, posInterior}: 0,
		{swapLines, posLast}:     1,
		{reRender, posInterior}:  1,
		{reRender, posFirst}:     0,
	} {
		if got := v.cells[cell]; got != want {
			t.Errorf("after noting a swap of lines 0 and 2 and a re-render of line 1 of 3, %v at the %v line = %d, want %d", cell.kind, cell.pos, got, want)
		}
	}
	if v.kinds[swapLines] != 1 || v.kinds[reRender] != 1 || v.kinds[byteFlip] != 0 {
		t.Errorf("kinds = %v, want one swapLines, one reRender and no byteFlip", v.kinds)
	}
	if v.forms[formKeyOrder] != 1 || v.forms[formTimeFormat] != 1 || v.forms[formWhitespace] != 0 {
		t.Errorf("forms = %v, want formKeyOrder and formTimeFormat once and nothing else", v.forms)
	}
}
