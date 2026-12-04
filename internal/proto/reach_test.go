package proto

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// reachReporter is the part of testing.TB that reachTracker.require uses.
// *testing.T satisfies it. The narrow type lets the tests below hand require a
// recording fake and so show that the check can fail (Requirement 16
// criterion 5, and the "a passing test must be able to fail" rule).
type reachReporter interface {
	Helper()
	Fatalf(format string, args ...any)
}

// reachTracker records which named cases a property run generated. A rapid
// property calls seen(label) from inside its callback whenever the generated
// input reaches a rule, then calls require(t, labels...) once after rapid.Check
// returns. A run that never produced one of the required cases fails there
// instead of passing without having exercised the rule.
//
// The zero value is ready to use and the methods are safe for concurrent use,
// because a property may call seen from goroutines it starts. A tracker is
// created per property run, not shared between tests.
type reachTracker struct {
	mu     sync.Mutex
	labels map[string]struct{}
}

// seen records that a generated case reached label. Calling it again with the
// same label is harmless.
func (r *reachTracker) seen(label string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.labels == nil {
		r.labels = make(map[string]struct{})
	}
	r.labels[label] = struct{}{}
}

// missing returns the labels in required that seen was never called with, in
// the order given and without repeats. Labels match exactly. It returns nil
// when every required label was seen, and for an empty required list.
func (r *reachTracker) missing(required ...string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, l := range required {
		if _, ok := r.labels[l]; ok || slices.Contains(out, l) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// require fails t, naming every label that was never seen. It also fails when
// called with no labels, because that check could never fail.
func (r *reachTracker) require(t reachReporter, labels ...string) {
	t.Helper()
	if len(labels) == 0 {
		t.Fatalf("reachTracker.require called with no labels; the check would always pass")
		return
	}
	if m := r.missing(labels...); len(m) > 0 {
		t.Fatalf("property run never generated a case for: %q", m)
	}
}

// reachMaxBatches is the most batches of rapid iterations that check runs for
// one property: the first, and up to reachMaxBatches-1 more while a required
// label is still missing.
//
// Why batches exist. A label that one iteration reaches with probability p is
// missing from a 100-iteration run with probability (1-p)^100. The labels of
// the truncation and totality properties have p between 0.06 and 0.10, so one
// run in roughly 500 to 5,000 failed the guard although the code was correct
// (measured: 41 in 40,000 runs of the truncation property, and 8 in 2,400 of
// the totality one). A fresh batch draws a new seed, so after 5 batches the
// chance of a miss is (1-p)^500, below 1e-13 for p >= 0.06. The guard still
// fails for a label that no generator reaches, because the last batch ends in
// require.
const reachMaxBatches = 5

// reachBatchReporter is what checkBatches uses of a test: reachReporter plus
// Failed. *testing.T satisfies it, and a fake lets a test show the guard fails.
type reachBatchReporter interface {
	reachReporter
	Failed() bool
}

// checkBatches calls batch once, and again while t has not failed and a label
// of labels is still missing, up to reachMaxBatches calls in all. It then calls
// require, so a label that no batch reached fails t. It returns the number of
// batches it ran. A failed property stops the loop at once, so a defect is
// reported by the batch that found it and never retried away.
//
// A batch must not reset the tracker: labels accumulate across batches. When
// rapid runs with a fixed -rapid.seed, every batch replays the same cases, so a
// miss that depends on the seed is not hidden by the extra batches.
func (r *reachTracker) checkBatches(t reachBatchReporter, batch func(), labels ...string) int {
	t.Helper()
	ran := 0
	for {
		batch()
		ran++
		if t.Failed() || len(r.missing(labels...)) == 0 || ran >= reachMaxBatches {
			break
		}
	}
	r.require(t, labels...)
	return ran
}

// check runs prop under rapid.Check, in batches as checkBatches describes, and
// then requires labels. It replaces the pair "rapid.Check(t, prop)" followed by
// "tr.require(t, labels...)" for a property whose labels are rare enough that a
// single batch of 100 iterations sometimes misses one. The generators of prop
// record labels on r.
func (r *reachTracker) check(t *testing.T, prop func(*rapid.T), labels ...string) {
	t.Helper()
	r.checkBatches(t, func() {
		t.Helper()
		rapid.Check(t, prop)
	}, labels...)
}

// reachFakeReporter records what require reports instead of failing a test.
// Fatalf does not stop the caller, so require must return on its own. failed
// is what Failed reports, so a test can stand in for a property that failed.
type reachFakeReporter struct {
	helpers int
	fatals  []string
	failed  bool
}

func (f *reachFakeReporter) Helper() { f.helpers++ }

func (f *reachFakeReporter) Fatalf(format string, args ...any) {
	f.fatals = append(f.fatals, fmt.Sprintf(format, args...))
}

func (f *reachFakeReporter) Failed() bool { return f.failed }

func TestReachMissingNamesTheGap(t *testing.T) {
	tests := []struct {
		name     string
		seen     []string
		required []string
		want     []string
	}{
		{"nothing seen", nil, []string{"a", "b"}, []string{"a", "b"}},
		{"one of two seen", []string{"a"}, []string{"a", "b"}, []string{"b"}},
		{"other one seen", []string{"b"}, []string{"a", "b"}, []string{"a"}},
		{"all seen", []string{"a", "b"}, []string{"a", "b"}, nil},
		{"seen twice", []string{"a", "a"}, []string{"a"}, nil},
		{"extra seen labels are ignored", []string{"a", "z"}, []string{"a"}, nil},
		{"nothing required", []string{"a"}, nil, nil},
		{"order follows required", nil, []string{"c", "a", "b"}, []string{"c", "a", "b"}},
		{"repeated required label reported once", nil, []string{"a", "a"}, []string{"a"}},
		{"match is case sensitive", []string{"esc"}, []string{"ESC"}, []string{"ESC"}},
		{"match is exact", []string{"bare CR "}, []string{"bare CR"}, []string{"bare CR"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var tr reachTracker
			for _, l := range tc.seen {
				tr.seen(l)
			}
			got := tr.missing(tc.required...)
			if !slices.Equal(got, tc.want) {
				t.Fatalf("missing(%q) = %q, want %q", tc.required, got, tc.want)
			}
		})
	}
}

func TestReachRequireFailsOnGap(t *testing.T) {
	var tr reachTracker
	tr.seen("allowed CSI")

	var rep reachFakeReporter
	tr.require(&rep, "allowed CSI", "string sequence", "C1 in UTF-8")
	if len(rep.fatals) != 1 {
		t.Fatalf("require reported %d failures, want 1: %q", len(rep.fatals), rep.fatals)
	}
	msg := rep.fatals[0]
	for _, want := range []string{`"string sequence"`, `"C1 in UTF-8"`} {
		if !strings.Contains(msg, want) {
			t.Errorf("failure %q does not name the gap %s", msg, want)
		}
	}
	if strings.Contains(msg, `"allowed CSI"`) {
		t.Errorf("failure %q names a label that was seen", msg)
	}
	if rep.helpers == 0 {
		t.Error("require did not call Helper, so failures point into reach_test.go")
	}
}

func TestReachRequirePassesWhenAllSeen(t *testing.T) {
	var tr reachTracker
	tr.seen("a")
	tr.seen("b")

	var rep reachFakeReporter
	tr.require(&rep, "a", "b")
	if len(rep.fatals) != 0 {
		t.Fatalf("require failed with every label seen: %q", rep.fatals)
	}
}

func TestReachRequireFailsWithNoLabels(t *testing.T) {
	var tr reachTracker
	tr.seen("a")

	var rep reachFakeReporter
	tr.require(&rep)
	if len(rep.fatals) != 1 {
		t.Fatalf("require with no labels reported %d failures, want 1: %q", len(rep.fatals), rep.fatals)
	}
}

// TestReachUsedAroundRapidCheck runs the call shape that every property uses:
// seen inside the rapid.Check callback, require after it returns.
func TestReachUsedAroundRapidCheck(t *testing.T) {
	var tr reachTracker
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(0, 9).Draw(rt, "n")
		tr.seen("any")
		if n >= 100 { // never true: the generator tops out at 9
			tr.seen("large")
		}
	})

	var rep reachFakeReporter
	tr.require(&rep, "any", "large")
	if len(rep.fatals) != 1 || !strings.Contains(rep.fatals[0], `"large"`) || strings.Contains(rep.fatals[0], `"any"`) {
		t.Fatalf("require after rapid.Check = %q, want one failure naming only \"large\"", rep.fatals)
	}

	tr.require(t, "any") // a label the run did reach must not fail the real test
}

func TestReachConcurrentSeen(t *testing.T) {
	const workers = 8
	var tr reachTracker
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				tr.seen("shared")
				tr.seen(fmt.Sprintf("worker %d", i))
				_ = tr.missing("shared", "never")
			}
		}()
	}
	wg.Wait()

	required := []string{"shared"}
	for i := range workers {
		required = append(required, fmt.Sprintf("worker %d", i))
	}
	if got := tr.missing(required...); got != nil {
		t.Fatalf("missing(%q) = %q after concurrent seen, want none", required, got)
	}
	if got := tr.missing("never"); !slices.Equal(got, []string{"never"}) {
		t.Fatalf("missing(\"never\") = %q, want [never]", got)
	}
}

// TestReachCheckBatches shows what the batch loop does and does not forgive. A label that a later batch reaches passes
// without a further batch. A label that no batch reaches still fails, after the full number of batches and naming the
// label. A failed property stops the loop at once, so a defect is never retried away.
func TestReachCheckBatches(t *testing.T) {
	tests := []struct {
		name         string
		reachInBatch map[string]int // label -> the batch (1-based) that records it; absent means never
		failInBatch  int            // the batch after which the reporter reports Failed; 0 means never
		labels       []string
		wantBatches  int
		wantFatals   int
		wantNamed    []string // labels the failure message must name
	}{
		{"every label in the first batch", map[string]int{"a": 1, "b": 1}, 0, []string{"a", "b"}, 1, 0, nil},
		{"a label that arrives in batch 3", map[string]int{"a": 1, "b": 3}, 0, []string{"a", "b"}, 3, 0, nil},
		{"a label that arrives in the last batch", map[string]int{"a": reachMaxBatches}, 0, []string{"a"}, reachMaxBatches, 0, nil},
		{"a label that no batch reaches", map[string]int{"a": 1}, 0, []string{"a", "b"}, reachMaxBatches, 1, []string{"b"}},
		{"no label is ever reached", nil, 0, []string{"a", "b"}, reachMaxBatches, 1, []string{"a", "b"}},
		{"a failed property stops the loop", map[string]int{"a": 1}, 1, []string{"a", "b"}, 1, 1, []string{"b"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var tr reachTracker
			rep := &reachFakeReporter{}
			batch := 0
			ran := tr.checkBatches(rep, func() {
				batch++
				for l, at := range tc.reachInBatch {
					if at == batch {
						tr.seen(l)
					}
				}
				rep.failed = tc.failInBatch != 0 && batch >= tc.failInBatch
			}, tc.labels...)

			if ran != tc.wantBatches || batch != tc.wantBatches {
				t.Fatalf("ran %d batches (returned %d), want %d", batch, ran, tc.wantBatches)
			}
			if len(rep.fatals) != tc.wantFatals {
				t.Fatalf("reported %d failures %q, want %d", len(rep.fatals), rep.fatals, tc.wantFatals)
			}
			for _, l := range tc.wantNamed {
				if !strings.Contains(rep.fatals[0], fmt.Sprintf("%q", l)) {
					t.Errorf("failure %q does not name the missing label %q", rep.fatals[0], l)
				}
			}
		})
	}
}

// TestReachCheckBatchesNoLabels checks that the batch loop keeps the guard against a check that could never fail: with no
// labels it still ends in require, which reports it.
func TestReachCheckBatchesNoLabels(t *testing.T) {
	var tr reachTracker
	rep := &reachFakeReporter{}
	tr.checkBatches(rep, func() {})
	if len(rep.fatals) != 1 {
		t.Fatalf("checkBatches with no labels reported %d failures, want 1: %q", len(rep.fatals), rep.fatals)
	}
}

// TestReachCheckRunsRapid runs reachTracker.check around a real rapid property whose label is reached by about 1 in 20
// iterations, so a single batch of 100 would miss it about 0.6% of the time. The test passes when the label is reached,
// and the property body runs at least once, so the helper really executes the property it is given.
func TestReachCheckRunsRapid(t *testing.T) {
	var tr reachTracker
	calls := 0
	tr.check(t, func(rt *rapid.T) {
		calls++
		if rapid.IntRange(0, 19).Draw(rt, "n") == 0 {
			tr.seen("one in twenty")
		}
	}, "one in twenty")
	if calls == 0 {
		t.Fatal("check never ran the property")
	}
}
