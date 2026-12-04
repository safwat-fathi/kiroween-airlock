package quota

import (
	"fmt"
	"math"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Receiver kinds for the unlimited budgets that Property 2 covers. unlKinds counts them.
const (
	unlKindNil         = iota // a nil *Budget
	unlKindNewZero            // New(0)
	unlKindNewMinusOne        // New(-1)
	unlKindNewMinInt64        // New(math.MinInt64)
	unlKindNewNegative        // New(l) for l drawn from math.MinInt64 to -1
	unlKinds
)

// unlKindNames labels the receiver kinds in coverage failures.
var unlKindNames = [unlKinds]string{"nil", "New(0)", "New(-1)", "New(math.MinInt64)", "New(negative)"}

// unlMinChecksForCoverage is rapid's default number of checks. Below it, a run is too short to be sure that every
// case was reached, so the coverage assertions are skipped. At it or above, missing a case has a probability near
// one in a billion, so a miss means the generator is broken.
const unlMinChecksForCoverage = 100

// Bounds of one check.
const (
	unlMaxGoroutines        = 16
	unlMaxSizesPerGoroutine = 8
	unlMaxSequentialSizes   = 32
)

// unlCoverage counts, across the whole run, the cases the property exists to reach. Only the goroutine that runs the
// property body touches it.
type unlCoverage struct {
	checks     int
	kinds      [unlKinds]int
	zeroSizes  int // takes of exactly 0
	maxSizes   int // takes of exactly math.MaxInt64
	oneRoutine int // checks that ran exactly one goroutine
	manyRoutes int // checks that ran at least two goroutines at once
	fullFanOut int // checks that ran unlMaxGoroutines goroutines at once
}

// unlResult is what one goroutine saw: the first take that failed, if any.
type unlResult struct {
	size int64
	err  error
}

// unlSizes draws a take size from 0 to math.MaxInt64, weighted toward the values that break arithmetic: 0, 1, the top
// of the range and small values. A uniform draw alone almost never lands on either end.
func unlSizes() *rapid.Generator[int64] {
	return rapid.Custom(func(t *rapid.T) int64 {
		switch rapid.IntRange(0, 7).Draw(t, "sizeKind") {
		case 0:
			return 0
		case 1:
			return 1
		case 2, 3:
			return math.MaxInt64
		case 4:
			return math.MaxInt64 - 1
		case 5:
			return rapid.Int64Range(0, 4096).Draw(t, "sizeSmall")
		default:
			return rapid.Int64Range(0, math.MaxInt64).Draw(t, "sizeAny")
		}
	})
}

// unlDrawBudget draws one unlimited receiver. It returns the kind, a label for failure messages and the budget.
func unlDrawBudget(t *rapid.T) (kind int, label string, b *Budget) {
	kind = rapid.IntRange(0, unlKinds-1).Draw(t, "receiverKind")
	switch kind {
	case unlKindNil:
		return kind, "nil *Budget", nil
	case unlKindNewZero:
		return kind, "New(0)", New(0)
	case unlKindNewMinusOne:
		return kind, "New(-1)", New(-1)
	case unlKindNewMinInt64:
		return kind, "New(math.MinInt64)", New(math.MinInt64)
	default:
		limit := rapid.Int64Range(math.MinInt64, -1).Draw(t, "negativeLimit")
		return kind, fmt.Sprintf("New(%d)", limit), New(limit)
	}
}

// unlRunConcurrently starts one goroutine per element of sizes. Every goroutine parks at a barrier, the barrier opens
// once all of them are parked, and each then takes its sizes in order and stops at its first error. It returns one
// unlResult per goroutine. Each goroutine writes only its own slot and the caller reads the slots after Wait, so the
// function adds no data race of its own and a race inside the budget is left for -race to report. No goroutine calls
// t.Fatal.
func unlRunConcurrently(b *Budget, sizes [][]int64) []unlResult {
	results := make([]unlResult, len(sizes))
	var parked, done sync.WaitGroup
	start := make(chan struct{})
	parked.Add(len(sizes))
	done.Add(len(sizes))
	for i := range sizes {
		go func() {
			defer done.Done()
			parked.Done()
			<-start
			for _, n := range sizes[i] {
				if err := b.Take(n); err != nil {
					results[i] = unlResult{size: n, err: err}
					return
				}
			}
		}()
	}
	parked.Wait()
	close(start)
	done.Wait()
	return results
}

// noteSize adds one take size to the coverage counts.
func (c *unlCoverage) noteSize(n int64) {
	switch n {
	case 0:
		c.zeroSizes++
	case math.MaxInt64:
		c.maxSizes++
	}
}

// requireCovered fails the test when a case the property must reach was never reached in the run.
func (c *unlCoverage) requireCovered(t *testing.T) {
	t.Helper()
	if c.checks < unlMinChecksForCoverage {
		t.Logf("%d checks is below %d: coverage assertions skipped", c.checks, unlMinChecksForCoverage)
		return
	}
	for k, n := range c.kinds {
		if n == 0 {
			t.Errorf("receiver kind %s was never drawn in %d checks", unlKindNames[k], c.checks)
		}
	}
	for _, cc := range []struct {
		name string
		n    int
	}{
		{"a take of 0", c.zeroSizes},
		{"a take of math.MaxInt64", c.maxSizes},
		{"a check with exactly one goroutine", c.oneRoutine},
		{"a check with at least two goroutines", c.manyRoutes},
		{"a check with 16 goroutines", c.fullFanOut},
	} {
		if cc.n == 0 {
			t.Errorf("%s never occurred in %d checks", cc.name, c.checks)
		}
	}
}

// For a nil *Budget and for New with a limit of 0 or less (0, -1, math.MinInt64 and any negative value), Take(n)
// returns nil for every n from 0 to math.MaxInt64. Each check draws one such receiver, takes a sequence of sizes on
// it one after another, then starts 1 to 16 goroutines that take their own sizes at the same moment. Sizes are drawn
// toward 0, 1 and the top of the range, so a mutant that sums the sizes taken (and overflows), compares against a
// limit, or turns New(0) into an exhausted budget fails. Run with -race, so shared state in the unlimited path is
// reported as well. The run fails if it never drew each receiver kind, a take of 0, a take of math.MaxInt64, a single
// goroutine, two or more goroutines, or 16 goroutines.
//
// **Validates: Requirements 2.2, 2.3, 3.4**
//
// Feature: quota-audit-journal, Property 2: Unlimited budgets never refuse a non-negative take
func TestProp2UnlimitedNeverRefuses(t *testing.T) {
	var cov unlCoverage

	rapid.Check(t, func(t *rapid.T) {
		cov.checks++
		kind, label, b := unlDrawBudget(t)
		cov.kinds[kind]++

		// Sequential phase.
		seq := rapid.SliceOfN(unlSizes(), 1, unlMaxSequentialSizes).Draw(t, "sequentialSizes")
		for i, n := range seq {
			cov.noteSize(n)
			if err := b.Take(n); err != nil {
				t.Fatalf("%s: sequential Take(%d) at step %d of %d returned %v, want nil", label, n, i+1, len(seq), err)
			}
		}

		// Concurrent phase on the same receiver.
		goroutines := rapid.IntRange(1, unlMaxGoroutines).Draw(t, "goroutines")
		perGoroutine := rapid.SliceOfN(
			rapid.SliceOfN(unlSizes(), 1, unlMaxSizesPerGoroutine), goroutines, goroutines,
		).Draw(t, "concurrentSizes")
		if goroutines == 1 {
			cov.oneRoutine++
		} else {
			cov.manyRoutes++
		}
		if goroutines == unlMaxGoroutines {
			cov.fullFanOut++
		}
		for _, sizes := range perGoroutine {
			for _, n := range sizes {
				cov.noteSize(n)
			}
		}
		for i, r := range unlRunConcurrently(b, perGoroutine) {
			if r.err != nil {
				t.Fatalf("%s: goroutine %d of %d: concurrent Take(%d) returned %v, want nil", label, i+1, goroutines, r.size, r.err)
			}
		}
	})

	cov.requireCovered(t)
}
