package quota

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// concMaxLimit and concMaxExtra bound the property's input space: limit L runs from 1 to concMaxLimit and the
// goroutine count from 1 to L+concMaxExtra.
const (
	concMaxLimit = 1000
	concMaxExtra = 5
)

// concOutcome is what one concurrent run observed. Goroutines never touch a *rapid.T; they fill this in and the
// property body reports on it after every goroutine has finished.
type concOutcome struct {
	errs      []error // errs[i] is the result of goroutine i's Take(1)
	remaining int64   // Remaining after every goroutine and the observer finished
	limited   bool    // limited flag returned with remaining
	violation string  // first problem the observer saw through Remaining, "" if none
}

// concRun starts goroutines goroutines on a fresh Budget with the given limit. Each calls Take(1) once. All of them
// are parked behind a barrier and released together, so the Takes overlap as much as the scheduler allows. A separate
// observer goroutine samples Remaining for the whole run.
func concRun(limit int64, goroutines int) concOutcome {
	b := New(limit)
	out := concOutcome{errs: make([]error, goroutines)}

	var ready, done sync.WaitGroup
	ready.Add(goroutines)
	done.Add(goroutines)
	start := make(chan struct{})
	for i := range goroutines {
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			out.errs[i] = b.Take(1)
		}()
	}

	// The observer checks, through Remaining only, that the granted total never passes the limit (Remaining never
	// below 0) and that Remaining never rises (no refund exists, Decision D-6). It samples until told to stop, then
	// once more, so it also sees the final state.
	stop := make(chan struct{})
	observed := make(chan string, 1)
	go func() {
		prev := limit
		sample := func() string {
			n, ok := b.Remaining()
			switch {
			case !ok:
				return "Remaining reported limited=false on a limited Budget"
			case n < 0:
				return fmt.Sprintf("Remaining went negative: %d", n)
			case n > prev:
				return fmt.Sprintf("Remaining rose from %d to %d", prev, n)
			}
			prev = n
			return ""
		}
		first := ""
		for {
			select {
			case <-stop:
				if v := sample(); first == "" {
					first = v
				}
				observed <- first
				return
			default:
				if v := sample(); first == "" {
					first = v
				}
			}
		}
	}()

	ready.Wait()
	close(start)
	done.Wait()
	close(stop)
	out.violation = <-observed
	out.remaining, out.limited = b.Remaining()
	return out
}

// concLimit draws a limit from 1 to concMaxLimit, with extra weight on small limits where the boundary is crossed
// by few goroutines.
func concLimit(t *rapid.T) int {
	return rapid.OneOf(
		rapid.IntRange(1, 8),
		rapid.IntRange(1, concMaxLimit),
	).Draw(t, "limit")
}

// concGoroutines draws a goroutine count from 1 to limit+concMaxExtra. Most draws sit at or just above the limit,
// because that is where the Budget runs out under contention and ErrFull must appear for exactly the surplus.
func concGoroutines(t *rapid.T, limit int) int {
	return rapid.OneOf(
		rapid.IntRange(1, limit+concMaxExtra),
		rapid.IntRange(limit+1, limit+concMaxExtra),
		rapid.IntRange(max(1, limit-3), limit),
	).Draw(t, "goroutines")
}

// Feature: quota-audit-journal, Property 4: Concurrent takes on a limited budget never exceed the limit
//
// For any limit L from 1 to 1,000 and any number of goroutines from 1 to L+5 that each call Take(1) concurrently on a
// Budget created with that limit, the number of calls that return nil is exactly min(goroutines, L), every other
// call returns ErrFull, and the sum of all granted sizes never exceeds L at any point observable through Remaining.
//
// The goroutines start together behind a barrier. A load-then-store in place of the compare-and-swap lets two Takes
// both read the same Remaining and both succeed, so it shows up as too many successes, as a final Remaining above
// L minus the successes, or as Remaining rising while the observer watches.
//
// **Validates: Requirements 3.2, 3.3**
func TestProp4ConcurrentTakesNeverExceedLimit(t *testing.T) {
	var checks, refusing, notRefusing int

	rapid.Check(t, func(t *rapid.T) {
		limit := concLimit(t)
		goroutines := concGoroutines(t, limit)

		out := concRun(int64(limit), goroutines)

		want := min(goroutines, limit)
		granted := 0
		for i, err := range out.errs {
			switch {
			case err == nil:
				granted++
			case !errors.Is(err, ErrFull):
				t.Fatalf("goroutine %d: Take(1) = %v, want nil or ErrFull", i, err)
			}
		}
		if granted != want {
			t.Fatalf("limit %d, %d goroutines: %d Take(1) calls succeeded, want exactly %d", limit, goroutines, granted, want)
		}
		if out.violation != "" {
			t.Fatalf("limit %d, %d goroutines: observer saw: %s", limit, goroutines, out.violation)
		}
		if !out.limited || out.remaining != int64(limit-want) {
			t.Fatalf("limit %d, %d goroutines: final Remaining = (%d, %v), want (%d, true)",
				limit, goroutines, out.remaining, out.limited, limit-want)
		}

		checks++
		if goroutines > limit {
			refusing++
		} else {
			notRefusing++
		}
	})

	if t.Failed() {
		return
	}
	// The property is vacuous unless the run reached a Budget that ran out under contention (some call must get
	// ErrFull) and one that did not (every call must succeed).
	if checks == 0 || refusing == 0 || notRefusing == 0 {
		t.Fatalf("rapid run did not reach both cases: %d checks, %d with goroutines > limit, %d with goroutines <= limit",
			checks, refusing, notRefusing)
	}
}
