package quota

import (
	"errors"
	"testing"

	"pgregory.net/rapid"
)

// Property 1 compares a Budget with a model that is only a running sum. The model is written out here and shares no
// code with quota.go: granted is the sum of the sizes the model has accepted, and the bytes left are limit - granted.
// The model never reads Remaining; the test reads it only to compare.
const (
	seqMaxLimit = 1_000_000 // largest limit the property draws (Requirement 2 criterion 7)
	seqMaxTake  = 2_000_000 // largest Take size the property draws
	seqMaxSteps = 64        // longest sequence of Take calls in one check
)

// Case names for the coverage count. Each is a place where a one-off error in the comparison, the zero case or the
// off-by-one at Remaining would change the outcome, so the run must reach each of them at least once.
const (
	seqGrantZero          = "grant n=0 with bytes left"
	seqGrantZeroExhausted = "grant n=0 on an exhausted budget"
	seqGrantExact         = "grant n=Remaining (drains to zero)"
	seqGrantPartial       = "grant 0<n<Remaining"
	seqRefuseOneOver      = "refuse n=Remaining+1"
	seqRefuseFarOver      = "refuse n>Remaining+1"
	seqRefuseExhausted    = "refuse n>0 on an exhausted budget"
)

var seqAllCases = [...]string{
	seqGrantZero, seqGrantZeroExhausted, seqGrantExact, seqGrantPartial,
	seqRefuseOneOver, seqRefuseFarOver, seqRefuseExhausted,
}

// seqLimit draws a limit from 1 to seqMaxLimit, with the two ends and small limits over-represented so a short
// sequence can drain the budget.
func seqLimit(t *rapid.T) int64 {
	switch rapid.IntRange(0, 5).Draw(t, "limitKind") {
	case 0:
		return 1
	case 1:
		return seqMaxLimit
	case 2:
		return rapid.Int64Range(1, 16).Draw(t, "limitTiny")
	case 3:
		return rapid.Int64Range(1, 1000).Draw(t, "limitSmall")
	default:
		return rapid.Int64Range(1, seqMaxLimit).Draw(t, "limitAny")
	}
}

// seqSize draws the next Take size from 0 to seqMaxTake, biased toward the values around the bytes left (0, 1,
// left-1, left, left+1), toward sizes that fit so the budget is spent over several calls, and toward the top of the
// range. left is at most seqMaxLimit, so left+1 stays inside the range.
func seqSize(t *rapid.T, left int64) int64 {
	switch rapid.IntRange(0, 9).Draw(t, "sizeKind") {
	case 0:
		return 0
	case 1:
		return 1
	case 2:
		return left
	case 3:
		return left + 1
	case 4:
		if left == 0 {
			return 0
		}
		return left - 1
	case 5:
		return rapid.Int64Range(0, left).Draw(t, "sizeFits")
	case 6:
		return rapid.Int64Range(0, min(left, 1000)).Draw(t, "sizeFitsSmall")
	case 7:
		return seqMaxTake
	default:
		return rapid.Int64Range(0, seqMaxTake).Draw(t, "sizeAny")
	}
}

// seqClassify names the case a call fell in, given the model's bytes left before the call.
func seqClassify(n, left int64) string {
	switch {
	case n == 0 && left > 0:
		return seqGrantZero
	case n == 0:
		return seqGrantZeroExhausted
	case n == left:
		return seqGrantExact
	case n < left:
		return seqGrantPartial
	case left == 0:
		return seqRefuseExhausted
	case n == left+1:
		return seqRefuseOneOver
	default:
		return seqRefuseFarOver
	}
}

// Feature: quota-audit-journal, Property 1: Budget matches a sequential running sum
//
// For all limits from 1 to 1,000,000 and any sequence of Take calls with n from 0 to 2,000,000 applied to a Budget
// created with that limit, a call is granted exactly when n is not greater than the limit minus the sum of the sizes
// already granted, and a granted call reduces Remaining by exactly n. A refused call returns ErrFull and leaves
// Remaining unchanged. After every call, Remaining equals the model's bytes left and reports limited.
//
// **Validates: Requirements 2.1, 2.2, 2.4, 2.5, 2.7**
func TestProp1BudgetSequentialModel(t *testing.T) {
	covered := make(map[string]int, len(seqAllCases))

	rapid.Check(t, func(t *rapid.T) {
		limit := seqLimit(t)

		b := New(limit)
		if b == nil {
			t.Fatalf("New(%d) = nil, want a limited budget", limit)
		}
		if got, limited := b.Remaining(); !limited || got != limit {
			t.Fatalf("New(%d).Remaining() = (%d, %v), want (%d, true)", limit, got, limited, limit)
		}

		var granted int64 // the model: sum of the sizes granted so far
		steps := rapid.IntRange(1, seqMaxSteps).Draw(t, "steps")
		for i := 0; i < steps; i++ {
			left := limit - granted
			n := seqSize(t, left)
			wantGrant := n <= left

			err := b.Take(n)
			if wantGrant {
				if err != nil {
					t.Fatalf("step %d: Take(%d) with limit %d and %d granted (%d left) = %v, want nil",
						i, n, limit, granted, left, err)
				}
				granted += n
			} else if !errors.Is(err, ErrFull) {
				t.Fatalf("step %d: Take(%d) with limit %d and %d granted (%d left) = %v, want an error with errors.Is(err, ErrFull)",
					i, n, limit, granted, left, err)
			}

			wantLeft := limit - granted
			if got, limited := b.Remaining(); !limited || got != wantLeft {
				t.Fatalf("step %d: after Take(%d) (granted=%v), Remaining() = (%d, %v), want (%d, true)",
					i, n, wantGrant, got, limited, wantLeft)
			}
			covered[seqClassify(n, left)]++
		}
	})

	for _, name := range seqAllCases {
		if covered[name] == 0 {
			t.Errorf("the run never reached the case %q, so the property did not test it", name)
		}
	}
}
