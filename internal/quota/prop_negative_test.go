package quota

import (
	"errors"
	"math"
	"testing"

	"pgregory.net/rapid"
)

// negKind names the receiver shapes Take can be called on. The zero Budget is a limited receiver that holds no
// bytes (Decision D-4), kept apart so a mutant that only mishandles an exhausted budget is still reached.
type negKind int

const (
	negKindNil       negKind = iota // nil *Budget
	negKindUnlimited                // New(limit) with limit <= 0, which is also nil
	negKindLimited                  // New(limit) with limit >= 1, possibly part spent
	negKindZero                     // the zero Budget{}
	negKindCount
)

func (k negKind) String() string {
	switch k {
	case negKindNil:
		return "nil"
	case negKindUnlimited:
		return "unlimited"
	case negKindLimited:
		return "limited"
	case negKindZero:
		return "zero"
	default:
		return "unknown"
	}
}

// negReceiver is a drawn receiver together with what Remaining must report for it before the take.
type negReceiver struct {
	b           *Budget
	kind        negKind
	wantRemain  int64
	wantLimited bool
}

// negDrawReceiver draws a receiver of any kind. Limits and spent amounts are biased toward 0, 1 and math.MaxInt64
// so the negative take meets budgets that are full, empty and at the top of the int64 range.
func negDrawReceiver(t *rapid.T) negReceiver {
	kind := rapid.SampledFrom([]negKind{negKindNil, negKindUnlimited, negKindLimited, negKindZero}).Draw(t, "receiver")
	switch kind {
	case negKindNil:
		return negReceiver{kind: kind}
	case negKindUnlimited:
		limit := rapid.OneOf(
			rapid.SampledFrom([]int64{0, -1, math.MinInt64}),
			rapid.Int64Range(math.MinInt64, 0),
		).Draw(t, "unlimitedLimit")
		return negReceiver{b: New(limit), kind: kind}
	case negKindLimited:
		limit := rapid.OneOf(
			rapid.SampledFrom([]int64{1, 2, math.MaxInt64}),
			rapid.Int64Range(1, math.MaxInt64),
		).Draw(t, "limit")
		b := New(limit)
		spent := rapid.OneOf(
			rapid.SampledFrom([]int64{0, 1, limit}),
			rapid.Int64Range(0, limit),
		).Draw(t, "spent")
		if err := b.Take(spent); err != nil {
			t.Fatalf("fixture: New(%d).Take(%d) = %v, want nil", limit, spent, err)
		}
		return negReceiver{b: b, kind: kind, wantRemain: limit - spent, wantLimited: true}
	default:
		return negReceiver{b: &Budget{}, kind: negKindZero, wantLimited: true}
	}
}

// negDrawSize draws a negative n over the whole range math.MinInt64 to -1, with both ends and their neighbours
// sampled often.
func negDrawSize() *rapid.Generator[int64] {
	return rapid.OneOf(
		rapid.SampledFrom([]int64{math.MinInt64, math.MinInt64 + 1, -2, -1}),
		rapid.Int64Range(math.MinInt64, -1),
	)
}

// Property 3: for any Budget, including a nil one, an unlimited one and a limited one with any Remaining, Take(n)
// for any n less than 0 returns a non-nil error for which errors.Is(err, ErrFull) is false, and Remaining is
// unchanged.
//
// **Validates: Requirements 2.6**
//
// The run counts the receiver kinds and both ends of the size range it reached and fails when any count is zero,
// so a generator that stops covering one of them cannot pass silently.
//
// Feature: quota-audit-journal, Property 3: A negative take always fails without spending
func TestPropNegativeTakeFailsWithoutSpending(t *testing.T) {
	var seen [negKindCount]int
	sawMin, sawMinusOne := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		r := negDrawReceiver(t)
		n := negDrawSize().Draw(t, "n")
		seen[r.kind]++
		if n == math.MinInt64 {
			sawMin++
		}
		if n == -1 {
			sawMinusOne++
		}

		beforeN, beforeLimited := r.b.Remaining()
		if beforeN != r.wantRemain || beforeLimited != r.wantLimited {
			t.Fatalf("fixture: %s receiver Remaining() = (%d, %t), want (%d, %t)",
				r.kind, beforeN, beforeLimited, r.wantRemain, r.wantLimited)
		}

		err := r.b.Take(n)
		if err == nil {
			t.Fatalf("%s receiver (Remaining %d): Take(%d) = nil, want an error", r.kind, beforeN, n)
		}
		if errors.Is(err, ErrFull) {
			t.Fatalf("%s receiver (Remaining %d): Take(%d) = %v, which satisfies errors.Is(err, ErrFull); a negative size is not an exhausted budget",
				r.kind, beforeN, n, err)
		}

		afterN, afterLimited := r.b.Remaining()
		if afterN != beforeN || afterLimited != beforeLimited {
			t.Fatalf("%s receiver: Take(%d) changed Remaining from (%d, %t) to (%d, %t)",
				r.kind, n, beforeN, beforeLimited, afterN, afterLimited)
		}
	})
	for k := negKind(0); k < negKindCount; k++ {
		if seen[k] == 0 {
			t.Errorf("vacuous run: no %s receiver was drawn", k)
		}
	}
	if sawMin == 0 {
		t.Error("vacuous run: n = math.MinInt64 was never drawn")
	}
	if sawMinusOne == 0 {
		t.Error("vacuous run: n = -1 was never drawn")
	}
}
