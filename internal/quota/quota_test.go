package quota

import (
	"errors"
	"math"
	"testing"
)

// unitReceiver builds a fresh Budget for one table row. Budgets are stateful, so
// a table holds constructors and never shared pointers.
type unitReceiver struct {
	name        string
	build       func(t *testing.T) *Budget
	wantRem     int64
	wantLimited bool
}

// unitSpend takes n bytes and fails the test when the take is refused.
func unitSpend(t *testing.T, b *Budget, n int64) {
	t.Helper()
	if err := b.Take(n); err != nil {
		t.Fatalf("setup Take(%d) = %v, want nil", n, err)
	}
}

// unitReceivers lists every kind of receiver Take and Remaining must handle: nil,
// the unlimited result of New(0), a fresh limited Budget, an exhausted Budget made
// by New, and the zero Budget{} (Decision D-4).
func unitReceivers() []unitReceiver {
	return []unitReceiver{
		{"nil", func(*testing.T) *Budget { return nil }, 0, false},
		{"New(0) is unlimited", func(*testing.T) *Budget { return New(0) }, 0, false},
		{"limited 10", func(*testing.T) *Budget { return New(10) }, 10, true},
		{"exhausted", func(t *testing.T) *Budget {
			b := New(5)
			unitSpend(t, b, 5)
			return b
		}, 0, true},
		{"zero Budget{}", func(*testing.T) *Budget { return new(Budget) }, 0, true},
	}
}

// unitCheckRemaining fails the test unless b.Remaining() is (wantN, wantLimited).
func unitCheckRemaining(t *testing.T, b *Budget, wantN int64, wantLimited bool) {
	t.Helper()
	n, limited := b.Remaining()
	if n != wantN || limited != wantLimited {
		t.Fatalf("Remaining() = (%d, %v), want (%d, %v)", n, limited, wantN, wantLimited)
	}
}

// TestNewLimits checks New for limits on both sides of the unlimited boundary
// (Requirements 2.1, 2.2).
func TestNewLimits(t *testing.T) {
	tests := []struct {
		name        string
		limit       int64
		wantNil     bool
		wantRem     int64
		wantLimited bool
	}{
		{"1", 1, false, 1, true},
		{"MaxInt64", math.MaxInt64, false, math.MaxInt64, true},
		{"0 is unlimited", 0, true, 0, false},
		{"-1 is unlimited", -1, true, 0, false},
		{"MinInt64 is unlimited", math.MinInt64, true, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := New(tc.limit)
			if (b == nil) != tc.wantNil {
				t.Fatalf("New(%d) == nil is %v, want %v", tc.limit, b == nil, tc.wantNil)
			}
			unitCheckRemaining(t, b, tc.wantRem, tc.wantLimited)
		})
	}
}

// TestTakeExactRemaining checks that taking exactly what is left succeeds and
// leaves nothing, and that the next positive take is then refused (Requirement
// 2.4).
func TestTakeExactRemaining(t *testing.T) {
	for _, limit := range []int64{1, 7, 1 << 40, math.MaxInt64} {
		b := New(limit)
		if err := b.Take(limit); err != nil {
			t.Fatalf("New(%d).Take(%d) = %v, want nil", limit, limit, err)
		}
		unitCheckRemaining(t, b, 0, true)
		if err := b.Take(1); !errors.Is(err, ErrFull) {
			t.Fatalf("Take(1) after exhausting New(%d) = %v, want ErrFull", limit, err)
		}
		unitCheckRemaining(t, b, 0, true)
	}
}

// TestTakeZero checks that Take(0) succeeds on every receiver, exhausted or not,
// and changes nothing (Requirements 2.3, 2.4, 2.5).
func TestTakeZero(t *testing.T) {
	for _, r := range unitReceivers() {
		t.Run(r.name, func(t *testing.T) {
			b := r.build(t)
			if err := b.Take(0); err != nil {
				t.Fatalf("Take(0) = %v, want nil", err)
			}
			unitCheckRemaining(t, b, r.wantRem, r.wantLimited)
		})
	}
}

// TestTakeMaxInt64Unlimited checks that an unlimited Budget grants the largest
// possible size, repeatedly (Requirement 2.2).
func TestTakeMaxInt64Unlimited(t *testing.T) {
	tests := []struct {
		name string
		b    *Budget
	}{
		{"nil", nil},
		{"New(0)", New(0)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for i := 0; i < 3; i++ {
				if err := tc.b.Take(math.MaxInt64); err != nil {
					t.Fatalf("Take(MaxInt64) #%d = %v, want nil", i+1, err)
				}
			}
			unitCheckRemaining(t, tc.b, 0, false)
		})
	}
}

// TestTakeZeroValueBudget checks that the zero Budget{} holds no bytes: it grants
// Take(0) and refuses every positive size with ErrFull (Decision D-4, Requirement
// 2.5).
func TestTakeZeroValueBudget(t *testing.T) {
	var b Budget
	tests := []struct {
		name    string
		n       int64
		wantErr bool
	}{
		{"0", 0, false},
		{"1", 1, true},
		{"MaxInt64", math.MaxInt64, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := b.Take(tc.n)
			if tc.wantErr && !errors.Is(err, ErrFull) {
				t.Fatalf("Take(%d) = %v, want ErrFull", tc.n, err)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("Take(%d) = %v, want nil", tc.n, err)
			}
			unitCheckRemaining(t, &b, 0, true)
		})
	}
}

// TestTakeOverBudgetFailsWithoutSpending checks that a take of one byte more than
// is left, and a take of MaxInt64, fail with ErrFull and leave Remaining
// unchanged, and that the untouched bytes can still be taken afterwards
// (Requirement 2.5, 23.5).
func TestTakeOverBudgetFailsWithoutSpending(t *testing.T) {
	tests := []struct {
		name  string
		build func(t *testing.T) *Budget
		rem   int64
	}{
		{"limit 1", func(*testing.T) *Budget { return New(1) }, 1},
		{"limit 2", func(*testing.T) *Budget { return New(2) }, 2},
		{"limit 100", func(*testing.T) *Budget { return New(100) }, 100},
		{"limit 1<<40", func(*testing.T) *Budget { return New(1 << 40) }, 1 << 40},
		{"limit MaxInt64-1", func(*testing.T) *Budget { return New(math.MaxInt64 - 1) }, math.MaxInt64 - 1},
		{"partly spent", func(t *testing.T) *Budget {
			b := New(10)
			unitSpend(t, b, 4)
			return b
		}, 6},
		{"exhausted", func(t *testing.T) *Budget {
			b := New(3)
			unitSpend(t, b, 3)
			return b
		}, 0},
		{"zero Budget{}", func(*testing.T) *Budget { return new(Budget) }, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.build(t)
			unitCheckRemaining(t, b, tc.rem, true)

			if err := b.Take(tc.rem + 1); !errors.Is(err, ErrFull) {
				t.Fatalf("Take(Remaining+1 = %d) = %v, want ErrFull", tc.rem+1, err)
			}
			unitCheckRemaining(t, b, tc.rem, true)

			if err := b.Take(math.MaxInt64); !errors.Is(err, ErrFull) {
				t.Fatalf("Take(MaxInt64) = %v, want ErrFull", err)
			}
			unitCheckRemaining(t, b, tc.rem, true)

			// The refused takes spent nothing, so what is left is still available.
			if err := b.Take(tc.rem); err != nil {
				t.Fatalf("Take(Remaining = %d) after refused takes = %v, want nil", tc.rem, err)
			}
			unitCheckRemaining(t, b, 0, true)
		})
	}
}

// TestTakeNegativeFails checks that a negative size is an error that is not
// ErrFull, on every receiver including nil, and that it spends nothing and
// refunds nothing (Requirement 2.6, 23.5).
func TestTakeNegativeFails(t *testing.T) {
	sizes := []struct {
		name string
		n    int64
	}{
		{"-1", -1},
		{"-1<<40", -1 << 40},
		{"MinInt64", math.MinInt64},
	}
	for _, r := range unitReceivers() {
		for _, s := range sizes {
			t.Run(r.name+"/"+s.name, func(t *testing.T) {
				b := r.build(t)
				err := b.Take(s.n)
				if err == nil {
					t.Fatalf("Take(%d) = nil, want an error", s.n)
				}
				if errors.Is(err, ErrFull) {
					t.Fatalf("Take(%d) = %v, which is ErrFull; a negative size must not look like an exhausted budget", s.n, err)
				}
				unitCheckRemaining(t, b, r.wantRem, r.wantLimited)
			})
		}
	}
}

// TestRemainingNil checks that a nil Budget, and the unlimited result of New,
// report 0 bytes and limited false (Requirement 2.1).
func TestRemainingNil(t *testing.T) {
	var b *Budget
	unitCheckRemaining(t, b, 0, false)
	unitCheckRemaining(t, New(0), 0, false)
	unitCheckRemaining(t, New(math.MinInt64), 0, false)
}
