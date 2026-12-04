// Package quota is a lock-free byte budget. It imports nothing from this module.
package quota

import (
	"errors"
	"sync/atomic"
)

// ErrFull reports a Take larger than the bytes left. Callers compare with errors.Is. Take returns this exact value
// and never wraps it.
var ErrFull = errors.New("quota: budget exhausted")

// errNegative reports a Take with a negative size. It deliberately does not wrap ErrFull, so a caller that treats
// ErrFull as "out of budget" never mistakes a caller bug for one.
var errNegative = errors.New("quota: negative size")

// Budget hands out a fixed number of bytes.
//
// A nil *Budget is unlimited: Take succeeds for every n >= 0 and Remaining reports limited as false. New returns nil
// for a limit of zero or less, so unlimited has one representation.
//
// The zero Budget{} is not unlimited. It holds no bytes, is exhausted, and grants only Take(0) (Decision D-4). Callers
// that need "no bytes" can use it; callers that need "no limit" must use nil.
//
// There is no refund. Bytes taken stay spent even when the caller's later step fails (Decision D-6).
//
// A Budget is safe for concurrent use. Take uses a compare-and-swap loop and takes no mutex.
type Budget struct{ remaining atomic.Int64 }

// New returns a Budget holding exactly limit bytes, or nil (unlimited) when limit <= 0.
func New(limit int64) *Budget {
	if limit <= 0 {
		return nil
	}
	b := new(Budget)
	b.remaining.Store(limit)
	return b
}

// Take removes n bytes from the budget, or fails and spends nothing.
//
// A negative n returns a non-nil error that is not ErrFull, for every receiver including nil. A nil Budget then
// returns nil. Otherwise Take returns ErrFull when n is larger than the bytes left, and leaves the budget unchanged.
// Take(0) always succeeds on a non-nil budget, exhausted or not.
func (b *Budget) Take(n int64) error {
	if n < 0 {
		return errNegative
	}
	if b == nil {
		return nil
	}
	for {
		cur := b.remaining.Load()
		if n > cur {
			return ErrFull
		}
		if b.remaining.CompareAndSwap(cur, cur-n) {
			return nil
		}
	}
}

// Remaining reports the bytes left. For a nil Budget it returns 0 and limited false.
func (b *Budget) Remaining() (n int64, limited bool) {
	if b == nil {
		return 0, false
	}
	return b.remaining.Load(), true
}
