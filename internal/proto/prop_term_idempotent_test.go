package proto

import (
	"bytes"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 25: TermFilter idempotence. For any byte string, filtering the result of TermFilter again with a
// new TermFilter returns the same bytes.
//
// **Validates: Requirements 11.8**
//
// The first filtering uses the chunking that the generator drew. The second feeds the result one byte at a time, so a second
// pass that held a byte back, or judged a sequence differently when it arrives byte by byte, fails as well.
func TestPropTermIdempotent(t *testing.T) {
	var tr reachTracker
	gen := genTermCase(&tr)
	tr.check(t, func(rt *rapid.T) {
		tc := gen.Draw(rt, "case")
		termIdempotentCheck(rt, tc.data, termFilterChunks(tc.chunks))
	}, termReachLabels...)
}

// termIdempotentCheck fails t when filtering once (the result is once) and filtering that again give different bytes.
func termIdempotentCheck(t reachReporter, data, once []byte) {
	t.Helper()
	if twice := termFilterWhole(once); !bytes.Equal(twice, once) {
		t.Fatalf("filtering again changed the result for %q\n once  %q\n twice %q", data, once, twice)
	}
	if twice := termFilterChunks(termPartition(once, termSingleByteCuts(len(once)))); !bytes.Equal(twice, once) {
		t.Fatalf("filtering again, one byte at a time, changed the result for %q\n once  %q\n twice %q", data, once, twice)
	}
}
