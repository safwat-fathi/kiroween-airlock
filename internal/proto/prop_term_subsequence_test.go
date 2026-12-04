package proto

import (
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 26: TermFilter never fabricates or reorders bytes. For any byte string, every byte TermFilter emits
// is a byte it received, unchanged, and the emitted bytes occur in the same relative order as in the input.
//
// **Validates: Requirements 11.4**
//
// The output must be a subsequence of the input. The check is also made against the input in a stronger form: the output is the
// input with some bytes removed, so it is not longer than the input. termSubsequenceCheck is also the provenance check of
// FuzzTermFilter.
func TestPropTermSubsequence(t *testing.T) {
	var tr reachTracker
	gen := genTermCase(&tr)
	tr.check(t, func(rt *rapid.T) {
		tc := gen.Draw(rt, "case")
		termSubsequenceCheck(rt, tc.data, termFilterChunks(tc.chunks))
	}, termReachLabels...)
}

// termSubsequenceCheck fails t when out is not a subsequence of data.
func termSubsequenceCheck(t reachReporter, data, out []byte) {
	t.Helper()
	if len(out) > len(data) {
		t.Fatalf("the output has %d bytes, more than the %d of the input\n input  %q\n output %q", len(out), len(data), data, out)
	}
	i := 0
	for j, b := range out {
		for i < len(data) && data[i] != b {
			i++
		}
		if i == len(data) {
			t.Fatalf("output byte %d (%#02x) is not in the input after the bytes that came before it\n input  %q\n output %q", j, b, data, out)
		}
		i++
	}
}
