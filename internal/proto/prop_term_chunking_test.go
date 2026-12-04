package proto

import (
	"bytes"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 23: TermFilter output does not depend on chunking. For any byte string and any way of partitioning
// it into chunks of 0 or more bytes, including a partition into single bytes, the concatenation of the Filter results over
// the chunks equals the Filter result for the whole string given as one chunk.
//
// **Validates: Requirements 11.6**
//
// Each case is checked against two partitions: the one the generator drew (which has empty chunks and cuts inside multi-byte
// encodings and inside sequences) and the all-single-bytes partition. A run fails unless it reached the six cases of
// Requirement 16 criterion 5. termChunkingCheck is also the chunking check of FuzzTermFilter.
func TestPropTermChunking(t *testing.T) {
	var tr reachTracker
	gen := genTermCase(&tr)
	tr.check(t, func(rt *rapid.T) {
		tc := gen.Draw(rt, "case")
		termChunkingCheck(rt, tc.data, tc.chunks)
		termChunkingCheck(rt, tc.data, termPartition(tc.data, termSingleByteCuts(len(tc.data))))
	}, termReachLabels...)
}

// termSingleByteCuts returns the cut offsets that split n bytes into n chunks of one byte.
func termSingleByteCuts(n int) []int {
	var cuts []int
	for i := 1; i < n; i++ {
		cuts = append(cuts, i)
	}
	return cuts
}

// termChunkingCheck fails t when the chunks, given one by one to a new TermFilter, give a different result than data given as
// one chunk to another new TermFilter.
func termChunkingCheck(t reachReporter, data []byte, chunks [][]byte) {
	t.Helper()
	whole := termFilterWhole(data)
	if got := termFilterChunks(chunks); !bytes.Equal(got, whole) {
		t.Fatalf("chunking changed the result for %q\n chunks %q\n gave    %q\n whole   %q", data, chunks, got, whole)
	}
}
