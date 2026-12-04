package proto

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 18: Invalid-byte runs map one-for-one to replacement runes. For any run of k consecutive bytes
// that are not part of a valid UTF-8 encoding, Sanitize emits exactly k consecutive Replacement_Runes for that run.
//
// **Validates: Requirements 8.5**
//
// Each input is built from complete runes (clean text, so Sanitize keeps them) separated by runs of k bytes that no valid
// encoding can contain: 0x80 to 0xBF after a complete rune, 0xC0, 0xC1 and 0xF5 to 0xFF. The expected output is the same
// runes with k U+FFFD in place of each run.
func TestPropSanitizeInvalidRuns(t *testing.T) {
	var tr reachTracker
	clean := genCleanText(false)
	invalidByte := rapid.OneOf(rapid.IntRange(0x80, 0xBF), rapid.SampledFrom([]int{0xC0, 0xC1}), rapid.IntRange(0xF5, 0xFF))
	tr.check(t, func(rt *rapid.T) {
		var in, want strings.Builder
		for range rapid.IntRange(1, 6).Draw(rt, "segments") {
			seg := clean.Draw(rt, "complete runes")
			in.WriteString(seg)
			want.WriteString(seg)
			k := rapid.IntRange(1, 9).Draw(rt, "run length")
			for range k {
				in.WriteByte(byte(invalidByte.Draw(rt, "invalid byte")))
				want.WriteString("\uFFFD")
			}
			if k >= 2 {
				tr.seen("run of at least 2 bytes")
			}
		}
		if got := Sanitize(in.String()); got != want.String() {
			rt.Fatalf("Sanitize(%q) = %q, want %q", in.String(), got, want.String())
		}
	}, "run of at least 2 bytes")
}
