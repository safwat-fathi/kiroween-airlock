package proto

import (
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 17: Sanitize is safe to apply chunk by chunk. For any byte string and any split of it into two
// parts at any byte offset, the concatenation of Sanitize applied to each part separately still satisfies Property 14
// (valid UTF-8, no ESC, no disallowed Control_Rune).
//
// **Validates: Requirements 8.10**
//
// The split offset is drawn over the whole string, so it falls inside multi-byte runes (a cut rune becomes one U+FFFD per
// byte, which is valid) and inside the escape sequences that the generator builds.
func TestPropSanitizeSplit(t *testing.T) {
	var tr reachTracker
	gen := genText(&tr)
	tr.check(t, func(rt *rapid.T) {
		s := gen.Draw(rt, "input")
		sanitizeSplitCheck(rt, s, genTextSplit(len(s)).Draw(rt, "split offset"))
	}, textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR)
}

// sanitizeSplitCheck fails t when Sanitize(s[:k]) + Sanitize(s[k:]) is not clean.
func sanitizeSplitCheck(t reachReporter, s string, k int) {
	t.Helper()
	joined := func(in string) string { return Sanitize(in[:k]) + Sanitize(in[k:]) }
	sanitizeClosureCheck(t, "Sanitize of two parts", s, joined)
}
