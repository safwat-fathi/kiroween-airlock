package proto

import (
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Feature: proto, Property 21: SanitizeReview is the identity on already-clean text. For any valid UTF-8 string containing
// no Control_Rune, no Format_Rune, and no CR, SanitizeReview returns the string unchanged.
//
// **Validates: Requirements 9.7**
//
// The generator is genCleanText(true), which keeps U+2028, U+2029, U+FFFD and supplementary-plane runes in the text. The
// precondition is checked on every input.
func TestPropReviewIdentity(t *testing.T) {
	var tr reachTracker
	gen := genCleanText(true)
	tr.check(t, func(rt *rapid.T) {
		s := gen.Draw(rt, "clean text")
		if !utf8.ValidString(s) || textHasControlRune(s) || textHasFormat(s) || strings.Contains(s, "\r") {
			rt.Fatalf("generated text %q does not meet the precondition", s)
		}
		textRecord(&tr, s)
		if got := SanitizeReview(s); got != s {
			rt.Fatalf("SanitizeReview(%q) = %q, want the string unchanged", s, got)
		}
	}, textReachLineSep, textReachNoControl)
}
