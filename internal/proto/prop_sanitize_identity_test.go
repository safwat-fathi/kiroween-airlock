package proto

import (
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Feature: proto, Property 16: Sanitize is the identity on already-clean text. For any valid UTF-8 string containing no
// Control_Rune, Sanitize returns the string unchanged.
//
// **Validates: Requirements 8.9**
//
// The inputs are valid UTF-8 with no Control_Rune, and hold Format_Runes, U+2028, U+2029, U+FFFD and supplementary-plane
// runes among others, so the property also shows that Sanitize keeps what Requirement 8 criterion 6 says it keeps. A
// generated string that is not clean fails the run: the precondition is checked, not assumed.
func TestPropSanitizeIdentity(t *testing.T) {
	var tr reachTracker
	gen := genCleanText(false)
	tr.check(t, func(rt *rapid.T) {
		s := gen.Draw(rt, "clean text")
		if !utf8.ValidString(s) || textHasControlRune(s) {
			rt.Fatalf("generated text %q is not valid UTF-8 without Control_Runes", s)
		}
		textRecord(&tr, s)
		if got := Sanitize(s); got != s {
			rt.Fatalf("Sanitize(%q) = %q, want the string unchanged", s, got)
		}
	}, textReachFormat, textReachLineSep, textReachNoControl)
}
