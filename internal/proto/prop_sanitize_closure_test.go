package proto

import (
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Feature: proto, Property 14: Sanitize closure. For any byte string, the result of Sanitize is valid UTF-8 and contains no
// ESC and no Control_Rune other than LF, TAB, and CR.
//
// **Validates: Requirements 8.7**
//
// The check uses the oracle helpers of gen_text_test.go (unicode.Cc, utf8.ValidString), not the package's classifiers. A run
// fails unless it generated an input with ESC, a C1 control, an invalid byte, a Format_Rune and a bare CR (Requirement 16
// criterion 5). sanitizeClosureCheck is also the body of the closure check in FuzzSanitizers.
func TestPropSanitizeClosure(t *testing.T) {
	var tr reachTracker
	gen := genText(&tr)
	tr.check(t, func(rt *rapid.T) {
		sanitizeClosureCheck(rt, "Sanitize", gen.Draw(rt, "input"), Sanitize)
	}, textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR)
}

// sanitizeClosureCheck fails t when out(in) is not valid UTF-8, holds an ESC, or holds a Control_Rune other than LF, TAB, CR.
func sanitizeClosureCheck(t reachReporter, name, in string, out func(string) string) {
	t.Helper()
	got := out(in)
	switch {
	case !utf8.ValidString(got):
		t.Fatalf("%s(%q) = %q is not valid UTF-8", name, in, got)
	case strings.Contains(got, "\x1b"):
		t.Fatalf("%s(%q) = %q holds an ESC", name, in, got)
	case !textOnlyAllowedControls(got):
		t.Fatalf("%s(%q) = %q holds a Control_Rune other than LF, TAB and CR", name, in, got)
	}
}
