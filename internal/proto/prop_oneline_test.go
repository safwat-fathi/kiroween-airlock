package proto

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Feature: proto, Property 22: OneLine round trip and output shape. For any byte string, the result of OneLine is a
// double-quoted Go string literal for which strconv.Unquote returns exactly the input bytes; the result is valid UTF-8; it
// contains no Control_Rune, Format_Rune, or Line_Separator_Rune; and it contains no raw LF or CR byte.
//
// **Validates: Requirements 10.1, 10.6**
//
// The inputs are the mixed byte strings of genText, arbitrary valid strings and arbitrary bytes.
func TestPropOneLine(t *testing.T) {
	var tr reachTracker
	gen := rapid.OneOf(genText(&tr), rapid.String(), rapid.Custom(func(t *rapid.T) string {
		return string(rapid.SliceOfN(rapid.Byte(), 0, 24).Draw(t, "bytes"))
	}))
	tr.check(t, func(rt *rapid.T) {
		oneLineCheck(rt, gen.Draw(rt, "input"))
	}, textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR, textReachLineSep)
}

// oneLineCheck fails t when OneLine(in) breaks Requirement 10 criterion 6. It is also the OneLine check of FuzzSanitizers.
func oneLineCheck(t reachReporter, in string) {
	t.Helper()
	got := OneLine(in)
	if len(got) < 2 || got[0] != '"' || got[len(got)-1] != '"' {
		t.Fatalf("OneLine(%q) = %q is not double-quoted", in, got)
	}
	if back, err := strconv.Unquote(got); err != nil || back != in {
		t.Fatalf("strconv.Unquote(OneLine(%q)) = %q, %v; want the input (OneLine gave %s)", in, back, err, got)
	}
	switch {
	case !utf8.ValidString(got):
		t.Fatalf("OneLine(%q) = %q is not valid UTF-8", in, got)
	case textHasControlRune(got):
		t.Fatalf("OneLine(%q) = %q holds a Control_Rune", in, got)
	case textHasFormat(got):
		t.Fatalf("OneLine(%q) = %q holds a Format_Rune", in, got)
	case textHasLineSeparator(got):
		t.Fatalf("OneLine(%q) = %q holds a Line_Separator_Rune", in, got)
	case strings.ContainsAny(got, "\r\n"):
		t.Fatalf("OneLine(%q) = %q holds a raw LF or CR", in, got)
	}
}
