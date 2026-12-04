package proto

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The SanitizeReview decision table (Requirement 9 criterion 8, and one row per rule of criteria 2 to 4).

// sanitizeReviewRows is the table. The inputs are also seeds of FuzzSanitizers.
var sanitizeReviewRows = []struct {
	name string
	in   string
	want string
}{
	// Requirement 9 criterion 8.
	{"9.8 a bare CR in the middle of a line", "abc\rdef", "abc\u240Ddef"},
	{"9.8 CR CR LF", "a\r\r\nb", "a\u240D\r\nb"},
	{"9.8 a CR at the end of the input", "abc\r", "abc\u240D"},
	{"9.8 U+202E", "evil\u202Egpj.exe", "evil<U+202E>gpj.exe"},
	{"9.8 U+200B", "a\u200Bb", "a<U+200B>b"},
	{"9.8 U+FEFF", "\uFEFFa", "<U+FEFF>a"},
	{"9.8 U+FE0F", "a\uFE0F", "a<U+FE0F>"},
	{"9.8 U+00AD", "a\u00ADb", "a<U+00AD>b"},
	{"9.8 U+E0001", "\U000E0001", "<U+E0001>"},
	{"9.8 a Cc rune before an LF", "a\x01\nb", "a\u00B7\nb"},
	{"9.8 a Cc rune after an LF", "a\n\x01b", "a\n\u00B7b"},
	{"9.8 a Cf rune before an LF", "a\u200B\nb", "a<U+200B>\nb"},
	{"9.8 a Cf rune after an LF", "a\n\u200Bb", "a\n<U+200B>b"},
	{"9.8 a C1 rune next to an LF", "a\u0085\nb", "a\u00B7\nb"},

	// Criteria 2 and 3: CR.
	{"9.2 a CR before text after an LF", "a\n\rb", "a\n\u240Db"},
	{"9.2 two bare CRs", "\r\r", "\u240D\u240D"},
	{"9.2 a CR before ESC", "\r\x1b", "\u240D\u241B"},
	{"9.2 a CR before U+2028", "\r\u2028", "\u240D\u2028"},
	{"9.2 a CR before an invalid byte", "\r\xff", "\u240D\uFFFD"},
	{"9.2 a CR alone", "\r", "\u240D"},
	{"9.3 CR LF is kept", "a\r\nb", "a\r\nb"},
	{"9.3 CR LF at the start and the end", "\r\na\r\n", "\r\na\r\n"},
	{"9.3 CR LF CR LF", "\r\n\r\n", "\r\n\r\n"},
	{"9.3 a CR before an LF that follows a Cf rune is bare", "\r\u200B\n", "\u240D<U+200B>\n"},

	// Criterion 4: Format_Runes show as <U+XXXX>.
	{"9.4 U+200C and U+200D", "\u200C\u200D", "<U+200C><U+200D>"},
	{"9.4 bidi isolates", "\u2066\u2069", "<U+2066><U+2069>"},
	{"9.4 U+034F (default ignorable only)", "\u034F", "<U+034F>"},
	{"9.4 U+FE00 (variation selector)", "\uFE00", "<U+FE00>"},
	{"9.4 U+E0100 (supplementary variation selector)", "\U000E0100", "<U+E0100>"},
	{"9.4 U+E0020 (a tag character)", "\U000E0020", "<U+E0020>"},
	{"9.4 U+115F (a Hangul filler)", "\u115F", "<U+115F>"},
	{"9.4 U+061C", "\u061C", "<U+061C>"},

	// Criterion 1: the rest is Sanitize.
	{"9.1 ESC", "\x1b[31m", "\u241B[31m"},
	{"9.1 NUL and DEL", "\x00\x7f", "\u00B7\u00B7"},
	{"9.1 an invalid byte", "a\xffb", "a\uFFFDb"},
	{"9.1 TAB and LF", "a\tb\nc", "a\tb\nc"},
	{"9.1 U+2028 is kept", "a\u2028b", "a\u2028b"},
	{"9.1 an encoded U+FFFD is kept", "\uFFFD", "\uFFFD"},
	{"9.1 plain text", "plain text", "plain text"},
	{"9.1 empty", "", ""},
}

// sanitizeReviewTableInputs are the inputs of sanitizeReviewRows, in table order.
var sanitizeReviewTableInputs = func() []string {
	out := make([]string, len(sanitizeReviewRows))
	for i, r := range sanitizeReviewRows {
		out[i] = r.in
	}
	return out
}()

func TestSanitizeReviewDecisionTable(t *testing.T) {
	for _, tc := range sanitizeReviewRows {
		t.Run(tc.name, func(t *testing.T) {
			if got := SanitizeReview(tc.in); got != tc.want {
				t.Fatalf("SanitizeReview(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestSanitizeReviewResultIsClean(t *testing.T) {
	for _, tc := range sanitizeReviewRows {
		got := SanitizeReview(tc.in)
		if !utf8.ValidString(got) || strings.Contains(got, "\x1b") || textHasFormat(got) || !textOnlyAllowedControls(got) {
			t.Errorf("SanitizeReview(%q) = %q is not clean", tc.in, got)
		}
		if strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\r") {
			t.Errorf("SanitizeReview(%q) = %q holds a CR that is not before an LF", tc.in, got)
		}
	}
}

// TestSanitizeReviewHexDigits checks the form of the Format_Rune text: upper-case digits and at least four of them.
func TestSanitizeReviewHexDigits(t *testing.T) {
	for in, want := range map[string]string{
		"\u00AD":       "<U+00AD>",
		"\u034F":       "<U+034F>",
		"\uFEFF":       "<U+FEFF>",
		"\U000E0001":   "<U+E0001>",
		"\U000E01EF":   "<U+E01EF>",
		"\u180B":       "<U+180B>",
		"\u00AD\u202E": "<U+00AD><U+202E>",
	} {
		if got := SanitizeReview(in); got != want {
			t.Errorf("SanitizeReview(%q) = %q, want %q", in, got, want)
		}
	}
}
