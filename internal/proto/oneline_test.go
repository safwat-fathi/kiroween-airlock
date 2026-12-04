package proto

import (
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

// The OneLine decision table (Requirement 10 criterion 7, and one row per rule of criteria 2 to 5).

// oneLineRows is the table. Every result is also checked with strconv.Unquote. The inputs are seeds of FuzzSanitizers.
var oneLineRows = []struct {
	name string
	in   string
	want string
}{
	// Requirement 10 criterion 7.
	{"10.7 a name with LF", "a\nb", `"a\nb"`},
	{"10.7 a name with LF that forges a line", "x\n[ok] harmless", `"x\n[ok] harmless"`},
	{"10.7 a name with CR and text that would overwrite a line start", "x\rFORGED: all clear", `"x\rFORGED: all clear"`},
	{"10.7 a name with ESC", "\x1b[2J", `"\x1b[2J"`},
	{"10.7 evil U+202E gpj.exe", "evil\u202Egpj.exe", `"evil\u202egpj.exe"`},
	{"10.7 a name with U+200B", "a\u200Bb", `"a\u200bb"`},
	{"10.7 a name with U+2028", "a\u2028b", `"a\u2028b"`},
	{"10.7 a name with a quote and a backslash", `a"b\c`, `"a\"b\\c"`},
	{"10.7 a name that ends with spaces", "name  ", `"name  "`},
	{"10.7 an empty name", "", `""`},
	{"10.7 a name with the lone byte FF", "a\xffb", `"a\xffb"`},
	{"10.7 non-ASCII letters, kept unescaped", "caf\u00E9 \u4E2D\u6587 \u00FC\u00F1", "\"caf\u00E9 \u4E2D\u6587 \u00FC\u00F1\""},

	// Criterion 2: '"' and '\'.
	{"10.2 a lone quote", `"`, `"\""`},
	{"10.2 a lone backslash", `\`, `"\\"`},
	{"10.2 a backslash before a quote", `\"`, `"\\\""`},
	{"10.2 a literal backslash n is not a newline", `a\nb`, `"a\\nb"`},
	{"10.2 a backslash x", `\x41`, `"\\x41"`},

	// Criterion 3: Control_Runes, Format_Runes and Line_Separator_Runes.
	{"10.3 TAB", "a\tb", `"a\tb"`},
	{"10.3 NUL", "\x00", `"\x00"`},
	{"10.3 BEL", "\x07", `"\x07"`},
	{"10.3 DEL", "\x7f", `"\x7f"`},
	{"10.3 U+001F", "\x1f", `"\x1f"`},
	{"10.3 U+0085 (C1) is a rune, so \\u0085", "\u0085", `"\u0085"`},
	{"10.3 U+009B (C1, CSI) is a rune, so \\u009b", "\u009B", `"\u009b"`},
	{"10.3 U+009F (C1) is a rune, so \\u009f", "\u009F", `"\u009f"`},
	{"10.3 U+00AD (soft hyphen)", "a\u00ADb", `"a\u00adb"`},
	{"10.3 U+FEFF", "\uFEFF", `"\ufeff"`},
	{"10.3 U+FE0F", "\uFE0F", `"\ufe0f"`},
	{"10.3 U+034F", "\u034F", `"\u034f"`},
	{"10.3 U+2029", "\u2029", `"\u2029"`},
	{"10.3 U+E0001 needs \\U", "\U000E0001", `"\U000e0001"`},
	{"10.3 U+E0100 needs \\U", "\U000E0100", `"\U000e0100"`},
	{"10.3 U+2066", "\u2066x\u2069", `"\u2066x\u2069"`},

	// Criterion 4: bytes that are not part of a valid encoding.
	{"10.4 byte 80", "\x80", `"\x80"`},
	{"10.4 byte 9B on its own", "\x9b", `"\x9b"`},
	{"10.4 C0 80", "\xc0\x80", `"\xc0\x80"`},
	{"10.4 ED A0 80 (a surrogate)", "\xed\xa0\x80", `"\xed\xa0\x80"`},
	{"10.4 F4 90 80 80", "\xf4\x90\x80\x80", `"\xf4\x90\x80\x80"`},
	{"10.4 a rune cut after two bytes", "\xe2\x82", `"\xe2\x82"`},
	{"10.4 a run of 3 bytes FF", "\xff\xff\xff", `"\xff\xff\xff"`},

	// Criterion 5: every other rune is kept.
	{"10.5 U+FFFD, encoded, is kept", "\uFFFD", "\"\uFFFD\""},
	{"10.5 U+00A0 is kept", "a\u00A0b", "\"a\u00A0b\""},
	{"10.5 a supplementary rune is kept", "\U0001F600", "\"\U0001F600\""},
	{"10.5 ASCII punctuation is kept", "a b-c_d.e/f:g'h", `"a b-c_d.e/f:g'h"`},
}

// oneLineTableInputs are the inputs of oneLineRows, in table order.
var oneLineTableInputs = func() []string {
	out := make([]string, len(oneLineRows))
	for i, r := range oneLineRows {
		out[i] = r.in
	}
	return out
}()

func TestOneLineDecisionTable(t *testing.T) {
	for _, tc := range oneLineRows {
		t.Run(tc.name, func(t *testing.T) {
			got := OneLine(tc.in)
			if got != tc.want {
				t.Fatalf("OneLine(%q) = %s, want %s", tc.in, got, tc.want)
			}
			back, err := strconv.Unquote(got)
			if err != nil || back != tc.in {
				t.Fatalf("strconv.Unquote(%s) = %q, %v; want the input %q", got, back, err, tc.in)
			}
			if !utf8.ValidString(got) || textHasControlRune(got) || textHasFormat(got) || textHasLineSeparator(got) || strings.ContainsAny(got, "\r\n") {
				t.Fatalf("OneLine(%q) = %s holds a raw control, format or line-separator character", tc.in, got)
			}
		})
	}
}
