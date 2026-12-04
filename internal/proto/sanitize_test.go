package proto

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// The Sanitize decision table (Requirement 8 criterion 11, and one row per rule of criteria 2 to 6).

// sanitizeRows is the table. Each row names the criterion it covers. The inputs are also the seeds of FuzzSanitizers.
var sanitizeRows = []struct {
	name string
	in   string
	want string
}{
	// Requirement 8 criterion 11.
	{"8.11 ESC [ 3 1 m", "\x1b[31m", "\u241B[31m"},
	{"8.11 ESC ] 5 2 ; c ; AAAA BEL", "\x1b]52;c;AAAA\x07", "\u241B]52;c;AAAA\u00B7"},
	{"8.11 NUL", "\x00", "\u00B7"},
	{"8.11 DEL", "\x7f", "\u00B7"},
	{"8.11 CR LF", "\r\n", "\r\n"},
	{"8.11 bare CR", "ab\rcd", "ab\rcd"},
	{"8.11 U+009B as C2 9B", "\xc2\x9b", "\u00B7"},
	{"8.11 the lone byte 9B", "\x9b", "\uFFFD"},
	{"8.11 the lone bytes C0 80", "\xc0\x80", "\uFFFD\uFFFD"},
	{"8.11 the lone bytes ED A0 80", "\xed\xa0\x80", "\uFFFD\uFFFD\uFFFD"},
	{"8.11 the lone bytes F4 90 80 80", "\xf4\x90\x80\x80", "\uFFFD\uFFFD\uFFFD\uFFFD"},
	{"8.11 a rune cut after its first byte", "a\xe2", "a\uFFFD"},
	{"8.11 a rune cut after its first byte, text after it", "\xe2x", "\uFFFDx"},
	{"8.11 a rune cut after two bytes", "\xf0\x9f\x98", "\uFFFD\uFFFD\uFFFD"},

	// Criterion 2: ESC.
	{"8.2 ESC alone", "\x1b", "\u241B"},
	{"8.2 two ESC", "\x1b\x1b", "\u241B\u241B"},
	{"8.2 ESC ] 0 ; title ESC backslash", "\x1b]0;t\x1b\\", "\u241B]0;t\u241B\\"},
	{"8.2 ESC P (DCS)", "\x1bP1$r\x1b\\", "\u241BP1$r\u241B\\"},

	// Criterion 3: LF, TAB and CR are kept.
	{"8.3 LF", "a\nb", "a\nb"},
	{"8.3 TAB", "a\tb", "a\tb"},
	{"8.3 CR", "a\rb", "a\rb"},
	{"8.3 CR at the end", "a\r", "a\r"},

	// Criterion 4: every other Control_Rune becomes U+00B7.
	{"8.4 BEL", "\x07", "\u00B7"},
	{"8.4 BS", "\x08", "\u00B7"},
	{"8.4 VT and FF", "\x0b\x0c", "\u00B7\u00B7"},
	{"8.4 U+0090 (DCS) as C2 90", "\xc2\x90", "\u00B7"},
	{"8.4 U+009D (OSC) as C2 9D", "\xc2\x9d", "\u00B7"},
	{"8.4 U+009E (PM) as C2 9E", "\xc2\x9e", "\u00B7"},
	{"8.4 U+009F (APC) as C2 9F", "\xc2\x9f", "\u00B7"},
	{"8.4 U+0080 as C2 80", "\xc2\x80", "\u00B7"},
	{"8.4 U+0085 (NEL)", "a\u0085b", "a\u00B7b"},
	{"8.4 U+00A0 is not a Control_Rune", "a\u00A0b", "a\u00A0b"},
	{"8.4 U+009B sequence in text", "x\xc2\x9b31m", "x\u00B731m"},

	// Criterion 5: each invalid byte becomes one U+FFFD.
	{"8.5 a run of 5 bytes FF", "\xff\xff\xff\xff\xff", "\uFFFD\uFFFD\uFFFD\uFFFD\uFFFD"},
	{"8.5 a run of 1 byte 80", "\x80", "\uFFFD"},
	{"8.5 a run of 3 continuation bytes after text", "ab\x80\x81\x82cd", "ab\uFFFD\uFFFD\uFFFDcd"},
	{"8.5 raw C1 bytes 80 to 9F", "\x80\x8d\x9f", "\uFFFD\uFFFD\uFFFD"},
	{"8.5 byte F5", "\xf5", "\uFFFD"},
	{"8.5 invalid byte between two runes", "\u00E9\xffx", "\u00E9\uFFFDx"},

	// Criterion 6: every other rune is kept.
	{"8.6 ASCII", "hello, world ~", "hello, world ~"},
	{"8.6 non-ASCII letters", "caf\u00E9 \u00FC\u00F1", "caf\u00E9 \u00FC\u00F1"},
	{"8.6 U+202E (a Format_Rune) is kept", "evil\u202Egpj.exe", "evil\u202Egpj.exe"},
	{"8.6 U+200B (a Format_Rune) is kept", "a\u200Bb", "a\u200Bb"},
	{"8.6 U+FEFF (a Format_Rune) is kept", "\uFEFFa", "\uFEFFa"},
	{"8.6 U+E0001 (a supplementary Format_Rune) is kept", "\U000E0001", "\U000E0001"},
	{"8.6 U+2028 and U+2029 are kept", "a\u2028b\u2029c", "a\u2028b\u2029c"},
	{"8.6 an encoded U+FFFD is kept once", "a\uFFFDb", "a\uFFFDb"},
	{"8.6 a supplementary rune", "\U0001F600", "\U0001F600"},
	{"8.6 U+10FFFF", "\U0010FFFF", "\U0010FFFF"},

	// Criterion 1: the empty string, and one unit at a time.
	{"8.1 empty", "", ""},
}

// sanitizeTableInputs are the inputs of sanitizeRows, in table order. TestFuzzSanitizersCorpusHoldsSeeds checks that every
// one is a seed of FuzzSanitizers.
var sanitizeTableInputs = func() []string {
	out := make([]string, len(sanitizeRows))
	for i, r := range sanitizeRows {
		out[i] = r.in
	}
	return out
}()

func TestSanitizeDecisionTable(t *testing.T) {
	for _, tc := range sanitizeRows {
		t.Run(tc.name, func(t *testing.T) {
			if got := Sanitize(tc.in); got != tc.want {
				t.Fatalf("Sanitize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

// TestSanitizeEveryControlByte covers every byte of U+0000 to U+007F and every rune of U+0080 to U+009F once, as the
// encoded rune, so that no Control_Rune is left to the table's examples.
func TestSanitizeEveryControlByte(t *testing.T) {
	for r := rune(0); r <= 0x9F; r++ {
		in := "<" + string(r) + ">"
		var want string
		switch {
		case r == 0x1B:
			want = "<\u241B>"
		case r == '\n' || r == '\t' || r == '\r':
			want = in
		case r <= 0x1F || (r >= 0x7F && r <= 0x9F):
			want = "<\u00B7>"
		default:
			want = in
		}
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
	// Every byte value on its own: below 0x80 as in the loop above, 0x80 and up are never valid by themselves.
	for b := 0x80; b <= 0xFF; b++ {
		if got := Sanitize(string([]byte{byte(b)})); got != "\uFFFD" {
			t.Errorf("Sanitize(byte 0x%02x) = %q, want U+FFFD", b, got)
		}
	}
}

func TestSanitizeResultIsClean(t *testing.T) {
	for _, tc := range sanitizeRows {
		got := Sanitize(tc.in)
		if !utf8.ValidString(got) || strings.Contains(got, "\x1b") || !textOnlyAllowedControls(got) {
			t.Errorf("Sanitize(%q) = %q is not clean", tc.in, got)
		}
	}
}
