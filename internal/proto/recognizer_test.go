package proto

import (
	"regexp"
	"testing"
	"unicode/utf8"
)

// The independent Allowed_Token recognizer (Requirement 11 criterion 7, task 9.4).
//
// recognizeAllowedTokens decides whether a byte string is a concatenation of Allowed_Tokens. It is written from the glossary
// and shares no code with termfilter.go: it does not call csiAllowed or any helper of the filter, it keeps its own list of
// the Allowed_Private_Modes and its own table of finals, and it judges a CSI sequence with a regular expression, where the
// filter uses hand-written checks. A mistake in the filter's allow-list therefore does not also hide in the recognizer.
//
// The five tokens (glossary, Allowed_Token): a Printable_ASCII byte (0x20 to 0x7E); an Allowed_C0 byte (BEL, BS, TAB, LF, VT,
// FF, CR); the valid UTF-8 encoding of one scalar value of U+00A0 or above; ESC and one ESC_Final (7 8 = > D E M); one CSI
// sequence that Requirement 14 allows.

// recognizerModes are the Allowed_Private_Modes of the glossary as regular-expression alternatives, longest first.
const recognizerModes = `(?:1000|1002|1003|1004|1006|1047|1048|1049|2004|2026|2027|12|25|47|1|7)`

// recognizerCSI matches the whole of an allowed CSI sequence: ESC [ and then the body and the final byte. The five
// alternatives are the five shapes of Requirement 14 criteria 5 to 9 in order. The first three allow no intermediate byte and
// no Private_Marker, so their parameters are digits, ':' and ';' only.
var recognizerCSI = regexp.MustCompile(`^\x1b\[(?:` +
	`[0-9:;]*[@A-MPXZ\\adefmrsu]` + // criterion 5
	`|[0-9]{0,6}[ST]` + // criterion 6: at most 6 parameter bytes and none of them ; or :
	`|[0-9:;]{0,4}b` + // criterion 7: at most 4 parameter bytes
	`|[0-9]* q` + // criterion 8
	`|\?` + recognizerModes + `(?:;` + recognizerModes + `)*[hl]` + // criterion 9
	`)$`)

// recognizeAllowedTokens reports whether out is a concatenation of Allowed_Tokens. The empty string is.
func recognizeAllowedTokens(out []byte) bool {
	for i := 0; i < len(out); {
		b := out[i]
		switch {
		case b >= 0x20 && b <= 0x7E, b >= 0x07 && b <= 0x0D:
			i++
		case b >= 0x80:
			r, n := utf8.DecodeRune(out[i:])
			if r == utf8.RuneError && n <= 1 { // an invalid byte, not an encoded U+FFFD (that has n = 3)
				return false
			}
			if r < 0xA0 {
				return false
			}
			i += n
		case b == 0x1B:
			if i+1 >= len(out) {
				return false
			}
			switch out[i+1] {
			case '7', '8', '=', '>', 'D', 'E', 'M':
				i += 2
			case '[':
				end := i + 2
				for end < len(out) && out[end] >= 0x20 && out[end] <= 0x3F {
					end++
				}
				if end >= len(out) || out[end] < 0x40 || out[end] > 0x7E {
					return false
				}
				end++
				if !recognizerCSI.Match(out[i:end]) {
					return false
				}
				i = end
			default:
				return false
			}
		default:
			return false
		}
	}
	return true
}

// TestRecognizerTable holds hand-checked rows: what the recognizer must accept and what it must refuse. Each row was decided
// from the glossary by hand, so a mistake in the recognizer fails here and does not pass because the filter makes it too.
func TestRecognizerTable(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		// Accepted.
		{"empty", "", true},
		{"printable ASCII", "hello, world ~ 0123", true},
		{"every Allowed_C0 byte", "\a\b\t\n\v\f\r", true},
		{"two-byte encoding of U+00E9", "caf\u00E9", true},
		{"U+00A0, the lowest allowed scalar", "\u00A0", true},
		{"a Format_Rune is a scalar of U+00A0 or above", "a\u202Eb\u200B", true},
		{"a four-byte encoding", "\U0001F600", true},
		{"encoded U+FFFD", "\uFFFD", true},
		{"ESC 7", "\x1b7", true},
		{"every ESC_Final", "\x1b7\x1b8\x1b=\x1b>\x1bD\x1bE\x1bM", true},
		{"CSI m", "\x1b[31m", true},
		{"CSI with no parameter", "\x1b[m", true},
		{"CSI J, any parameter", "\x1b[3J", true},
		{"CSI H with a list", "\x1b[10;20H", true},
		{"CSI with a colon", "\x1b[38:5:196m", true},
		{"CSI @", "\x1b[3@", true},
		{"CSI backslash", "\x1b[\\", true},
		{"CSI S with 6 digits", "\x1b[123456S", true},
		{"CSI T with no parameter", "\x1b[T", true},
		{"CSI b with 4 parameter bytes", "\x1b[12;3b", true},
		{"CSI SP q", "\x1b[ q", true},
		{"CSI 2 SP q", "\x1b[2 q", true},
		{"CSI ? 1049 h", "\x1b[?1049h", true},
		{"CSI ? 25 l", "\x1b[?25l", true},
		{"CSI ? list of modes", "\x1b[?1000;1006;2004h", true},
		{"CSI ? 12 and 1 are not confused", "\x1b[?12;1;7;25h", true},
		{"text, a CSI and text", "a\x1b[1mb\x1b[0mc\n", true},
		{"TermReset", TermReset, true},

		// Refused.
		{"an OSC string", "\x1b]0;title\a", false},
		{"ESC c", "\x1bc", false},
		{"a lone ESC", "\x1b", false},
		{"a lone ESC at the end of text", "ab\x1b", false},
		{"ESC backslash", "\x1b\\", false},
		{"ESC and an intermediate byte", "\x1b(B", false},
		{"a raw 0x9B", "\x9b", false},
		{"C2 9B, U+009B", "\xc2\x9b", false},
		{"C2 80, U+0080", "\xc2\x80", false},
		{"C2 9F, U+009F", "\xc2\x9f", false},
		{"a stray continuation byte", "\x80", false},
		{"an overlong encoding", "\xc0\x80", false},
		{"a surrogate encoding", "\xed\xa0\x80", false},
		{"a byte above U+10FFFF", "\xf4\x90\x80\x80", false},
		{"a cut encoding", "a\xe2\x82", false},
		{"NUL", "\x00", false},
		{"ENQ", "\x05", false},
		{"SO", "\x0e", false},
		{"SI", "\x0f", false},
		{"CAN", "\x18", false},
		{"SUB", "\x1a", false},
		{"DEL", "\x7f", false},
		{"CSI c", "\x1b[c", false},
		{"CSI > c", "\x1b[>c", false},
		{"CSI 6 n", "\x1b[6n", false},
		{"CSI > 0 q", "\x1b[>0q", false},
		{"CSI ? 1049 $ p", "\x1b[?1049$p", false},
		{"CSI 21 t", "\x1b[21t", false},
		{"CSI 4 h", "\x1b[4h", false},
		{"CSI 4 l", "\x1b[4l", false},
		{"CSI > 1 u", "\x1b[>1u", false},
		{"CSI = 5 ; 1 u", "\x1b[=5;1u", false},
		{"CSI < u", "\x1b[<u", false},
		{"CSI ? u", "\x1b[?u", false},
		{"CSI > 4 ; 2 m", "\x1b[>4;2m", false},
		{"CSI T with 5 parameters", "\x1b[1;2;3;4;5T", false},
		{"CSI S with 7 digits", "\x1b[1234567S", false},
		{"CSI S with a semicolon", "\x1b[1;2S", false},
		{"CSI b with 5 parameter bytes", "\x1b[12345b", false},
		{"CSI q with no space", "\x1b[1q", false},
		{"CSI q with a semicolon", "\x1b[1;2 q", false},
		{"CSI q with a colon", "\x1b[1:2 q", false},
		{"ESC [ a is a complete CSI sequence, and ' q' is text", "\x1b[a q", true},
		{"CSI ? with an unknown mode", "\x1b[?9h", false},
		{"CSI ? with a leading zero", "\x1b[?01h", false},
		{"CSI ? with a sign", "\x1b[?+1h", false},
		{"CSI ? with an empty item", "\x1b[?1;;7h", false},
		{"CSI ? with a trailing semicolon", "\x1b[?1;h", false},
		{"CSI ? with no mode", "\x1b[?h", false},
		{"CSI with an intermediate byte and a safe final", "\x1b[1 m", false},
		{"CSI unfinished", "\x1b[31", false},
		{"CSI with a byte inside that ends it", "\x1b[3\x07m", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := recognizeAllowedTokens([]byte(tc.in)); got != tc.want {
				t.Fatalf("recognizeAllowedTokens(%q) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestRecognizerModesAreTheGlossaryList checks the recognizer's own mode list against the 16 modes of the glossary, one at a
// time, and a few near misses, so the regular expression cannot drift from the list it stands for.
func TestRecognizerModesAreTheGlossaryList(t *testing.T) {
	allowed := []string{"1", "7", "12", "25", "47", "1000", "1002", "1003", "1004", "1006", "1047", "1048", "1049", "2004", "2026", "2027"}
	for _, m := range allowed {
		for _, final := range []string{"h", "l"} {
			if seq := "\x1b[?" + m + final; !recognizeAllowedTokens([]byte(seq)) {
				t.Errorf("recognizer refuses %q", seq)
			}
		}
	}
	for _, m := range []string{"0", "2", "3", "4", "5", "6", "8", "9", "10", "11", "13", "24", "26", "46", "48", "999", "1001", "1005", "1007", "1046", "1050", "2003", "2005", "2025", "2028", "10000", "100", "00", "07", "012"} {
		if seq := "\x1b[?" + m + "h"; recognizeAllowedTokens([]byte(seq)) {
			t.Errorf("recognizer accepts %q", seq)
		}
	}
}
