package proto

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Text generators and oracle helpers shared by the sanitizer tests (tasks 7.5 to 7.17).
//
// What is here:
//
//	genText                 a byte string that mixes everything the sanitizers must handle (not always valid UTF-8)
//	genCleanText            a valid UTF-8 string with no Control_Rune, and optionally no Format_Rune and no CR
//	genTextSplit            a split offset
//	textScan                the independent analysis of a string: which of the five required cases it holds
//	textOnlyAllowedControls, textHasFormat, textHasESC, textHasLineSeparator   independent oracle helpers
//
// The oracle helpers are written from the glossary and the tables of the unicode package, and use none of the classifiers
// of sanitize.go (isControl, isFormat, isLineSeparator, nextUnit), so a mistake in one of those does not also hide in the
// expectation. Control_Rune is unicode.Cc; Format_Rune is Cf, Other_Default_Ignorable_Code_Point or Variation_Selector.

// Labels for reachTracker (Requirement 16 criterion 5): the cases that the sanitizer properties must reach.
const (
	textReachESC       = "ESC"
	textReachC1        = "C1 control"
	textReachInvalid   = "invalid byte"
	textReachFormat    = "Format_Rune"
	textReachBareCR    = "bare CR"
	textReachLineSep   = "Line_Separator_Rune"
	textReachCRLF      = "CR LF"
	textReachNoControl = "no Control_Rune at all"
)

// textFormatRunes are Format_Runes of the three kinds that the glossary names: Cf (soft hyphen, zero-width, bidi marks and
// overrides and isolates, word joiner, BOM, the tag characters of the supplementary plane), Other_Default_Ignorable
// (combining grapheme joiner, Hangul fillers) and Variation_Selector (including the supplementary ones).
var textFormatRunes = []rune{
	'\u00AD', '\u200B', '\u200C', '\u200D', '\u200E', '\u200F', '\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
	'\u2060', '\u2066', '\u2067', '\u2068', '\u2069', '\u061C', '\uFEFF', '\U000E0001', '\U000E0020',
	'\u034F', '\u115F', '\u3164', '\uFE00', '\uFE0F', '\U000E0100',
}

// textInvalidRuns are runs of bytes that are not part of any valid UTF-8 encoding or are an encoding cut short.
var textInvalidRuns = []string{
	"\x80", "\xBF", "\x9B", "\xC0\x80", "\xC1\xBF", "\xED\xA0\x80", "\xF4\x90\x80\x80", "\xF5", "\xFF", "\xFE\xFF",
	"\xE2\x82", "\xF0\x9F\x98", "\xC3", "\xE2", "\x80\x80\x80", "\xF8\x88\x80\x80\x80",
}

// genText draws a byte string of 0 to about 40 pieces. A piece is one of: plain ASCII; an escape sequence; one Control_Rune
// as a byte or, for U+0080 to U+009F, as its two-byte encoding; a C1 byte on its own; a Format_Rune; a Line_Separator_Rune;
// a bare CR, CR LF or CR CR LF; an LF or TAB; a run of invalid bytes of 1 to 6 bytes; a rune cut after its first bytes;
// an encoded U+FFFD; a random valid rune; or random bytes. The result is not always valid UTF-8.
//
// It records the labels of textScan on tr, from the finished string and not from the choice of piece, so a label means the
// string really holds the case.
func genText(tr *reachTracker) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		var b strings.Builder
		for range rapid.IntRange(0, 40).Draw(t, "pieces") {
			switch rapid.IntRange(0, 13).Draw(t, "piece") {
			case 0, 1:
				b.WriteString(rapid.StringMatching(`[ -~]{1,12}`).Draw(t, "ASCII"))
			case 2:
				b.WriteString(rapid.SampledFrom([]string{"\x1b[31m", "\x1b[0m", "\x1b]52;c;AAAA\x07", "\x1b]0;title\x1b\\", "\x1bP1$r\x1b\\", "\x1b", "\x1b[?1049h"}).Draw(t, "escape"))
			case 3:
				b.WriteByte(byte(rapid.IntRange(0, 0x1F).Draw(t, "C0")))
			case 4:
				b.WriteByte(0x7F)
			case 5:
				b.WriteRune(rune(rapid.IntRange(0x80, 0x9F).Draw(t, "C1 as a rune")))
			case 6:
				b.WriteByte(byte(rapid.IntRange(0x80, 0x9F).Draw(t, "C1 as a byte")))
			case 7:
				b.WriteRune(rapid.SampledFrom(textFormatRunes).Draw(t, "Format_Rune"))
			case 8:
				b.WriteRune(rapid.SampledFrom([]rune{'\u2028', '\u2029'}).Draw(t, "Line_Separator_Rune"))
			case 9:
				b.WriteString(rapid.SampledFrom([]string{"\r", "\r", "\r\n", "\r\r\n", "\n", "\t", "a\rb"}).Draw(t, "line ending"))
			case 10:
				b.WriteString(rapid.SampledFrom(textInvalidRuns).Draw(t, "invalid run"))
			case 11:
				b.WriteRune(utf8.RuneError)
			case 12:
				b.WriteRune(rapid.Rune().Draw(t, "rune"))
			default:
				b.Write(rapid.SliceOfN(rapid.Byte(), 1, 6).Draw(t, "random bytes"))
			}
		}
		s := b.String()
		textRecord(tr, s)
		return s
	})
}

// genCleanText draws a valid UTF-8 string with no Control_Rune. When strict is true it also holds no Format_Rune and no CR,
// the precondition of Requirement 9 criterion 7. Runes are drawn from the whole of Unicode, with Line_Separator_Runes,
// U+FFFD, supplementary-plane runes and (when not strict) Format_Runes added, so the identity property sees more than
// ASCII.
func genCleanText(strict bool) *rapid.Generator[string] {
	ok := func(r rune) bool {
		if unicode.Is(unicode.Cc, r) {
			return false
		}
		return !strict || (r != '\r' && !textFormatRune(r))
	}
	extra := []rune{'\u2028', '\u2029', utf8.RuneError, '\U0001F600', '\u00E9', '\u00A0', '\u00A1', '\U0010FFFF', ' ', '~'}
	if !strict {
		extra = append(extra, textFormatRunes...)
	}
	return rapid.Custom(func(t *rapid.T) string {
		runes := rapid.SliceOfN(rapid.OneOf(rapid.Rune().Filter(ok), rapid.SampledFrom(extra)), 0, 30).Draw(t, "runes")
		return string(runes)
	})
}

// genTextSplit draws an offset in [0, n] at which to cut a string of n bytes.
func genTextSplit(n int) *rapid.Generator[int] { return rapid.IntRange(0, n) }

// textFormatRune reports whether r is a Format_Rune, from the glossary.
func textFormatRune(r rune) bool {
	return unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
}

// textOnlyAllowedControls reports whether s holds no Control_Rune (category Cc) other than LF, TAB and CR. A byte that is not
// part of a valid encoding is not a rune and is not counted.
func textOnlyAllowedControls(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) && r != '\n' && r != '\t' && r != '\r' {
			return false
		}
	}
	return true
}

// textHasFormat reports whether s holds a Format_Rune.
func textHasFormat(s string) bool {
	for _, r := range s {
		if textFormatRune(r) {
			return true
		}
	}
	return false
}

// textHasESC reports whether s holds the byte ESC.
func textHasESC(s string) bool { return strings.IndexByte(s, 0x1B) >= 0 }

// textHasLineSeparator reports whether s holds U+2028 or U+2029.
func textHasLineSeparator(s string) bool { return strings.ContainsAny(s, "\u2028\u2029") }

// textHasControlRune reports whether s holds any Control_Rune (category Cc) at all.
func textHasControlRune(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) {
			return true
		}
	}
	return false
}

// textBareCRs counts the CR bytes of s that are not directly followed by an LF.
func textBareCRs(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\r' && !(i+1 < len(s) && s[i+1] == '\n') {
			n++
		}
	}
	return n
}

// textScan reports which of the cases of Requirement 16 criterion 5 s holds: ESC, a C1 control (U+0080 to U+009F as a
// rune), an invalid byte, a Format_Rune and a bare CR, with the extra cases of the constants above. The names are the
// labels of reachTracker.
func textScan(s string) map[string]bool {
	has := map[string]bool{}
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			has[textReachInvalid] = true
		case r >= 0x80 && r <= 0x9F:
			has[textReachC1] = true
		}
		i += n
	}
	has[textReachESC] = textHasESC(s)
	has[textReachFormat] = textHasFormat(s)
	has[textReachBareCR] = textBareCRs(s) > 0
	has[textReachLineSep] = textHasLineSeparator(s)
	has[textReachCRLF] = strings.Contains(s, "\r\n")
	has[textReachNoControl] = !textHasControlRune(s) && utf8.ValidString(s)
	return has
}

// textRecord records on tr every label that s holds. A nil tr does nothing.
func textRecord(tr *reachTracker, s string) {
	if tr == nil {
		return
	}
	for label, ok := range textScan(s) {
		if ok {
			tr.seen(label)
		}
	}
}

func TestGenTextOracleVectors(t *testing.T) {
	tests := []struct {
		name string
		s    string
		want map[string]bool
	}{
		{"plain", "hello", map[string]bool{textReachNoControl: true}},
		{"ESC", "a\x1b[0m", map[string]bool{textReachESC: true}},
		{"C1 as a rune", "a\u009bb", map[string]bool{textReachC1: true}},
		{"C1 as a byte is an invalid byte", "a\x9bb", map[string]bool{textReachInvalid: true}},
		{"invalid byte", "\xff", map[string]bool{textReachInvalid: true}},
		{"cut rune", "\xe2\x82", map[string]bool{textReachInvalid: true}},
		{"Format_Rune ZWSP", "a\u200Bb", map[string]bool{textReachFormat: true, textReachNoControl: true}},
		{"Format_Rune VS16", "\uFE0F", map[string]bool{textReachFormat: true, textReachNoControl: true}},
		{"Format_Rune CGJ (default ignorable only)", "\u034F", map[string]bool{textReachFormat: true, textReachNoControl: true}},
		{"Format_Rune tag", "\U000e0001", map[string]bool{textReachFormat: true, textReachNoControl: true}},
		{"bare CR", "a\rb", map[string]bool{textReachBareCR: true}},
		{"CR at the end", "a\r", map[string]bool{textReachBareCR: true}},
		{"CR LF", "a\r\nb", map[string]bool{textReachCRLF: true}},
		{"CR CR LF", "\r\r\n", map[string]bool{textReachBareCR: true, textReachCRLF: true}},
		{"line separator", "a\u2028", map[string]bool{textReachLineSep: true, textReachNoControl: true}},
		{"encoded U+FFFD is not invalid", "\uFFFD", map[string]bool{textReachNoControl: true}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := textScan(tc.s)
			for _, label := range []string{textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR, textReachLineSep, textReachCRLF, textReachNoControl} {
				if got[label] != tc.want[label] {
					t.Errorf("textScan(%q)[%q] = %v, want %v", tc.s, label, got[label], tc.want[label])
				}
			}
		})
	}

	if !textOnlyAllowedControls("a\n\t\r\u2028\uFFFD\xff") || textOnlyAllowedControls("a\x00") || textOnlyAllowedControls("\x7f") || textOnlyAllowedControls("\u0085") {
		t.Error("textOnlyAllowedControls gives a wrong answer")
	}
	if textHasFormat("abc\u2028\u00A0") || !textHasFormat("a\u00ADb") {
		t.Error("textHasFormat gives a wrong answer")
	}
	if got := textBareCRs("\r\r\n\r"); got != 2 {
		t.Errorf("textBareCRs = %d, want 2", got)
	}
}

// TestGenTextGeneratorsReach checks that a run of rapid.Check reaches the cases of Requirement 16 criterion 5 for the
// sanitizer properties, and that genCleanText keeps to its preconditions.
func TestGenTextGeneratorsReach(t *testing.T) {
	var tr reachTracker
	text, loose, strict := genText(&tr), genCleanText(false), genCleanText(true)
	tr.check(t, func(rt *rapid.T) {
		_ = text.Draw(rt, "text")
		for _, s := range []string{loose.Draw(rt, "loose clean text"), strict.Draw(rt, "strict clean text")} {
			if !utf8.ValidString(s) || textHasControlRune(s) {
				rt.Fatalf("clean text %q is not valid UTF-8 without Control_Runes", s)
			}
		}
		if s := strict.Draw(rt, "strict clean text"); textHasFormat(s) || strings.Contains(s, "\r") {
			rt.Fatalf("strict clean text %q holds a Format_Rune or a CR", s)
		}
	}, textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR, textReachLineSep, textReachCRLF, textReachNoControl)
}
