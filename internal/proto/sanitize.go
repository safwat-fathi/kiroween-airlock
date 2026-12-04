package proto

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The three sanitizers (Sanitize, SanitizeReview, OneLine) are stateless functions of a string. They share one unit
// iterator, nextUnit, and three classifiers, so that all of them see the same units in the same text.

// Replacement text of the sanitizers.
const (
	// escReplacement stands for ESC (U+001B), the symbol for escape.
	escReplacement = '\u241B'
	// controlReplacement stands for every other Control_Rune that Sanitize does not keep.
	controlReplacement = '\u00B7'
	// crReplacement stands for a CR that SanitizeReview finds alone, the symbol for carriage return.
	crReplacement = '\u240D'
)

// nextUnit returns the first unit of s, which must not be empty: a rune, or a single byte that is not part of a valid
// UTF-8 encoding. n is its length in bytes. For an invalid byte, invalid is true and r is utf8.RuneError.
//
// utf8.DecodeRuneInString reports an invalid byte as (RuneError, 1). A valid encoding of U+FFFD is (RuneError, 3), so it is
// a rune and not an error, and a sanitizer keeps it.
func nextUnit(s string) (r rune, n int, invalid bool) {
	r, n = utf8.DecodeRuneInString(s)
	return r, n, r == utf8.RuneError && n == 1
}

// isControl reports whether r is a Control_Rune: U+0000 to U+001F, U+007F or U+0080 to U+009F.
func isControl(r rune) bool {
	return r <= 0x1F || (r >= 0x7F && r <= 0x9F)
}

// isFormat reports whether r is a Format_Rune: category Cf, or the Other_Default_Ignorable_Code_Point or
// Variation_Selector property, as the tables of the Go toolchain's unicode package define them.
func isFormat(r rune) bool {
	return unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) || unicode.Is(unicode.Variation_Selector, r)
}

// isLineSeparator reports whether r is a Line_Separator_Rune: U+2028 or U+2029.
func isLineSeparator(r rune) bool {
	return r == '\u2028' || r == '\u2029'
}

// Sanitize makes guest text safe to print on a terminal. It acts on one unit at a time, in order. ESC becomes U+241B.
// LF, TAB and CR are kept. Every other Control_Rune (U+0000 to U+001F, U+007F, U+0080 to U+009F, so the C1 controls that
// open a string or a CSI sequence too) becomes U+00B7. Each byte that is not part of a valid UTF-8 encoding becomes one
// U+FFFD, so a run of k such bytes gives k of them. Every other rune is kept, Format_Runes and Line_Separator_Runes
// included: use SanitizeReview for review text and OneLine for a name inside a line.
//
// The result is valid UTF-8 with no ESC and no Control_Rune but LF, TAB and CR, and Sanitize applied to it returns it
// unchanged. A rune cut in two by the end of a chunk becomes U+FFFD per byte, so sanitizing a stream chunk by chunk is safe.
func Sanitize(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, n, invalid := nextUnit(s[i:])
		switch {
		case invalid:
			b.WriteRune(utf8.RuneError)
		case r == 0x1B:
			b.WriteRune(escReplacement)
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteRune(r)
		case isControl(r):
			b.WriteRune(controlReplacement)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}
