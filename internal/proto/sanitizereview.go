package proto

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// SanitizeReview makes guest text safe to show in a review (airlock diff) and shows what is invisible in it. It returns
// what Sanitize returns with three changes. A CR that is not directly followed by an LF in the input, a CR at the end of
// the input included, becomes U+240D, because a bare CR lets a line overwrite its own start on a terminal. A CR directly
// followed by an LF is kept with it. A Format_Rune becomes "<U+" and its scalar value as at least four upper-case
// hexadecimal digits and ">", so U+200B shows as <U+200B> and U+E0001 as <U+E0001>.
//
// The result is valid UTF-8, holds no ESC, no Format_Rune and no Control_Rune but LF, TAB and CR, and holds a CR only
// directly before an LF. SanitizeReview applied to it returns it unchanged.
func SanitizeReview(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, n, invalid := nextUnit(s[i:])
		switch {
		case invalid:
			b.WriteRune(utf8.RuneError)
		case r == 0x1B:
			b.WriteRune(escReplacement)
		case r == '\r':
			if strings.HasPrefix(s[i+n:], "\n") {
				b.WriteByte('\r')
			} else {
				b.WriteRune(crReplacement)
			}
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case isControl(r):
			b.WriteRune(controlReplacement)
		case isFormat(r):
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}
