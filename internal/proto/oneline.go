package proto

import (
	"fmt"
	"strings"
)

// OneLine quotes a name chosen by the guest so that it stays on one line, cannot overwrite or reorder the text around it,
// and can be told apart from that text. It returns a double-quoted Go string literal that strconv.Unquote turns back into
// the input bytes exactly.
//
// It escapes '"' and '\', every Control_Rune, every Format_Rune and every Line_Separator_Rune, with \n, \r, \t, \xNN (a
// control character below U+0080), \uNNNN or \UNNNNNNNN, and every byte that is not part of a valid UTF-8 encoding as
// \xNN. Every other rune is kept. The result is valid UTF-8 and holds no raw Control_Rune, Format_Rune, Line_Separator_Rune,
// LF or CR.
//
// It does not call strconv.Quote: that leaves most Cf runes (U+202E among them) and U+2028 and U+2029 as they are,
// because Go counts them as printable.
func OneLine(s string) string {
	var b strings.Builder
	b.Grow(len(s) + 2)
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, n, invalid := nextUnit(s[i:])
		switch {
		case invalid:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x80 && isControl(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case isControl(r) || isFormat(r) || isLineSeparator(r):
			if r <= 0xFFFF {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	b.WriteByte('"')
	return b.String()
}
