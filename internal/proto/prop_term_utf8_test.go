package proto

import (
	"bytes"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Feature: proto, Property 28: TermFilter's UTF-8 validity judgment matches unicode/utf8. For any byte string, at every
// position where TermFilter in ground state decides whether the following bytes are a valid encoding of a scalar value, that
// decision agrees with utf8.DecodeRuneInString at the same position.
//
// **Validates: Requirements 12.9**
//
// The inputs hold no ESC and no C0 byte that ground drops, so the filter stays in ground. The expected result is built from
// utf8.DecodeRune on the whole string: a position that decodes to RuneError of width 1 is an invalid byte and is dropped; a
// scalar value of U+0080 to U+009F is dropped; any other scalar value is emitted whole. The filter, which sees the string cut
// into chunks, must give exactly that. The cuts fall inside encodings, so the held-byte path is the one that decides.
func TestPropTermUTF8(t *testing.T) {
	var tr reachTracker
	gen := genTermUTF8Input(&tr)
	tr.check(t, func(rt *rapid.T) {
		in := gen.Draw(rt, "input")
		chunks := genTermChunks(&tr, in).Draw(rt, "chunks")
		termUTF8Check(rt, in.data, termFilterChunks(chunks))
	}, termReachSplitUTF8, termReachC1UTF8, "invalid byte", "encoded U+FFFD")
}

// termUTF8Expected is the oracle: what a filter in ground gives for data that holds no ESC and no C0 byte that ground drops.
func termUTF8Expected(data []byte) []byte {
	var out []byte
	for i := 0; i < len(data); {
		r, n := utf8.DecodeRune(data[i:])
		switch {
		case r == utf8.RuneError && n == 1: // not part of a valid encoding
		case r >= 0x80 && r <= 0x9F: // C1 controls, encoded
		default:
			out = append(out, data[i:i+n]...)
		}
		i += n
	}
	return out
}

// termUTF8Check fails t when out is not the oracle's result for data.
func termUTF8Check(t reachReporter, data, out []byte) {
	t.Helper()
	if want := termUTF8Expected(data); !bytes.Equal(out, want) {
		t.Fatalf("the UTF-8 judgment differs from unicode/utf8 for %q\n got  %q\n want %q", data, out, want)
	}
}

// genTermUTF8Input draws a string of printable ASCII, Allowed_C0 bytes, valid encodings of every width (including C1 controls,
// Format_Runes, U+FFFD and the ends of each range), runs of invalid bytes, cut encodings and random bytes of 0x80 to 0xFF.
// It records "invalid byte", "encoded U+FFFD" and termReachC1UTF8 on tr, from the finished string.
func genTermUTF8Input(tr *reachTracker) *rapid.Generator[termInput] {
	edges := []rune{0x80, 0x9F, 0xA0, 0xFF, 0x7FF, 0x800, 0xD7FF, 0xE000, 0xFFFD, 0xFFFF, 0x10000, 0x10FFFF}
	return rapid.Custom(func(t *rapid.T) termInput {
		var b termBuilder
		for range rapid.IntRange(0, 30).Draw(t, "pieces") {
			switch rapid.IntRange(0, 8).Draw(t, "piece") {
			case 0:
				b.write([]byte(rapid.StringMatching(`[ -~]{1,8}`).Draw(t, "ASCII")))
			case 1:
				b.write(termBytes(t, "allowed C0", 1, 3, "\a\b\t\n\v\f\r"))
			case 2, 3:
				b.writeRune(rapid.Rune().Filter(func(r rune) bool { return r >= 0x80 }).Draw(t, "rune"))
			case 4:
				b.writeRune(rune(rapid.IntRange(0x80, 0x9F).Draw(t, "C1 rune")))
			case 5:
				b.writeRune(rapid.SampledFrom(edges).Draw(t, "edge rune"))
			case 6:
				b.write([]byte(rapid.SampledFrom(textInvalidRuns).Draw(t, "invalid run")))
			case 7:
				for _, c := range rapid.SliceOfN(rapid.IntRange(0x80, 0xFF), 1, 6).Draw(t, "high bytes") {
					b.write([]byte{byte(c)})
				}
			default:
				b.writeRune(rapid.SampledFrom(textFormatRunes).Draw(t, "Format_Rune"))
			}
		}
		if tr != nil {
			for i := 0; i < len(b.in.data); {
				r, n := utf8.DecodeRune(b.in.data[i:])
				switch {
				case r == utf8.RuneError && n == 1:
					tr.seen("invalid byte")
				case r == utf8.RuneError:
					tr.seen("encoded U+FFFD")
				case r >= 0x80 && r <= 0x9F:
					tr.seen(termReachC1UTF8)
				}
				i += n
			}
		}
		return b.in
	})
}
