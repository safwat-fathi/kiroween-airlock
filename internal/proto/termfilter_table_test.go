package proto

import (
	"bytes"
	"strings"
	"testing"
)

// The TermFilter decision table for the ground, ESC and string states (Requirements 11 criterion 9, 12 and 13), the
// sweeps that try every byte in each state, and the tests of the Filter call itself (Requirement 11 criteria 1 to 3).

// termRow is one row of a decision table: the chunks that are given to one new TermFilter, one call each, and the
// concatenation of what the calls return.
type termRow struct {
	name   string
	want   string
	chunks []string
}

// trow builds a termRow. A row with one chunk is one call.
func trow(name, want string, chunks ...string) termRow {
	return termRow{name: name, want: want, chunks: chunks}
}

// joined returns the chunks of the row as one string.
func (r termRow) joined() string { return strings.Join(r.chunks, "") }

// termDropped returns the joined input of every row that emits nothing, in table order.
func termDropped(rows []termRow) []string {
	var out []string
	for _, r := range rows {
		if r.want == "" {
			out = append(out, r.joined())
		}
	}
	return out
}

// runTermRows runs every row three ways: with the chunks as given, with the whole input as one chunk, and with one byte per
// call. All three must give the row's result.
func runTermRows(t *testing.T, rows []termRow) {
	t.Helper()
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			var asGiven [][]byte
			var singles [][]byte
			for _, c := range r.chunks {
				asGiven = append(asGiven, []byte(c))
			}
			for i := 0; i < len(r.joined()); i++ {
				singles = append(singles, []byte{r.joined()[i]})
			}
			for how, chunks := range map[string][][]byte{"as given": asGiven, "one chunk": {[]byte(r.joined())}, "one byte per call": singles} {
				if got := termFilterChunks(chunks); string(got) != r.want {
					t.Errorf("%s: Filter(%q) = %q, want %q", how, r.chunks, got, r.want)
				}
			}
		})
	}
}

// termGroundRows are the rows for Requirement 12 (ground), Requirement 13 (ESC, ESC-intermediate, string, string-ESC) and
// the items of Requirement 11 criterion 9 that those requirements cover. A row with an empty result is a dropped input.
var termGroundRows = []termRow{
	// 12.1 and 12.2: what ground emits.
	trow("12.1 Printable_ASCII is emitted", "Hello, World ~ 0123 {}", "Hello, World ~ 0123 {}"),
	trow("12.1 SP and tilde are the ends of the range", " ~", " ~"),
	trow("12.2 every Allowed_C0 byte is emitted", "\a\b\t\n\v\f\r", "\a\b\t\n\v\f\r"),
	trow("12.2 CR LF is emitted", "a\r\nb", "a\r\nb"),

	// 12.3: ESC enters ESC and emits nothing.
	trow("12.3 a lone ESC emits nothing", "", "\x1b"),
	trow("12.3 text before and after a lone ESC at the end", "ab", "ab\x1b"),

	// 12.4: other C0 bytes and DEL.
	trow("12.4 NUL is dropped", "", "\x00"),
	trow("11.9 12.4 ENQ is dropped", "", "\x05"),
	trow("11.9 12.4 SO is dropped", "", "\x0e"),
	trow("11.9 12.4 SI is dropped", "", "\x0f"),
	trow("12.4 CAN in ground is dropped", "", "\x18"),
	trow("12.4 SUB in ground is dropped", "", "\x1a"),
	trow("11.9 12.4 DEL is dropped", "", "\x7f"),
	trow("12.4 C0 bytes between text are dropped", "ab", "a\x01\x02\x03b"),
	trow("12.4 0x1C to 0x1F are dropped", "", "\x1c\x1d\x1e\x1f"),

	// 12.5: valid encodings of U+00A0 and above are emitted whole.
	trow("12.5 U+00A0 is the lowest scalar value that is emitted", "\xc2\xa0", "\xc2\xa0"),
	trow("12.5 a two-byte encoding", "caf\xc3\xa9", "caf\xc3\xa9"),
	trow("12.5 a three-byte encoding", "\xe2\x82\xac", "\xe2\x82\xac"),
	trow("12.5 a four-byte encoding", "\xf0\x9f\x98\x80", "\xf0\x9f\x98\x80"),
	trow("12.5 the highest scalar value, U+10FFFF", "\xf4\x8f\xbf\xbf", "\xf4\x8f\xbf\xbf"),
	trow("12.5 U+FFFD, encoded, is a scalar value", "\xef\xbf\xbd", "\xef\xbf\xbd"),
	trow("12.5 a Format_Rune, U+202E, is emitted", "\xe2\x80\xae", "\xe2\x80\xae"),
	trow("12.5 a Format_Rune, U+200B, is emitted", "\xe2\x80\x8b", "\xe2\x80\x8b"),
	trow("12.5 a Format_Rune, U+FEFF, is emitted", "\xef\xbb\xbf", "\xef\xbb\xbf"),
	trow("12.5 a Format_Rune of the supplementary plane, U+E0001, is emitted", "\xf3\xa0\x80\x81", "\xf3\xa0\x80\x81"),
	trow("12.5 an encoding split after its first byte", "\xe2\x82\xac", "\xe2", "\x82\xac"),
	trow("12.5 an encoding split after its second byte", "\xe2\x82\xac", "\xe2\x82", "\xac"),
	trow("12.5 a four-byte encoding in four calls", "\xf0\x9f\x98\x80", "\xf0", "\x9f", "\x98", "\x80"),
	trow("12.5 text, an encoding split across calls, and text", "a\xc3\xa9b", "a\xc3", "\xa9b"),
	trow("12.5 an encoding left unfinished emits nothing", "", "\xe2\x82"),

	// 12.6: U+0080 to U+009F as C2 80 to C2 9F are dropped whole.
	trow("12.6 U+0080 as C2 80 is dropped", "", "\xc2\x80"),
	trow("11.9 12.6 U+009B as C2 9B is dropped", "", "\xc2\x9b"),
	trow("12.6 U+009F as C2 9F is dropped", "", "\xc2\x9f"),
	trow("12.6 U+0085 as C2 85 is dropped", "", "\xc2\x85"),
	trow("12.6 C2 9B split across calls is dropped", "", "\xc2", "\x9b"),
	trow("12.6 C2 9B between text", "ab", "a\xc2\x9bb"),
	trow("12.6 U+009F is dropped and U+00A0 is not", "\xc2\xa0", "\xc2\x9f\xc2\xa0"),

	// 12.7: bytes that are not part of a valid encoding.
	trow("12.7 a raw 0x80 is dropped", "", "\x80"),
	trow("11.9 12.7 a raw 0x9B is dropped", "", "\x9b"),
	trow("12.7 a raw 0x9F is dropped", "", "\x9f"),
	trow("12.7 a stray continuation byte is dropped", "", "\xbf"),
	trow("12.7 an overlong two-byte encoding, C0 80, is dropped", "", "\xc0\x80"),
	trow("12.7 an overlong two-byte encoding, C1 BF, is dropped", "", "\xc1\xbf"),
	trow("12.7 an overlong three-byte encoding is dropped", "", "\xe0\x80\x80"),
	trow("12.7 a surrogate encoding is dropped", "", "\xed\xa0\x80"),
	trow("12.7 an encoding above U+10FFFF is dropped", "", "\xf4\x90\x80\x80"),
	trow("12.7 byte F5 is dropped", "", "\xf5"),
	trow("12.7 byte F8 and its continuation bytes are dropped", "", "\xf8\x88\x80\x80\x80"),
	trow("12.7 byte FF is dropped", "", "\xff"),
	trow("12.7 byte FE is dropped", "", "\xfe"),
	trow("12.7 invalid bytes between text", "ab", "a\xffb"),

	// 12.8: a byte that cannot continue the held bytes.
	trow("12.8 a held lead byte and ASCII: the held byte is dropped", "A", "\xe2", "A"),
	trow("12.8 a held encoding cut by ESC: the held bytes are dropped", "\x1b7", "\xe2\x82", "\x1b7"),
	trow("12.8 a held lead byte and a lead byte: the second starts again", "\xe2\x82\xac", "\xe2", "\xe2\x82\xac"),
	trow("12.8 a held encoding cut by BEL", "\a", "\xf0\x9f", "\a"),
	trow("12.8 a held encoding cut by NUL is dropped with it", "", "\xe2\x82", "\x00"),
	trow("12.8 a held encoding cut by a continuation that is invalid there", "", "\xed", "\xa0\x80"),
	trow("12.8 a held C2 and a byte of 0x80 to 0xBF is still one encoding", "\xc2\xa0", "\xc2", "\xa0"),
	trow("12.8 a held lead byte, a lead byte and a continuation byte", "\xc3\xa9", "\xc3", "\xc3\xa9"),

	// 12.9: the same judgment as unicode/utf8 at the edges.
	trow("12.9 U+0800, the lowest three-byte scalar value", "\xe0\xa0\x80", "\xe0\xa0\x80"),
	trow("12.9 U+D7FF, just below the surrogates", "\xed\x9f\xbf", "\xed\x9f\xbf"),
	trow("12.9 U+E000, just above the surrogates", "\xee\x80\x80", "\xee\x80\x80"),
	trow("12.9 U+10000, the lowest four-byte scalar value", "\xf0\x90\x80\x80", "\xf0\x90\x80\x80"),
	trow("12.9 F0 80 80 80 is overlong", "", "\xf0\x80\x80\x80"),

	// 13.1: ESC and an ESC_Final.
	trow("13.1 ESC 7", "\x1b7", "\x1b7"),
	trow("13.1 ESC 8", "\x1b8", "\x1b8"),
	trow("13.1 ESC =", "\x1b=", "\x1b="),
	trow("13.1 ESC >", "\x1b>", "\x1b>"),
	trow("13.1 ESC D", "\x1bD", "\x1bD"),
	trow("13.1 ESC E", "\x1bE", "\x1bE"),
	trow("13.1 ESC M", "\x1bM", "\x1bM"),
	trow("13.1 an ESC_Final split across calls", "\x1bM", "\x1b", "M"),
	trow("13.1 text around ESC 7", "a\x1b7b", "a\x1b7b"),

	// 13.2: ESC [ enters CSI and emits nothing.
	trow("13.2 ESC [ alone emits nothing", "", "\x1b["),
	trow("13.2 ESC [ and a final that is allowed", "\x1b[A", "\x1b[A"),

	// 13.3 and 13.8 to 13.10: strings.
	trow("11.9 13.3 13.10 an OSC string ended by BEL", "", "\x1b]0;title\a"),
	trow("11.9 13.3 13.10 an OSC string ended by ESC backslash", "", "\x1b]0;title\x1b\\"),
	trow("11.9 13.10 an OSC 52 clipboard write", "", "\x1b]52;c;SGVsbG8=\a"),
	trow("13.10 an OSC 8 hyperlink drops the whole link markup and keeps the link text", "link", "\x1b]8;;http://example.test/\alink\x1b]8;;\a"),
	trow("11.9 13.3 13.10 a DCS string", "", "\x1bP1$r0m\x1b\\"),
	trow("11.9 13.3 13.10 an APC string", "", "\x1b_Gf=24,s=1,v=1;AAAA\x1b\\"),
	trow("11.9 13.3 13.10 a PM string", "", "\x1b^private\x1b\\"),
	trow("11.9 13.3 13.10 a SOS string", "", "\x1bXstart of string\x1b\\"),
	trow("13.3 a string with no terminator emits nothing", "", "\x1b]0;never ended"),
	trow("13.8 BEL ends a string and enters ground", "A", "\x1b]0;t\aA"),
	trow("13.8 CAN ends a string and is dropped", "A", "\x1b]0;t\x18A"),
	trow("13.8 SUB ends a string and is dropped", "A", "\x1b]0;t\x1aA"),
	trow("13.8 every byte of a string is dropped, bytes of every class", "A", "\x1b]\x00\x01\x7f\x80\x9b\x9c\xff\xc3\xa9 ~[;\\\x1b\\A"),
	trow("13.8 a raw 0x9C is not a terminator", "", "\x1b]0;a\x9cb"),
	trow("13.8 ESC enters string-ESC", "", "\x1b]0;a\x1b"),
	trow("13.8 a string split across calls", "A", "\x1b]0;ti", "tle\x07A"),
	trow("13.9 ESC backslash ends the string", "B", "\x1b]0;a\x1b\\B"),
	trow("13.9 a byte after ESC is processed as in ESC: an ESC_Final", "\x1b7B", "\x1b]0;a\x1b7B"),
	trow("13.9 a byte after ESC is processed as in ESC: [ opens a CSI", "\x1b[1mB", "\x1b]0;a\x1b[1mB"),
	trow("13.9 a byte after ESC is processed as in ESC: another ESC", "B", "\x1b]0;a\x1b\x1b\\B"),
	trow("13.9 a byte after ESC is processed as in ESC: c", "B", "\x1b]0;a\x1bcB"),
	trow("13.9 a byte after ESC is processed as in ESC: CAN", "B", "\x1b]0;a\x1b\x18B"),
	trow("13.9 a byte after ESC is processed as in ESC: BEL goes to ground", "\aB", "\x1b]0;a\x1b\aB"),
	trow("13.9 a byte after ESC is processed as in ESC: an intermediate byte", "", "\x1b]0;a\x1b(B"),
	trow("13.9 a byte after ESC is processed as in ESC: a new string", "C", "\x1b]0;a\x1b]1;b\aC"),

	// 13.4 and 13.7: ESC-intermediate.
	trow("11.9 13.4 13.7 ESC ( B, a charset designation", "", "\x1b(B"),
	trow("13.4 ESC ( alone emits nothing", "", "\x1b("),
	trow("13.4 ESC # 8", "", "\x1b#8"),
	trow("13.4 ESC % G", "", "\x1b%G"),
	trow("13.7 two intermediate bytes stay in ESC-intermediate", "", "\x1b !F"),
	trow("13.7 a final byte of 0x30 to 0x7E ends the sequence and enters ground", "A", "\x1b(BA"),
	trow("13.7 ESC restarts: an ESC_Final follows", "\x1b7", "\x1b(\x1b7"),
	trow("13.7 CAN ends the sequence and is dropped", "A", "\x1b(\x18A"),
	trow("13.7 SUB ends the sequence and is dropped", "A", "\x1b(\x1aA"),
	trow("13.7 BEL ends the sequence and goes to ground", "\aA", "\x1b(\aA"),
	trow("13.7 NUL ends the sequence and is dropped in ground", "A", "\x1b(\x00A"),
	trow("13.7 DEL ends the sequence and is dropped in ground", "A", "\x1b(\x7fA"),
	trow("13.7 an encoding follows: it goes to ground", "\xc3\xa9", "\x1b(\xc3\xa9"),
	trow("13.7 a split ESC ( B", "A", "\x1b", "(", "B", "A"),

	// 13.5: other ESC finals are dropped with the ESC.
	trow("11.9 13.5 ESC c is dropped", "", "\x1bc"),
	trow("13.5 ESC c and text", "A", "\x1bcA"),
	trow("13.5 ESC Z is dropped", "", "\x1bZ"),
	trow("13.5 ESC N is dropped", "", "\x1bN"),
	trow("13.5 ESC O is dropped", "", "\x1bO"),
	trow("13.5 ESC backslash is dropped", "", "\x1b\\"),
	trow("13.5 ESC 0 and ESC ~ are dropped", "", "\x1b0\x1b~"),
	trow("13.5 ESC 6 is dropped", "", "\x1b6"),

	// 13.6: ESC in ESC and the other bytes.
	trow("13.6 ESC ESC 7: the earlier ESC is dropped and the second stays", "\x1b7", "\x1b\x1b7"),
	trow("13.6 ESC ESC c: the second ESC and c are dropped", "", "\x1b\x1bc"),
	trow("13.6 ESC CAN drops both bytes", "A", "\x1b\x18A"),
	trow("13.6 ESC SUB drops both bytes", "A", "\x1b\x1aA"),
	trow("13.6 ESC BEL: BEL goes to ground and is emitted", "\aA", "\x1b\aA"),
	trow("13.6 ESC LF: LF goes to ground and is emitted", "\nA", "\x1b\nA"),
	trow("13.6 ESC NUL: NUL goes to ground and is dropped", "A", "\x1b\x00A"),
	trow("13.6 ESC DEL", "A", "\x1b\x7fA"),
	trow("13.6 ESC and a raw high byte", "A", "\x1b\x9bA"),
	trow("13.6 ESC and an encoding: the encoding goes to ground", "\xc3\xa9", "\x1b\xc3\xa9"),
	trow("13.6 ESC and C2 9B: the encoding goes to ground and is dropped", "", "\x1b\xc2\x9b"),

	// CAN and SUB in every state (Requirement 11 criterion 9 and Requirements 12 to 14).
	trow("12.4 13.6 13.7 13.8 14.3 CAN in ground, ESC, ESC-intermediate, CSI, string and string-ESC", "ZZZZZZ", "\x18Z", "\x1b\x18Z", "\x1b(\x18Z", "\x1b[1\x18Z", "\x1b]a\x18Z", "\x1b]a\x1b\x18Z"),
	trow("12.4 13.6 13.7 13.8 14.3 SUB in ground, ESC, ESC-intermediate, CSI, string and string-ESC", "ZZZZZZ", "\x1aZ", "\x1b\x1aZ", "\x1b(\x1aZ", "\x1b[1\x1aZ", "\x1b]a\x1aZ", "\x1b]a\x1b\x1aZ"),
	trow("13.6 CAN after ESC emits nothing", "", "\x1b\x18"),
	trow("13.7 CAN after ESC-intermediate emits nothing", "", "\x1b(\x18"),
	trow("14.3 CAN in a CSI emits nothing", "", "\x1b[1\x18"),
	trow("13.8 CAN in a string emits nothing", "", "\x1b]a\x18"),
	trow("13.9 CAN after the ESC of a string emits nothing", "", "\x1b]a\x1b\x18"),
	trow("13.6 SUB after ESC emits nothing", "", "\x1b\x1a"),
	trow("14.3 SUB in a CSI emits nothing", "", "\x1b[1\x1a"),
}

// termGroundTableDropped are the dropped inputs of termGroundRows. They are seeds of FuzzTermFilter.
var termGroundTableDropped = termDropped(termGroundRows)

func TestTermFilterGroundEscStringTable(t *testing.T) { runTermRows(t, termGroundRows) }

// termExpectGround is what a new filter emits for the single byte b: Printable_ASCII and Allowed_C0 bytes pass.
func termExpectGround(b byte) string {
	if (b >= 0x20 && b <= 0x7E) || (b >= 0x07 && b <= 0x0D) {
		return string([]byte{b})
	}
	return ""
}

// TestTermFilterEveryByteInGround tries all 256 bytes, one on its own in ground (Requirement 12 criteria 1 to 4 and 7).
func TestTermFilterEveryByteInGround(t *testing.T) {
	for b := 0; b < 256; b++ {
		want := termExpectGround(byte(b))
		if b == 0x1B {
			want = "" // enters ESC and emits nothing
		}
		if got := NewTermFilter().Filter([]byte{byte(b)}); string(got) != want {
			t.Errorf("Filter(%#02x) = %q, want %q", b, got, want)
		}
	}
}

// TestTermFilterEveryByteAfterIntroducer sends every byte b in each of the states that follow an introducer, followed by "A",
// and checks the result against what Requirements 13 and 14 say for that state and byte. The expected values are written from
// the criteria and use none of the filter's code.
func TestTermFilterEveryByteAfterIntroducer(t *testing.T) {
	// afterESC is the result for "ESC b A" and for "ESC ] ESC b A" (string-ESC treats b as in ESC).
	afterESC := func(b byte) string {
		switch {
		case strings.IndexByte("78=>DEM", b) >= 0:
			return "\x1b" + string([]byte{b}) + "A" // 13.1: ESC and the final are emitted
		case b == '[':
			return "\x1b[A" // 13.2: CSI, and A is an allowed final
		case strings.IndexByte("]P_^X", b) >= 0:
			return "" // 13.3: a string takes the A
		case b >= 0x20 && b <= 0x2F:
			return "" // 13.4: ESC-intermediate takes the A as its final byte
		case b >= 0x30 && b <= 0x7E:
			return "A" // 13.5
		case b == 0x1B:
			return "" // 13.6: stays in ESC, and A is dropped with the ESC
		case b == 0x18 || b == 0x1A:
			return "A" // 13.6
		}
		return termExpectGround(b) + "A" // 13.6: any other byte is processed in ground
	}
	t.Run("ESC", func(t *testing.T) {
		for b := 0; b < 256; b++ {
			got := NewTermFilter().Filter([]byte{0x1B, byte(b), 'A'})
			if want := afterESC(byte(b)); string(got) != want {
				t.Errorf("Filter(ESC %#02x A) = %q, want %q", b, got, want)
			}
		}
	})
	t.Run("string-ESC", func(t *testing.T) {
		for b := 0; b < 256; b++ {
			got := NewTermFilter().Filter([]byte{0x1B, ']', 0x1B, byte(b), 'A'})
			if want := afterESC(byte(b)); string(got) != want { // 13.9: the byte is processed as in ESC
				t.Errorf("Filter(ESC ] ESC %#02x A) = %q, want %q", b, got, want)
			}
		}
	})
	t.Run("ESC-intermediate", func(t *testing.T) {
		for b := 0; b < 256; b++ {
			var want string
			switch {
			case b >= 0x20 && b <= 0x2F:
				want = "" // stays; A is the final byte and ends the sequence
			case b >= 0x30 && b <= 0x7E:
				want = "A" // 13.7: dropped, ground
			case b == 0x1B:
				want = "" // 13.7: enters ESC, and A is dropped with it
			case b == 0x18 || b == 0x1A:
				want = "A"
			default:
				want = termExpectGround(byte(b)) + "A"
			}
			got := NewTermFilter().Filter([]byte{0x1B, '(', byte(b), 'A'})
			if string(got) != want {
				t.Errorf("Filter(ESC ( %#02x A) = %q, want %q", b, got, want)
			}
		}
	})
	t.Run("string", func(t *testing.T) {
		for b := 0; b < 256; b++ {
			var want string
			switch b {
			case 0x07, 0x18, 0x1A:
				want = "A" // 13.8
			default:
				want = "" // every other byte is dropped, ESC enters string-ESC and A ends the string
			}
			got := NewTermFilter().Filter([]byte{0x1B, ']', byte(b), 'A'})
			if string(got) != want {
				t.Errorf("Filter(ESC ] %#02x A) = %q, want %q", b, got, want)
			}
		}
	})
	t.Run("CSI", func(t *testing.T) {
		allowedFinal := func(f byte) bool { return strings.IndexByte("@ABCDEFGHIJKLMPXZ\\adefmrsubST", f) >= 0 } // with an empty body
		for b := 0; b < 256; b++ {
			var want string
			switch {
			case b >= 0x30 && b <= 0x3B:
				want = "\x1b[" + string([]byte{byte(b)}) + "A" // a parameter byte, and A is a safe final
			case b >= 0x3C && b <= 0x3F:
				want = "" // a Private_Marker, and A is not allowed with one
			case b >= 0x20 && b <= 0x2F:
				want = "" // an intermediate byte, and A is not allowed with one
			case b >= 0x40 && b <= 0x7E:
				want = "A" // a sequence with no body and a final byte that is not allowed, then A in ground
				if allowedFinal(byte(b)) {
					want = "\x1b[" + string([]byte{byte(b)}) + "A"
				}
			case b == 0x1B:
				want = "" // 14.3: ESC drops the sequence and enters ESC, where A is dropped
			case b == 0x18 || b == 0x1A:
				want = "A"
			default:
				want = termExpectGround(byte(b)) + "A" // 14.3: any other byte is processed in ground
			}
			got := NewTermFilter().Filter([]byte{0x1B, '[', byte(b), 'A'})
			if string(got) != want {
				t.Errorf("Filter(ESC [ %#02x A) = %q, want %q", b, got, want)
			}
		}
	})
}

// TestNewTermFilterIsGround checks Requirement 11 criterion 1: a new filter is in ground and holds no byte.
func TestNewTermFilterIsGround(t *testing.T) {
	f := NewTermFilter()
	if f.state != stGround || f.nheld != 0 || len(f.csiBody) != 0 || f.csiDrop {
		t.Fatalf("a new TermFilter is not in ground with no held byte: %+v", f)
	}
	if got := f.Filter(nil); len(got) != 0 {
		t.Fatalf("a new TermFilter returned %q for no input", got)
	}
}

// TestTermFilterEmitsOnlyWhenComplete checks Requirement 11 criteria 2 and 3: a sequence or an encoding is emitted by the call
// that completes it, in one piece, and nothing is emitted for it before.
func TestTermFilterEmitsOnlyWhenComplete(t *testing.T) {
	tests := []struct {
		name   string
		calls  []string
		result []string // what each call returns
	}{
		{"a CSI sequence in three calls", []string{"\x1b", "[3", "1m"}, []string{"", "", "\x1b[31m"}},
		{"a CSI sequence in single bytes", []string{"\x1b", "[", "3", "1", "m"}, []string{"", "", "", "", "\x1b[31m"}},
		{"text before a sequence is emitted at once", []string{"ab\x1b[", "1mcd"}, []string{"ab", "\x1b[1mcd"}},
		{"an ESC sequence in two calls", []string{"\x1b", "7"}, []string{"", "\x1b7"}},
		{"an encoding in two calls", []string{"x\xe2", "\x82\xacy"}, []string{"x", "\xe2\x82\xacy"}},
		{"an encoding in four calls", []string{"\xf0", "\x9f", "\x98", "\x80"}, []string{"", "", "", "\xf0\x9f\x98\x80"}},
		{"a private-mode sequence", []string{"\x1b[?10", "49h"}, []string{"", "\x1b[?1049h"}},
		{"a dropped sequence emits nothing at any call", []string{"\x1b[6", "n"}, []string{"", ""}},
		{"a string in two calls emits nothing", []string{"\x1b]0;a", "\x07"}, []string{"", ""}},
		{"a sequence cut and then abandoned by CAN", []string{"\x1b[1", "\x18"}, []string{"", ""}},
		{"a sequence that ends in a dropped final and text", []string{"\x1b[6n", "ok"}, []string{"", "ok"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := NewTermFilter()
			for i, c := range tc.calls {
				if got := f.Filter([]byte(c)); string(got) != tc.result[i] {
					t.Errorf("call %d Filter(%q) = %q, want %q", i+1, c, got, tc.result[i])
				}
			}
		})
	}
}

// TestTermFilterZeroLengthChunk checks that a chunk of 0 bytes returns no byte, in every state, and does not change what the
// next bytes do (Requirement 11 criterion 2).
func TestTermFilterZeroLengthChunk(t *testing.T) {
	prefixes := []struct{ name, in, rest, want string }{
		{"ground", "", "ab", "ab"},
		{"ESC", "\x1b", "7", "\x1b7"},
		{"ESC-intermediate", "\x1b(", "BA", "A"},
		{"CSI", "\x1b[3", "1m", "\x1b[31m"},
		{"dropped CSI", "\x1b[>", "cA", "A"},
		{"string", "\x1b]0;t", "\aA", "A"},
		{"string-ESC", "\x1b]0;t\x1b", "\\A", "A"},
		{"held UTF-8", "\xe2\x82", "\xac", "\xe2\x82\xac"},
	}
	for _, p := range prefixes {
		t.Run(p.name, func(t *testing.T) {
			f := NewTermFilter()
			f.Filter([]byte(p.in))
			for _, empty := range [][]byte{nil, {}, make([]byte, 0, 8)} {
				if got := f.Filter(empty); len(got) != 0 {
					t.Fatalf("Filter of an empty chunk returned %q", got)
				}
			}
			if got := f.Filter([]byte(p.rest)); string(got) != p.want {
				t.Fatalf("after the empty chunks, Filter(%q) = %q, want %q", p.rest, got, p.want)
			}
		})
	}
}

// TestTermFilterNeverAliasesTheChunk checks that Filter returns a new slice: it is not the chunk, it does not share the
// chunk's array, and changing the chunk afterwards does not change an earlier result. It also checks that a filter does not
// keep the chunk: bytes it held from an earlier call are not changed when the caller reuses the chunk's array.
func TestTermFilterNeverAliasesTheChunk(t *testing.T) {
	t.Run("the result is a new slice", func(t *testing.T) {
		chunk := []byte("plain text\x1b[1m\xc3\xa9")
		orig := bytes.Clone(chunk)
		out := NewTermFilter().Filter(chunk)
		if !bytes.Equal(out, orig) {
			t.Fatalf("Filter(%q) = %q, want the text unchanged", chunk, out)
		}
		if &out[0] == &chunk[0] {
			t.Fatal("the result shares its first byte with the chunk")
		}
		for i := range chunk {
			chunk[i] = '#'
		}
		if !bytes.Equal(out, orig) {
			t.Fatalf("changing the chunk changed the result to %q", out)
		}
		for i := range out {
			out[i] = '!'
		}
		if bytes.Contains(chunk, []byte("!")) {
			t.Fatal("changing the result changed the chunk")
		}
	})
	t.Run("a chunk that is dropped whole gives an empty result", func(t *testing.T) {
		out := NewTermFilter().Filter([]byte("\x1b]0;t\a"))
		if len(out) != 0 {
			t.Fatalf("got %q", out)
		}
	})
	t.Run("the filter does not keep the chunk", func(t *testing.T) {
		f := NewTermFilter()
		chunk := []byte("\x1b[3")
		if out := f.Filter(chunk); len(out) != 0 {
			t.Fatalf("got %q", out)
		}
		copy(chunk, "\x1b]9")
		if out := f.Filter([]byte("1m")); string(out) != "\x1b[31m" {
			t.Fatalf("the filter used the changed chunk: got %q", out)
		}
		g := NewTermFilter()
		utf := []byte("\xe2\x82")
		g.Filter(utf)
		copy(utf, "zz")
		if out := g.Filter([]byte("\xac")); string(out) != "\xe2\x82\xac" {
			t.Fatalf("the filter used the changed chunk: got %q", out)
		}
	})
}

// TestTermFilterStringSequencesAnyLength checks Requirement 13 criterion 10: an OSC, DCS, APC, PM or SOS string of any length
// is dropped in full, with every terminator, in one call and in calls of 4,096 bytes.
func TestTermFilterStringSequencesAnyLength(t *testing.T) {
	terminators := map[string]string{"BEL": "\a", "ESC backslash": "\x1b\\", "CAN": "\x18", "SUB": "\x1a"}
	for _, intro := range []string{"]", "P", "_", "^", "X"} {
		for name, term := range terminators {
			t.Run(intro+" "+name, func(t *testing.T) {
				body := bytes.Repeat([]byte("0123456789abcdef\x00\x7f\x80\xff[;"), (1<<20)/24)
				in := append(append([]byte("\x1b"+intro), body...), term+"Z"...)
				if got := NewTermFilter().Filter(in); string(got) != "Z" {
					t.Fatalf("one call: got %d bytes %.20q, want Z", len(got), got)
				}
				f := NewTermFilter()
				var got []byte
				for len(in) > 0 {
					n := min(4096, len(in))
					got = append(got, f.Filter(in[:n])...)
					in = in[n:]
				}
				if string(got) != "Z" {
					t.Fatalf("4,096-byte calls: got %d bytes %.20q, want Z", len(got), got)
				}
			})
		}
	}
}
