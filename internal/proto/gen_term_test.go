package proto

import (
	"bytes"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Terminal byte-string generators and oracle helpers shared by the TermFilter tests (tasks 9.4 to 9.17).
//
// What is here:
//
//	genTermInput      a byte string built from pieces, with the byte ranges of the multi-byte encodings in it
//	genTermChunks     a partition of such a string into chunks of 0 or more bytes
//	genTermCase       both together
//	genTermCSI        one complete CSI sequence of any shape, with the verdict of termCSIExpected
//	termCSIExpected   the CSI allow-list, written from Requirement 14 criteria 5 to 10, not from csiAllowed
//	termFilterWhole, termFilterChunks   run a new TermFilter over a string
//
// Every piece that a generator emits, except the optional last one, leaves a TermFilter in the ground state: a CSI sequence
// ends with its final byte, a string ends with its terminator, an ESC sequence is complete. So each piece starts in ground
// whatever the pieces before it were, and a label that a piece earns (an allowed CSI sequence, a string sequence, an
// encoding that a chunk boundary cuts) is true of the whole string. The last piece may be cut short, to reach the states in
// which a filter holds bytes between calls.

// Labels for reachTracker (Requirement 16 criterion 5): the cases that the TermFilter properties must reach.
const (
	termReachAllowedCSI  = "allowed CSI"
	termReachPrivateDrop = "CSI dropped for Private_Marker"
	termReachString      = "string sequence"
	termReachOverCap     = "CSI body over cap"
	termReachSplitUTF8   = "UTF-8 split across chunks"
	termReachC1UTF8      = "C1 in UTF-8"
)

// termReachLabels are the six labels that the properties of Requirement 11 require.
var termReachLabels = []string{termReachAllowedCSI, termReachPrivateDrop, termReachString, termReachOverCap, termReachSplitUTF8, termReachC1UTF8}

// termPrivateModes is the list of the 16 Allowed_Private_Modes, as the glossary gives it. It is test-local on purpose.
var termPrivateModes = []string{"1", "7", "12", "25", "47", "1000", "1002", "1003", "1004", "1006", "1047", "1048", "1049", "2004", "2026", "2027"}

// termSafeFinals are the Safe_CSI_Finals of the glossary.
const termSafeFinals = "@ABCDEFGHIJKLMPXZ\\adefmrsu"

// termMarkers are the Private_Markers.
const termMarkers = "<=>?"

// termCSIExpected decides whether the CSI sequence "ESC [ body final" is allowed, from Requirement 14 criteria 5 to 10. body
// holds the bytes between "ESC [" and final, each of 0x20 to 0x3F. It does not call csiAllowed and shares nothing with it.
func termCSIExpected(body []byte, final byte) bool {
	if len(body) > 64 { // criteria 2 and 12: a longer body is dropped through its final byte
		return false
	}
	i := 0
	for i < len(body) && body[i] >= 0x30 && body[i] <= 0x3F {
		i++
	}
	params, inter := body[:i], body[i:]
	for _, c := range inter {
		if c < 0x20 || c > 0x2F { // a parameter byte after an intermediate byte (criterion 2)
			return false
		}
	}
	switch final {
	case 'q': // criterion 8
		return string(inter) == " " && termDigits(params)
	case 'h', 'l': // criterion 9
		return len(inter) == 0 && termPrivateModeList(params)
	}
	if len(inter) > 0 || bytes.ContainsAny(params, termMarkers) {
		return false // criteria 5 to 7 allow no intermediate byte and no Private_Marker
	}
	switch final {
	case 'S', 'T': // criterion 6
		return len(params) <= 6 && !bytes.ContainsAny(params, ";:")
	case 'b': // criterion 7
		return len(params) <= 4
	}
	return strings.IndexByte(termSafeFinals, final) >= 0 // criterion 5
}

// termDigits reports whether b is zero or more decimal digits.
func termDigits(b []byte) bool {
	for _, c := range b {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// termPrivateModeList reports whether params is "?" and then one or more items separated by ";", each exactly the text of an
// Allowed_Private_Mode.
func termPrivateModeList(params []byte) bool {
	if len(params) == 0 || params[0] != '?' {
		return false
	}
	for _, item := range strings.Split(string(params[1:]), ";") {
		if !slices.Contains(termPrivateModes, item) {
			return false
		}
	}
	return true
}

// termCSI is one complete CSI sequence and the verdict of termCSIExpected on it.
type termCSI struct {
	seq     []byte // ESC [ body final
	body    []byte
	final   byte
	allowed bool
}

// termLabels returns the labels that the sequence earns. A sequence is "dropped for a Private_Marker" when it holds one, is
// dropped, and would be allowed without its Private_Markers.
func (c termCSI) termLabels() []string {
	var out []string
	if c.allowed {
		out = append(out, termReachAllowedCSI)
	}
	if len(c.body) > 64 {
		out = append(out, termReachOverCap)
	}
	if !c.allowed && bytes.ContainsAny(c.body, termMarkers) {
		stripped := bytes.Map(func(r rune) rune {
			if strings.ContainsRune(termMarkers, r) {
				return -1
			}
			return r
		}, c.body)
		if termCSIExpected(stripped, c.final) {
			out = append(out, termReachPrivateDrop)
		}
	}
	return out
}

func newTermCSI(body []byte, final byte) termCSI {
	seq := append([]byte{0x1B, '['}, body...)
	seq = append(seq, final)
	return termCSI{seq: seq, body: body, final: final, allowed: termCSIExpected(body, final)}
}

// termBytes draws between lo and hi bytes from alphabet.
func termBytes(t *rapid.T, name string, lo, hi int, alphabet string) []byte {
	return rapid.SliceOfN(rapid.SampledFrom([]byte(alphabet)), lo, hi).Draw(t, name)
}

// genTermCSI draws one complete CSI sequence. The shapes are: a safe final; S or T; b; q; a private-mode list, valid or not; a
// Private_Marker with another final; intermediate bytes; a body of 62 to 70 bytes; random bytes; and a fixed list of the
// sequences that real programs and probes send.
func genTermCSI() *rapid.Generator[termCSI] {
	const paramAlphabet = "0123456789;:"
	finals := "cumqnthlpSTb@HdJKmrsA"
	return rapid.Custom(func(t *rapid.T) termCSI {
		var body []byte
		var final byte
		switch rapid.IntRange(0, 11).Draw(t, "CSI shape") {
		case 0:
			body = termBytes(t, "params", 0, 12, paramAlphabet)
			final = rapid.SampledFrom([]byte(termSafeFinals)).Draw(t, "safe final")
		case 1:
			body = termBytes(t, "params", 0, 8, "0123456789;:")
			final = rapid.SampledFrom([]byte("ST")).Draw(t, "S or T")
		case 2:
			body = termBytes(t, "params", 0, 6, paramAlphabet)
			final = 'b'
		case 3:
			body = append(termBytes(t, "digits", 0, 4, "0123456789"), ' ')
			if rapid.IntRange(0, 3).Draw(t, "spoil q") == 0 {
				body = append(body, termBytes(t, "extra", 1, 2, " ;$!")...)
			}
			final = 'q'
		case 4:
			items := make([]string, rapid.IntRange(1, 4).Draw(t, "items"))
			for i := range items {
				items[i] = rapid.SampledFrom(termPrivateModes).Draw(t, "mode")
			}
			if rapid.IntRange(0, 2).Draw(t, "spoil list") == 0 {
				bad := rapid.SampledFrom([]string{"", "0", "01", "+1", "-1", "9", "1049:", "12 ", "999999", " 7", "007", "1.5"}).Draw(t, "bad item")
				items[rapid.IntRange(0, len(items)-1).Draw(t, "bad at")] = bad
			}
			body = []byte("?" + strings.Join(items, ";"))
			if rapid.IntRange(0, 5).Draw(t, "marker position") == 0 {
				body = append([]byte("1"), body...)
			}
			final = rapid.SampledFrom([]byte("hl")).Draw(t, "h or l")
		case 5:
			body = append([]byte{rapid.SampledFrom([]byte(termMarkers)).Draw(t, "marker")}, termBytes(t, "params", 0, 6, "0123456789;")...)
			final = rapid.SampledFrom([]byte(finals)).Draw(t, "final")
		case 6:
			body = append(termBytes(t, "params", 0, 3, "0123456789;"), termBytes(t, "intermediates", 1, 2, " !\"#$%&'()*+,-./")...)
			final = byte(rapid.IntRange(0x40, 0x7E).Draw(t, "final"))
		case 7:
			n := rapid.SampledFrom([]int{62, 63, 64, 65, 66, 70}).Draw(t, "body length")
			for len(body) < n {
				body = append(body, rapid.SampledFrom([]byte("0123456789;")).Draw(t, "param"))
			}
			final = rapid.SampledFrom([]byte("mHAdhb")).Draw(t, "final")
		case 8:
			// any bytes of 0x20 to 0x3F in any order: a parameter byte may follow an intermediate byte
			for _, c := range rapid.SliceOfN(rapid.IntRange(0x20, 0x3F), 0, 70).Draw(t, "random body") {
				body = append(body, byte(c))
			}
			final = byte(rapid.IntRange(0x40, 0x7E).Draw(t, "final"))
		case 9:
			// the same, with the bytes in the order that the grammar has: parameters, then intermediates
			for _, c := range rapid.SliceOfN(rapid.IntRange(0x30, 0x3F), 0, 20).Draw(t, "ordered params") {
				body = append(body, byte(c))
			}
			for _, c := range rapid.SliceOfN(rapid.IntRange(0x20, 0x2F), 0, 2).Draw(t, "ordered intermediates") {
				body = append(body, byte(c))
			}
			final = byte(rapid.IntRange(0x40, 0x7E).Draw(t, "final"))
		default:
			seq := rapid.SampledFrom(termKnownCSI).Draw(t, "known sequence")
			body, final = []byte(seq[2:len(seq)-1]), seq[len(seq)-1]
		}
		for _, c := range body {
			if c < 0x20 || c > 0x3F {
				t.Fatalf("generator error: body byte %#02x is not a parameter or intermediate byte", c)
			}
		}
		if final < 0x40 || final > 0x7E {
			t.Fatalf("generator error: final byte %#02x is not a final byte", final)
		}
		return newTermCSI(body, final)
	})
}

// termKnownCSI are sequences that full-screen programs send and that terminals are probed with.
var termKnownCSI = []string{
	"\x1b[31m", "\x1b[0m", "\x1b[m", "\x1b[2J", "\x1b[H", "\x1b[1;1H", "\x1b[K", "\x1b[3J", "\x1b[38;5;196m", "\x1b[38:2::1:2:3m",
	"\x1b[?25l", "\x1b[?25h", "\x1b[?1049h", "\x1b[?1049l", "\x1b[?2004h", "\x1b[?1000;1006h", "\x1b[ q", "\x1b[2 q", "\x1b[5S", "\x1b[3T",
	"\x1b[3b", "\x1b[10@", "\x1b[2P", "\x1b[1;24r", "\x1b[s", "\x1b[u",
	"\x1b[c", "\x1b[>c", "\x1b[6n", "\x1b[>0q", "\x1b[?1049$p", "\x1b[21t", "\x1b[4h", "\x1b[4l", "\x1b[>1u", "\x1b[=5;1u", "\x1b[<u", "\x1b[?u",
	"\x1b[>4;2m", "\x1b[1;2;3;4;5T", "\x1b[?9h", "\x1b[?01h", "\x1b[?1;;7h", "\x1b[1 m",
}

// termString draws one complete string sequence: ESC, an introducer, content and a terminator. The content holds none of the
// bytes that end a string, so the sequence ends where the terminator is.
func termString(t *rapid.T) []byte {
	b := []byte{0x1B, rapid.SampledFrom([]byte("]P_^X")).Draw(t, "introducer")}
	n := rapid.SampledFrom([]int{0, 1, 5, 20, 100, 400}).Draw(t, "content length")
	for range n {
		c := byte(rapid.IntRange(0, 255).Draw(t, "content byte"))
		if c == 0x07 || c == 0x18 || c == 0x1A || c == 0x1B {
			c = 'x'
		}
		b = append(b, c)
	}
	if rapid.IntRange(0, 2).Draw(t, "OSC 52") == 0 {
		b = append(b[:2], []byte("52;c;SGVsbG8=")...)
	}
	switch rapid.IntRange(0, 3).Draw(t, "terminator") {
	case 0:
		b = append(b, 0x07)
	case 1:
		b = append(b, 0x1B, '\\')
	case 2:
		b = append(b, 0x18)
	default:
		b = append(b, 0x1A)
	}
	return b
}

// termTails are the last pieces that leave the filter holding bytes: the start of every kind of sequence, and an encoding cut
// short.
var termTails = []string{
	"\x1b", "\x1b[", "\x1b[12", "\x1b[?1049", "\x1b[1 ", "\x1b]0;ti", "\x1b]0;x\x1b", "\x1bP", "\x1b(", "\x1b(B\x1b",
	"\xe2\x82", "\xf0\x9f", "\xc2", "\xf0\x9f\x98",
}

// termInput is a byte string and the byte ranges [start, end) of the valid multi-byte encodings in it that start where a
// filter is in ground.
type termInput struct {
	data  []byte
	spans [][2]int
}

// termBuilder builds a termInput.
type termBuilder struct{ in termInput }

func (b *termBuilder) write(s []byte) { b.in.data = append(b.in.data, s...) }

func (b *termBuilder) writeRune(r rune) {
	start := len(b.in.data)
	b.in.data = utf8.AppendRune(b.in.data, r)
	if end := len(b.in.data); end-start > 1 {
		b.in.spans = append(b.in.spans, [2]int{start, end})
	}
}

// genTermInput draws a byte string of 0 to about 24 pieces, and records on tr the labels that its pieces earn: an allowed CSI
// sequence, a CSI sequence dropped for a Private_Marker, a string sequence, a CSI body over the cap and a C1 control encoded
// in UTF-8. (The sixth label, UTF-8 split across chunks, depends on the chunking: see genTermChunks.) A nil tr records nothing.
func genTermInput(tr *reachTracker) *rapid.Generator[termInput] {
	csi := genTermCSI()
	seen := func(label string) {
		if tr != nil {
			tr.seen(label)
		}
	}
	return rapid.Custom(func(t *rapid.T) termInput {
		var b termBuilder
		for range rapid.IntRange(0, 24).Draw(t, "pieces") {
			switch rapid.IntRange(0, 17).Draw(t, "piece") {
			case 0, 1:
				b.write([]byte(rapid.StringMatching(`[ -~]{1,16}`).Draw(t, "text")))
			case 2:
				b.write(termBytes(t, "allowed C0", 1, 4, "\a\b\t\n\v\f\r"))
			case 3:
				b.write([]byte{rapid.SampledFrom([]byte{0x00, 0x01, 0x05, 0x0E, 0x0F, 0x18, 0x1A, 0x1F, 0x7F}).Draw(t, "dropped byte")})
			case 4, 5:
				b.writeRune(rapid.Rune().Filter(func(r rune) bool { return r >= 0xA0 }).Draw(t, "rune"))
			case 6:
				b.writeRune(rune(rapid.IntRange(0x80, 0x9F).Draw(t, "C1 rune")))
				seen(termReachC1UTF8)
			case 7:
				b.writeRune(rapid.SampledFrom(textFormatRunes).Draw(t, "Format_Rune"))
			case 8:
				b.write([]byte(rapid.SampledFrom(textInvalidRuns).Draw(t, "invalid run")))
			case 9:
				b.write([]byte{0x1B, rapid.SampledFrom([]byte("78=>DEM")).Draw(t, "ESC_Final")})
			case 10:
				b.write([]byte(rapid.SampledFrom([]string{
					"\x1bc", "\x1bZ", "\x1bN", "\x1bO", "\x1b\\", "\x1b(B", "\x1b#8", "\x1b%G", "\x1b \x46", "\x1b\x1b7", "\x1b\x18", "\x1b\x1a",
					"\x1b\x07", "\x1b\x01", "\x1b\x7f", "\x1b\xc3\xa9", "\x1b[1\x1b[2m", "\x1b[1\x18", "\x1b[12\x07", "\x1b[3\x01", "\x1b[\xc3\xa9", "\x1b(\x1b7",
					"\x1b]0;a\x1b7", "\x1b]0;a\x1b\x1b\\", "\x1b ", "\x1b$",
				}).Draw(t, "other ESC")))
			case 11, 12, 13:
				c := csi.Draw(t, "CSI")
				b.write(c.seq)
				for _, l := range c.termLabels() {
					seen(l)
				}
			case 14:
				b.write(termString(t))
				seen(termReachString)
			case 15:
				b.write(rapid.SliceOfN(rapid.Byte().Filter(func(c byte) bool { return c != 0x1B }), 1, 8).Draw(t, "bytes without ESC"))
			default:
				b.write([]byte(rapid.SampledFrom([]string{"hello\r\n", "\x1b[31mred\x1b[0m", "\x1b[?25l\x1b[2J\x1b[H", "\x1b]0;title\a\x1b[1m"}).Draw(t, "scene")))
			}
		}
		if rapid.IntRange(0, 5).Draw(t, "cut-short tail") == 0 {
			b.write([]byte(rapid.SampledFrom(termTails).Draw(t, "tail")))
		}
		return b.in
	})
}

// termPartition cuts data at the offsets of cuts, which must be sorted and within [0, len(data)]. It returns len(cuts)+1
// chunks that together are data. A repeated offset, and an offset of 0 or len(data), give an empty chunk.
func termPartition(data []byte, cuts []int) [][]byte {
	chunks := make([][]byte, 0, len(cuts)+1)
	prev := 0
	for _, c := range cuts {
		chunks = append(chunks, data[prev:c])
		prev = c
	}
	return append(chunks, data[prev:])
}

// genTermChunks draws a partition of in.data into chunks of 0 or more bytes. The kinds are: one chunk; single bytes; random
// cuts (with repeats, so with empty chunks); a cut inside each of some multi-byte encodings; and a fixed stride with an empty
// chunk between the chunks. It records termReachSplitUTF8 on tr when a boundary falls inside a multi-byte encoding.
func genTermChunks(tr *reachTracker, in termInput) *rapid.Generator[[][]byte] {
	return rapid.Custom(func(t *rapid.T) [][]byte {
		n := len(in.data)
		var cuts []int
		switch rapid.IntRange(0, 4).Draw(t, "partition") {
		case 0:
		case 1:
			for i := 1; i < n; i++ {
				cuts = append(cuts, i)
			}
		case 2:
			for range rapid.IntRange(0, 10).Draw(t, "cuts") {
				cuts = append(cuts, rapid.IntRange(0, n).Draw(t, "cut"))
			}
		case 3:
			for _, s := range in.spans {
				if rapid.Bool().Draw(t, "cut this encoding") {
					cuts = append(cuts, rapid.IntRange(s[0]+1, s[1]-1).Draw(t, "cut inside"))
				}
			}
			for range rapid.IntRange(0, 3).Draw(t, "more cuts") {
				cuts = append(cuts, rapid.IntRange(0, n).Draw(t, "cut"))
			}
		default:
			k := rapid.IntRange(1, 7).Draw(t, "stride")
			for i := k; i < n; i += k {
				cuts = append(cuts, i, i)
			}
		}
		slices.Sort(cuts)
		if tr != nil {
			for _, s := range in.spans {
				for _, c := range cuts {
					if c > s[0] && c < s[1] {
						tr.seen(termReachSplitUTF8)
					}
				}
			}
		}
		return termPartition(in.data, cuts)
	})
}

// termCase is a byte string and one partition of it.
type termCase struct {
	data   []byte
	chunks [][]byte
}

// genTermCase draws a termInput and a partition of it, and records the six labels on tr.
func genTermCase(tr *reachTracker) *rapid.Generator[termCase] {
	gen := genTermInput(tr)
	return rapid.Custom(func(t *rapid.T) termCase {
		in := gen.Draw(t, "input")
		return termCase{data: in.data, chunks: genTermChunks(tr, in).Draw(t, "chunks")}
	})
}

// termFilterWhole returns what a new TermFilter gives for data as one chunk.
func termFilterWhole(data []byte) []byte {
	return NewTermFilter().Filter(slices.Clone(data))
}

// termFilterChunks returns the concatenation of what a new TermFilter gives for each chunk. It hands the filter a private copy
// of each chunk and overwrites every copy after the last call, so a filter that kept a reference to a chunk, or returned a
// slice of it, gives a different result than termFilterWhole.
func termFilterChunks(chunks [][]byte) []byte {
	f := NewTermFilter()
	copies := make([][]byte, len(chunks))
	outs := make([][]byte, len(chunks))
	for i, c := range chunks {
		copies[i] = slices.Clone(c)
		outs[i] = f.Filter(copies[i])
	}
	for _, c := range copies {
		for i := range c {
			c[i] = 0xA5
		}
	}
	return slices.Concat(outs...)
}

// TestGenTermGeneratorsReach shows that the generators reach the six labels, in the proportion the properties need.
func TestGenTermGeneratorsReach(t *testing.T) {
	var tr reachTracker
	gen := genTermCase(&tr)
	tr.check(t, func(rt *rapid.T) {
		tc := gen.Draw(rt, "case")
		if got := slices.Concat(tc.chunks...); !bytes.Equal(got, tc.data) {
			rt.Fatalf("chunks %q do not make up the data %q", tc.chunks, tc.data)
		}
	}, termReachLabels...)
}

// TestGenTermSingleBytePartition shows that the partition generator reaches the all-single-bytes partition and an empty chunk.
func TestGenTermSingleBytePartition(t *testing.T) {
	var single, empty bool
	gen := genTermCase(nil)
	rapid.Check(t, func(rt *rapid.T) {
		tc := gen.Draw(rt, "case")
		allOne := len(tc.data) > 1 && len(tc.chunks) == len(tc.data)
		for _, c := range tc.chunks {
			if len(c) == 0 {
				empty = true
			}
			if len(c) != 1 {
				allOne = false
			}
		}
		single = single || allOne
	})
	if !single || !empty {
		t.Fatalf("partition generator reached a single-byte partition: %v, an empty chunk: %v", single, empty)
	}
}

// TestTermOraclesAgree compares the two independent decisions on CSI sequences: termCSIExpected and the regular expression of
// the recognizer. The recognizer has no length cap, so only a body of 64 bytes or fewer is compared.
func TestTermOraclesAgree(t *testing.T) {
	gen := genTermCSI()
	rapid.Check(t, func(rt *rapid.T) {
		c := gen.Draw(rt, "CSI")
		if len(c.body) > 64 {
			if c.allowed {
				rt.Fatalf("termCSIExpected allows %q with a body over the cap", c.seq)
			}
			return
		}
		if got := recognizerCSI.Match(c.seq); got != c.allowed {
			rt.Fatalf("termCSIExpected(%q) = %v but the recognizer says %v", c.seq, c.allowed, got)
		}
	})
}
