package proto

import (
	"strings"
	"testing"
)

// The TermFilter decision table for CSI sequences (Requirement 11 criterion 9 and Requirement 14).

// termCSIRows are the rows for Requirement 14, one per rule, and the dropped inputs that Requirement 11 criterion 9 names. A
// row with an empty result is a dropped input. The private-mode rows and the safe-final rows are added by termCSIGenerated.
var termCSIRows = append([]termRow{
	// 14.1: bytes are collected, and nothing is emitted before the final byte.
	trow("14.1 a body is collected and emitted whole at its final byte", "\x1b[38;5;196m", "\x1b[38;5;196m"),
	trow("14.1 a body split across calls", "\x1b[38;5;196m", "\x1b[38;", "5;19", "6m"),
	trow("14.1 a sequence with no final byte emits nothing", "", "\x1b[38;5;196"),
	trow("14.1 intermediate and parameter bytes: parameters first", "\x1b[2 q", "\x1b[2 q"),

	// 14.2: a body over the cap, and a parameter byte after an intermediate byte, are dropped through the final byte.
	trow("14.2 a parameter byte after an intermediate byte is dropped", "", "\x1b[1 2m"),
	trow("14.2 the dropped sequence ends at its final byte and text follows", "A", "\x1b[1 2mA"),
	trow("14.2 a parameter byte right after an intermediate byte, nothing before", "", "\x1b[ 2m"),
	trow("14.2 a Private_Marker byte after an intermediate byte", "", "\x1b[ ?m"),
	trow("14.2 a dropped sequence keeps dropping parameters and intermediates up to the final byte", "Z", "\x1b[1 2;3 4:5m", "Z"),
	trow("14.2 a body of 65 bytes is dropped through the final byte", "Z", "\x1b["+strings.Repeat("0", 65)+"m", "Z"),
	trow("14.2 a very long body is dropped through the final byte", "Z", "\x1b["+strings.Repeat("1;", 5000)+"mZ"),
	trow("14.2 an over-long body split across calls", "Z", "\x1b["+strings.Repeat("0", 40), strings.Repeat("0", 40)+"mZ"),
	trow("14.2 after an over-cap sequence the next sequence is read afresh", "\x1b[1mZ", "\x1b["+strings.Repeat("9", 70)+"m\x1b[1mZ"),
	trow("14.2 an over-cap sequence ended by ESC: ESC starts a new sequence", "\x1b7", "\x1b["+strings.Repeat("9", 70)+"\x1b7"),
	trow("14.2 an over-cap sequence ended by CAN", "Z", "\x1b["+strings.Repeat("9", 70)+"\x18Z"),
	trow("14.2 an over-cap sequence ended by SUB", "Z", "\x1b["+strings.Repeat("9", 70)+"\x1aZ"),
	trow("14.2 an over-cap sequence ended by a raw high byte", "Z", "\x1b["+strings.Repeat("9", 70)+"\xffZ"),
	trow("14.2 an over-cap sequence ended by a control byte goes to ground", "\aZ", "\x1b["+strings.Repeat("9", 70)+"\aZ"),

	// 14.3: ESC, CAN, SUB and other bytes outside 0x20 to 0x7E.
	trow("14.3 ESC drops the sequence and enters ESC: an ESC_Final follows", "\x1b7", "\x1b[1\x1b7"),
	trow("14.3 ESC drops the sequence and starts a new CSI", "\x1b[2m", "\x1b[1\x1b[2m"),
	trow("14.3 ESC and a string introducer", "", "\x1b[1\x1b]0;t\a"),
	trow("14.3 CAN drops the sequence and the byte", "Z", "\x1b[1\x18Z"),
	trow("14.3 SUB drops the sequence and the byte", "Z", "\x1b[1\x1aZ"),
	trow("14.3 BEL drops the sequence and goes to ground, where it is emitted", "\aZ", "\x1b[1\aZ"),
	trow("14.3 LF drops the sequence and goes to ground", "\nZ", "\x1b[1\nZ"),
	trow("14.3 NUL drops the sequence and goes to ground, where it is dropped", "Z", "\x1b[1\x00Z"),
	trow("14.3 DEL drops the sequence and goes to ground, where it is dropped", "Z", "\x1b[1\x7fZ"),
	trow("14.3 a raw high byte inside a body", "Z", "\x1b[1\xffZ"),
	trow("14.3 a raw 0x9B inside a body", "Z", "\x1b[1\x9bZ"),
	trow("14.3 C2 9B inside a body goes to ground and is dropped there", "Z", "\x1b[1\xc2\x9bZ"),
	trow("14.3 an encoding inside a body goes to ground and is emitted", "\xc3\xa9", "\x1b[1\xc3\xa9"),
	trow("14.3 an interrupted sequence emits nothing", "", "\x1b[1\x18"),
	trow("14.3 a body with ESC in it is not emitted", "", "\x1b[1\x1b"),

	// 14.4: the final byte returns to ground; the sequence is emitted when allowed and dropped otherwise.
	trow("14.4 an allowed sequence is followed by text", "\x1b[1mbold", "\x1b[1mbold"),
	trow("14.4 two allowed sequences", "\x1b[1m\x1b[0m", "\x1b[1m\x1b[0m"),
	trow("14.4 a dropped sequence is followed by text", "bold", "\x1b[6nbold"),
	trow("14.4 a dropped sequence between allowed ones", "\x1b[1m\x1b[0m", "\x1b[1m\x1b[6n\x1b[0m"),
	trow("14.4 the final byte 0x40 (@)", "\x1b[@", "\x1b[@"),
	trow("14.4 the final byte 0x7E (~) is not allowed", "", "\x1b[1~"),

	// 14.5: no intermediate byte, no Private_Marker, a Safe_CSI_Final.
	trow("14.5 SGR", "\x1b[31;1m", "\x1b[31;1m"),
	trow("14.5 SGR with colons", "\x1b[38:2::1:2:3m", "\x1b[38:2::1:2:3m"),
	trow("14.5 SGR with no parameter", "\x1b[m", "\x1b[m"),
	trow("14.5 CUP", "\x1b[10;20H", "\x1b[10;20H"),
	trow("14.5 ED", "\x1b[2J", "\x1b[2J"),
	trow("14.5 CSI 3 J passes (design decision D-2)", "\x1b[3J", "\x1b[3J"),
	trow("14.5 EL", "\x1b[K", "\x1b[K"),
	trow("14.5 the final byte backslash stays as written", "\x1b[\\", "\x1b[\\"),
	trow("14.5 a body of any digits, semicolons and colons", "\x1b[1;;2::3;m", "\x1b[1;;2::3;m"),
	trow("14.5 a Safe_CSI_Final with an intermediate byte is dropped", "", "\x1b[1 m"),
	trow("14.5 a Safe_CSI_Final with an intermediate byte, nothing before it", "", "\x1b[ A"),
	trow("14.5 a Safe_CSI_Final with two intermediate bytes", "", "\x1b[1 !m"),
	trow("14.5 a Safe_CSI_Final with a Private_Marker is dropped", "", "\x1b[?m"),
	trow("14.5 a Private_Marker after parameters is dropped", "", "\x1b[1>m"),

	// 14.6: S and T.
	trow("14.6 S with 6 parameter bytes", "\x1b[123456S", "\x1b[123456S"),
	trow("14.6 T with 6 parameter bytes", "\x1b[123456T", "\x1b[123456T"),
	trow("14.6 S with no parameter", "\x1b[S", "\x1b[S"),
	trow("14.6 T with one parameter", "\x1b[5T", "\x1b[5T"),
	trow("14.6 S with 7 parameter bytes is dropped", "", "\x1b[1234567S"),
	trow("14.6 T with 7 parameter bytes is dropped", "", "\x1b[1234567T"),
	trow("11.9 14.6 14.10 T with five parameters is dropped", "", "\x1b[1;2;3;4;5T"),
	trow("14.6 S with a semicolon is dropped", "", "\x1b[1;2S"),
	trow("14.6 T with a colon is dropped", "", "\x1b[1:2T"),
	trow("14.6 S with a Private_Marker is dropped", "", "\x1b[?1S"),
	trow("14.6 T with an intermediate byte is dropped", "", "\x1b[1 T"),

	// 14.7: b.
	trow("14.7 b with 4 parameter bytes", "\x1b[1234b", "\x1b[1234b"),
	trow("14.7 b with no parameter", "\x1b[b", "\x1b[b"),
	trow("14.7 b with a semicolon inside 4 bytes", "\x1b[1;2b", "\x1b[1;2b"),
	trow("14.7 b with 5 parameter bytes is dropped", "", "\x1b[12345b"),
	trow("14.7 b with a Private_Marker is dropped", "", "\x1b[?1b"),
	trow("14.7 b with an intermediate byte is dropped", "", "\x1b[1 b"),

	// 14.8: q.
	trow("14.8 SP q", "\x1b[ q", "\x1b[ q"),
	trow("14.8 0 SP q", "\x1b[0 q", "\x1b[0 q"),
	trow("14.8 digits, SP, q", "\x1b[123 q", "\x1b[123 q"),
	trow("14.8 q with no SP is dropped", "", "\x1b[1q"),
	trow("14.8 q with no body is dropped", "", "\x1b[q"),
	trow("11.9 14.8 14.10 XTVERSION, CSI > 0 q, is dropped", "", "\x1b[>0q"),
	trow("14.8 q with a semicolon is dropped", "", "\x1b[1;2 q"),
	trow("14.8 q with a colon is dropped", "", "\x1b[1:2 q"),
	trow("14.8 q with two SP is dropped", "", "\x1b[  q"),
	trow("14.8 q with SP and then a digit is dropped", "", "\x1b[ 1q"),
	trow("14.8 q with another intermediate byte is dropped", "", "\x1b[1!q"),
	trow("14.8 q with SP and another intermediate byte is dropped", "", "\x1b[1 !q"),
	trow("14.8 q with a Private_Marker and SP is dropped", "", "\x1b[? q"),

	// 14.9 and 14.10: private modes.
	trow("14.9 one mode, set", "\x1b[?25h", "\x1b[?25h"),
	trow("14.9 one mode, reset", "\x1b[?25l", "\x1b[?25l"),
	trow("14.9 a list of modes", "\x1b[?1000;1006;2004h", "\x1b[?1000;1006;2004h"),
	trow("14.9 a list of 15 modes, a body of 63 bytes", "\x1b[?1;7;12;25;47;1000;1002;1003;1004;1006;1047;1048;1049;2004;2026l", "\x1b[?1;7;12;25;47;1000;1002;1003;1004;1006;1047;1048;1049;2004;2026l"),
	trow("14.12 a list of all 16 modes is a body of 68 bytes and is dropped", "", "\x1b[?1;7;12;25;47;1000;1002;1003;1004;1006;1047;1048;1049;2004;2026;2027l"),
	trow("14.9 mode 12 is not mode 1 and mode 7", "\x1b[?12;1;7h", "\x1b[?12;1;7h"),
	trow("14.9 an unknown mode is dropped", "", "\x1b[?9h"),
	trow("14.9 mode 0 is dropped", "", "\x1b[?0h"),
	trow("14.9 mode 1005 is dropped", "", "\x1b[?1005h"),
	trow("14.9 mode 2025 is dropped", "", "\x1b[?2025l"),
	trow("14.9 a mode of one digit more is dropped", "", "\x1b[?10000h"),
	trow("14.9 a leading zero is dropped", "", "\x1b[?01h"),
	trow("14.9 a leading zero on a long mode is dropped", "", "\x1b[?01049h"),
	trow("14.9 a plus sign is dropped", "", "\x1b[?+1h"),
	trow("14.9 a minus sign is dropped", "", "\x1b[?-1h"),
	trow("14.9 an empty item in the middle is dropped", "", "\x1b[?1;;7h"),
	trow("14.9 a trailing semicolon is dropped", "", "\x1b[?1;h"),
	trow("14.9 a leading semicolon is dropped", "", "\x1b[?;1h"),
	trow("14.9 one allowed and one unknown mode is dropped", "", "\x1b[?1;9h"),
	trow("14.9 no mode is dropped", "", "\x1b[?h"),
	trow("14.9 a ? that is not first is dropped", "", "\x1b[1;?7h"),
	trow("14.9 a second ? is dropped", "", "\x1b[??1h"),
	trow("14.9 a ? inside the list is dropped", "", "\x1b[?1;?7h"),
	trow("14.9 a colon is dropped", "", "\x1b[?1:7h"),
	trow("14.9 a space inside the body is an intermediate byte and is dropped", "", "\x1b[?1 h"),
	trow("14.9 other marker with h is dropped", "", "\x1b[>1h"),
	trow("14.9 a mode with no ? is dropped", "", "\x1b[1h"),
	trow("14.9 h with no body is dropped", "", "\x1b[h"),
	trow("11.9 14.10 CSI 4 h is dropped", "", "\x1b[4h"),
	trow("11.9 14.10 CSI 4 l is dropped", "", "\x1b[4l"),
	trow("14.10 mode 25 with a letter other than h or l is dropped", "", "\x1b[?25m"),
	trow("14.10 h with an intermediate byte is dropped", "", "\x1b[?25$h"),
	trow("11.9 14.10 DECRQM, CSI ? 1049 $ p, is dropped", "", "\x1b[?1049$p"),
	trow("14.10 DECRQM for an ANSI mode is dropped", "", "\x1b[4$p"),

	// 14.10: the rest of what is dropped.
	trow("11.9 14.10 DA, CSI c, is dropped", "", "\x1b[c"),
	trow("14.10 DA with a parameter is dropped", "", "\x1b[0c"),
	trow("11.9 14.10 DA2, CSI > c, is dropped", "", "\x1b[>c"),
	trow("14.10 DA3, CSI = c, is dropped", "", "\x1b[=c"),
	trow("11.9 14.10 DSR, CSI 6 n, is dropped", "", "\x1b[6n"),
	trow("14.10 DSR with 5 is dropped", "", "\x1b[5n"),
	trow("14.10 DSR with ? is dropped", "", "\x1b[?6n"),
	trow("11.9 14.10 a window operation, CSI 21 t, is dropped", "", "\x1b[21t"),
	trow("14.10 a window operation, CSI 8 ; 24 ; 80 t, is dropped", "", "\x1b[8;24;80t"),
	trow("14.10 a window operation, CSI 14 t, is dropped", "", "\x1b[14t"),
	trow("11.9 14.10 kitty keyboard, CSI > 1 u, is dropped", "", "\x1b[>1u"),
	trow("11.9 14.10 kitty keyboard, CSI = 5 ; 1 u, is dropped", "", "\x1b[=5;1u"),
	trow("11.9 14.10 kitty keyboard, CSI < u, is dropped", "", "\x1b[<u"),
	trow("11.9 14.10 kitty keyboard, CSI ? u, is dropped", "", "\x1b[?u"),
	trow("14.10 CSI u with no marker is allowed", "\x1b[u", "\x1b[u"),
	trow("11.9 14.10 modifyOtherKeys, CSI > 4 ; 2 m, is dropped", "", "\x1b[>4;2m"),
	trow("14.10 modifyOtherKeys reset, CSI > 4 m, is dropped", "", "\x1b[>4m"),
	trow("14.10 CSI ! p (DECSTR) is dropped", "", "\x1b[!p"),
	trow("14.10 CSI \" p is dropped", "", "\x1b[\"p"),
	trow("14.10 CSI $ p is dropped", "", "\x1b[$p"),
	trow("14.10 CSI x (DECREQTPARM) is dropped", "", "\x1b[1x"),
	trow("14.10 CSI i (media copy) is dropped", "", "\x1b[5i"),
	trow("14.10 CSI g is dropped", "", "\x1b[3g"),
	trow("14.10 CSI R (a cursor position report) is dropped", "", "\x1b[1;1R"),
	trow("14.10 CSI ~ is dropped", "", "\x1b[3~"),
	trow("14.10 CSI { is dropped", "", "\x1b[1{"),
	trow("14.10 CSI | is dropped", "", "\x1b[1|"),
	trow("14.10 CSI } is dropped", "", "\x1b[1}"),
	trow("14.10 CSI p is dropped", "", "\x1b[1p"),
	trow("14.10 CSI v is dropped", "", "\x1b[1v"),
	trow("14.10 CSI w is dropped", "", "\x1b[1w"),
	trow("14.10 CSI y is dropped", "", "\x1b[1y"),
	trow("14.10 CSI z is dropped", "", "\x1b[1z"),
	trow("14.10 CSI N is dropped", "", "\x1b[1N"),
	trow("14.10 CSI O is dropped", "", "\x1b[1O"),
	trow("14.10 CSI Q is dropped", "", "\x1b[1Q"),
	trow("14.10 CSI U is dropped", "", "\x1b[1U"),
	trow("14.10 CSI V is dropped", "", "\x1b[1V"),
	trow("14.10 CSI W is dropped", "", "\x1b[1W"),
	trow("14.10 CSI Y is dropped", "", "\x1b[1Y"),
	trow("14.10 CSI [ is dropped", "", "\x1b[1["),
	trow("14.10 CSI ] is dropped", "", "\x1b[1]"),
	trow("14.10 CSI ^ is dropped", "", "\x1b[1^"),
	trow("14.10 CSI _ is dropped", "", "\x1b[1_"),
	trow("14.10 CSI ` is dropped", "", "\x1b[1`"),
	trow("14.10 CSI c with every kind of parameter is dropped", "", "\x1b[1;2;3c"),

	// 14.11 and 14.12: the cap.
	trow("14.11 a body of exactly 64 bytes that is allowed is emitted", "\x1b["+strings.Repeat("0", 64)+"m", "\x1b["+strings.Repeat("0", 64)+"m"),
	trow("14.11 a body of exactly 64 bytes, split across calls", "\x1b["+strings.Repeat("0", 64)+"m", "\x1b["+strings.Repeat("0", 32), strings.Repeat("0", 32)+"m"),
	trow("14.11 a body of 64 bytes in single bytes", "\x1b["+strings.Repeat("1;", 32)+"H", "\x1b["+strings.Repeat("1;", 32)+"H"),
	trow("14.11 a body of 63 bytes is emitted", "\x1b["+strings.Repeat("0", 63)+"m", "\x1b["+strings.Repeat("0", 63)+"m"),
	trow("14.11 a q sequence with a body of exactly 64 bytes", "\x1b["+strings.Repeat("0", 63)+" q", "\x1b["+strings.Repeat("0", 63)+" q"),
	trow("14.11 a private-mode list with a body of exactly 64 bytes", "\x1b[?"+strings.Repeat("1000;", 11)+"12;1;1;1h", "\x1b[?"+strings.Repeat("1000;", 11)+"12;1;1;1h"),
	trow("14.11 a body of exactly 64 bytes that is not allowed is dropped", "", "\x1b["+strings.Repeat("0", 64)+"c"),
	trow("14.12 a body of 65 bytes is dropped", "", "\x1b["+strings.Repeat("0", 65)+"m"),
	trow("14.12 a body of 66 bytes is dropped", "", "\x1b["+strings.Repeat("0", 66)+"m"),
	trow("14.12 a q sequence with a body of 65 bytes is dropped", "", "\x1b["+strings.Repeat("0", 64)+" q"),
	trow("14.12 a private-mode list with a body of 65 bytes is dropped", "", "\x1b[?"+strings.Repeat("1000;", 11)+"12;1;1;12h"),
	trow("14.12 a body of 65 bytes is dropped through its final byte, and text follows", "Z", "\x1b["+strings.Repeat("0", 65)+"mZ"),
}, termCSIGenerated()...)

// termCSIGenerated returns the rows that are repeated for a list of values: every Safe_CSI_Final, every Allowed_Private_Mode with
// h and l, and the finals that are not allowed with a plain body. The lists are written out here from the glossary.
func termCSIGenerated() []termRow {
	var rows []termRow
	for _, f := range []byte(termSafeFinals) {
		seq := "\x1b[1;2" + string([]byte{f})
		rows = append(rows, trow("14.5 the Safe_CSI_Final "+string([]byte{f}), seq, seq))
	}
	for _, m := range termPrivateModes {
		set := "\x1b[?" + m + "h"
		reset := "\x1b[?" + m + "l"
		rows = append(rows, trow("14.9 mode "+m+" set", set, set), trow("14.9 mode "+m+" reset", reset, reset))
		rows = append(rows, trow("14.9 mode "+m+" with a leading zero", "", "\x1b[?0"+m+"h"))
		rows = append(rows, trow("14.9 mode "+m+" with a sign", "", "\x1b[?+"+m+"h"))
		rows = append(rows, trow("14.9 mode "+m+" with a trailing character", "", "\x1b[?"+m+"0:h"))
	}
	return rows
}

// termCSITableDropped are the dropped inputs of termCSIRows. They are seeds of FuzzTermFilter.
var termCSITableDropped = termDropped(termCSIRows)

func TestTermFilterCSITable(t *testing.T) { runTermRows(t, termCSIRows) }

// TestTermFilterEveryFinalByte sends "ESC [ 1 ; 2 f" for every possible final byte f and checks the result against a list of
// the allowed finals that is written out here from the requirements, once for each of the body shapes.
func TestTermFilterEveryFinalByte(t *testing.T) {
	// body "1;2": 3 parameter bytes, no semicolon-free S/T shape: S and T drop (a semicolon); b passes (3 bytes).
	allowedWithSemicolon := "@ABCDEFGHIJKLMPXZ\\adefmrsub"
	// body "12": S and T pass (2 bytes, no semicolon or colon).
	allowedPlain := "@ABCDEFGHIJKLMPXZ\\adefmrsubST"
	for f := 0x40; f <= 0x7E; f++ {
		for _, tc := range []struct{ body, allowed string }{{"1;2", allowedWithSemicolon}, {"12", allowedPlain}, {"", allowedPlain}} {
			seq := "\x1b[" + tc.body + string([]byte{byte(f)})
			want := ""
			if strings.IndexByte(tc.allowed, byte(f)) >= 0 {
				want = seq
			}
			if got := NewTermFilter().Filter([]byte(seq)); string(got) != want {
				t.Errorf("Filter(%q) = %q, want %q", seq, got, want)
			}
		}
	}
}

// TestTermFilterEveryParameterByte sends "ESC [ p m" and "ESC [ p h" for every byte p of 0x20 to 0x3F. A digit, ":" and ";"
// pass with m; the four Private_Markers and every intermediate byte do not.
func TestTermFilterEveryParameterByte(t *testing.T) {
	for p := 0x20; p <= 0x3F; p++ {
		seq := "\x1b[" + string([]byte{byte(p)}) + "m"
		want := ""
		if p >= 0x30 && p <= 0x3B {
			want = seq
		}
		if got := NewTermFilter().Filter([]byte(seq)); string(got) != want {
			t.Errorf("Filter(%q) = %q, want %q", seq, got, want)
		}
		// h and l pass only for the private-mode list, which a single byte is not.
		for _, f := range "hl" {
			seq := "\x1b[" + string([]byte{byte(p)}) + string(f)
			if got := NewTermFilter().Filter([]byte(seq)); len(got) != 0 {
				t.Errorf("Filter(%q) = %q, want nothing", seq, got)
			}
		}
	}
}

// TestTermFilterCSIBodyLengths checks the cap at every length of 60 to 70 bytes, for three kinds of body: digits with m, a q
// body and a private-mode list (Requirement 14 criteria 11 and 12). A body of 64 bytes or fewer is emitted whole and a longer
// one is dropped.
func TestTermFilterCSIBodyLengths(t *testing.T) {
	for n := 60; n <= 70; n++ {
		list := "?" + strings.Repeat("1;", (n-2)/2) + "1" // an even length
		if n%2 == 1 {
			list = "?" + strings.Repeat("1;", (n-3)/2) + "12" // an odd length
		}
		cases := map[string]string{
			"digits and m": "\x1b[" + strings.Repeat("0", n) + "m",
			"digits and q": "\x1b[" + strings.Repeat("0", n-1) + " q",
			"private list": "\x1b[" + list + "h",
		}
		for name, seq := range cases {
			if body := len(seq) - len("\x1b[m"); body != n {
				t.Fatalf("%s: the test builds a body of %d bytes, want %d", name, body, n)
			}
			want := ""
			if n <= 64 {
				want = seq
			}
			if got := NewTermFilter().Filter([]byte(seq)); string(got) != want {
				t.Errorf("%s with a body of %d bytes: Filter gave %d bytes, want %d", name, n, len(got), len(want))
			}
		}
	}
}
