package proto

import (
	"bytes"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 24: TermFilter output is exactly a concatenation of allowed tokens. For any byte string, the bytes
// a TermFilter returns are a concatenation of Allowed_Tokens, as judged by an independent recognizer that shares no code with
// TermFilter and that in particular confirms no byte of any OSC, DCS, APC, PM, or SOS string (including its terminator) ever
// appears in the output.
//
// **Validates: Requirements 11.7, 13.10**
//
// TestPropTermTokens runs recognizeAllowedTokens (recognizer_test.go) on the output for strings of every kind. A recognizer
// cannot tell that a printable byte of an OSC title leaked, because printable bytes are allowed tokens. So
// TestPropTermStringsNeverLeak builds inputs from two alphabets that do not meet: the text outside a string sequence is lower
// case, and every byte of a string sequence (introducer, content, terminator) is upper case, a digit, ';' or '=', or a
// terminator byte that the text never uses. The output must then be exactly the text.
func TestPropTermTokens(t *testing.T) {
	var tr reachTracker
	gen := genTermCase(&tr)
	tr.check(t, func(rt *rapid.T) {
		tc := gen.Draw(rt, "case")
		termTokensCheck(rt, tc.data, termFilterChunks(tc.chunks))
	}, termReachLabels...)
}

// termTokensCheck fails t when out, the filter's result for data, is not a concatenation of Allowed_Tokens.
func termTokensCheck(t reachReporter, data, out []byte) {
	t.Helper()
	if !recognizeAllowedTokens(out) {
		t.Fatalf("the output is not a concatenation of Allowed_Tokens\n input  %q\n output %q", data, out)
	}
}

func TestPropTermStringsNeverLeak(t *testing.T) {
	var tr reachTracker
	// Terminators: BEL, ESC backslash, CAN and SUB. The text holds none of them, and no upper-case letter.
	terminators := []string{"\a", "\x1b\\", "\x18", "\x1a"}
	tr.check(t, func(rt *rapid.T) {
		var in, want bytes.Buffer
		for range rapid.IntRange(1, 12).Draw(rt, "pieces") {
			if rapid.Bool().Draw(rt, "string sequence") {
				in.WriteString("\x1b" + rapid.SampledFrom([]string{"]", "P", "_", "^", "X"}).Draw(rt, "introducer"))
				in.WriteString(rapid.StringMatching(`[A-Z0-9;=]{0,40}`).Draw(rt, "content"))
				in.WriteString(rapid.SampledFrom(terminators).Draw(rt, "terminator"))
				tr.seen(termReachString)
				continue
			}
			text := rapid.StringMatching(`[a-z ]{1,10}`).Draw(rt, "text")
			if rapid.IntRange(0, 3).Draw(rt, "with a CSI") == 0 {
				text += "\x1b[m" // an allowed CSI sequence with no digit, so no byte of it is one that a string sequence has
			}
			in.WriteString(text)
			want.WriteString(text)
		}
		data := in.Bytes()
		chunks := genTermChunks(&tr, termInput{data: data}).Draw(rt, "chunks")
		out := termFilterChunks(chunks)
		if !bytes.Equal(out, want.Bytes()) {
			rt.Fatalf("a byte of a string sequence reached the output\n input  %q\n output %q\n want   %q", data, out, want.Bytes())
		}
		if strings.ContainsAny(string(out), "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789;=\a\x18\x1a") {
			rt.Fatalf("the output %q holds a byte that only a string sequence has", out)
		}
		termTokensCheck(rt, data, out)
	}, termReachString)
}
