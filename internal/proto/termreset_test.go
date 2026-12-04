package proto

import (
	"strings"
	"testing"
)

// TermReset tests (Requirement 15).

// termResetLength is a constant only if TermReset is a constant expression, so this line fails to compile when TermReset is
// declared as a variable (Requirement 15 criterion 1).
const termResetLength = len(TermReset)

// termResetIsString fails to compile unless TermReset can be assigned to a string constant.
const termResetIsString string = TermReset

// termResetToken is one sequence of TermReset, as the test-local parser reads it.
type termResetToken struct {
	text   string // the bytes of the sequence
	params string // the bytes between "ESC [" and the final byte; empty for "ESC >"
	final  byte
}

// termResetParse splits s into sequences. It knows two shapes: "ESC >" and "ESC [" with bytes of 0x20 to 0x3F and a final
// byte of 0x40 to 0x7E. It reports the bytes it cannot read as part of one of them.
func termResetParse(s string) (tokens []termResetToken, rest string) {
	for len(s) > 0 {
		switch {
		case strings.HasPrefix(s, "\x1b>"):
			tokens = append(tokens, termResetToken{text: s[:2], final: '>'})
			s = s[2:]
		case strings.HasPrefix(s, "\x1b["):
			i := 2
			for i < len(s) && s[i] >= 0x20 && s[i] <= 0x3F {
				i++
			}
			if i >= len(s) || s[i] < 0x40 || s[i] > 0x7E {
				return tokens, s
			}
			tokens = append(tokens, termResetToken{text: s[:i+1], params: s[2:i], final: s[i]})
			s = s[i+1:]
		default:
			return tokens, s
		}
	}
	return tokens, ""
}

func TestTermResetIsAConstant(t *testing.T) {
	if termResetLength == 0 || termResetIsString != TermReset {
		t.Fatal("TermReset is empty")
	}
}

func TestTermResetContent(t *testing.T) {
	tokens, rest := termResetParse(TermReset)
	if rest != "" {
		t.Fatalf("TermReset holds bytes that are not one of the sequences of Requirement 15: %q", rest)
	}
	// 16 modes, in the order of the glossary, then ESC [ 0 m, ESC [ 0 SP q and ESC >.
	if len(tokens) != len(termPrivateModes)+3 {
		t.Fatalf("TermReset holds %d sequences, want %d", len(tokens), len(termPrivateModes)+3)
	}
	for i, mode := range termPrivateModes {
		tok := tokens[i]
		want := byte('l')
		if mode == "7" || mode == "25" {
			want = 'h' // autowrap and cursor visible are on by default
		}
		if tok.params != "?"+mode || tok.final != want {
			t.Errorf("sequence %d is %q, want ESC [ ? %s %c", i+1, tok.text, mode, want)
		}
	}
	tail := tokens[len(termPrivateModes):]
	if tail[0].text != "\x1b[0m" || tail[1].text != "\x1b[0 q" || tail[2].text != "\x1b>" {
		t.Errorf("the last three sequences are %q, %q and %q, want ESC [ 0 m, ESC [ 0 SP q and ESC >", tail[0].text, tail[1].text, tail[2].text)
	}
}

// TestTermResetEveryModeOnce counts each mode apart from the order check above: each of the 16 modes has exactly one toggle,
// h for 7 and 25 and l for the others, and no other mode appears (Requirement 15 criterion 2).
func TestTermResetEveryModeOnce(t *testing.T) {
	for _, mode := range termPrivateModes {
		seqH := "\x1b[?" + mode + "h"
		seqL := "\x1b[?" + mode + "l"
		if n := strings.Count(TermReset, seqH) + strings.Count(TermReset, seqL); n != 1 {
			t.Errorf("mode %s has %d toggles in TermReset, want 1", mode, n)
		}
		wantH := mode == "7" || mode == "25"
		if has := strings.Contains(TermReset, seqH); has != wantH {
			t.Errorf("mode %s: TermReset has the set sequence: %v, want %v", mode, has, wantH)
		}
	}
	tokens, _ := termResetParse(TermReset)
	toggles := 0
	for _, tok := range tokens {
		if strings.HasPrefix(tok.params, "?") {
			toggles++
		}
	}
	if toggles != len(termPrivateModes) {
		t.Errorf("TermReset has %d private-mode toggles, want %d", toggles, len(termPrivateModes))
	}
}

// TestTermResetHasNoScrollRegionReset checks that TermReset does not hold CSI r, which also homes the cursor on most terminals
// (Requirement 15 criterion 4 and the design's note on the scroll region).
func TestTermResetHasNoScrollRegionReset(t *testing.T) {
	tokens, _ := termResetParse(TermReset)
	for _, tok := range tokens {
		if tok.final == 'r' {
			t.Errorf("TermReset holds %q, a scroll-region sequence", tok.text)
		}
	}
	if strings.Count(TermReset, "\x1b") != len(tokens) {
		t.Errorf("TermReset holds %d ESC bytes for %d sequences", strings.Count(TermReset, "\x1b"), len(tokens))
	}
}

func TestTermResetParserCanFail(t *testing.T) {
	for _, bad := range []string{"x", "\x1b", "\x1b[", "\x1b[1", "\x1b(B", "\x1b]0;t\a", "\x1b[?25h\x1b[?25"} {
		if _, rest := termResetParse(bad); rest == "" {
			t.Errorf("termResetParse(%q) accepted bytes that are not a sequence", bad)
		}
	}
	if tokens, rest := termResetParse("\x1b[?25h\x1b>"); rest != "" || len(tokens) != 2 {
		t.Errorf("termResetParse rejected two good sequences: %v %q", tokens, rest)
	}
}

// TestTermFilterPassesTermReset checks Requirement 15 criterion 5: a new filter returns exactly TermReset when given it as
// one chunk, one byte at a time, and cut at every offset.
func TestTermFilterPassesTermReset(t *testing.T) {
	if got := NewTermFilter().Filter([]byte(TermReset)); string(got) != TermReset {
		t.Fatalf("one chunk: got %q, want %q", got, TermReset)
	}
	f := NewTermFilter()
	var got []byte
	for i := 0; i < len(TermReset); i++ {
		got = append(got, f.Filter([]byte{TermReset[i]})...)
	}
	if string(got) != TermReset {
		t.Fatalf("one byte at a time: got %q, want %q", got, TermReset)
	}
	for cut := 0; cut <= len(TermReset); cut++ {
		g := NewTermFilter()
		out := append(g.Filter([]byte(TermReset[:cut])), g.Filter([]byte(TermReset[cut:]))...)
		if string(out) != TermReset {
			t.Fatalf("cut at %d: got %q, want %q", cut, out, TermReset)
		}
	}
}
