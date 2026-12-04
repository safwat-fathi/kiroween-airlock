package proto

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 30: Private-mode set/reset grammar is exact. For any CSI_Sequence whose body starts with ?,
// TermFilter emits it unchanged if and only if the final byte is h or l, the rest of the body is one or more ;-separated
// items, and every item is exactly the decimal text of one Allowed_Private_Mode with no sign, no leading zero, and no other
// character; a list with an unknown mode number, a leading zero, a sign, an empty item, or any other malformed item is
// dropped in full.
//
// **Validates: Requirements 14.9**
//
// The lists are valid, or valid with one defect: an unknown mode, a leading zero, a sign, an empty item, a trailing ';', a
// leading ';', a '?' that is not first, or an extra character. The expected result is a regular expression built from the
// test-local list of the 16 modes, which shares nothing with the filter or with termCSIExpected, and the cap of Requirement 14.
// A list of 16 items can be longer than 64 bytes, so the cap is part of the expectation: the longest valid list that fits has
// 15 modes.

// termPrivRE is the grammar of criterion 9 over the test-local list of modes.
var termPrivRE = func() *regexp.Regexp {
	mode := "(?:" + strings.Join(termPrivateModes, "|") + ")"
	return regexp.MustCompile(`^\?` + mode + `(?:;` + mode + `)*$`)
}()

// termPrivUnknown draws a mode number that is not an Allowed_Private_Mode.
func termPrivUnknown(t *rapid.T) string {
	return rapid.OneOf(
		rapid.SampledFrom([]string{"0", "2", "3", "4", "5", "6", "8", "9", "10", "11", "13", "24", "26", "46", "48", "999", "1001", "1005", "1007", "1050", "2003", "2005", "2028", "10000"}),
		rapid.Custom(func(t *rapid.T) string { return rapid.StringMatching(`[1-9][0-9]{0,4}`).Draw(t, "number") }),
	).Filter(func(s string) bool { return termPrivRE.FindString("?"+s) == "" }).Draw(t, "unknown mode")
}

func TestPropTermPrivateModes(t *testing.T) {
	var tr reachTracker
	tr.check(t, func(rt *rapid.T) {
		items := make([]string, rapid.IntRange(1, 16).Draw(rt, "items"))
		for i := range items {
			items[i] = rapid.SampledFrom(termPrivateModes).Draw(rt, "mode")
		}
		at := rapid.IntRange(0, len(items)-1).Draw(rt, "defect at")
		prefix, suffix := "?", ""
		switch rapid.SampledFrom([]string{"none", "unknown", "leading zero", "sign", "empty item", "trailing ;", "leading ;", "? not first", "extra character"}).Draw(rt, "defect") {
		case "none":
			tr.seen("valid list")
		case "unknown":
			items[at] = termPrivUnknown(rt)
			tr.seen("unknown mode")
		case "leading zero":
			items[at] = "0" + items[at]
			tr.seen("leading zero")
		case "sign":
			items[at] = rapid.SampledFrom([]string{"+", "-"}).Draw(rt, "sign") + items[at]
			tr.seen("sign")
		case "empty item":
			items[at] = ""
			tr.seen("empty item")
		case "trailing ;":
			suffix = ";"
			tr.seen("trailing ;")
		case "leading ;":
			prefix = "?;"
			tr.seen("leading ;")
		case "? not first":
			if rapid.Bool().Draw(rt, "before the ?") {
				prefix = "1;?" // the ? is not the first byte
			} else {
				items[at] = "?" + items[at] // a second ?
			}
			tr.seen("? not first")
		default:
			items[at] += rapid.SampledFrom([]string{":", "$", "!", " ", ".", "<", "0", "5"}).Draw(rt, "extra")
			tr.seen("extra character")
		}
		body := prefix + strings.Join(items, ";") + suffix
		final := rapid.SampledFrom([]byte("hhhhllllmunc")).Draw(rt, "final")
		want := (final == 'h' || final == 'l') && termPrivRE.MatchString(body) && len(body) <= 64
		if want {
			tr.seen("allowed list")
		} else {
			tr.seen("dropped list")
		}
		seq := "x\x1b[" + body + string([]byte{final}) + "y"
		wantOut := "xy"
		if want {
			wantOut = seq
		}
		in := termInput{data: []byte(seq)}
		out := termFilterChunks(genTermChunks(nil, in).Draw(rt, "chunks"))
		if !bytes.Equal(out, []byte(wantOut)) {
			rt.Fatalf("CSI %q: got %q, want %q", seq[1:len(seq)-1], out, wantOut)
		}
	}, "valid list", "unknown mode", "leading zero", "sign", "empty item", "trailing ;", "leading ;", "? not first", "extra character", "allowed list", "dropped list")
}

// TestTermPrivateModeGrammarCanFail checks the grammar of the test on rows that a wrong grammar would get wrong.
func TestTermPrivateModeGrammarCanFail(t *testing.T) {
	for body, want := range map[string]bool{
		"?1": true, "?1049": true, "?1;7": true, "?12;1": true, "?2027;2026;2004": true,
		"?": false, "?01": false, "?+1": false, "?1;": false, "?;1": false, "?1;;7": false, "?9": false, "?1;?7": false,
		"1": false, "1;7": false, "?10": false, "?100": false, "?11": false, "?1049 ": false, "?1:7": false, "?7?": false,
	} {
		if got := termPrivRE.MatchString(body); got != want {
			t.Errorf("termPrivRE.MatchString(%q) = %v, want %v", body, got, want)
		}
	}
}
