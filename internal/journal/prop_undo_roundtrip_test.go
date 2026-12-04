package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Property 16 checks the undo-record encoding (Requirement 12 criteria 5 and 6) on encodeUndo and decodeUndo alone. It
// needs no file system and no Journal, so it carries no build tag and calls no isolateEnv.
//
// Every generated record takes one of three branches, called its mode:
//
//   - plain: every string is valid UTF-8 text. The record must encode, and decoding the line must give back an equal
//     record.
//   - hostile: strings may hold arbitrary bytes, so some are not valid UTF-8, as well as the hostile text of the
//     other branches.
//   - invalid: strings are valid UTF-8 text, then one of them gets a byte sequence that is not valid UTF-8.
//
// The outcome that every mode must show comes from utf8.ValidString on each string of the record, never from the
// code under test. A record whose strings are all valid must encode to one line, with exactly one '\n' that is the
// last byte, and that line must decode to an equal record and re-encode to the same bytes. Any other record must make
// encodeUndo return an error wrapping errUndoEncode and no bytes, so no line is written for it.
//
// The numbers are weighted toward the extremes (mode 0, 0o777 and the largest uint32; size 0 and the largest uint64;
// pre 1 and the largest uint64), and the strings toward the characters that break a line format. The property counts
// what it reached and fails when any shape, type, hostile character class, rejection or extreme has no hit.
// Every helper here starts with "rtu".

// rtuCase is one generated record and the branch that made it.
type rtuCase struct {
	rec  undoRecord
	mode string
}

// rtuHostileTokens are the pieces hostile strings are built from: line breaks, NUL, the characters JSON escapes, the
// characters an HTML-escaping encoder rewrites, U+2028 and U+2029, text that looks like an escape, and valid Unicode.
var rtuHostileTokens = []string{
	"\n", "\r", "\r\n", "\x00", `"`, `\`, "<", ">", "&", "\u2028", "\u2029", "/", " ", "\t", "\x1f", "\x7f",
	`\n`, `\u0041`, `\"`, "%0a", "..", "a", "é", "日本", "😀", "\ufffd",
}

// rtuInvalidUTF8 are byte sequences that are not valid UTF-8 wherever they stand between two whole runes: lone lead and
// continuation bytes, overlong forms, a surrogate, a code point above U+10FFFF, and sequences cut short.
var rtuInvalidUTF8 = []string{
	"\xff", "\xfe", "\x80", "\xbf", "\xc0\xaf", "\xc1\xbf", "\xc3", "\xc3(", "\xe2\x82", "\xed\xa0\x80",
	"\xed\xbf\xbf", "\xf4\x90\x80\x80", "\xf8\x88\x80\x80\x80", "\xf0\x9f\x98",
}

// rtuHostileClasses are the character classes the property must see in a record that encoded and decoded. Each is a
// substring that some string of the record holds.
var rtuHostileClasses = []struct{ name, text string }{
	{"newline", "\n"},
	{"carriage return", "\r"},
	{"NUL", "\x00"},
	{"double quote", `"`},
	{"backslash", `\`},
	{"less-than sign", "<"},
	{"greater-than sign", ">"},
	{"ampersand", "&"},
	{"U+2028", "\u2028"},
	{"non-ASCII Unicode", "é"},
}

// rtuTokens draws between 1 and max hostile tokens and joins them.
func rtuTokens(t *rapid.T, label string, max int) string {
	return strings.Join(rapid.SliceOfN(rapid.SampledFrom(rtuHostileTokens), 1, max).Draw(t, label), "")
}

// rtuLong draws a hostile string of 1,000 to 5,000 bytes: one short run of hostile tokens, repeated. It is valid UTF-8.
func rtuLong(t *rapid.T) string {
	unit := rtuTokens(t, "longUnit", 6)
	hi := 5000 / len(unit)
	lo := (1000 + len(unit) - 1) / len(unit)
	reps := hi
	if !rapid.Bool().Draw(t, "longAtMax") {
		reps = rapid.IntRange(lo, hi).Draw(t, "longReps")
	}
	return strings.Repeat(unit, reps)
}

// rtuText draws one non-empty string for a path, target, from or to. It is always valid UTF-8, except that with raw
// set it is sometimes a run of arbitrary bytes, which may or may not be valid.
func rtuText(t *rapid.T, raw bool) string {
	kinds := 5
	if raw {
		kinds = 7
	}
	switch rapid.IntRange(0, kinds-1).Draw(t, "textKind") {
	case 0:
		return rapid.StringN(1, 30, -1).Draw(t, "benign")
	case 1:
		seg := rapid.StringOfN(rapid.SampledFrom([]rune("abcdefgh0123_.-")), 1, 8, -1)
		return strings.Join(rapid.SliceOfN(seg, 1, 4).Draw(t, "segments"), "/")
	case 2, 3:
		return rtuTokens(t, "hostile", 12)
	case 4:
		return rtuLong(t)
	default:
		return string(rapid.SliceOfN(rapid.Byte(), 1, 40).Draw(t, "rawBytes"))
	}
}

// rtuSpliceInvalid puts one invalid byte sequence into the valid string s, between two whole runes.
func rtuSpliceInvalid(t *rapid.T, s string) string {
	runes := []rune(s)
	at := rapid.IntRange(0, len(runes)).Draw(t, "invalidAt")
	bad := rapid.SampledFrom(rtuInvalidUTF8).Draw(t, "invalidSeq")
	return string(runes[:at]) + bad + string(runes[at:])
}

// rtuMode draws a mode, with 0, 0o777 and the largest uint32 each about one draw in six.
func rtuMode(t *rapid.T) *uint32 {
	var v uint32
	switch rapid.IntRange(0, 5).Draw(t, "modeKind") {
	case 0:
		v = 0
	case 1:
		v = 0o777
	case 2:
		v = math.MaxUint32
	case 3:
		v = rapid.SampledFrom([]uint32{0o644, 0o755, 0o600, 0o4755, 0o1777}).Draw(t, "modeUsual")
	case 4:
		v = rapid.Uint32Range(0, 0o7777).Draw(t, "modeLow")
	default:
		v = rapid.Uint32().Draw(t, "modeAny")
	}
	return &v
}

// rtuSize draws a size, with 0 and the largest uint64 each one draw in four.
func rtuSize(t *rapid.T) *uint64 {
	var v uint64
	switch rapid.IntRange(0, 3).Draw(t, "sizeKind") {
	case 0:
		v = 0
	case 1:
		v = math.MaxUint64
	case 2:
		v = rapid.Uint64Range(0, 1<<20).Draw(t, "sizeLow")
	default:
		v = rapid.Uint64().Draw(t, "sizeAny")
	}
	return &v
}

// rtuPre draws a pre-image number of 1 or more, with 1 and the largest uint64 each one draw in four.
func rtuPre(t *rapid.T) *uint64 {
	var v uint64
	switch rapid.IntRange(0, 3).Draw(t, "preKind") {
	case 0:
		v = 1
	case 1:
		v = math.MaxUint64
	case 2:
		v = rapid.Uint64Range(1, 1<<20).Draw(t, "preLow")
	default:
		v = rapid.Uint64Range(1, math.MaxUint64).Draw(t, "preAny")
	}
	return &v
}

// rtuCaseGen draws a record of one of the five shapes and the mode that fills its strings. In the invalid mode one
// string of the record gets an invalid byte sequence. It is the path, target, from or to in seven draws of eight, so
// that the rest of the record is a valid record, and otherwise the kind or the type.
func rtuCaseGen() *rapid.Generator[rtuCase] {
	return rapid.Custom(func(t *rapid.T) rtuCase {
		mode := rapid.SampledFrom([]string{"plain", "hostile", "invalid"}).Draw(t, "mode")
		raw := mode == "hostile"
		var rec undoRecord
		var texts []*string

		shape := rapid.IntRange(0, 4).Draw(t, "shape")
		switch shape {
		case 0, 1, 2:
			rec.Kind = rapid.SampledFrom([]string{"modify", "remove"}).Draw(t, "kind")
			rec.Path = rtuText(t, raw)
			texts = append(texts, &rec.Path)
			switch shape {
			case 0:
				rec.Type = "file"
				rec.Mode, rec.Size, rec.Pre = rtuMode(t), rtuSize(t), rtuPre(t)
			case 1:
				rec.Type = "dir"
				rec.Mode = rtuMode(t)
			default:
				rec.Type = "symlink"
				rec.Target = rtuText(t, raw)
				texts = append(texts, &rec.Target)
			}
		case 3:
			rec.Kind = "create"
			rec.Type = rapid.SampledFrom([]string{"file", "dir", "symlink"}).Draw(t, "createType")
			rec.Path = rtuText(t, raw)
			texts = append(texts, &rec.Path)
		default:
			rec.Kind = "rename"
			rec.From, rec.To = rtuText(t, raw), rtuText(t, raw)
			texts = append(texts, &rec.From, &rec.To)
		}

		if mode == "invalid" {
			var p *string
			switch which := rapid.IntRange(0, 7).Draw(t, "badField"); {
			case which == 0:
				p = &rec.Kind
			case which == 1 && rec.Type != "":
				p = &rec.Type
			default:
				p = rapid.SampledFrom(texts).Draw(t, "badText")
			}
			*p = rtuSpliceInvalid(t, *p)
		}
		return rtuCase{rec: rec, mode: mode}
	})
}

// rtuAllValid reports whether every string of rec is valid UTF-8. It is the property's own oracle for whether the
// record can be encoded.
func rtuAllValid(rec undoRecord) bool {
	for _, s := range []string{rec.Kind, rec.Path, rec.Type, rec.Target, rec.From, rec.To} {
		if !utf8.ValidString(s) {
			return false
		}
	}
	return true
}

// rtuLineErr returns an error unless line is one JSON object followed by exactly one '\n': one '\n' byte in all, as the
// last byte, with a JSON object before it.
func rtuLineErr(line []byte) error {
	switch n := bytes.Count(line, []byte{'\n'}); {
	case n == 0:
		return fmt.Errorf("%d bytes hold no newline, want exactly one at the end", len(line))
	case n > 1:
		return fmt.Errorf("%d bytes hold %d newlines, want exactly one at the end", len(line), n)
	case line[len(line)-1] != '\n':
		return fmt.Errorf("the only newline is at byte %d of %d, not the last byte", bytes.IndexByte(line, '\n'), len(line))
	}
	body := line[:len(line)-1]
	if !json.Valid(body) {
		return errors.New("the bytes before the newline are not valid JSON")
	}
	if body[0] != '{' {
		return errors.New("the bytes before the newline are not a JSON object")
	}
	return nil
}

// rtuClip quotes s, cutting a long string so that a failure message stays readable.
func rtuClip(s string) string {
	if len(s) <= 60 {
		return fmt.Sprintf("%q", s)
	}
	return fmt.Sprintf("%q... (%d bytes)", s[:60], len(s))
}

// rtuNum formats a number that may be absent.
func rtuNum[T uint32 | uint64](p *T) string {
	if p == nil {
		return "nil"
	}
	return fmt.Sprintf("%d", *p)
}

// rtuShow formats rec for a failure message: every field, with a missing number shown as nil and long strings cut.
func rtuShow(rec undoRecord) string {
	return fmt.Sprintf("{kind=%s path=%s type=%s mode=%s size=%s pre=%s target=%s from=%s to=%s}",
		rtuClip(rec.Kind), rtuClip(rec.Path), rtuClip(rec.Type), rtuNum(rec.Mode), rtuNum(rec.Size), rtuNum(rec.Pre),
		rtuClip(rec.Target), rtuClip(rec.From), rtuClip(rec.To))
}

// rtuNoteValid adds to seen what a record that encoded and decoded reached: its kind, shape and type, the hostile
// character classes in its strings, and the extreme numbers it holds.
func rtuNoteValid(seen map[string]int, rec undoRecord) {
	seen["kind "+rec.Kind]++
	switch rec.Kind {
	case "rename":
		seen["shape rename"]++
	case "create":
		seen["shape create"]++
		seen["create of "+rec.Type]++
	default:
		seen["shape modify|remove "+rec.Type]++
	}
	if rec.Type != "" {
		seen["type "+rec.Type]++
	}

	texts := []string{rec.Path, rec.Target, rec.From, rec.To}
	for _, c := range rtuHostileClasses {
		for _, s := range texts {
			if strings.Contains(s, c.text) {
				seen["string with "+c.name]++
				break
			}
		}
	}
	for _, s := range texts {
		if len(s) >= 1000 {
			seen["string of 1,000 bytes or more"]++
			break
		}
	}

	if m := rec.Mode; m != nil {
		if *m == 0 {
			seen["mode 0"]++
		}
		if *m == 0o777 {
			seen["mode 0o777"]++
		}
		if *m == math.MaxUint32 {
			seen["mode max uint32"]++
		}
		if *m > 0o777 {
			seen["mode above 0o777"]++
		}
	}
	if s := rec.Size; s != nil {
		if *s == 0 {
			seen["size 0"]++
		}
		if *s == math.MaxUint64 {
			seen["size max uint64"]++
		}
	}
	if p := rec.Pre; p != nil {
		if *p == 1 {
			seen["pre 1"]++
		}
		if *p == math.MaxUint64 {
			seen["pre max uint64"]++
		}
	}
}

// rtuCheck runs the property on one record and fails tb on the first defect.
func rtuCheck(tb rapid.TB, c rtuCase, seen map[string]int) {
	tb.Helper()
	rec := c.rec
	line, err := encodeUndo(rec)

	if !rtuAllValid(rec) {
		if err == nil {
			tb.Fatalf("%s: encodeUndo accepted a record with a string that is not valid UTF-8, and returned %s\nrecord: %s",
				c.mode, rtuClip(string(line)), rtuShow(rec))
		}
		if !errors.Is(err, errUndoEncode) {
			tb.Fatalf("%s: encodeUndo error = %v, want one wrapping errUndoEncode\nrecord: %s", c.mode, err, rtuShow(rec))
		}
		if line != nil {
			tb.Fatalf("%s: encodeUndo returned an error and also %d bytes, want nil bytes: no line is written\nrecord: %s",
				c.mode, len(line), rtuShow(rec))
		}
		if utf8.ValidString(rec.Kind) && utf8.ValidString(rec.Type) {
			seen["rejected: invalid UTF-8 in path, target, from or to"]++
		} else {
			seen["rejected: invalid UTF-8 in kind or type"]++
		}
		return
	}

	if err != nil {
		tb.Fatalf("%s: encodeUndo of a record whose strings are all valid UTF-8 = %v\nrecord: %s", c.mode, err, rtuShow(rec))
	}
	if err := rtuLineErr(line); err != nil {
		tb.Fatalf("%s: %v\nrecord: %s\nline: %s", c.mode, err, rtuShow(rec), rtuClip(string(line)))
	}

	got, err := decodeUndo(line)
	if err != nil {
		tb.Fatalf("%s: decodeUndo of the line encodeUndo wrote = %v\nrecord: %s\nline: %s", c.mode, err, rtuShow(rec), rtuClip(string(line)))
	}
	if !reflect.DeepEqual(got, rec) {
		tb.Fatalf("%s: decodeUndo(encodeUndo(r)) != r\nrecord:  %s\ndecoded: %s\nline: %s", c.mode, rtuShow(rec), rtuShow(got), rtuClip(string(line)))
	}

	bare, err := decodeUndo(line[:len(line)-1])
	if err != nil {
		tb.Fatalf("%s: decodeUndo of the line without its newline = %v\nrecord: %s", c.mode, err, rtuShow(rec))
	}
	if !reflect.DeepEqual(bare, rec) {
		tb.Fatalf("%s: decodeUndo of the line without its newline != r\nrecord:  %s\ndecoded: %s", c.mode, rtuShow(rec), rtuShow(bare))
	}

	again, err := encodeUndo(got)
	if err != nil {
		tb.Fatalf("%s: encodeUndo of the decoded record = %v\nrecord: %s", c.mode, err, rtuShow(rec))
	}
	if !bytes.Equal(again, line) {
		tb.Fatalf("%s: re-encoding the decoded record gave different bytes\nfirst:  %s\nsecond: %s", c.mode, rtuClip(string(line)), rtuClip(string(again)))
	}

	rtuNoteValid(seen, rec)
}

// Feature: quota-audit-journal, Property 16: Undo record round trip and framing
func TestProp16UndoRecordRoundTripAndFraming(t *testing.T) {
	seen := map[string]int{}
	var checks int

	rapid.Check(t, func(rt *rapid.T) {
		checks++
		for _, c := range rapid.SliceOfN(rtuCaseGen(), 1, 8).Draw(rt, "records") {
			rtuCheck(rt, c, seen)
		}
	})

	if checks == 0 {
		t.Fatal("rapid ran no checks")
	}
	want := []string{
		"shape modify|remove file", "shape modify|remove dir", "shape modify|remove symlink", "shape create", "shape rename",
		"kind modify", "kind remove", "kind create", "kind rename",
		"type file", "type dir", "type symlink",
		"create of file", "create of dir", "create of symlink",
		"string of 1,000 bytes or more",
		"mode 0", "mode 0o777", "mode max uint32", "mode above 0o777",
		"size 0", "size max uint64", "pre 1", "pre max uint64",
		"rejected: invalid UTF-8 in path, target, from or to", "rejected: invalid UTF-8 in kind or type",
	}
	for _, c := range rtuHostileClasses {
		want = append(want, "string with "+c.name)
	}
	for _, name := range want {
		if seen[name] == 0 {
			t.Errorf("%d checks never reached %q, so the property did not cover it", checks, name)
		}
	}
	t.Logf("%d checks reached: %v", checks, seen)
}

// TestProp16CheckerRejectsBadFraming shows that the line checker of Property 16 can fail: each row is a defect it must
// catch. Without it, a checker that accepted every line would make the property pass vacuously.
func TestProp16CheckerRejectsBadFraming(t *testing.T) {
	const line = `{"kind":"create","path":"a","type":"file"}` + "\n"
	for _, tc := range []struct {
		name string
		line string
		ok   bool
	}{
		{"one line", line, true},
		{"escaped newline inside a string", `{"kind":"create","path":"a\nb","type":"file"}` + "\n", true},
		{"nothing", "", false},
		{"a bare newline", "\n", false},
		{"no trailing newline", strings.TrimSuffix(line, "\n"), false},
		{"newline twice at the end", line + "\n", false},
		{"raw newline inside a string", `{"kind":"create","path":"a` + "\n" + `b","type":"file"}` + "\n", false},
		{"raw newline inside and none at the end", `{"kind":"create","path":"a` + "\n" + `b","type":"file"}`, false},
		{"raw carriage return inside a string", `{"kind":"create","path":"a` + "\r" + `b","type":"file"}` + "\n", false},
		{"raw NUL inside a string", `{"kind":"create","path":"a` + "\x00" + `b","type":"file"}` + "\n", false},
		{"two lines", line + line, false},
		{"not JSON", "kind=create\n", false},
		{"not an object", `["create"]` + "\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := rtuLineErr([]byte(tc.line))
			if tc.ok && err != nil {
				t.Fatalf("rtuLineErr(%q) = %v, want nil", tc.line, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("rtuLineErr(%q) = nil, want an error", tc.line)
			}
		})
	}

	for _, tc := range []struct {
		name string
		rec  undoRecord
		ok   bool
	}{
		{"all valid", undoRecord{Kind: "create", Path: "é\n\u2028", Type: "file"}, true},
		{"path", undoRecord{Kind: "create", Path: "a\xffb", Type: "file"}, false},
		{"target", undoRecord{Kind: "modify", Target: "\xc3", Type: "symlink"}, false},
		{"from", undoRecord{Kind: "rename", From: "\xed\xa0\x80"}, false},
		{"to", undoRecord{Kind: "rename", To: "\xf4\x90\x80\x80"}, false},
		{"kind", undoRecord{Kind: "cre\x80ate"}, false},
		{"type", undoRecord{Type: "fi\xfele"}, false},
	} {
		t.Run("oracle/"+tc.name, func(t *testing.T) {
			if got := rtuAllValid(tc.rec); got != tc.ok {
				t.Fatalf("rtuAllValid(%s) = %v, want %v", rtuShow(tc.rec), got, tc.ok)
			}
		})
	}
}
