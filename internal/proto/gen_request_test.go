package proto

import (
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Request generators and the key-presence oracle shared by the Request tests (tasks 5.3 to 5.7).
//
// What is here:
//
//	genRequest              a valid Request: every optional field present and absent, boundary values at their limits
//	genRequestString        a valid UTF-8 string, with the characters that JSON escapes among them
//	requestExpectedKeys     the oracle for which JSON keys an encoding must hold, from Requirement 5 criterion 3
//	requestEqual            Request equality where a nil Env and an empty one are equal (Requirement 5 criterion 7)
//	requestBadDoc, genRequestBadDoc   a document that DecodeRequest must refuse, with the strings it carries
//	genRequestBytes         arbitrary input for the totality property: noise, mangled encodings and bad documents
//	requestMaxRows          the limits of Requirement 5 criterion 10, written as literals
//
// The oracle is written from the omission rules of Requirement 5, not from the struct tags of request.go, so a wrong
// `omitempty` fails a test and does not also hide in the expectation.

const (
	// requestMaxRows is the largest rows and cols value that the decoder accepts (Requirement 5 criterion 10).
	requestMaxRows = 65535
	// requestMaxSeed is MaxSeedHost as a literal: 32 MiB.
	requestMaxSeed = 33554432
)

// genRequestString draws a valid UTF-8 string. One draw in four is a special value that JSON escapes or that is easy to
// get wrong (quotes, a backslash, angle brackets, a control byte, U+2028, U+FFFD, a supplementary-plane rune) and the
// rest are arbitrary short strings of runes.
func genRequestString() *rapid.Generator[string] {
	special := []string{"", "a\"b\\c", "<&>", "\x00", "\n", "\u2028", "\uFFFD", "\U0001F600", "\u00E9", "--flag=value", "/etc/passwd"}
	return rapid.Custom(func(t *rapid.T) string {
		if rapid.IntRange(0, 3).Draw(t, "string class") == 0 {
			return rapid.SampledFrom(special).Draw(t, "special string")
		}
		return rapid.StringN(0, 12, 40).Draw(t, "string")
	})
}

// genRequestInt draws an int in [0, hi], with the edges of the range (0, 1, hi-1 and hi) twice as likely as any one other
// point.
func genRequestInt(hi int64) *rapid.Generator[int64] {
	return rapid.Custom(func(t *rapid.T) int64 {
		if rapid.Bool().Draw(t, "edge") {
			return rapid.SampledFrom([]int64{0, 1, hi - 1, hi}).Draw(t, "edge value")
		}
		return rapid.Int64Range(0, hi).Draw(t, "value")
	})
}

// genRequest draws a Request that satisfies the decoder's range rules and has valid UTF-8 strings. Every optional field
// is present or absent independently, so every combination of Requirement 5 criterion 3 occurs, and the numbers sit at
// and next to their limits (0, 1, 65,534, 65,535; 0, 1, MaxSeedHost-1, MaxSeedHost; 0, 1 and the int64 maximum for the
// clone budget). Env is nil, empty or holds 1 to 4 entries; the nil and the empty map both stand for "no env".
func genRequest() *rapid.Generator[Request] {
	str := genRequestString()
	return rapid.Custom(func(t *rapid.T) Request {
		r := Request{
			Argv: rapid.SliceOfN(str, 1, 4).Draw(t, "argv"),
			Dir:  str.Draw(t, "dir"),
		}
		switch rapid.IntRange(0, 3).Draw(t, "env class") {
		case 0: // nil
		case 1:
			r.Env = map[string]string{}
		default:
			r.Env = map[string]string{}
			for range rapid.IntRange(1, 4).Draw(t, "env size") {
				r.Env[str.Draw(t, "env name")] = str.Draw(t, "env value")
			}
		}
		r.TTY = rapid.Bool().Draw(t, "tty")
		if rapid.Bool().Draw(t, "has rows") {
			r.Rows = int(genRequestInt(requestMaxRows).Draw(t, "rows"))
		}
		if rapid.Bool().Draw(t, "has cols") {
			r.Cols = int(genRequestInt(requestMaxRows).Draw(t, "cols"))
		}
		if rapid.Bool().Draw(t, "has seed_len") {
			r.SeedLen = genRequestInt(requestMaxSeed).Draw(t, "seed_len")
		}
		if rapid.Bool().Draw(t, "has clone") {
			r.Clone = &CloneSpec{
				Bytes:   genRequestInt(math.MaxInt64).Draw(t, "clone.bytes"),
				Entries: genRequestInt(math.MaxInt64).Draw(t, "clone.entries"),
			}
		}
		return r
	})
}

// requestExpectedKeys returns the JSON keys that the encoding of r must hold, from Requirement 5 criterion 3: argv and dir
// always; env when it has an entry; tty when true; rows, cols and seed_len when not 0; clone when not nil, and then both
// bytes and entries. top is the sorted keys of the object and clone the sorted keys of its "clone" object (nil when
// there is none).
func requestExpectedKeys(r Request) (top, clone []string) {
	top = []string{"argv", "dir"}
	if len(r.Env) > 0 {
		top = append(top, "env")
	}
	if r.TTY {
		top = append(top, "tty")
	}
	if r.Rows != 0 {
		top = append(top, "rows")
	}
	if r.Cols != 0 {
		top = append(top, "cols")
	}
	if r.SeedLen != 0 {
		top = append(top, "seed_len")
	}
	if r.Clone != nil {
		top = append(top, "clone")
		clone = []string{"bytes", "entries"}
	}
	slices.Sort(top)
	return top, clone
}

// requestEqual reports whether a and b are the same Request, where a nil Env equals an empty one and a nil Argv equals an
// empty one.
func requestEqual(a, b Request) bool {
	if !slices.Equal(a.Argv, b.Argv) || a.Dir != b.Dir || a.TTY != b.TTY || a.Rows != b.Rows || a.Cols != b.Cols ||
		a.SeedLen != b.SeedLen || !maps.Equal(a.Env, b.Env) {
		return false
	}
	if (a.Clone == nil) != (b.Clone == nil) {
		return false
	}
	return a.Clone == nil || *a.Clone == *b.Clone
}

// requestMarkerVocabulary lists every word that the fixed text of a decode error may hold: the JSON key paths and the
// words of the defects. Markers must not occur in it (and so can never appear by accident in an error text).
var requestMarkerVocabulary = []string{
	"proto", "invalid", "Request", "argv", "dir", "env", "tty", "rows", "cols", "seed_len", "clone", "bytes", "entries",
	"input", "JSON", "object", "key", "type", "integer", "MaxSeedHost", "negative", "empty", "missing", "data", "after",
	"defined", "outside", "valid", "wrong",
}

// requestBadDoc is a document that DecodeRequest must refuse, with the strings that it carries from the guest's side:
// every element of argv, the value of dir, an env name and value, and the name of an unknown key. An error text must
// hold none of them (Requirement 5 criterion 11).
type requestBadDoc struct {
	kind    string
	doc     []byte
	markers []string
}

// genRequestBadDoc draws a document that DecodeRequest refuses, of one of the kinds below, where argv, dir and env always
// carry unique marker strings. A marker is "M<n>" and eight upper-case consonants and digits, so it is never part of the
// lower-case words in requestMarkerVocabulary and cannot spell JSON. The kinds are: not an object (null, an array, a number, empty input); an unknown key, also
// inside clone; a string, a fraction or an exponent where a number is wanted; rows, cols, seed_len and the two
// clone numbers one step outside their range; an empty, missing or null argv; a wrong type in argv, env or clone; a second
// object, a newline or a byte after the object; and the object cut short.
func genRequestBadDoc() *rapid.Generator[requestBadDoc] {
	mark := rapid.StringMatching(`[BCDFGHJKLMNPQRSTVWXYZ0-9]{8}`)
	kinds := []string{
		"null", "array", "number", "empty input", "unknown key", "unknown key in clone",
		"rows string", "rows fraction", "rows exponent", "rows negative", "rows too big",
		"cols string", "cols negative", "cols too big", "seed_len negative", "seed_len too big", "seed_len fraction",
		"clone.bytes negative", "clone.entries negative", "clone.bytes string", "clone is a string",
		"argv empty", "argv missing", "argv null", "argv element number", "argv is a string", "env value number",
		"env is an array", "dir is a number", "tty is a string",
		"second object", "trailing newline", "trailing byte", "leading space", "cut short",
	}
	return rapid.Custom(func(t *rapid.T) requestBadDoc {
		var m [6]string
		for i := range m {
			m[i] = fmt.Sprintf("M%d%s", i, mark.Draw(t, "marker"))
		}
		q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
		argv := "[" + q(m[0]) + "," + q(m[1]) + "]"
		dir := q(m[2])
		env := "{" + q(m[3]) + ":" + q(m[4]) + "}"
		common := `"argv":` + argv + `,"dir":` + dir + `,"env":` + env
		kind := rapid.SampledFrom(kinds).Draw(t, "kind")
		markers := slices.Clone(m[:])

		var doc string
		with := func(extra string) string { return "{" + common + "," + extra + "}" }
		switch kind {
		case "null":
			doc = "null"
		case "array":
			doc = "[" + common + "]"
		case "number":
			doc = "7"
		case "empty input":
			doc = ""
			markers = nil
		case "unknown key":
			doc = with(q(m[5]) + ":1")
		case "unknown key in clone":
			doc = with(`"clone":{"bytes":0,"entries":0,` + q(m[5]) + `:1}`)
		case "rows string":
			doc = with(`"rows":` + q(m[5]))
		case "rows fraction":
			doc = with(`"rows":1.5`)
		case "rows exponent":
			doc = with(`"rows":1e2`)
		case "rows negative":
			doc = with(`"rows":-1`)
		case "rows too big":
			doc = with(`"rows":65536`)
		case "cols string":
			doc = with(`"cols":"80"`)
		case "cols negative":
			doc = with(`"cols":-1`)
		case "cols too big":
			doc = with(`"cols":65536`)
		case "seed_len negative":
			doc = with(`"seed_len":-1`)
		case "seed_len too big":
			doc = with(`"seed_len":33554433`)
		case "seed_len fraction":
			doc = with(`"seed_len":0.5`)
		case "clone.bytes negative":
			doc = with(`"clone":{"bytes":-1,"entries":0}`)
		case "clone.entries negative":
			doc = with(`"clone":{"bytes":0,"entries":-1}`)
		case "clone.bytes string":
			doc = with(`"clone":{"bytes":` + q(m[5]) + `,"entries":0}`)
		case "clone is a string":
			doc = with(`"clone":` + q(m[5]))
		case "argv empty":
			doc = `{"argv":[],"dir":` + dir + `,"env":` + env + `}`
		case "argv missing":
			doc = `{"dir":` + dir + `,"env":` + env + `}`
		case "argv null":
			doc = `{"argv":null,"dir":` + dir + `,"env":` + env + `}`
		case "argv element number":
			doc = `{"argv":[` + q(m[0]) + `,5],"dir":` + dir + `,"env":` + env + `}`
		case "argv is a string":
			doc = `{"argv":` + q(m[0]) + `,"dir":` + dir + `,"env":` + env + `}`
		case "env value number":
			doc = `{"argv":` + argv + `,"dir":` + dir + `,"env":{` + q(m[3]) + `:5}}`
		case "env is an array":
			doc = `{"argv":` + argv + `,"dir":` + dir + `,"env":[` + q(m[3]) + `]}`
		case "dir is a number":
			doc = `{"argv":` + argv + `,"dir":5,"env":` + env + `}`
		case "tty is a string":
			doc = with(`"tty":` + q(m[5]))
		case "second object":
			doc = "{" + common + "}" + "{" + common + "}"
		case "trailing newline":
			doc = "{" + common + "}\n"
		case "trailing byte":
			doc = "{" + common + "}" + m[5][:1]
		case "leading space":
			doc = " {" + common + "}"
		case "cut short":
			full := "{" + common + "}"
			doc = full[:rapid.IntRange(1, len(full)-1).Draw(t, "cut")]
		}
		return requestBadDoc{kind: kind, doc: []byte(doc), markers: markers}
	})
}

// genRequestBytes draws input for the totality property of DecodeRequest: one of arbitrary bytes, a valid encoding with
// bytes flipped, dropped or appended, a valid encoding, or a document from genRequestBadDoc.
func genRequestBytes() *rapid.Generator[[]byte] {
	req, bad := genRequest(), genRequestBadDoc()
	return rapid.Custom(func(t *rapid.T) []byte {
		switch rapid.IntRange(0, 4).Draw(t, "input class") {
		case 0:
			return rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "noise")
		case 1:
			return bad.Draw(t, "bad document").doc
		case 2:
			enc, err := EncodeRequest(req.Draw(t, "request"))
			if err != nil {
				t.Fatalf("EncodeRequest of a generated Request: %v", err)
			}
			return enc
		default:
			enc, err := EncodeRequest(req.Draw(t, "request"))
			if err != nil {
				t.Fatalf("EncodeRequest of a generated Request: %v", err)
			}
			out := slices.Clone(enc)
			for range rapid.IntRange(1, 3).Draw(t, "edits") {
				if len(out) == 0 {
					break
				}
				i := rapid.IntRange(0, len(out)-1).Draw(t, "edit offset")
				switch rapid.IntRange(0, 2).Draw(t, "edit kind") {
				case 0:
					out[i] = rapid.Byte().Draw(t, "replacement byte")
				case 1:
					out = slices.Delete(out, i, i+1)
				default:
					out = slices.Insert(out, i, rapid.SampledFrom([]byte(`{}[]",:0-.e `)).Draw(t, "inserted byte"))
				}
			}
			return out
		}
	})
}

func TestGenRequestKeyOracle(t *testing.T) {
	tests := []struct {
		name      string
		r         Request
		wantTop   []string
		wantClone []string
	}{
		{"minimal", Request{Argv: []string{"a"}}, []string{"argv", "dir"}, nil},
		{"nil argv still has the key", Request{}, []string{"argv", "dir"}, nil},
		{"empty env", Request{Env: map[string]string{}}, []string{"argv", "dir"}, nil},
		{"env", Request{Env: map[string]string{"A": ""}}, []string{"argv", "dir", "env"}, nil},
		{"tty", Request{TTY: true}, []string{"argv", "dir", "tty"}, nil},
		{"rows and cols", Request{Rows: 1, Cols: 2}, []string{"argv", "cols", "dir", "rows"}, nil},
		{"seed_len", Request{SeedLen: 1}, []string{"argv", "dir", "seed_len"}, nil},
		{"clone with zeros", Request{Clone: &CloneSpec{}}, []string{"argv", "clone", "dir"}, []string{"bytes", "entries"}},
		{
			"every key",
			Request{Env: map[string]string{"A": "b"}, TTY: true, Rows: 1, Cols: 1, SeedLen: 1, Clone: &CloneSpec{Bytes: 1}},
			[]string{"argv", "clone", "cols", "dir", "env", "rows", "seed_len", "tty"}, []string{"bytes", "entries"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			top, clone := requestExpectedKeys(tc.r)
			if !slices.Equal(top, tc.wantTop) || !slices.Equal(clone, tc.wantClone) {
				t.Fatalf("requestExpectedKeys = %q, %q; want %q, %q", top, clone, tc.wantTop, tc.wantClone)
			}
		})
	}
}

func TestGenRequestEqual(t *testing.T) {
	base := func() Request {
		return Request{Argv: []string{"a", "b"}, Dir: "d", Env: map[string]string{"K": "v"}, TTY: true, Rows: 1, Cols: 2, SeedLen: 3, Clone: &CloneSpec{Bytes: 4, Entries: 5}}
	}
	tests := []struct {
		name string
		edit func(r *Request)
		want bool
	}{
		{"same", func(r *Request) {}, true},
		{"argv", func(r *Request) { r.Argv[1] = "c" }, false},
		{"argv shorter", func(r *Request) { r.Argv = r.Argv[:1] }, false},
		{"dir", func(r *Request) { r.Dir = "e" }, false},
		{"env value", func(r *Request) { r.Env["K"] = "w" }, false},
		{"env extra", func(r *Request) { r.Env["L"] = "w" }, false},
		{"tty", func(r *Request) { r.TTY = false }, false},
		{"rows", func(r *Request) { r.Rows = 9 }, false},
		{"cols", func(r *Request) { r.Cols = 9 }, false},
		{"seed_len", func(r *Request) { r.SeedLen = 9 }, false},
		{"clone gone", func(r *Request) { r.Clone = nil }, false},
		{"clone bytes", func(r *Request) { r.Clone.Bytes = 9 }, false},
		{"clone entries", func(r *Request) { r.Clone.Entries = 9 }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := base()
			tc.edit(&b)
			if got := requestEqual(base(), b); got != tc.want {
				t.Fatalf("requestEqual = %v, want %v", got, tc.want)
			}
		})
	}
	a, b := base(), base()
	a.Env, b.Env = nil, map[string]string{}
	if !requestEqual(a, b) {
		t.Error("a nil Env and an empty Env are not equal")
	}
	a.Argv, b.Argv = nil, []string{}
	if !requestEqual(a, b) {
		t.Error("a nil Argv and an empty Argv are not equal")
	}
	a.Clone = nil
	b.Clone = &CloneSpec{}
	if requestEqual(a, b) {
		t.Error("no clone equals an empty clone")
	}
}

// TestGenRequestGeneratorsReach checks the invariants of the generators and that every optional field is present in some
// draws and absent in others. It fails when a generator stops producing a combination that Requirement 5 criterion 3 needs.
func TestGenRequestGeneratorsReach(t *testing.T) {
	var tr reachTracker
	reqGen, bad, raw := genRequest(), genRequestBadDoc(), genRequestBytes()
	tr.check(t, func(rt *rapid.T) {
		r := reqGen.Draw(rt, "request")
		if len(r.Argv) == 0 || r.Rows < 0 || r.Rows > requestMaxRows || r.Cols < 0 || r.Cols > requestMaxRows ||
			r.SeedLen < 0 || r.SeedLen > requestMaxSeed || (r.Clone != nil && (r.Clone.Bytes < 0 || r.Clone.Entries < 0)) {
			rt.Fatalf("generated Request %+v is outside the decoder's ranges", r)
		}
		for label, ok := range map[string]bool{
			"env nil": r.Env == nil, "env empty": r.Env != nil && len(r.Env) == 0, "env set": len(r.Env) > 0,
			"tty": r.TTY, "no tty": !r.TTY, "rows": r.Rows != 0, "no rows": r.Rows == 0, "cols": r.Cols != 0, "no cols": r.Cols == 0,
			"seed_len": r.SeedLen != 0, "no seed_len": r.SeedLen == 0, "clone": r.Clone != nil, "no clone": r.Clone == nil,
			"rows at limit": r.Rows == requestMaxRows, "seed_len at limit": r.SeedLen == requestMaxSeed,
			"clone zeros": r.Clone != nil && *r.Clone == CloneSpec{},
		} {
			if ok {
				tr.seen(label)
			}
		}

		b := bad.Draw(rt, "bad document")
		if _, err := DecodeRequest(b.doc); err == nil {
			rt.Fatalf("a %q document was accepted: %q", b.kind, b.doc)
		}
		for _, m := range b.markers {
			for _, w := range requestMarkerVocabulary {
				if strings.Contains(w, m) || strings.Contains(m, w) {
					rt.Fatalf("marker %q and word %q overlap", m, w)
				}
			}
		}
		tr.seen("bad document " + b.kind)
		_ = raw.Draw(rt, "raw input")
	},
		"env nil", "env empty", "env set", "tty", "no tty", "rows", "no rows", "cols", "no cols", "seed_len", "no seed_len",
		"clone", "no clone", "rows at limit", "seed_len at limit", "clone zeros", "bad document cut short",
		"bad document second object", "bad document unknown key in clone")
}
