package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Tests of the single encoder in encode.go (Requirement 5 criteria 4, 6 and 7).
//
// Every check compares the encoder with something that does not come from the encoder: a hash computed here with
// crypto/sha256 over Prev and the body, a line assembled here from the body by the rule "put ,\"hash\":\"<hex>\"} in
// place of the closing brace", a list of keys read back with encoding/json, and byte-exact golden lines whose hashes
// were computed outside Go. The tests touch no file, so they do not call isolateEnv.

var (
	// encBodyKeys are the keys of a Record_Body, in the order they appear on disk.
	encBodyKeys = []string{"seq", "time", "phase", "op", "path", "decision", "detail", "prev"}
	// encLineKeys are the keys of a line: the body keys, then hash.
	encLineKeys = append(slices.Clone(encBodyKeys), "hash")
	// encHexHash is the only shape a Hash may have: 64 lower-case hexadecimal digits.
	encHexHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// encClip quotes v for a failure message and cuts it at 300 bytes, so a failure on a 64 KiB record stays readable.
func encClip[T string | []byte](v T) string {
	s := string(v)
	if len(s) > 300 {
		return fmt.Sprintf("%q... (%d bytes in all)", s[:300], len(s))
	}
	return fmt.Sprintf("%q", s)
}

// encOracleHash is the hash rule of Requirement 5 criterion 4 written out a second time, streaming Prev and then the
// body into SHA-256 instead of joining them first as chainHash does.
func encOracleHash(prev string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// encKeys returns the keys of the one JSON object in data, in order, duplicates included. It fails the test when data
// is not exactly one object of scalar values, optionally followed by white space.
func encKeys(tb rapid.TB, data []byte) []string {
	tb.Helper()
	dec := json.NewDecoder(bytes.NewReader(data))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		tb.Fatalf("encoding does not start with a JSON object (token %v, error %v): %s", tok, err, encClip(data))
	}
	var keys []string
	for dec.More() {
		k, err := dec.Token()
		name, ok := k.(string)
		if err != nil || !ok {
			tb.Fatalf("expected a key, got token %v (error %v): %s", k, err, encClip(data))
		}
		keys = append(keys, name)
		v, err := dec.Token()
		if err != nil {
			tb.Fatalf("value of key %q: %v: %s", name, err, encClip(data))
		}
		if _, nested := v.(json.Delim); nested {
			tb.Fatalf("value of key %q is not a scalar: %s", name, encClip(data))
		}
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		tb.Fatalf("object is not closed (token %v, error %v): %s", tok, err, encClip(data))
	}
	if tok, err := dec.Token(); err != io.EOF {
		tb.Fatalf("data after the object (token %v, error %v): %s", tok, err, encClip(data))
	}
	return keys
}

// encStrings returns the string fields of r that appear in a line with the text the caller gave them. Hash is left out
// because the encoder output carries the computed hash and not the caller's.
func encStrings(r Record) []string {
	return []string{r.Phase, r.Op, r.Path, r.Decision, r.Detail, r.Prev}
}

// encFitTime returns t, or t in UTC when t cannot go through the encoder and back unchanged: a zone whose offset is
// not a whole number of minutes (RFC 3339 cannot write the seconds) or a local year outside 0 to 9999. Append stores
// every Time in UTC, so such zones never reach the encoder in production.
func encFitTime(t time.Time) time.Time {
	if _, off := t.Zone(); off%60 != 0 || t.Year() < 0 || t.Year() > 9999 {
		return t.UTC()
	}
	return t
}

// encCheckRecord checks everything Requirement 5 criteria 4, 6 and 7 say about the encoding of r, and returns the line.
// The Hash that r carries is ignored: the check computes the hash itself and encodes the line with it.
func encCheckRecord(tb rapid.TB, r Record) []byte {
	tb.Helper()

	body, err := encodeBody(r)
	if err != nil {
		tb.Fatalf("encodeBody(%+v) = %v", r, err)
	}
	if len(body) < 2 || body[0] != '{' || body[len(body)-1] != '}' {
		tb.Fatalf("body is not one JSON object with no trailing newline: %s", encClip(body))
	}
	if bytes.IndexByte(body, '\n') >= 0 {
		tb.Fatalf("body holds a raw newline: %s", encClip(body))
	}
	if got := encKeys(tb, body); !slices.Equal(got, encBodyKeys) {
		tb.Fatalf("body keys = %q, want %q", got, encBodyKeys)
	}
	// The body is what the hash covers, so it must not depend on the Hash the record carries.
	withOtherHash := r
	withOtherHash.Hash = r.Hash + "-other"
	if other, err := encodeBody(withOtherHash); err != nil || !bytes.Equal(other, body) {
		tb.Fatalf("encodeBody depends on Hash: %s then %s (error %v)", encClip(body), encClip(other), err)
	}

	// Requirement 5 criterion 4: Hash is the lower-case hex SHA-256 of Prev followed by the body.
	want := encOracleHash(r.Prev, body)
	got := chainHash(r.Prev, body)
	if !encHexHash.MatchString(got) {
		tb.Fatalf("chainHash = %q, want 64 lower-case hex digits", got)
	}
	if got != want {
		tb.Fatalf("chainHash(%s, body) = %s, want %s", encClip(r.Prev), got, want)
	}

	// Requirement 5 criterion 4 and design: the line is the body with the hash in place of the closing brace.
	r.Hash = want
	line, err := encodeLine(r)
	if err != nil {
		tb.Fatalf("encodeLine(%+v) = %v", r, err)
	}
	wantLine := string(body[:len(body)-1]) + `,"hash":"` + want + `"}` + "\n"
	if string(line) != wantLine {
		tb.Fatalf("line = %s\nwant   %s", encClip(line), encClip(wantLine))
	}

	// Requirement 5 criterion 6: exactly one '\n', and it is the last byte.
	if n := bytes.Count(line, []byte{'\n'}); n != 1 || line[len(line)-1] != '\n' {
		tb.Fatalf("line holds %d newlines, last byte %q: %s", n, line[len(line)-1], encClip(line))
	}
	if got := encKeys(tb, line); !slices.Equal(got, encLineKeys) {
		tb.Fatalf("line keys = %q, want %q", got, encLineKeys)
	}

	encCheckRoundTrip(tb, r, line)
	return line
}

// encCheckRoundTrip checks Requirement 5 criterion 7 at the encoder: a line decodes, and when every string field is
// valid UTF-8 the decoded Record equals r, Time compared with Time.Equal.
func encCheckRoundTrip(tb rapid.TB, r Record, line []byte) {
	tb.Helper()
	var got Record
	if err := json.Unmarshal(line, &got); err != nil {
		tb.Fatalf("json.Unmarshal of the line: %v: %s", err, encClip(line))
	}
	for _, s := range encStrings(r) {
		if !utf8.ValidString(s) {
			return // the encoder replaces bytes that are not valid UTF-8, so equality is not required
		}
	}
	if got.Seq != r.Seq || got.Phase != r.Phase || got.Op != r.Op || got.Path != r.Path || got.Decision != r.Decision ||
		got.Detail != r.Detail || got.Prev != r.Prev || got.Hash != r.Hash {
		tb.Fatalf("decoded line = %+v, want %+v", got, r)
	}
	if !got.Time.Equal(r.Time) {
		tb.Fatalf("decoded Time = %v, want %v", got.Time, r.Time)
	}
}

type encCase struct {
	name string
	rec  Record
}

// encFixedRecords are records chosen to reach every corner of the line: zero values, every field hostile, HTML, bytes
// that are not valid UTF-8, zones, the ends of the time range, the largest Seq, and text shaped like the hash key.
func encFixedRecords() []encCase {
	utc := time.Date(2026, 1, 2, 3, 4, 5, 678_900_000, time.UTC)
	return []encCase{
		{"zero record", Record{}},
		{"first record", Record{Seq: 1, Time: utc, Phase: "pkg:install", Op: "open", Path: "src/index.js", Decision: DecisionAllow, Prev: Genesis}},
		{"deny", Record{Seq: 2, Time: utc, Phase: "agent:code", Op: "write", Path: ".git/hooks/pre-commit", Decision: DecisionDeny, Detail: "matched rule write.deny", Prev: strings.Repeat("a", 64)}},
		{"upper-case ALLOW decision", Record{Seq: 3, Time: utc, Decision: "ALLOW", Prev: Genesis}},
		{"hostile strings", Record{
			Seq: 4, Time: utc, Phase: "\n", Op: "\r\n", Path: "a\x00b", Decision: `"`, Detail: "\\\n\"\r\x00\\", Prev: "\n\r\x00\"\\",
		}},
		{"html in every field", Record{
			Seq: 5, Time: utc, Phase: "<a>", Op: "&", Path: "<script>&amp;</script>", Decision: ">", Detail: "a<b>c&d", Prev: "<&>",
		}},
		{"bytes that are not valid utf-8", Record{
			Seq: 6, Time: utc, Phase: "\xff", Op: "\xc3\x28", Path: "a\xe2\x82", Decision: "\xed\xa0\x80", Detail: "ok\x00\xf0\x9f\x98", Prev: "\x80",
		}},
		{"line terminators and separators", Record{Seq: 7, Time: utc, Detail: "a\u2028b\u2029c\x1b[31m\x7f\ufeff"}},
		{"key-shaped text", Record{
			Seq: 8, Time: utc, Detail: `","hash":"x`, Path: `{"hash":"x"}`, Decision: `","prev":"y`, Prev: Genesis,
		}},
		{"fixed zone with a positive offset", Record{Seq: 9, Time: time.Date(2026, 1, 2, 8, 34, 5, 123_456_789, time.FixedZone("ist", 5*3600+30*60)), Prev: Genesis}},
		{"fixed zone with a negative offset", Record{Seq: 10, Time: time.Date(2026, 6, 30, 23, 59, 59, 0, time.FixedZone("west", -14*3600)), Prev: Genesis}},
		{"earliest time", Record{Seq: 11, Time: time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)}},
		{"latest time", Record{Seq: 12, Time: time.Date(9999, 12, 31, 23, 59, 59, 999_999_999, time.UTC)}},
		{"largest Seq", Record{Seq: math.MaxUint64, Time: utc, Prev: Genesis, Hash: strings.Repeat("0", 64)}},
		{"junk Hash is ignored", Record{Seq: 13, Time: utc, Prev: Genesis, Hash: "not the hash"}},
		{"64 KiB of escapes", Record{Seq: 14, Time: utc, Detail: strings.Repeat("ab\"\n", 16<<10), Prev: Genesis}},
	}
}

// TestEncodeFixedRecordsLineIsBodyWithHash is the focused test for Requirement 5 criteria 4, 6 and 7 on fixed
// records: the line equals the body with the hash in place of the closing brace plus one newline, the hash is
// SHA-256 over Prev and the body in lower-case hex, and all nine keys are present in order.
func TestEncodeFixedRecordsLineIsBodyWithHash(t *testing.T) {
	for _, tc := range encFixedRecords() {
		t.Run(tc.name, func(t *testing.T) {
			encCheckRecord(t, tc.rec)
		})
	}
}

// TestEncodeGeneratedRecordsLineIsBodyWithHash runs the same checks on generated records: the hostile strings,
// near-miss decisions, junk Seq, Prev and Hash, bytes that are not valid UTF-8, and zones of genRecord. It also counts
// '<', '>' and '&': each appears in the line exactly as often as in the fields, so none was escaped or lost.
func TestEncodeGeneratedRecordsLineIsBodyWithHash(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		opts := recordOpts{
			invalidUTF8: rapid.Bool().Draw(rt, "invalidUTF8"),
			chainJunk:   rapid.Bool().Draw(rt, "chainJunk"),
		}
		r := genRecord(opts).Draw(rt, "record")
		r.Time = encFitTime(r.Time)

		line := encCheckRecord(rt, r)

		for _, c := range []string{"<", ">", "&"} {
			want := 0
			for _, s := range encStrings(r) {
				want += strings.Count(s, c)
			}
			if got := bytes.Count(line, []byte(c)); got != want {
				rt.Fatalf("line holds %d of %q, the fields hold %d: %s", got, c, want, encClip(line))
			}
		}
	})
}

// encGolden is a record with its exact body, hash and line, written out as literals. The hashes were computed with
// Python's hashlib over Prev followed by the body, so they do not come from this package.
type encGolden struct {
	name string
	rec  Record
	body string
	hash string
	line string
}

func encGoldens() []encGolden {
	const hashA = "706f655438f487deca706f1873cb946b0210214ad3eaa2ed4d183cb6e9649759"
	return []encGolden{
		{
			name: "first record with a canary decision, quotes, a newline and HTML",
			rec: Record{
				Seq: 1, Time: time.Date(2026, 1, 2, 3, 4, 5, 678_900_000, time.UTC), Phase: "agent:code", Op: "open",
				Path: ".env", Decision: DecisionCanary, Detail: "read <decoy> & \"quoted\"\n", Prev: Genesis,
			},
			body: `{"seq":1,"time":"2026-01-02T03:04:05.6789Z","phase":"agent:code","op":"open","path":".env","decision":"canary","detail":"read <decoy> & \"quoted\"\n","prev":"airlock-audit-v1"}`,
			hash: hashA,
			line: `{"seq":1,"time":"2026-01-02T03:04:05.6789Z","phase":"agent:code","op":"open","path":".env","decision":"canary","detail":"read <decoy> & \"quoted\"\n","prev":"airlock-audit-v1","hash":"` + hashA + `"}` + "\n",
		},
		{
			name: "second record chained to the first, with a backslash and NUL",
			rec: Record{
				Seq: 2, Time: time.Date(2026, 1, 2, 3, 4, 6, 0, time.UTC), Phase: "pkg:install", Op: "write",
				Path: "a\\b\x00c", Decision: DecisionAllow, Prev: hashA,
			},
			body: `{"seq":2,"time":"2026-01-02T03:04:06Z","phase":"pkg:install","op":"write","path":"a\\b\u0000c","decision":"allow","detail":"","prev":"` + hashA + `"}`,
			hash: "8760d2e50e1c647fe949336d3fd4d174a1c1abce9eff54d8d51cc622a6ad8211",
			line: `{"seq":2,"time":"2026-01-02T03:04:06Z","phase":"pkg:install","op":"write","path":"a\\b\u0000c","decision":"allow","detail":"","prev":"` + hashA + `","hash":"8760d2e50e1c647fe949336d3fd4d174a1c1abce9eff54d8d51cc622a6ad8211"}` + "\n",
		},
		{
			name: "zero record: every key present with its zero value",
			rec:  Record{},
			body: `{"seq":0,"time":"0001-01-01T00:00:00Z","phase":"","op":"","path":"","decision":"","detail":"","prev":""}`,
			hash: "97ca787b0621c4bf9030b4f239034616e66d91d671ae039e80d1b641d5e60055",
			line: `{"seq":0,"time":"0001-01-01T00:00:00Z","phase":"","op":"","path":"","decision":"","detail":"","prev":"","hash":"97ca787b0621c4bf9030b4f239034616e66d91d671ae039e80d1b641d5e60055"}` + "\n",
		},
	}
}

// TestEncodeGoldenLines pins the bytes of the encoding: key order, time format, escaping, and the hash over Prev
// followed by the body. A change to any of them changes a literal here.
func TestEncodeGoldenLines(t *testing.T) {
	for _, g := range encGoldens() {
		t.Run(g.name, func(t *testing.T) {
			body, err := encodeBody(g.rec)
			if err != nil {
				t.Fatal(err)
			}
			if string(body) != g.body {
				t.Fatalf("encodeBody =\n%s\nwant\n%s", body, g.body)
			}
			if got := chainHash(g.rec.Prev, []byte(g.body)); got != g.hash {
				t.Fatalf("chainHash = %s, want %s", got, g.hash)
			}
			r := g.rec
			r.Hash = g.hash
			line, err := encodeLine(r)
			if err != nil {
				t.Fatal(err)
			}
			if string(line) != g.line {
				t.Fatalf("encodeLine =\n%s\nwant\n%s", line, g.line)
			}
			encCheckRecord(t, g.rec)
		})
	}
}

// TestEncodeHashIsSHA256OfPrevThenBody is the focused test for Requirement 5 criterion 4. The hash covers the bytes of
// Prev followed directly by the body: no separator, Prev included, lower-case hex.
func TestEncodeHashIsSHA256OfPrevThenBody(t *testing.T) {
	const (
		abc   = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" // SHA-256 of "abc"
		empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" // SHA-256 of ""
	)
	tests := []struct {
		prev string
		body string
		want string
	}{
		{"", "abc", abc},
		{"a", "bc", abc},
		{"ab", "c", abc},
		{"abc", "", abc},
		{"", "", empty},
	}
	for _, tc := range tests {
		if got := chainHash(tc.prev, []byte(tc.body)); got != tc.want {
			t.Errorf("chainHash(%q, %q) = %s, want %s", tc.prev, tc.body, got, tc.want)
		}
	}

	body := []byte(`{"seq":1}`)
	withGenesis := chainHash(Genesis, body)
	if withGenesis == chainHash("", body) {
		t.Error("chainHash gives the same hash for Prev = Genesis and for an empty Prev, so Prev is not hashed")
	}
	if withGenesis == chainHash(strings.Repeat("0", 64), body) {
		t.Error("chainHash gives the same hash for two different Prev values, so Prev is not hashed")
	}
	if withGenesis != encOracleHash(Genesis, body) {
		t.Errorf("chainHash(Genesis, body) = %s, want %s", withGenesis, encOracleHash(Genesis, body))
	}
	for _, h := range []string{withGenesis, chainHash("", nil), chainHash("\xff", []byte{0xff})} {
		if !encHexHash.MatchString(h) {
			t.Errorf("hash %q is not 64 lower-case hex digits", h)
		}
	}
}

// TestEncodeBodyOmitsHash checks that the body never carries a hash key and does not change with the Hash a record
// holds, so the hash is always taken over the same bytes.
func TestEncodeBodyOmitsHash(t *testing.T) {
	base := Record{Seq: 7, Time: time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC), Phase: "pkg:install", Op: "open", Path: "a", Decision: DecisionDeny, Detail: "d", Prev: Genesis}
	want, err := encodeBody(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"", "x", strings.Repeat("f", 64), `"}`} {
		r := base
		r.Hash = h
		got, err := encodeBody(r)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("encodeBody with Hash %q = %s, want %s", h, got, want)
		}
		if keys := encKeys(t, got); slices.Contains(keys, "hash") {
			t.Errorf("body with Hash %q has the key hash: %q", h, keys)
		}
	}
}

// TestEncodeDoesNotEscapeHTML checks that '<', '>' and '&' are written as themselves in every string field, in the
// body and in the line, and that none of the \u003c, \u003e and \u0026 escapes appears.
func TestEncodeDoesNotEscapeHTML(t *testing.T) {
	fields := []struct {
		name string
		set  func(r *Record, s string)
	}{
		{"phase", func(r *Record, s string) { r.Phase = s }},
		{"op", func(r *Record, s string) { r.Op = s }},
		{"path", func(r *Record, s string) { r.Path = s }},
		{"decision", func(r *Record, s string) { r.Decision = s }},
		{"detail", func(r *Record, s string) { r.Detail = s }},
		{"prev", func(r *Record, s string) { r.Prev = s }},
	}
	texts := []string{"<", ">", "&", "a<b>c&d", "<script>alert(1)</script>", "&amp;&lt;&gt;"}
	escapes := []string{`\u003c`, `\u003e`, `\u0026`}

	for _, f := range fields {
		for _, text := range texts {
			t.Run(f.name+" "+text, func(t *testing.T) {
				r := Record{Seq: 1, Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Prev: Genesis}
				f.set(&r, text)
				line := encCheckRecord(t, r)
				body, err := encodeBody(r)
				if err != nil {
					t.Fatal(err)
				}
				for name, data := range map[string][]byte{"body": body, "line": line} {
					if !bytes.Contains(data, []byte(text)) {
						t.Errorf("%s does not hold %q as written: %s", name, text, data)
					}
					lower := bytes.ToLower(data)
					for _, esc := range escapes {
						if bytes.Contains(lower, []byte(esc)) {
							t.Errorf("%s holds the escape %s: %s", name, esc, data)
						}
					}
				}
			})
		}
	}
}

// TestEncodeAllNineKeysAlwaysPresent checks that no key is ever left out: not for the zero record, and not for a
// record with a single field set. Empty strings and zero numbers are written, not omitted.
func TestEncodeAllNineKeysAlwaysPresent(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []encCase{
		{"zero record", Record{}},
		{"only Seq", Record{Seq: 1}},
		{"only Time", Record{Time: at}},
		{"only Phase", Record{Phase: "p"}},
		{"only Op", Record{Op: "o"}},
		{"only Path", Record{Path: "x"}},
		{"only Decision", Record{Decision: DecisionAllow}},
		{"only Detail", Record{Detail: "d"}},
		{"only Prev", Record{Prev: Genesis}},
		{"only Hash", Record{Hash: strings.Repeat("a", 64)}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			line := encCheckRecord(t, tc.rec)

			var fields map[string]json.RawMessage
			if err := json.Unmarshal(line, &fields); err != nil {
				t.Fatal(err)
			}
			if len(fields) != 9 {
				t.Errorf("line has %d keys, want 9: %s", len(fields), line)
			}
			for _, k := range encLineKeys {
				if len(fields[k]) == 0 {
					t.Errorf("line has no value for key %q: %s", k, line)
				}
			}
			for _, k := range []string{"phase", "op", "path", "decision", "detail", "prev"} {
				if v := string(fields[k]); !strings.HasPrefix(v, `"`) {
					t.Errorf("key %q = %s, want a JSON string", k, v)
				}
			}
			if v := string(fields["seq"]); strings.HasPrefix(v, `"`) || strings.ContainsAny(v, ".eE") {
				t.Errorf("key seq = %s, want a plain integer", v)
			}
		})
	}
}

// TestEncodeRecordAndBodyStructsAgree checks that Record and recordBody list the same fields in the same order with
// the same types and tags, and that Hash is the ninth and last field of Record. A field added to one struct and not
// the other fails here, as it fails the line comparison in encCheckRecord.
func TestEncodeRecordAndBodyStructsAgree(t *testing.T) {
	rt := reflect.TypeOf(Record{})
	bt := reflect.TypeOf(recordBody{})

	if rt.NumField() != 9 || bt.NumField() != 8 {
		t.Fatalf("Record has %d fields and recordBody has %d, want 9 and 8", rt.NumField(), bt.NumField())
	}
	var tags []string
	for i := 0; i < rt.NumField(); i++ {
		tags = append(tags, rt.Field(i).Tag.Get("json"))
	}
	if !slices.Equal(tags, encLineKeys) {
		t.Errorf("Record json tags = %q, want %q", tags, encLineKeys)
	}
	if last := rt.Field(rt.NumField() - 1); last.Name != "Hash" {
		t.Errorf("last field of Record is %s, want Hash", last.Name)
	}
	for i := 0; i < bt.NumField(); i++ {
		rf, bf := rt.Field(i), bt.Field(i)
		if rf.Name != bf.Name || rf.Type != bf.Type || rf.Tag != bf.Tag {
			t.Errorf("field %d: Record has %s %s %q, recordBody has %s %s %q", i, rf.Name, rf.Type, rf.Tag, bf.Name, bf.Type, bf.Tag)
		}
	}
}

// TestEncodeRejectsTimeOutsideYearRange checks that a time RFC 3339 cannot write is an error and no bytes, from both
// entry points, so Append can refuse the record before anything is written.
func TestEncodeRejectsTimeOutsideYearRange(t *testing.T) {
	for _, at := range []time.Time{
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(-1, 12, 31, 23, 59, 59, 0, time.UTC),
	} {
		r := Record{Seq: 1, Time: at, Prev: Genesis}
		if b, err := encodeBody(r); err == nil || b != nil {
			t.Errorf("encodeBody with Time %v = (%q, %v), want (nil, error)", at, b, err)
		}
		if b, err := encodeLine(r); err == nil || b != nil {
			t.Errorf("encodeLine with Time %v = (%q, %v), want (nil, error)", at, b, err)
		}
	}
}
