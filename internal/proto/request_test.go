package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Example and IF tests for EncodeRequest and DecodeRequest (Requirement 5, Requirement 16 criterion 3).

// requestJSONKeys returns the sorted keys of the JSON object in b, and the sorted keys of its "clone" object (nil when it
// has none), read without the package's own types.
func requestJSONKeys(t reachReporter, b []byte) (top, clone []string) {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(b, &obj); err != nil {
		t.Fatalf("the encoding %q is not a JSON object: %v", b, err)
	}
	for k := range obj {
		top = append(top, k)
	}
	slices.Sort(top)
	if raw, ok := obj["clone"]; ok {
		var c map[string]json.RawMessage
		if err := json.Unmarshal(raw, &c); err != nil {
			t.Fatalf("clone in %q is not a JSON object: %v", b, err)
		}
		for k := range c {
			clone = append(clone, k)
		}
		slices.Sort(clone)
	}
	return top, clone
}

func TestEncodeRequestKeyPresence(t *testing.T) {
	tests := []struct {
		name      string
		r         Request
		wantTop   []string
		wantClone []string
	}{
		{"minimal", Request{Argv: []string{"a"}}, []string{"argv", "dir"}, nil},
		{"empty dir is still encoded", Request{Argv: []string{"a"}, Dir: ""}, []string{"argv", "dir"}, nil},
		{"nil env", Request{Argv: []string{"a"}, Env: nil}, []string{"argv", "dir"}, nil},
		{"empty env", Request{Argv: []string{"a"}, Env: map[string]string{}}, []string{"argv", "dir"}, nil},
		{"env", Request{Argv: []string{"a"}, Env: map[string]string{"K": "v"}}, []string{"argv", "dir", "env"}, nil},
		{"tty false", Request{Argv: []string{"a"}, TTY: false}, []string{"argv", "dir"}, nil},
		{"tty true", Request{Argv: []string{"a"}, TTY: true}, []string{"argv", "dir", "tty"}, nil},
		{"rows 0 cols 0", Request{Argv: []string{"a"}, Rows: 0, Cols: 0}, []string{"argv", "dir"}, nil},
		{"rows and cols", Request{Argv: []string{"a"}, Rows: 24, Cols: 80}, []string{"argv", "cols", "dir", "rows"}, nil},
		{"seed_len 0", Request{Argv: []string{"a"}, SeedLen: 0}, []string{"argv", "dir"}, nil},
		{"seed_len", Request{Argv: []string{"a"}, SeedLen: 5}, []string{"argv", "dir", "seed_len"}, nil},
		{"clone with bytes and entries of 0", Request{Argv: []string{"a"}, Clone: &CloneSpec{}}, []string{"argv", "clone", "dir"}, []string{"bytes", "entries"}},
		{"clone with one number", Request{Argv: []string{"a"}, Clone: &CloneSpec{Bytes: 9}}, []string{"argv", "clone", "dir"}, []string{"bytes", "entries"}},
		{
			"every key",
			Request{Argv: []string{"a", "b"}, Dir: "w", Env: map[string]string{"K": "v"}, TTY: true, Rows: 1, Cols: 2, SeedLen: 3, Clone: &CloneSpec{Bytes: 4, Entries: 5}},
			[]string{"argv", "clone", "cols", "dir", "env", "rows", "seed_len", "tty"}, []string{"bytes", "entries"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := EncodeRequest(tc.r)
			if err != nil {
				t.Fatalf("EncodeRequest: %v", err)
			}
			top, clone := requestJSONKeys(t, b)
			if !slices.Equal(top, tc.wantTop) || !slices.Equal(clone, tc.wantClone) {
				t.Fatalf("keys of %s = %q and %q, want %q and %q", b, top, clone, tc.wantTop, tc.wantClone)
			}
		})
	}
}

func TestEncodeRequestExactBytes(t *testing.T) {
	r := Request{Argv: []string{"pnpm", "install"}, Dir: "workspace", Env: map[string]string{"B": "2", "A": "1"}, TTY: true, Rows: 24, Cols: 80, SeedLen: 7, Clone: &CloneSpec{Bytes: 0, Entries: 3}}
	const want = `{"argv":["pnpm","install"],"dir":"workspace","env":{"A":"1","B":"2"},"tty":true,"rows":24,"cols":80,"seed_len":7,"clone":{"bytes":0,"entries":3}}`
	b, err := EncodeRequest(r)
	if err != nil || string(b) != want {
		t.Fatalf("EncodeRequest = %s, %v; want %s", b, err, want)
	}
	if b, err := EncodeRequest(Request{Argv: []string{"a"}}); err != nil || string(b) != `{"argv":["a"],"dir":""}` {
		t.Fatalf("EncodeRequest(minimal) = %s, %v", b, err)
	}
}

func TestEncodeRequestRejectsInvalidUTF8(t *testing.T) {
	bad := "x\xffy"
	tests := []struct {
		name string
		r    Request
	}{
		{"argv element", Request{Argv: []string{"ok", bad}}},
		{"argv first element", Request{Argv: []string{bad}}},
		{"dir", Request{Argv: []string{"a"}, Dir: bad}},
		{"env name", Request{Argv: []string{"a"}, Env: map[string]string{bad: "v"}}},
		{"env value", Request{Argv: []string{"a"}, Env: map[string]string{"K": bad}}},
		{"truncated rune in argv", Request{Argv: []string{"\xe2\x82"}}},
		{"surrogate in dir", Request{Argv: []string{"a"}, Dir: "\xed\xa0\x80"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := EncodeRequest(tc.r)
			if err == nil || b != nil {
				t.Fatalf("EncodeRequest = %q, %v; want an error and no bytes", b, err)
			}
			if strings.Contains(err.Error(), "x\xffy") || strings.Contains(err.Error(), "ok") {
				t.Fatalf("error text %q holds a value of the Request", err)
			}
		})
	}
}

func TestEncodeRequestSizeLimit(t *testing.T) {
	// {"argv":["<n bytes>"],"dir":""} is n+22 bytes.
	const overhead = len(`{"argv":[""],"dir":""}`)
	at := Request{Argv: []string{strings.Repeat("a", MaxFrame-overhead)}}
	b, err := EncodeRequest(at)
	if err != nil || len(b) != MaxFrame {
		t.Fatalf("EncodeRequest of an encoding of exactly MaxFrame bytes = %d bytes, %v; want %d bytes and nil", len(b), err, MaxFrame)
	}
	over := Request{Argv: []string{strings.Repeat("a", MaxFrame-overhead+1)}}
	b, err = EncodeRequest(over)
	if !errors.Is(err, ErrFrameTooLarge) || b != nil {
		t.Fatalf("EncodeRequest of an encoding of MaxFrame+1 bytes = %d bytes, %v; want ErrFrameTooLarge and no bytes", len(b), err)
	}
	// An escape sequence grows the encoding, so the limit applies to the encoded size and not to the string.
	esc := Request{Argv: []string{strings.Repeat("\x00", MaxFrame/6+1)}}
	if b, err := EncodeRequest(esc); !errors.Is(err, ErrFrameTooLarge) || b != nil {
		t.Fatalf("EncodeRequest of a string that escapes past MaxFrame = %d bytes, %v; want ErrFrameTooLarge and no bytes", len(b), err)
	}
}

func TestDecodeRequestAccepts(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Request
	}{
		{"minimal", `{"argv":["a"]}`, Request{Argv: []string{"a"}}},
		{"minimal with dir", `{"argv":["a"],"dir":"d"}`, Request{Argv: []string{"a"}, Dir: "d"}},
		{"every key", `{"argv":["a","b"],"dir":"d","env":{"K":"v"},"tty":true,"rows":24,"cols":80,"seed_len":9,"clone":{"bytes":1,"entries":2}}`,
			Request{Argv: []string{"a", "b"}, Dir: "d", Env: map[string]string{"K": "v"}, TTY: true, Rows: 24, Cols: 80, SeedLen: 9, Clone: &CloneSpec{Bytes: 1, Entries: 2}}},
		{"keys in any order", `{"clone":{"entries":2,"bytes":1},"argv":["a"]}`, Request{Argv: []string{"a"}, Clone: &CloneSpec{Bytes: 1, Entries: 2}}},
		{"whitespace inside the object", "{ \"argv\" : [ \"a\" ] ,\n\"dir\":\"\" }", Request{Argv: []string{"a"}}},
		{"rows and cols at 65535", `{"argv":["a"],"rows":65535,"cols":65535}`, Request{Argv: []string{"a"}, Rows: 65535, Cols: 65535}},
		{"rows and cols at 0", `{"argv":["a"],"rows":0,"cols":0}`, Request{Argv: []string{"a"}}},
		{"seed_len at MaxSeedHost", `{"argv":["a"],"seed_len":33554432}`, Request{Argv: []string{"a"}, SeedLen: MaxSeedHost}},
		{"clone of zeros", `{"argv":["a"],"clone":{"bytes":0,"entries":0}}`, Request{Argv: []string{"a"}, Clone: &CloneSpec{}}},
		{"clone at the int64 maximum", `{"argv":["a"],"clone":{"bytes":9223372036854775807,"entries":9223372036854775807}}`,
			Request{Argv: []string{"a"}, Clone: &CloneSpec{Bytes: 1<<63 - 1, Entries: 1<<63 - 1}}},
		{"an escaped string", `{"argv":["a\u0000\"\\"],"dir":"\u2028"}`, Request{Argv: []string{"a\x00\"\\"}, Dir: "\u2028"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeRequest([]byte(tc.in))
			if err != nil || !requestEqual(got, tc.want) {
				t.Fatalf("DecodeRequest(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
			}
		})
	}
}

// TestDecodeRequestRejects is the rejection table of Requirement 5 criteria 9 and 10. Each row names the JSON key that the
// error text must hold ("" when the defect is in the document and no key fits), and each error must wrap ErrInvalidRequest
// and come with no Request.
func TestDecodeRequestRejects(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantKey string
	}{
		{"null", `null`, ""},
		{"array", `[{"argv":["a"]}]`, ""},
		{"number", `7`, ""},
		{"string", `"argv"`, ""},
		{"empty input", ``, ""},
		{"only whitespace", "  \n", ""},
		{"not JSON", `{argv}`, ""},
		{"truncated", `{"argv":["a"]`, ""},
		{"object followed by an object", `{"argv":["a"]}{"argv":["b"]}`, ""},
		{"object followed by a byte", `{"argv":["a"]}x`, ""},
		{"object followed by a newline", "{\"argv\":[\"a\"]}\n", ""},
		{"object followed by a space", `{"argv":["a"]} `, ""},
		{"object preceded by a space", ` {"argv":["a"]}`, ""},
		{"unknown key", `{"argv":["a"],"extra":1}`, ""},
		{"unknown key in clone", `{"argv":["a"],"clone":{"bytes":0,"entries":0,"extra":1}}`, ""},
		{"rows as a string", `{"argv":["a"],"rows":"24"}`, "rows"},
		{"rows as a fraction", `{"argv":["a"],"rows":24.5}`, "rows"},
		{"rows with a zero fraction", `{"argv":["a"],"rows":24.0}`, "rows"},
		{"rows as an exponent", `{"argv":["a"],"rows":2e1}`, "rows"},
		{"cols as a string", `{"argv":["a"],"cols":"80"}`, "cols"},
		{"seed_len as a fraction", `{"argv":["a"],"seed_len":1.5}`, "seed_len"},
		{"seed_len beyond int64", `{"argv":["a"],"seed_len":9223372036854775808}`, "seed_len"},
		{"clone.bytes as a string", `{"argv":["a"],"clone":{"bytes":"1","entries":0}}`, "clone.bytes"},
		{"clone as a number", `{"argv":["a"],"clone":1}`, "clone"},
		{"tty as a string", `{"argv":["a"],"tty":"true"}`, "tty"},
		{"dir as a number", `{"argv":["a"],"dir":1}`, "dir"},
		{"env value as a number", `{"argv":["a"],"env":{"K":1}}`, "env"},
		{"env as an array", `{"argv":["a"],"env":["K"]}`, "env"},
		{"argv element as a number", `{"argv":["a",1]}`, "argv"},
		{"argv as a string", `{"argv":"a"}`, "argv"},
		{"argv missing", `{"dir":"d"}`, "argv"},
		{"argv null", `{"argv":null}`, "argv"},
		{"argv empty", `{"argv":[]}`, "argv"},
		{"empty object", `{}`, "argv"},
		{"rows of -1", `{"argv":["a"],"rows":-1}`, "rows"},
		{"rows of 65536", `{"argv":["a"],"rows":65536}`, "rows"},
		{"cols of -1", `{"argv":["a"],"cols":-1}`, "cols"},
		{"cols of 65536", `{"argv":["a"],"cols":65536}`, "cols"},
		{"seed_len of -1", `{"argv":["a"],"seed_len":-1}`, "seed_len"},
		{"seed_len of MaxSeedHost+1", `{"argv":["a"],"seed_len":33554433}`, "seed_len"},
		{"clone.bytes of -1", `{"argv":["a"],"clone":{"bytes":-1,"entries":0}}`, "clone.bytes"},
		{"clone.entries of -1", `{"argv":["a"],"clone":{"bytes":0,"entries":-1}}`, "clone.entries"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := DecodeRequest([]byte(tc.in))
			if err == nil {
				t.Fatalf("DecodeRequest(%q) = %+v, nil; want an error", tc.in, got)
			}
			if !requestEqual(got, Request{}) || got.Argv != nil {
				t.Fatalf("DecodeRequest(%q) returned %+v with its error, want no Request", tc.in, got)
			}
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error %q does not wrap ErrInvalidRequest", err)
			}
			if tc.wantKey != "" && !strings.Contains(err.Error(), tc.wantKey) {
				t.Fatalf("error %q does not name the key %q", err, tc.wantKey)
			}
		})
	}
}

// TestDecodeRequestErrorTextHoldsNoGuestContent is the example form of Requirement 5 criterion 11: for each field that can
// be rejected, the text names the key and holds none of the document's argv elements, dir, env names or env values, nor an
// unknown key's name.
func TestDecodeRequestErrorTextHoldsNoGuestContent(t *testing.T) {
	markers := []string{"ARGV-MARK-0", "ARGV-MARK-1", "DIR-MARK", "ENV-NAME-MARK", "ENV-VALUE-MARK", "UNKNOWN-KEY-MARK"}
	base := `"argv":["ARGV-MARK-0","ARGV-MARK-1"],"dir":"DIR-MARK","env":{"ENV-NAME-MARK":"ENV-VALUE-MARK"}`
	tests := []struct {
		name string
		in   string
		key  string
	}{
		{"unknown key", `{` + base + `,"UNKNOWN-KEY-MARK":1}`, ""},
		{"unknown key in clone", `{` + base + `,"clone":{"UNKNOWN-KEY-MARK":1}}`, ""},
		{"rows as a string", `{` + base + `,"rows":"ENV-VALUE-MARK"}`, "rows"},
		{"cols too big", `{` + base + `,"cols":65536}`, "cols"},
		{"seed_len too big", `{` + base + `,"seed_len":33554433}`, "seed_len"},
		{"clone.bytes negative", `{` + base + `,"clone":{"bytes":-1,"entries":0}}`, "clone.bytes"},
		{"clone.entries as a string", `{` + base + `,"clone":{"entries":"DIR-MARK"}}`, "clone.entries"},
		{"env value as a number", `{"argv":["ARGV-MARK-0"],"dir":"DIR-MARK","env":{"ENV-NAME-MARK":5}}`, "env"},
		{"argv element as a number", `{"argv":["ARGV-MARK-0",5],"dir":"DIR-MARK"}`, "argv"},
		{"argv empty", `{"argv":[],"dir":"DIR-MARK","env":{"ENV-NAME-MARK":"ENV-VALUE-MARK"}}`, "argv"},
		{"trailing object", `{` + base + `}{` + base + `}`, ""},
		{"cut inside a marker", `{` + base[:30], ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeRequest([]byte(tc.in))
			if err == nil {
				t.Fatalf("DecodeRequest accepted %q", tc.in)
			}
			for e := error(err); e != nil; e = errors.Unwrap(e) {
				for _, m := range markers {
					if strings.Contains(e.Error(), m) {
						t.Fatalf("error text %q holds the guest string %q", e, m)
					}
				}
			}
			if tc.key != "" && !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("error %q does not name the key %q", err, tc.key)
			}
		})
	}
}

// TestDecodeRequestKeyMatchIsNotCaseSensitive records that a key differing from a defined key only in letter case is read
// as that key, which is how encoding/json matches a key to a field (see the comment of DecodeRequest).
func TestDecodeRequestKeyMatchIsNotCaseSensitive(t *testing.T) {
	got, err := DecodeRequest([]byte(`{"ARGV":["a"],"Rows":3}`))
	if err != nil || !requestEqual(got, Request{Argv: []string{"a"}, Rows: 3}) {
		t.Fatalf("DecodeRequest = %+v, %v", got, err)
	}
}

func TestDecodeRequestRoundTripExamples(t *testing.T) {
	for _, r := range []Request{
		{Argv: []string{"a"}},
		{Argv: []string{"sh", "-c", "echo \"hi\" <&>"}, Dir: "sub/dir", Env: map[string]string{"A": "", "": "x"}, TTY: true, Rows: 65535, Cols: 1, SeedLen: MaxSeedHost, Clone: &CloneSpec{Bytes: 1 << 40, Entries: 200000}},
	} {
		b, err := EncodeRequest(r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := DecodeRequest(b)
		if err != nil || !requestEqual(got, r) {
			t.Fatalf("round trip of %+v through %s = %+v, %v", r, b, got, err)
		}
		again, err := EncodeRequest(got)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatalf("second encoding %s differs from the first %s (%v)", again, b, err)
		}
	}
}
