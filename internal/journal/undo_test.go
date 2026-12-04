package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Undo-record unit tests (task 6.4). They cover the strict format of undo.go: the per-kind and per-type key table of
// the design, the strict decoder, the one-line framing of the encoder, and preName.
//
// Requirement 23.5 asks every test of an IF criterion to show that nothing else changed. undo.go reads and writes no
// file, so there is no audit file, Undo_Log, Pre_Image_Dir or project tree to compare. The equivalent here is that a
// failing call returns no bytes (encodeUndo), returns the zero record (decodeUndo), and leaves its argument unchanged.
// Every failure helper asserts that.
//
// Lines are built by hand from encoding/json values in the canonical key order, never with encodeUndo, so the
// decoder tests do not depend on the encoder they sit next to. The encoder tests compare against those same lines.
//
// Criteria by test (task 12.1 names these in the mutation register):
//
//	11.5  TestUndoMalformedLines, TestUndoTrailingAndLeadingBytes, TestUndoRequiredKeys, TestUndoUnknownKindAndType,
//	      TestUndoUndefinedKeys, TestUndoNonCanonicalLines
//	12.2  TestUndoDataModelExamples, TestUndoRequiredKeys, TestUndoEmptyStrings, TestUndoDisallowedKeys,
//	      TestUndoUnknownKindAndType
//	12.3  TestUndoDataModelExamples, TestUndoRequiredKeys, TestUndoDisallowedKeys, TestUndoPreOfZero,
//	      TestUndoZeroModeAndSizeAreCarried, TestUndoNegativeAndMalformedNumbers, TestUndoModeAbove0777IsAccepted
//	12.4  TestUndoPreNameFormat, TestUndoPreNameTakesOnlyANumber
//	12.6  TestUndoHostilePathsEncodeToOneLine, TestUndoInvalidUTF8IsRefusedByEncode, TestUndoValidUTF8IsKeptVerbatim
//	12.7  TestUndoUndefinedKeys, TestUndoDisallowedKeys, TestUndoNonCanonicalLines, TestUndoTrailingAndLeadingBytes
//	23.5  every test that asserts a failure, through utWantDecodeError and utWantEncodeError

// Distinctive text placed in record fields. A decode or encode error must never contain any of it.
const (
	utMarkPath   = "dir/MARK-p7q2/file.txt"
	utMarkTarget = "../MARK-t4x9/target"
	utMarkFrom   = "stage/MARK-f1k8"
	utMarkTo     = "out/MARK-o6m3"
)

// utLeak lists text that appears in the fixture records and so must not appear in an error message: the four marked
// strings and the three numbers of utValues.
var utLeak = []string{"MARK-p7q2", "MARK-t4x9", "MARK-f1k8", "MARK-o6m3", "4829105", "7731", "416"}

// utKeyOrder is the canonical key order on disk: the order of the undoRecord fields.
var utKeyOrder = []string{"kind", "path", "type", "mode", "size", "pre", "target", "from", "to"}

// utValues holds a plausible value for every defined key. A shape overrides kind and type.
var utValues = map[string]any{
	"kind":   "modify",
	"path":   utMarkPath,
	"type":   "file",
	"mode":   uint32(0o640),
	"size":   uint64(4829105),
	"pre":    uint64(7731),
	"target": utMarkTarget,
	"from":   utMarkFrom,
	"to":     utMarkTo,
}

// utRaw is JSON text that utJSON writes as it is, so a test can place a malformed number in a line.
type utRaw string

// utKV is one key and value of a hand-built JSON object.
type utKV struct {
	key string
	val any
}

// utJSON renders one value with encoding/json, without HTML escaping, as encodeUndo's encoder does.
func utJSON(t *testing.T, v any) []byte {
	t.Helper()
	if raw, ok := v.(utRaw); ok {
		return []byte(raw)
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		t.Fatalf("utJSON(%#v): %v", v, err)
	}
	return bytes.TrimSuffix(b.Bytes(), []byte{'\n'})
}

// utObject renders the pairs, in the order given, as one JSON object with no white space and no trailing newline.
func utObject(t *testing.T, pairs ...utKV) []byte {
	t.Helper()
	var b bytes.Buffer
	b.WriteByte('{')
	for i, p := range pairs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(utJSON(t, p.key))
		b.WriteByte(':')
		b.Write(utJSON(t, p.val))
	}
	b.WriteByte('}')
	return b.Bytes()
}

// utPairs orders vals by utKeyOrder and fails the test for a key outside the defined set.
func utPairs(t *testing.T, vals map[string]any) []utKV {
	t.Helper()
	var pairs []utKV
	for _, k := range utKeyOrder {
		if v, ok := vals[k]; ok {
			pairs = append(pairs, utKV{key: k, val: v})
		}
	}
	if len(pairs) != len(vals) {
		t.Fatalf("utPairs: key outside the defined set in %v", vals)
	}
	return pairs
}

// utLine is the canonical line (no trailing newline) for vals.
func utLine(t *testing.T, vals map[string]any) []byte {
	t.Helper()
	return utObject(t, utPairs(t, vals)...)
}

// utNL returns a copy of line with one newline added.
func utNL(line []byte) []byte {
	out := make([]byte, 0, len(line)+1)
	out = append(out, line...)
	return append(out, '\n')
}

// utInsert returns a copy of pairs with kv inserted at index at.
func utInsert(pairs []utKV, at int, kv utKV) []utKV {
	out := make([]utKV, 0, len(pairs)+1)
	out = append(out, pairs[:at]...)
	out = append(out, kv)
	return append(out, pairs[at:]...)
}

func utU32(v uint32) *uint32 { return &v }
func utU64(v uint64) *uint64 { return &v }

// utRecord builds the undoRecord that vals describes. Values must have the types of utValues.
func utRecord(t *testing.T, vals map[string]any) undoRecord {
	t.Helper()
	var r undoRecord
	for k, v := range vals {
		switch k {
		case "kind":
			r.Kind = v.(string)
		case "path":
			r.Path = v.(string)
		case "type":
			r.Type = v.(string)
		case "mode":
			r.Mode = utU32(v.(uint32))
		case "size":
			r.Size = utU64(v.(uint64))
		case "pre":
			r.Pre = utU64(v.(uint64))
		case "target":
			r.Target = v.(string)
		case "from":
			r.From = v.(string)
		case "to":
			r.To = v.(string)
		default:
			t.Fatalf("utRecord: key %q is not defined", k)
		}
	}
	return r
}

// utCopy returns a deep copy of r.
func utCopy(r undoRecord) undoRecord {
	c := r
	if r.Mode != nil {
		c.Mode = utU32(*r.Mode)
	}
	if r.Size != nil {
		c.Size = utU64(*r.Size)
	}
	if r.Pre != nil {
		c.Pre = utU64(*r.Pre)
	}
	return c
}

// utShow renders a record for a failure message.
func utShow(r undoRecord) string {
	b, err := json.Marshal(r)
	if err != nil {
		return fmt.Sprintf("%#v", r)
	}
	return string(b)
}

func utSet(vals map[string]any, key string, val any) map[string]any {
	out := make(map[string]any, len(vals)+1)
	for k, v := range vals {
		out[k] = v
	}
	out[key] = val
	return out
}

func utDel(vals map[string]any, key string) map[string]any {
	out := make(map[string]any, len(vals))
	for k, v := range vals {
		if k != key {
			out[k] = v
		}
	}
	return out
}

func utHas(keys []string, key string) bool {
	for _, k := range keys {
		if k == key {
			return true
		}
	}
	return false
}

func utIsString(key string) bool {
	switch key {
	case "mode", "size", "pre":
		return false
	}
	return true
}

// utZero is the zero value of a key: an empty string or the number 0.
func utZero(key string) any {
	switch key {
	case "mode":
		return uint32(0)
	case "size", "pre":
		return uint64(0)
	}
	return ""
}

// utShape is one record shape of the design's table: the keys it requires (which are also the keys it allows) and a
// value for each.
type utShape struct {
	name     string
	required []string
	vals     map[string]any
}

func utNewShape(kind, typ string, keys ...string) utShape {
	vals := make(map[string]any, len(keys))
	for _, k := range keys {
		switch k {
		case "kind":
			vals[k] = kind
		case "type":
			vals[k] = typ
		default:
			vals[k] = utValues[k]
		}
	}
	name := kind
	if typ != "" {
		name += "/" + typ
	}
	return utShape{name: name, required: keys, vals: vals}
}

// utShapes lists every (kind, type) combination of the table in the design, written out here and not derived from
// undoWantKeys.
func utShapes() []utShape {
	fileKeys := []string{"kind", "path", "type", "mode", "size", "pre"}
	dirKeys := []string{"kind", "path", "type", "mode"}
	linkKeys := []string{"kind", "path", "type", "target"}
	createKeys := []string{"kind", "path", "type"}
	var out []utShape
	for _, kind := range []string{"modify", "remove"} {
		out = append(out,
			utNewShape(kind, "file", fileKeys...),
			utNewShape(kind, "dir", dirKeys...),
			utNewShape(kind, "symlink", linkKeys...))
	}
	for _, typ := range []string{"file", "dir", "symlink"} {
		out = append(out, utNewShape("create", typ, createKeys...))
	}
	return append(out, utNewShape("rename", "", "kind", "from", "to"))
}

func utShapeByName(t *testing.T, name string) utShape {
	t.Helper()
	for _, sh := range utShapes() {
		if sh.name == name {
			return sh
		}
	}
	t.Fatalf("no shape named %q", name)
	return utShape{}
}

// utNoContent fails when an error message carries record content or is not one plain line.
func utNoContent(t *testing.T, label string, err error, line []byte, leak []string) {
	t.Helper()
	msg := err.Error()
	for _, s := range append(append([]string(nil), utLeak...), leak...) {
		if s != "" && strings.Contains(msg, s) {
			t.Errorf("%s: error %q carries record content %q", label, msg, s)
		}
	}
	if trimmed := strings.TrimSpace(string(line)); len(trimmed) >= 12 && strings.Contains(msg, trimmed) {
		t.Errorf("%s: error %q carries the whole line", label, msg)
	}
	if strings.ContainsAny(msg, "\n\r\x00") {
		t.Errorf("%s: error %q is not one plain line", label, msg)
	}
}

// utWantDecodeError asserts that decodeUndo rejects line with an error wrapping errUndoDecode and a zero record,
// leaves line unchanged, and puts no record content (and none of leak) in the error text.
func utWantDecodeError(t *testing.T, label string, line []byte, leak ...string) {
	t.Helper()
	before := append([]byte(nil), line...)
	rec, err := decodeUndo(line)
	if err == nil {
		t.Errorf("%s: decodeUndo accepted %q as %s", label, line, utShow(rec))
		return
	}
	if !errors.Is(err, errUndoDecode) {
		t.Errorf("%s: error %q does not wrap errUndoDecode", label, err)
	}
	if errors.Is(err, errUndoEncode) {
		t.Errorf("%s: decode error %q wraps errUndoEncode", label, err)
	}
	if !reflect.DeepEqual(rec, undoRecord{}) {
		t.Errorf("%s: decodeUndo returned %s together with its error", label, utShow(rec))
	}
	if !bytes.Equal(line, before) {
		t.Errorf("%s: decodeUndo changed its input", label)
	}
	utNoContent(t, label, err, line, leak)
}

// utWantEncodeError asserts that encodeUndo refuses rec with an error wrapping errUndoEncode and no bytes, leaves
// rec unchanged, and puts no record content (and none of leak) in the error text.
func utWantEncodeError(t *testing.T, label string, rec undoRecord, leak ...string) {
	t.Helper()
	before := utCopy(rec)
	got, err := encodeUndo(rec)
	if err == nil {
		t.Errorf("%s: encodeUndo accepted %s and returned %q", label, utShow(rec), got)
		return
	}
	if !errors.Is(err, errUndoEncode) {
		t.Errorf("%s: error %q does not wrap errUndoEncode", label, err)
	}
	if errors.Is(err, errUndoDecode) {
		t.Errorf("%s: encode error %q wraps errUndoDecode", label, err)
	}
	if got != nil {
		t.Errorf("%s: encodeUndo returned %d bytes together with its error", label, len(got))
	}
	if !reflect.DeepEqual(rec, before) {
		t.Errorf("%s: encodeUndo changed its argument", label)
	}
	utNoContent(t, label, err, nil, leak)
}

// utWantDecoded asserts that line decodes to want, both as given and with a trailing newline added or removed.
func utWantDecoded(t *testing.T, label string, line []byte, want undoRecord) {
	t.Helper()
	bare := bytes.TrimSuffix(line, []byte{'\n'})
	for _, in := range [][]byte{bare, utNL(bare)} {
		got, err := decodeUndo(in)
		if err != nil {
			t.Errorf("%s: decodeUndo(%q): %v", label, in, err)
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: decodeUndo(%q) = %s, want %s", label, in, utShow(got), utShow(want))
		}
	}
}

// utWantEncoded asserts that encodeUndo(rec) is exactly wantLine plus one newline, with that newline the only one.
func utWantEncoded(t *testing.T, label string, rec undoRecord, wantLine []byte) {
	t.Helper()
	got, err := encodeUndo(rec)
	if err != nil {
		t.Errorf("%s: encodeUndo(%s): %v", label, utShow(rec), err)
		return
	}
	if !bytes.Equal(got, utNL(wantLine)) {
		t.Errorf("%s: encodeUndo = %q, want %q", label, got, utNL(wantLine))
	}
	if n := bytes.Count(got, []byte{'\n'}); n != 1 || got[len(got)-1] != '\n' {
		t.Errorf("%s: encodeUndo line %q holds %d newlines or does not end with one", label, got, n)
	}
}

// TestUndoDataModelExamples: one row per example of the design's data model. Each line decodes to its record with
// and without the trailing newline, and its record encodes back to exactly that line.
func TestUndoDataModelExamples(t *testing.T) {
	rows := []struct {
		name string
		line string
		rec  undoRecord
	}{
		{
			"modify file",
			`{"kind":"modify","path":"src/a.txt","type":"file","mode":420,"size":1234,"pre":7}`,
			undoRecord{Kind: undoKindModify, Path: "src/a.txt", Type: undoTypeFile, Mode: utU32(420), Size: utU64(1234), Pre: utU64(7)},
		},
		{
			"remove dir",
			`{"kind":"remove","path":"docs","type":"dir","mode":493}`,
			undoRecord{Kind: undoKindRemove, Path: "docs", Type: undoTypeDir, Mode: utU32(493)},
		},
		{
			"modify symlink",
			`{"kind":"modify","path":"bin/cli","type":"symlink","target":"../lib/cli.js"}`,
			undoRecord{Kind: undoKindModify, Path: "bin/cli", Type: undoTypeSymlink, Target: "../lib/cli.js"},
		},
		{
			"create file",
			`{"kind":"create","path":"node_modules/x/index.js","type":"file"}`,
			undoRecord{Kind: undoKindCreate, Path: "node_modules/x/index.js", Type: undoTypeFile},
		},
		{
			"rename",
			`{"kind":"rename","from":"node_modules/.staging/x","to":"node_modules/x"}`,
			undoRecord{Kind: undoKindRename, From: "node_modules/.staging/x", To: "node_modules/x"},
		},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			utWantDecoded(t, row.name, []byte(row.line), row.rec)
			utWantEncoded(t, row.name, row.rec, []byte(row.line))
		})
	}
}

// TestUndoRequiredKeys: for each (kind, type) shape, the line with every required key decodes and encodes, and the
// line without any one required key is refused by both the decoder and the encoder.
func TestUndoRequiredKeys(t *testing.T) {
	for _, sh := range utShapes() {
		t.Run(sh.name, func(t *testing.T) {
			full := utLine(t, sh.vals)
			rec := utRecord(t, sh.vals)
			utWantDecoded(t, "with every key", full, rec)
			utWantEncoded(t, "with every key", rec, full)
			for _, key := range sh.required {
				vals := utDel(sh.vals, key)
				line := utLine(t, vals)
				utWantDecodeError(t, "without "+key, line)
				utWantDecodeError(t, "without "+key+", newline added", utNL(line))
				utWantEncodeError(t, "without "+key, utRecord(t, vals))
			}
			// Only the kind: every other required key is missing at once.
			kindOnly := map[string]any{"kind": sh.vals["kind"]}
			utWantDecodeError(t, "only kind", utLine(t, kindOnly))
			utWantEncodeError(t, "only kind", utRecord(t, kindOnly))
		})
	}
}

// TestUndoEmptyStrings: an empty kind, path, type, target, from or to is refused wherever the shape requires it.
func TestUndoEmptyStrings(t *testing.T) {
	for _, sh := range utShapes() {
		t.Run(sh.name, func(t *testing.T) {
			for _, key := range sh.required {
				if !utIsString(key) {
					continue
				}
				vals := utSet(sh.vals, key, "")
				utWantDecodeError(t, key+" empty", utLine(t, vals))
				utWantEncodeError(t, key+" empty", utRecord(t, vals))
			}
		})
	}
}

// TestUndoDisallowedKeys: a defined key that the shape does not allow is refused, with a plausible value and with
// the zero value (an empty string or 0). The encoder refuses the records it can express (a non-empty string or a
// number pointer).
func TestUndoDisallowedKeys(t *testing.T) {
	for _, sh := range utShapes() {
		t.Run(sh.name, func(t *testing.T) {
			tried := 0
			for _, key := range utKeyOrder {
				if utHas(sh.required, key) {
					continue
				}
				for _, val := range []any{utValues[key], utZero(key)} {
					tried++
					label := fmt.Sprintf("extra %s=%v", key, val)
					vals := utSet(sh.vals, key, val)
					utWantDecodeError(t, label, utLine(t, vals))
					utWantDecodeError(t, label+", newline added", utNL(utLine(t, vals)))
					if s, ok := val.(string); ok && s == "" {
						continue // an empty string is the same record as no key, which is valid
					}
					utWantEncodeError(t, label, utRecord(t, vals))
				}
			}
			if tried == 0 {
				t.Fatalf("shape %s tried no disallowed key", sh.name)
			}
		})
	}
}

// TestUndoUndefinedKeys: a key the format does not define is refused at the front, after the first key and at the
// end of every shape, for several value types and several near-miss names.
func TestUndoUndefinedKeys(t *testing.T) {
	keys := []string{"zq_field_mark", "", "uid", "mtime", "kind2", "xpath", "mode_", "pre ", "_"}
	vals := []any{1, "zq_val_mark", nil, map[string]any{}, []any{}, true, utRaw("1.5")}
	for _, sh := range utShapes() {
		t.Run(sh.name, func(t *testing.T) {
			base := utPairs(t, sh.vals)
			utWantDecoded(t, "control", utObject(t, base...), utRecord(t, sh.vals))
			for _, k := range keys {
				for _, v := range vals {
					for _, at := range []int{0, 1, len(base)} {
						line := utObject(t, utInsert(base, at, utKV{key: k, val: v})...)
						utWantDecodeError(t, fmt.Sprintf("extra %q=%v at %d", k, v, at), line, "zq_field_mark", "zq_val_mark")
					}
				}
			}
		})
	}
}

// TestUndoUnknownKindAndType: an unknown kind or type is refused by the decoder and the encoder, even when the
// record carries the keys of a valid shape.
func TestUndoUnknownKindAndType(t *testing.T) {
	leakOf := func(s string) []string {
		if strings.HasPrefix(s, "zq-") {
			return []string{s}
		}
		return nil
	}

	badKinds := []string{"", "MODIFY", "Modify", " modify", "modify ", "modify\n", "mod\x00ify", "delete", "move", "unlink",
		"rename2", "zq-kind-mark"}
	// A record that holds only its kind has no key left over for the key-set check to refuse, so the kind alone must
	// be refused.
	for _, kind := range badKinds {
		label := fmt.Sprintf("only kind %q", kind)
		utWantDecodeError(t, label, utLine(t, map[string]any{"kind": kind}), leakOf(kind)...)
		utWantEncodeError(t, label, undoRecord{Kind: kind}, leakOf(kind)...)
	}
	for _, sh := range []utShape{
		utShapeByName(t, "modify/file"), utShapeByName(t, "create/file"), utShapeByName(t, "rename"),
	} {
		for _, kind := range badKinds {
			vals := utSet(sh.vals, "kind", kind)
			label := fmt.Sprintf("kind %q with the keys of %s", kind, sh.name)
			utWantDecodeError(t, label, utLine(t, vals), leakOf(kind)...)
			utWantEncodeError(t, label, utRecord(t, vals), leakOf(kind)...)
		}
	}

	badTypes := []string{"", "FILE", "File", "DIR", "Symlink", "fifo", "socket", "device", "chardev", "link", "directory",
		"file ", "dir\n", "zq-type-mark"}
	extras := [][]string{nil, {"mode", "size", "pre"}, {"target"}}
	for _, kind := range []string{"modify", "remove", "create"} {
		for _, typ := range badTypes {
			for _, extra := range extras {
				vals := map[string]any{"kind": kind, "path": utMarkPath, "type": typ}
				for _, k := range extra {
					vals[k] = utValues[k]
				}
				label := fmt.Sprintf("%s with type %q and extra keys %v", kind, typ, extra)
				utWantDecodeError(t, label, utLine(t, vals), leakOf(typ)...)
				utWantEncodeError(t, label, utRecord(t, vals), leakOf(typ)...)
			}
		}
	}

	// A rename that names a type is a disallowed key, whatever the type is.
	for _, typ := range append([]string{"file", "dir", "symlink"}, badTypes...) {
		vals := utSet(utShapeByName(t, "rename").vals, "type", typ)
		utWantDecodeError(t, fmt.Sprintf("rename with type %q", typ), utLine(t, vals), leakOf(typ)...)
	}
}

// TestUndoMalformedLines: text that is not one JSON object of the format is refused with errUndoDecode.
func TestUndoMalformedLines(t *testing.T) {
	canon := `{"kind":"create","path":"` + utMarkPath + `","type":"file"}`
	if _, err := decodeUndo([]byte(canon)); err != nil {
		t.Fatalf("control line %q is refused: %v", canon, err)
	}
	rows := []struct {
		name string
		line []byte
	}{
		{"nil", nil},
		{"empty", []byte("")},
		{"only a newline", []byte("\n")},
		{"only white space", []byte(" \t\n")},
		{"open brace", []byte("{")},
		{"close brace", []byte("}")},
		{"empty object", []byte("{}")},
		{"cut after a key", []byte(`{"kind":`)},
		{"cut after a value", []byte(`{"kind":"create"`)},
		{"cut before the close brace", []byte(strings.TrimSuffix(canon, "}"))},
		{"cut inside a string", []byte(canon[:30])},
		{"trailing comma", []byte(strings.TrimSuffix(canon, "}") + ",}")},
		{"single quotes", []byte(strings.ReplaceAll(canon, `"`, `'`))},
		{"unquoted keys", []byte(`{kind:"create",path:"` + utMarkPath + `",type:"file"}`)},
		{"array of one record", []byte("[" + canon + "]")},
		{"null", []byte("null")},
		{"a number", []byte("1")},
		{"a string", []byte(`"x"`)},
		{"true", []byte("true")},
		{"a string holding a record", []byte(strconv.Quote(canon))},
		{"raw newline inside a string", []byte(`{"kind":"create","path":"` + utMarkPath + "\n" + `","type":"file"}`)},
		{"raw carriage return inside a string", []byte(`{"kind":"create","path":"` + utMarkPath + "\r" + `","type":"file"}`)},
		{"raw NUL inside a string", []byte(`{"kind":"create","path":"` + utMarkPath + "\x00" + `","type":"file"}`)},
		{"raw tab inside a string", []byte(`{"kind":"create","path":"` + utMarkPath + "\t" + `","type":"file"}`)},
		{"binary", []byte("\x00\x01\x02")},
		{"text", []byte("garbage")},
	}
	for _, row := range rows {
		utWantDecodeError(t, row.name, row.line)
		if len(row.line) > 0 {
			utWantDecodeError(t, row.name+", newline added", utNL(row.line))
		}
	}
}

// TestUndoTrailingAndLeadingBytes: the decoder accepts one line with or without its single trailing newline and
// refuses any other byte before or after the object, including a second newline and a second record.
func TestUndoTrailingAndLeadingBytes(t *testing.T) {
	create := `{"kind":"create","path":"` + utMarkPath + `","type":"file"}`
	second := `{"kind":"create","path":"b","type":"file"}`
	want := undoRecord{Kind: undoKindCreate, Path: utMarkPath, Type: undoTypeFile}
	utWantDecoded(t, "control", []byte(create), want)

	trailing := []string{"x", "x\n", " ", " \n", "\t", "\r", "\r\n", "\n\n", "\n\n\n", "\n ", "\n{}", "{}", "{}\n", ",", "}",
		"\x00", "\xff\n", second, second + "\n", " " + second, "\n" + second, "\n" + second + "\n"}
	for _, s := range trailing {
		utWantDecodeError(t, fmt.Sprintf("trailing %q", s), []byte(create+s))
	}

	leading := []string{" ", "\n", "\t", "\xef\xbb\xbf", "x", "\x00"}
	for _, s := range leading {
		utWantDecodeError(t, fmt.Sprintf("leading %q", s), []byte(s+create))
		utWantDecodeError(t, fmt.Sprintf("leading %q, newline added", s), []byte(s+create+"\n"))
	}
}

// TestUndoPreOfZero: pre 0 is refused by the decoder and the encoder, and pre 1 and the largest uint64 are
// accepted.
func TestUndoPreOfZero(t *testing.T) {
	for _, name := range []string{"modify/file", "remove/file"} {
		sh := utShapeByName(t, name)
		t.Run(name, func(t *testing.T) {
			zero := utSet(sh.vals, "pre", uint64(0))
			utWantDecodeError(t, "pre 0", utLine(t, zero))
			utWantDecodeError(t, "pre 0, newline added", utNL(utLine(t, zero)))
			utWantEncodeError(t, "pre 0", utRecord(t, zero))

			for _, pre := range []uint64{1, 2, math.MaxUint64} {
				vals := utSet(sh.vals, "pre", pre)
				line := utLine(t, vals)
				if !bytes.HasSuffix(line, []byte(`"pre":`+strconv.FormatUint(pre, 10)+`}`)) {
					t.Fatalf("test line %q does not end with pre %d", line, pre)
				}
				utWantDecoded(t, fmt.Sprintf("pre %d", pre), line, utRecord(t, vals))
				utWantEncoded(t, fmt.Sprintf("pre %d", pre), utRecord(t, vals), line)
			}
		})
	}
}

// TestUndoZeroModeAndSizeAreCarried: a mode of 0 and a size of 0 are valid, are written, and stay different from a
// missing key.
func TestUndoZeroModeAndSizeAreCarried(t *testing.T) {
	file := utSet(utSet(utSet(utShapeByName(t, "modify/file").vals, "mode", uint32(0)), "size", uint64(0)), "pre", uint64(1))
	line := utLine(t, file)
	if !bytes.Contains(line, []byte(`"mode":0,"size":0,"pre":1`)) {
		t.Fatalf("test line %q does not carry the zero values", line)
	}
	rec := utRecord(t, file)
	utWantEncoded(t, "file with mode 0 and size 0", rec, line)
	utWantDecoded(t, "file with mode 0 and size 0", line, rec)
	got, err := decodeUndo(line)
	if err != nil {
		t.Fatalf("decodeUndo(%q): %v", line, err)
	}
	if got.Mode == nil || *got.Mode != 0 || got.Size == nil || *got.Size != 0 {
		t.Errorf("decoded %s: mode and size must be non-nil pointers to 0", utShow(got))
	}
	utWantDecodeError(t, "file without mode", utLine(t, utDel(file, "mode")))
	utWantDecodeError(t, "file without size", utLine(t, utDel(file, "size")))

	dir := utSet(utShapeByName(t, "remove/dir").vals, "mode", uint32(0))
	dirLine := utLine(t, dir)
	utWantEncoded(t, "dir with mode 0", utRecord(t, dir), dirLine)
	utWantDecoded(t, "dir with mode 0", dirLine, utRecord(t, dir))
	utWantDecodeError(t, "dir without mode", utLine(t, utDel(dir, "mode")))
}

// TestUndoNegativeAndMalformedNumbers: a negative number, a fractional or exponent number, a number of another JSON
// type, text, and a number that overflows the field are all refused for mode, size and pre.
func TestUndoNegativeAndMalformedNumbers(t *testing.T) {
	common := []string{"-1", "-0", "-4829105", "-9223372036854775808", "1.5", "1.0", "0.0", "1e3", "1E3", "1e0", "null",
		`"7"`, `"-1"`, `"../x"`, `""`, "true", "false", "[]", "{}", "00", "+1", "0x10", "NaN", "1.", "-"}
	targets := []struct{ shape, key, overflow string }{
		{"modify/file", "mode", "4294967296"},
		{"modify/file", "size", "18446744073709551616"},
		{"modify/file", "pre", "18446744073709551616"},
		{"remove/file", "pre", "18446744073709551616"},
		{"remove/dir", "mode", "4294967296"},
	}
	for _, tg := range targets {
		sh := utShapeByName(t, tg.shape)
		utWantDecoded(t, "control "+tg.shape, utLine(t, sh.vals), utRecord(t, sh.vals))
		for _, raw := range append(append([]string(nil), common...), tg.overflow) {
			label := fmt.Sprintf("%s %s=%s", tg.shape, tg.key, raw)
			utWantDecodeError(t, label, utLine(t, utSet(sh.vals, tg.key, utRaw(raw))))
		}
	}
}

// TestUndoModeAbove0777IsAccepted: the decoder does not range-check mode. Rollback applies the low nine bits, so a
// larger value is carried and returned as it is.
func TestUndoModeAbove0777IsAccepted(t *testing.T) {
	for _, name := range []string{"modify/file", "remove/dir"} {
		sh := utShapeByName(t, name)
		for _, mode := range []uint32{0o777, 0o1000, 0o4755, 0o7777, 1 << 16, math.MaxUint32} {
			vals := utSet(sh.vals, "mode", mode)
			label := fmt.Sprintf("%s mode %#o", name, mode)
			line := utLine(t, vals)
			utWantDecoded(t, label, line, utRecord(t, vals))
			utWantEncoded(t, label, utRecord(t, vals), line)
		}
	}
}

// TestUndoNonCanonicalLines: a line that decodes to a valid record but is not the line encodeUndo writes for it is
// refused: duplicate keys, key case, key order, white space, escaped characters, null, and bytes that are not valid
// UTF-8.
func TestUndoNonCanonicalLines(t *testing.T) {
	p := utMarkPath
	file := `{"kind":"modify","path":"` + p + `","type":"file","mode":416,"size":4829105,"pre":7731}`
	dir := `{"kind":"modify","path":"` + p + `","type":"dir","mode":416}`
	link := `{"kind":"modify","path":"` + p + `","type":"symlink","target":"` + utMarkTarget + `"}`
	create := `{"kind":"create","path":"` + p + `","type":"file"}`
	rename := `{"kind":"rename","from":"` + utMarkFrom + `","to":"` + utMarkTo + `"}`
	for _, c := range []string{file, dir, link, create, rename} {
		if _, err := decodeUndo([]byte(c)); err != nil {
			t.Fatalf("control line %q is refused: %v", c, err)
		}
	}
	rep := func(s, old, repl string) string {
		t.Helper()
		if n := strings.Count(s, old); n != 1 {
			t.Fatalf("test row: %q occurs %d times in %q", old, n, s)
		}
		return strings.Replace(s, old, repl, 1)
	}

	rows := []struct{ name, line string }{
		// Duplicate keys: the Go decoder keeps the last one.
		{"duplicate kind", rep(create, `"kind":"create",`, `"kind":"create","kind":"create",`)},
		{"duplicate kind, first invalid", rep(create, `"kind":"create"`, `"kind":"bogus","kind":"create"`)},
		{"duplicate path, last wins", rep(create, `"path":`, `"path":"zz","path":`)},
		{"duplicate type", rep(create, `"type":"file"`, `"type":"file","type":"file"`)},
		{"duplicate mode, first 0", rep(dir, `"mode":416`, `"mode":0,"mode":416`)},
		{"duplicate pre", rep(file, `"pre":7731`, `"pre":7731,"pre":7731`)},
		{"duplicate target", rep(link, `"target":`, `"target":"zz","target":`)},
		{"duplicate from", rep(rename, `"from":`, `"from":"zz","from":`)},
		{"duplicate to", rep(rename, `"to":`, `"to":"zz","to":`)},

		// Key case: the Go decoder matches keys without regard to case.
		{"Kind", rep(create, `"kind"`, `"Kind"`)},
		{"KIND", rep(create, `"kind"`, `"KIND"`)},
		{"Path", rep(create, `"path"`, `"Path"`)},
		{"TYPE", rep(create, `"type"`, `"TYPE"`)},
		{"Mode", rep(dir, `"mode"`, `"Mode"`)},
		{"Size", rep(file, `"size"`, `"Size"`)},
		{"PRE", rep(file, `"pre"`, `"PRE"`)},
		{"Target", rep(link, `"target"`, `"Target"`)},
		{"From", rep(rename, `"from"`, `"From"`)},
		{"TO", rep(rename, `"to"`, `"TO"`)},

		// Key order.
		{"path before kind", rep(create, `"kind":"create","path":"`+p+`"`, `"path":"`+p+`","kind":"create"`)},
		{"type before path", rep(create, `"path":"`+p+`","type":"file"`, `"type":"file","path":"`+p+`"`)},
		{"size before mode", rep(file, `"mode":416,"size":4829105`, `"size":4829105,"mode":416`)},
		{"pre first", rep(file, `"mode":416,"size":4829105,"pre":7731`, `"pre":7731,"mode":416,"size":4829105`)},
		{"mode before type", rep(dir, `"type":"dir","mode":416`, `"mode":416,"type":"dir"`)},
		{"target before type", rep(link, `"type":"symlink","target":"`+utMarkTarget+`"`, `"target":"`+utMarkTarget+`","type":"symlink"`)},
		{"to before from", `{"kind":"rename","to":"` + utMarkTo + `","from":"` + utMarkFrom + `"}`},
		{"every key reversed", `{"pre":7731,"size":4829105,"mode":416,"type":"file","path":"` + p + `","kind":"modify"}`},

		// White space.
		{"space before the object", " " + create},
		{"space after the open brace", rep(create, `{`, `{ `)},
		{"space before a colon", rep(create, `"kind":`, `"kind" :`)},
		{"space after a colon", rep(create, `:"create"`, `: "create"`)},
		{"space after a comma", rep(create, `,"path"`, `, "path"`)},
		{"space before the close brace", rep(create, `"file"}`, `"file" }`)},
		{"newline between members", rep(create, `,"path"`, ",\n\"path\"")},
		{"tab between members", rep(create, `,"type"`, ",\t\"type\"")},
		{"carriage return between members", rep(create, `,"type"`, ",\r\"type\"")},

		// Escaped characters where the canonical line holds the character itself.
		{"escaped letter in a value", rep(create, `"file"`, `"fi\u006ce"`)},
		{"escaped key", rep(create, `"kind"`, `"\u006bind"`)},
		{"escaped solidus", rep(create, p, p+`\/x`)},
		{"escaped letter in a path", rep(create, p, p+`\u0062`)},
		{"escaped less-than sign", rep(create, p, p+`\u003c`)},
		{"escaped quote", rep(create, p, p+`\u0022`)},
		{"escaped backslash", rep(create, p, p+`\u005c`)},
		{"escaped newline as unicode", rep(create, p, p+`\u000a`)},
		{"upper-case hex digits", rep(create, p, p+`\u001F`)},
		{"escaped accented letter", rep(create, p, p+`\u00e9`)},
		{"escaped surrogate pair", rep(create, p, p+`\ud83d\ude00`)},
		{"escaped lone high surrogate", rep(create, p, p+`\ud800`)},
		{"escaped lone low surrogate", rep(create, p, p+`\udc00`)},

		// null where a key is required or not allowed.
		{"null kind", rep(create, `"kind":"create"`, `"kind":null`)},
		{"null path", rep(create, `"path":"`+p+`"`, `"path":null`)},
		{"null type", rep(create, `"type":"file"`, `"type":null`)},
		{"null mode on a dir", rep(dir, `"mode":416`, `"mode":null`)},
		{"null size on a file", rep(file, `"size":4829105`, `"size":null`)},
		{"null pre on a file", rep(file, `"pre":7731`, `"pre":null`)},
		{"null target on a symlink", rep(link, `"target":"`+utMarkTarget+`"`, `"target":null`)},
		{"null from", rep(rename, `"from":"`+utMarkFrom+`"`, `"from":null`)},
		{"null mode on a create", rep(create, `"file"}`, `"file","mode":null}`)},
		{"null target on a create", rep(create, `"file"}`, `"file","target":null}`)},
		{"null pre on a create", rep(create, `"file"}`, `"file","pre":null}`)},

		// Bytes that are not valid UTF-8, written raw. The Go decoder turns each into U+FFFD.
		{"raw 0xff in a path", rep(create, p, p+"\xff")},
		{"raw truncated sequence in a path", rep(create, p, p+"\xc3")},
		{"raw surrogate in a path", rep(create, p, p+"\xed\xa0\x80")},
		{"raw overlong sequence in a path", rep(create, p, p+"\xc0\xaf")},
		{"raw 0xff in a key", rep(create, `"kind"`, "\"ki\xffnd\"")},
		{"raw 0xff in a target", rep(link, utMarkTarget, utMarkTarget+"\xff")},
		{"raw 0xff in a rename source", rep(rename, utMarkFrom, utMarkFrom+"\xff")},
	}
	for _, row := range rows {
		utWantDecodeError(t, row.name, []byte(row.line))
		utWantDecodeError(t, row.name+", newline added", utNL([]byte(row.line)))
	}
}

// TestUndoHostilePathsEncodeToOneLine: a path, symlink target, or rename name holding \n, \r, NUL, a double quote or
// a backslash encodes to a line with one \n, the last byte. The line equals the hand-built one, and decoding it
// returns the original text, so a hostile name cannot split a record or forge a second one.
func TestUndoHostilePathsEncodeToOneLine(t *testing.T) {
	forged := `x"}` + "\n" + `{"kind":"remove","path":"victim","type":"dir","mode":493}`
	texts := []string{
		"\n", "\r", "\x00", `"`, `\`,
		"a\nb", "a\rb", "a\x00b", `a"b`, `a\b`,
		"\r\n", `\n`, `\"`, `"}`, "\n\n\n",
		"a\n\r\x00\"\\b",
		"\u2028", "\u2029", "\t", "\x1f", "\x7f", "\x08\x0c",
		forged,
		`","type":"dir","mode":0,"x":"`,
		strings.Repeat("\n", 100),
	}
	for _, text := range texts {
		for _, vals := range []map[string]any{
			{"kind": "create", "path": "dir/" + text, "type": "file"},
			{"kind": "create", "path": text, "type": "dir"},
			{"kind": "modify", "path": "link", "type": "symlink", "target": text},
			{"kind": "remove", "path": text, "type": "file", "mode": uint32(0o644), "size": uint64(3), "pre": uint64(1)},
			{"kind": "rename", "from": text, "to": "to-" + text},
		} {
			label := fmt.Sprintf("%v", vals)
			rec := utRecord(t, vals)
			want := utLine(t, vals)
			utWantEncoded(t, label, rec, want)
			line, err := encodeUndo(rec)
			if err != nil {
				t.Errorf("%s: %v", label, err)
				continue
			}
			for _, c := range []byte{'\r', 0} {
				if bytes.IndexByte(line, c) >= 0 {
					t.Errorf("%s: line %q holds the raw byte %#x", label, line, c)
				}
			}
			utWantDecoded(t, label, line, rec)
		}
	}

	// The five characters of the requirement, written out so the escapes are visible.
	rec := undoRecord{Kind: undoKindCreate, Path: "a\n\r\x00\"\\b", Type: undoTypeFile}
	got, err := encodeUndo(rec)
	if err != nil {
		t.Fatalf("encodeUndo: %v", err)
	}
	const golden = `{"kind":"create","path":"a\n\r\u0000\"\\b","type":"file"}` + "\n"
	if string(got) != golden {
		t.Errorf("encodeUndo = %q, want %q", got, golden)
	}

	// The forged text stays inside one path: the decoded record has one path and no second record exists.
	rec = undoRecord{Kind: undoKindCreate, Path: forged, Type: undoTypeFile}
	line, err := encodeUndo(rec)
	if err != nil {
		t.Fatalf("encodeUndo(forged): %v", err)
	}
	if bytes.Count(line, []byte{'\n'}) != 1 {
		t.Errorf("forged path produced a line with more than one newline: %q", line)
	}
	back, err := decodeUndo(line)
	if err != nil || back.Path != forged || back.Kind != undoKindCreate {
		t.Errorf("decodeUndo(forged line) = %s, %v; want the original record", utShow(back), err)
	}
}

// TestUndoInvalidUTF8IsRefusedByEncode: a string that is not valid UTF-8 in any text field makes encodeUndo return
// an error and no bytes. The same record with valid text encodes, so the test fails if the check is removed.
func TestUndoInvalidUTF8IsRefusedByEncode(t *testing.T) {
	bad := []string{"\xff", "a\xc3", "\xc3(", "\xed\xa0\x80", "\xc0\xaf", "\xf4\x90\x80\x80", "\x80", "ab\xe2\x82"}
	const mark = "BADMARK-"
	// Each case puts the text in one field of an otherwise valid record, so the control (valid text) must encode.
	// The kind and type fields are checked below without a control, because any appended text makes them unknown.
	cases := []struct {
		name string
		mk   func(s string) undoRecord
	}{
		{"create path", func(s string) undoRecord {
			return undoRecord{Kind: undoKindCreate, Path: "d/" + s, Type: undoTypeFile}
		}},
		{"create dir path", func(s string) undoRecord {
			return undoRecord{Kind: undoKindCreate, Path: s, Type: undoTypeDir}
		}},
		{"modify file path", func(s string) undoRecord {
			return undoRecord{Kind: undoKindModify, Path: s, Type: undoTypeFile, Mode: utU32(0o644), Size: utU64(1), Pre: utU64(1)}
		}},
		{"symlink target", func(s string) undoRecord {
			return undoRecord{Kind: undoKindModify, Path: "link", Type: undoTypeSymlink, Target: s}
		}},
		{"symlink path", func(s string) undoRecord {
			return undoRecord{Kind: undoKindRemove, Path: s, Type: undoTypeSymlink, Target: "t"}
		}},
		{"rename from", func(s string) undoRecord {
			return undoRecord{Kind: undoKindRename, From: s, To: "to"}
		}},
		{"rename to", func(s string) undoRecord {
			return undoRecord{Kind: undoKindRename, From: "from", To: s}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got, err := encodeUndo(c.mk(mark + "ok")); err != nil || len(got) == 0 {
				t.Fatalf("control record with valid text is refused: %v", err)
			}
			for _, s := range bad {
				utWantEncodeError(t, fmt.Sprintf("%s %q", c.name, s), c.mk(mark+s), mark, s)
			}
		})
	}
	t.Run("kind and type", func(t *testing.T) {
		for _, s := range bad {
			utWantEncodeError(t, fmt.Sprintf("kind %q", s),
				undoRecord{Kind: undoKindCreate + s, Path: "p", Type: undoTypeFile}, s)
			utWantEncodeError(t, fmt.Sprintf("type %q", s),
				undoRecord{Kind: undoKindCreate, Path: "p", Type: undoTypeFile + s}, s)
		}
	})
}

// TestUndoValidUTF8IsKeptVerbatim: valid UTF-8 outside ASCII, including U+FFFD itself, and the characters '<', '>'
// and '&' are written as they are and decode back, so the invalid-UTF-8 refusal is not applied to valid text.
func TestUndoValidUTF8IsKeptVerbatim(t *testing.T) {
	for _, text := range []string{"é", "日本語/ファイル", "😀", "\ufffd", "a\ufffdb", "<a>&b", "\u00a0"} {
		rec := undoRecord{Kind: undoKindCreate, Path: text, Type: undoTypeFile}
		line, err := encodeUndo(rec)
		if err != nil {
			t.Errorf("encodeUndo(%q): %v", text, err)
			continue
		}
		if !bytes.Contains(line, []byte(`"path":"`+text+`"`)) {
			t.Errorf("encodeUndo(%q) = %q, want the text written as it is", text, line)
		}
		utWantDecoded(t, text, line, rec)
	}
	const golden = `{"kind":"create","path":"a<b>&c","type":"file"}` + "\n"
	got, err := encodeUndo(undoRecord{Kind: undoKindCreate, Path: "a<b>&c", Type: undoTypeFile})
	if err != nil || string(got) != golden {
		t.Errorf("encodeUndo with <, > and & = %q, %v; want %q", got, err, golden)
	}
}

// TestUndoPreNameFormat: preName writes the number as at least six decimal digits and nothing else.
func TestUndoPreNameFormat(t *testing.T) {
	rows := []struct {
		n    uint64
		want string
	}{
		{1, "000001"},
		{9, "000009"},
		{10, "000010"},
		{999999, "999999"},
		{1000000, "1000000"},
		{1234567, "1234567"},
		{math.MaxUint64, "18446744073709551615"},
	}
	for _, row := range rows {
		got := preName(row.n)
		if got != row.want {
			t.Errorf("preName(%d) = %q, want %q", row.n, got, row.want)
		}
		if len(got) < 6 {
			t.Errorf("preName(%d) = %q has fewer than six digits", row.n, got)
		}
		if strings.Trim(got, "0123456789") != "" {
			t.Errorf("preName(%d) = %q holds a character that is not a decimal digit", row.n, got)
		}
		if back, err := strconv.ParseUint(got, 10, 64); err != nil || back != row.n {
			t.Errorf("preName(%d) = %q parses back to %d, %v", row.n, got, back, err)
		}
	}
}

// TestUndoPreNameTakesOnlyANumber: preName takes one uint64 and returns one string, and the pre field of a record is
// a number, so no part of a Pre_Image name comes from guest text.
func TestUndoPreNameTakesOnlyANumber(t *testing.T) {
	ft := reflect.TypeOf(preName)
	if ft.Kind() != reflect.Func || ft.IsVariadic() || ft.NumIn() != 1 || ft.In(0) != reflect.TypeOf(uint64(0)) ||
		ft.NumOut() != 1 || ft.Out(0) != reflect.TypeOf("") {
		t.Errorf("preName has type %v, want func(uint64) string", ft)
	}
	f, ok := reflect.TypeOf(undoRecord{}).FieldByName("Pre")
	if !ok || f.Type != reflect.TypeOf((*uint64)(nil)) {
		t.Errorf("undoRecord.Pre has type %v (found %v), want *uint64", f.Type, ok)
	}
	// A guest-chosen string in the pre key is refused, so it can never reach preName.
	sh := utShapeByName(t, "modify/file")
	for _, raw := range []string{`"000001"`, `"../../etc/passwd"`, `"7"`} {
		utWantDecodeError(t, "pre "+raw, utLine(t, utSet(sh.vals, "pre", utRaw(raw))))
	}
}
