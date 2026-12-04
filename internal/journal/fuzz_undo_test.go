package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// FuzzUndoDecode feeds arbitrary bytes to decodeUndo (Requirement 12 criterion 8). On every input it checks that
//
//   - decodeUndo does not panic;
//   - a rejected input returns an error that wraps errUndoDecode, because Open maps exactly that error to ErrUndoLog;
//   - an accepted input re-encodes with encodeUndo, and the line is one JSON object whose only '\n' is its last byte
//     (Requirement 12 criterion 6);
//   - that line decodes to a record equal to the first one, and encoding the second record gives the same bytes, so
//     the round trip of Requirement 12 criterion 5 holds for every record the decoder lets through;
//   - the accepted input is itself that line, or that line without its '\n'. decodeUndo promises that a line that
//     decodes is exactly a line encodeUndo can write. Only this check fails when the decoder accepts a duplicate key,
//     a key in another case or a different key order, because the record it returns still round trips.
//
// decodeUndo compares a line with the encoder's output, so an encoder that drops a field makes the decoder reject the
// lines of that shape and leaves the checks above nothing to look at. The target therefore also runs the other
// direction on the same bytes (fuCheckEncode): it reads them as a record with the lenient json.Unmarshal, and when
// encodeUndo takes that record, the line it writes must decode to the same record.
//
// The seed corpus lives in testdata/fuzz/FuzzUndoDecode/ and a plain go test replays it as one subtest per file. A
// failing input that a fuzz run finds is committed there. TestFuzzUndoDecodeSeedCorpus rebuilds the required seeds,
// fails if a file is missing or differs, and pins the verdict of each one.
func FuzzUndoDecode(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		fuCheckDecode(t, data)
		fuCheckEncode(t, data)
	})
}

// fuCheckDecode checks decodeUndo on data, and on an accepted input the round trip through encodeUndo.
func fuCheckDecode(t *testing.T, data []byte) {
	t.Helper()
	rec, err := decodeUndo(data)
	if err != nil {
		if !errors.Is(err, errUndoDecode) {
			t.Fatalf("decodeUndo(%s) error %q does not wrap errUndoDecode", fuClip(data), err)
		}
		return
	}

	line, err := encodeUndo(rec)
	if err != nil {
		t.Fatalf("decodeUndo accepted %s but encodeUndo(%s) failed: %v", fuClip(data), fuRecText(rec), err)
	}
	fuCheckFraming(t, rec, line)
	if !bytes.Equal(data, line) && !bytes.Equal(data, line[:len(line)-1]) {
		t.Fatalf("decodeUndo accepted %s, which is neither the line encodeUndo writes for the record it returned, %s, nor that line without its newline",
			fuClip(data), fuClip(line))
	}
	fuCheckRoundTrip(t, rec, line)
}

// fuCheckEncode reads data as a record without the decoder's strictness (unknown keys, duplicate keys and keys in
// another case are all let through) and, when the encoder takes the record, checks the line it writes. An encoder
// error must wrap errUndoEncode. A record the encoder takes is one the table allows, so decodeUndo must accept its
// line and return that record.
func fuCheckEncode(t *testing.T, data []byte) {
	t.Helper()
	var rec undoRecord
	if json.Unmarshal(data, &rec) != nil {
		return
	}
	line, err := encodeUndo(rec)
	if err != nil {
		if !errors.Is(err, errUndoEncode) {
			t.Fatalf("encodeUndo(%s) error %q does not wrap errUndoEncode", fuRecText(rec), err)
		}
		if line != nil {
			t.Fatalf("encodeUndo(%s) returned %d bytes together with the error %q", fuRecText(rec), len(line), err)
		}
		return
	}
	fuCheckFraming(t, rec, line)
	fuCheckRoundTrip(t, rec, line)
}

// fuCheckFraming checks that line, as encodeUndo wrote it for rec, holds one '\n' and that it is the last byte.
func fuCheckFraming(t *testing.T, rec undoRecord, line []byte) {
	t.Helper()
	if n := bytes.Count(line, []byte{'\n'}); n != 1 || line[len(line)-1] != '\n' {
		t.Fatalf("encodeUndo(%s) = %s holds %d newlines, want exactly one and it last", fuRecText(rec), fuClip(line), n)
	}
}

// fuCheckRoundTrip checks that line, as encodeUndo wrote it for rec, decodes to a record equal to rec and that
// encoding that record again gives the same bytes.
func fuCheckRoundTrip(t *testing.T, rec undoRecord, line []byte) {
	t.Helper()
	rec2, err := decodeUndo(line)
	if err != nil {
		t.Fatalf("decodeUndo rejected the line encodeUndo wrote for %s, %s: %v", fuRecText(rec), fuClip(line), err)
	}
	// reflect.DeepEqual follows the Mode, Size and Pre pointers and compares every field, including one added to
	// undoRecord later, which a hand-written comparison would silently skip.
	if !reflect.DeepEqual(rec, rec2) {
		t.Fatalf("round trip changed the record: %s became %s", fuRecText(rec), fuRecText(rec2))
	}
	line2, err := encodeUndo(rec2)
	if err != nil {
		t.Fatalf("encodeUndo failed on the record that decoded from its own line, %s: %v", fuRecText(rec2), err)
	}
	if !bytes.Equal(line, line2) {
		t.Fatalf("encoding twice gave different bytes: %s then %s", fuClip(line), fuClip(line2))
	}
}

// fuClip quotes b for a failure message, cutting it to 120 bytes so that a 1 MiB seed does not flood the log.
func fuClip(b []byte) string {
	const limit = 120
	if len(b) <= limit {
		return strconv.Quote(string(b))
	}
	return fmt.Sprintf("%s... (%d bytes)", strconv.Quote(string(b[:limit])), len(b))
}

// fuRecText renders rec as JSON with each string cut to 60 bytes, followed by the length of its path, for a failure
// message.
func fuRecText(rec undoRecord) string {
	clip := func(s string) string {
		if len(s) > 60 {
			return s[:60] + "..."
		}
		return s
	}
	pathLen := len(rec.Path)
	rec.Path, rec.Target, rec.From, rec.To = clip(rec.Path), clip(rec.Target), clip(rec.From), clip(rec.To)
	out, err := json.Marshal(rec)
	if err != nil {
		return fmt.Sprintf("<unprintable record: %v>", err)
	}
	return fmt.Sprintf("%s (path %d bytes)", out, pathLen)
}

// ---------------------------------------------------------------------------------------------------------------------
// The seed corpus.

// fuSeedDir is the corpus directory of FuzzUndoDecode, relative to the package directory.
var fuSeedDir = filepath.Join("testdata", "fuzz", "FuzzUndoDecode")

// fuUpdateSeeds rewrites the seed files from fuSeeds: go test ./internal/journal -run TestFuzzUndoDecodeSeedCorpus
// -update-fuzz-seeds. A normal run only reads them.
var fuUpdateSeeds = flag.Bool("update-fuzz-seeds", false, "rewrite the FuzzUndoDecode seed files from the fixtures")

// The fixed reasons decodeUndo gives, as undo.go words them. A seed pins one of them, so a seed that was meant to
// reach a check but is rejected by an earlier one is noticed.
const (
	fuWhyMalformed     = "malformed JSON, unknown field or wrong value type"
	fuWhyTrailing      = "bytes after the object"
	fuWhyUnknownKind   = "unknown kind"
	fuWhyUnknownType   = "unknown type"
	fuWhyMissingType   = "missing required key"
	fuWhyMissingKey    = "missing or empty required key"
	fuWhyDisallowedKey = "key not allowed for this kind and type"
	fuWhyPreBelowOne   = "pre below 1"
	fuWhyNonCanonical  = "non-canonical encoding"
)

// fuSeed is one required seed: the file name, the input bytes written by hand as JSON text so that the seed does not
// depend on encodeUndo, and the verdict decodeUndo must give. An accepted seed pins the whole record (rec). A
// rejected one pins the reason (why). class names the kind of seed the task asks for, and the corpus test fails when
// a class has no seed.
type fuSeed struct {
	name  string
	class string
	data  []byte
	rec   *undoRecord // non-nil: decodeUndo must accept the input and return exactly this record
	why   string      // when rec is nil: decodeUndo must reject the input with this fixed reason
}

func fuU32(n uint32) *uint32 { return &n }
func fuU64(n uint64) *uint64 { return &n }

// Seed classes that are not one of the ten schema rows.
const (
	fuClassUnknownKey   = "unknown key"
	fuClassMissingKey   = "missing key"
	fuClassDuplicateKey = "duplicate key"
	fuClassTrailing     = "trailing bytes"
	fuClassSecondNL     = "second newline"
	fuClassEmptyObject  = "empty object"
	fuClassNull         = "null"
	fuClassOneMiB       = "1 MiB line"
)

// fuSeedClasses lists the classes the task requires, besides one valid line per schema row.
var fuSeedClasses = []string{
	fuClassUnknownKey, fuClassMissingKey, fuClassDuplicateKey, fuClassTrailing,
	fuClassSecondNL, fuClassEmptyObject, fuClassNull, fuClassOneMiB,
}

// fuSchemaRows lists the ten rows of the schema table of the design (kind and type; a rename has no type), each of
// which needs a valid seed.
var fuSchemaRows = []string{
	"modify file", "remove file", "modify dir", "remove dir", "modify symlink", "remove symlink",
	"create file", "create dir", "create symlink", "rename",
}

// fuOneMiBLine returns a valid create record whose line, counting its '\n', is exactly 1 MiB, and the path it holds.
func fuOneMiBLine() (line []byte, path string) {
	const head, tail = `{"kind":"create","path":"`, `","type":"file"}` + "\n"
	path = strings.Repeat("a", 1<<20-len(head)-len(tail))
	return []byte(head + path + tail), path
}

// fuSeeds builds every required seed. The valid lines are typed out as JSON, one for each row of the schema table,
// so a bug in encodeUndo cannot change what the corpus holds. The rest are the defects of Requirement 12 criteria 2,
// 3 and 7 and the shapes a line reader can hand over.
func fuSeeds() []fuSeed {
	bigLine, bigPath := fuOneMiBLine()
	const (
		create = `{"kind":"create","path":"a.txt","type":"file"}`
		modify = `{"kind":"modify","path":"src/a.txt","type":"file","mode":420,"size":1234,"pre":7}`
	)
	file := func(kind, path string, mode uint32, size, pre uint64) *undoRecord {
		return &undoRecord{Kind: kind, Path: path, Type: undoTypeFile, Mode: fuU32(mode), Size: fuU64(size), Pre: fuU64(pre)}
	}
	dir := func(kind, path string, mode uint32) *undoRecord {
		return &undoRecord{Kind: kind, Path: path, Type: undoTypeDir, Mode: fuU32(mode)}
	}
	link := func(kind, path, target string) *undoRecord {
		return &undoRecord{Kind: kind, Path: path, Type: undoTypeSymlink, Target: target}
	}
	made := func(path, typ string) *undoRecord { return &undoRecord{Kind: undoKindCreate, Path: path, Type: typ} }

	return []fuSeed{
		// One valid line for each row of the schema table.
		{name: "valid-modify-file", data: []byte(modify + "\n"),
			rec: file(undoKindModify, "src/a.txt", 420, 1234, 7)},
		{name: "valid-remove-file", data: []byte(`{"kind":"remove","path":"dist/app.js","type":"file","mode":0,"size":0,"pre":1}` + "\n"),
			rec: file(undoKindRemove, "dist/app.js", 0, 0, 1)},
		{name: "valid-modify-dir", data: []byte(`{"kind":"modify","path":"docs","type":"dir","mode":493}` + "\n"),
			rec: dir(undoKindModify, "docs", 493)},
		{name: "valid-remove-dir", data: []byte(`{"kind":"remove","path":"docs/old","type":"dir","mode":0}` + "\n"),
			rec: dir(undoKindRemove, "docs/old", 0)},
		{name: "valid-modify-symlink", data: []byte(`{"kind":"modify","path":"bin/cli","type":"symlink","target":"../lib/cli.js"}` + "\n"),
			rec: link(undoKindModify, "bin/cli", "../lib/cli.js")},
		{name: "valid-remove-symlink", data: []byte(`{"kind":"remove","path":"node_modules/.bin/tsc","type":"symlink","target":"../typescript/bin/tsc"}` + "\n"),
			rec: link(undoKindRemove, "node_modules/.bin/tsc", "../typescript/bin/tsc")},
		{name: "valid-create-file", data: []byte(`{"kind":"create","path":"node_modules/x/index.js","type":"file"}` + "\n"),
			rec: made("node_modules/x/index.js", undoTypeFile)},
		{name: "valid-create-dir", data: []byte(`{"kind":"create","path":"node_modules/x","type":"dir"}` + "\n"),
			rec: made("node_modules/x", undoTypeDir)},
		{name: "valid-create-symlink", data: []byte(`{"kind":"create","path":"node_modules/.bin/x","type":"symlink"}` + "\n"),
			rec: made("node_modules/.bin/x", undoTypeSymlink)},
		{name: "valid-rename", data: []byte(`{"kind":"rename","from":"node_modules/.staging/x","to":"node_modules/x"}` + "\n"),
			rec: &undoRecord{Kind: undoKindRename, From: "node_modules/.staging/x", To: "node_modules/x"}},

		// More valid shapes that reach the canonical comparison: the line as a reader hands it over without its '\n',
		// the largest numbers, each escape the encoder writes, and the characters it leaves alone.
		{name: "valid-without-newline", data: []byte(modify),
			rec: file(undoKindModify, "src/a.txt", 420, 1234, 7)},
		{name: "valid-max-numbers",
			data: []byte(`{"kind":"remove","path":"big","type":"file","mode":4294967295,"size":18446744073709551615,"pre":18446744073709551615}` + "\n"),
			rec:  file(undoKindRemove, "big", 4294967295, 18446744073709551615, 18446744073709551615)},
		{name: "valid-escaped-path", data: []byte(`{"kind":"create","path":"a\nb\rc\u0000d\"e\\f\tg","type":"file"}` + "\n"),
			rec: made("a\nb\rc\x00d\"e\\f\tg", undoTypeFile)},
		{name: "valid-line-separators", data: []byte(`{"kind":"create","path":"a\u2028b\u2029c","type":"dir"}` + "\n"),
			rec: made("a\u2028b\u2029c", undoTypeDir)},
		{name: "valid-html-and-unicode-path", data: []byte("{\"kind\":\"create\",\"path\":\"a<b>&c/caf\u00e9/\u65e5\u672c\",\"type\":\"file\"}\n"),
			rec: made("a<b>&c/caf\u00e9/\u65e5\u672c", undoTypeFile)},

		// The seeds of the task: an unknown key, a missing key, a duplicate key, trailing bytes, a second newline, an
		// empty object, null and a 1 MiB line.
		{name: "defect-unknown-key", class: fuClassUnknownKey, why: fuWhyMalformed,
			data: []byte(`{"kind":"create","path":"a.txt","type":"file","owner":"root"}` + "\n")},
		{name: "defect-missing-key", class: fuClassMissingKey, why: fuWhyMissingKey,
			data: []byte(`{"kind":"modify","path":"src/a.txt","type":"file","mode":420,"size":1234}` + "\n")},
		{name: "defect-duplicate-key", class: fuClassDuplicateKey, why: fuWhyNonCanonical,
			data: []byte(`{"kind":"create","path":"a.txt","path":"b.txt","type":"file"}` + "\n")},
		{name: "defect-trailing-bytes", class: fuClassTrailing, why: fuWhyTrailing,
			data: []byte(create + "x\n")},
		{name: "defect-second-newline", class: fuClassSecondNL, why: fuWhyNonCanonical,
			data: []byte(create + "\n\n")},
		{name: "defect-empty-object", class: fuClassEmptyObject, why: fuWhyUnknownKind,
			data: []byte("{}\n")},
		{name: "defect-null", class: fuClassNull, why: fuWhyUnknownKind,
			data: []byte("null\n")},
		{name: "line-one-mib", class: fuClassOneMiB, data: bigLine,
			rec: made(bigPath, undoTypeFile)},

		// The other ways a line is wrong, one for each check of decodeUndo.
		{name: "defect-empty-input", why: fuWhyMalformed, data: nil},
		{name: "defect-truncated-object", why: fuWhyMalformed, data: []byte(`{"kind":"create","path":"a.txt","ty`)},
		{name: "defect-second-object", why: fuWhyTrailing, data: []byte(create + create + "\n")},
		{name: "defect-negative-size", why: fuWhyMalformed,
			data: []byte(`{"kind":"modify","path":"a","type":"file","mode":420,"size":-1,"pre":1}` + "\n")},
		{name: "defect-fractional-mode", why: fuWhyMalformed,
			data: []byte(`{"kind":"modify","path":"a","type":"dir","mode":420.5}` + "\n")},
		{name: "defect-unknown-kind", why: fuWhyUnknownKind,
			data: []byte(`{"kind":"chmod","path":"a.txt","type":"file"}` + "\n")},
		{name: "defect-unknown-type", why: fuWhyUnknownType,
			data: []byte(`{"kind":"create","path":"a.txt","type":"fifo"}` + "\n")},
		{name: "defect-missing-type", why: fuWhyMissingType,
			data: []byte(`{"kind":"create","path":"a.txt"}` + "\n")},
		{name: "defect-empty-path", why: fuWhyMissingKey,
			data: []byte(`{"kind":"create","path":"","type":"file"}` + "\n")},
		{name: "defect-disallowed-key", why: fuWhyDisallowedKey,
			data: []byte(`{"kind":"create","path":"a.txt","type":"file","mode":420}` + "\n")},
		{name: "defect-rename-with-path", why: fuWhyDisallowedKey,
			data: []byte(`{"kind":"rename","path":"a.txt","from":"a","to":"b"}` + "\n")},
		{name: "defect-pre-zero", why: fuWhyPreBelowOne,
			data: []byte(`{"kind":"modify","path":"a.txt","type":"file","mode":420,"size":1,"pre":0}` + "\n")},
		{name: "defect-key-in-other-case", why: fuWhyNonCanonical,
			data: []byte(`{"Kind":"create","path":"a.txt","type":"file"}` + "\n")},
		{name: "defect-key-order", why: fuWhyNonCanonical,
			data: []byte(`{"path":"a.txt","kind":"create","type":"file"}` + "\n")},
		{name: "defect-white-space", why: fuWhyNonCanonical,
			data: []byte(`{"kind": "create", "path": "a.txt", "type": "file"}` + "\n")},
		{name: "defect-null-key", why: fuWhyNonCanonical,
			data: []byte(`{"kind":"create","path":"a.txt","type":"file","mode":null}` + "\n")},
		{name: "defect-escaped-html", why: fuWhyNonCanonical,
			data: []byte(`{"kind":"create","path":"a\u003cb","type":"file"}` + "\n")},
		{name: "defect-invalid-utf8-path", why: fuWhyNonCanonical,
			data: []byte("{\"kind\":\"create\",\"path\":\"a\xffb\",\"type\":\"file\"}\n")},
	}
}

// fuMarshalSeed returns the corpus file for data: the "go test fuzz v1" header and one []byte(...) line holding a Go
// string literal, the form the go command writes for a []byte argument.
func fuMarshalSeed(data []byte) string {
	return "go test fuzz v1\n[]byte(" + strconv.Quote(string(data)) + ")\n"
}

// fuParseSeed decodes a single-[]byte corpus file.
func fuParseSeed(file string) ([]byte, error) {
	body, ok := strings.CutPrefix(file, "go test fuzz v1\n")
	if !ok {
		return nil, errors.New(`want a "go test fuzz v1" header line`)
	}
	body, ok = strings.CutSuffix(body, "\n")
	if !ok || strings.Contains(body, "\n") {
		return nil, errors.New("want exactly one value line")
	}
	lit, ok := strings.CutPrefix(body, "[]byte(")
	if !ok {
		return nil, errors.New("value line does not start with []byte(")
	}
	lit, ok = strings.CutSuffix(lit, ")")
	if !ok {
		return nil, errors.New("value line does not end with )")
	}
	s, err := strconv.Unquote(lit)
	if err != nil {
		return nil, fmt.Errorf("value is not a Go string literal: %w", err)
	}
	return []byte(s), nil
}

// fuWriteSeeds writes every seed file under dir, creating dir. It is the one place the corpus is written.
func fuWriteSeeds(t *testing.T, dir string, seeds []fuSeed) {
	t.Helper()
	// airlock:allow-host-fs the corpus directory is inside this package's testdata, not a project path
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) = %v", dir, err)
	}
	for _, s := range seeds {
		// airlock:allow-host-fs the corpus directory is inside this package's testdata, not a project path
		if err := os.WriteFile(filepath.Join(dir, s.name), []byte(fuMarshalSeed(s.data)), 0o644); err != nil {
			t.Fatalf("WriteFile(%q) = %v", s.name, err)
		}
	}
}

// fuRow names the schema row of an accepted record, as written in fuSchemaRows.
func fuRow(rec undoRecord) string {
	if rec.Type == "" {
		return rec.Kind
	}
	return rec.Kind + " " + rec.Type
}

// TestFuzzUndoDecodeSeedCorpus fails if a required seed file is missing, malformed or holds other bytes than fuSeeds
// builds, and if decodeUndo no longer gives the verdict a seed was made for. Deleting a file, editing one, or
// weakening a check that a defect seed targets cannot therefore go unnoticed behind a corpus that still replays. It
// also fails when a required class has no seed: one valid line per schema row, an unknown key, a missing key, a
// duplicate key, trailing bytes, a second newline, an empty object, null and a 1 MiB line.
func TestFuzzUndoDecodeSeedCorpus(t *testing.T) {
	isolateEnv(t)
	seeds := fuSeeds()
	if *fuUpdateSeeds {
		fuWriteSeeds(t, fuSeedDir, seeds)
	}

	names := map[string]bool{}
	for _, s := range seeds {
		if names[s.name] {
			t.Fatalf("two seeds are named %q", s.name)
		}
		names[s.name] = true
	}

	var totalFile, bigSeeds int
	for _, s := range seeds {
		if (s.rec == nil) == (s.why == "") {
			t.Fatalf("seed %s must pin exactly one of a record and a rejection reason", s.name)
		}
		if len(s.data) > 64<<10 {
			bigSeeds++
		}
		t.Run(s.name, func(t *testing.T) {
			// airlock:allow-host-fs the corpus directory is inside this package's testdata, not a project path
			file, err := os.ReadFile(filepath.Join(fuSeedDir, s.name))
			if err != nil {
				t.Fatalf("%v (rewrite the seeds with -update-fuzz-seeds)", err)
			}
			totalFile += len(file)
			got, err := fuParseSeed(string(file))
			if err != nil {
				t.Fatalf("seed file %s: %v", s.name, err)
			}
			if !bytes.Equal(got, s.data) {
				t.Fatalf("seed file %s holds %d bytes that differ from the %d bytes the fixtures hold (rewrite the seeds with -update-fuzz-seeds)",
					s.name, len(got), len(s.data))
			}

			rec, err := decodeUndo(got)
			if s.rec != nil {
				if err != nil {
					t.Fatalf("decodeUndo(%s) = %v, want the record %s", fuClip(got), err, fuRecText(*s.rec))
				}
				if !reflect.DeepEqual(rec, *s.rec) {
					t.Fatalf("decodeUndo(%s) = %s, want %s", fuClip(got), fuRecText(rec), fuRecText(*s.rec))
				}
				return
			}
			if !errors.Is(err, errUndoDecode) {
				t.Fatalf("decodeUndo(%s) = (%s, %v), want an error wrapping errUndoDecode", fuClip(got), fuRecText(rec), err)
			}
			if want := errUndoDecode.Error() + ": " + s.why; err.Error() != want {
				t.Fatalf("decodeUndo(%s) error is %q, want %q", fuClip(got), err, want)
			}
		})
	}

	// The seeds must reach every row of the schema table and every defect class, not just be many.
	seen := map[string]bool{}
	for _, s := range seeds {
		if s.class != "" {
			seen[s.class] = true
		}
		if s.rec != nil {
			seen[fuRow(*s.rec)] = true
		}
	}
	for _, want := range slices.Concat(fuSchemaRows, fuSeedClasses) {
		if !seen[want] {
			t.Errorf("no seed covers %q", want)
		}
	}

	// One big seed only, exactly 1 MiB, and a corpus that stays small enough to replay on every go test.
	if bigSeeds != 1 {
		t.Errorf("%d seeds are larger than 64 KiB, want exactly the one 1 MiB line", bigSeeds)
	}
	if line, _ := fuOneMiBLine(); len(line) != 1<<20 {
		t.Errorf("the large seed is %d bytes, want %d", len(line), 1<<20)
	}
	if totalFile > 2<<20+512<<10 {
		t.Errorf("the seed files hold %d bytes in all, want at most 2.5 MiB", totalFile)
	}
}
