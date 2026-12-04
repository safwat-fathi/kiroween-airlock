package audit

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// FuzzAuditVerify feeds arbitrary bytes to verifyReader (Requirement 10 criterion 7). On every input it checks that
//
//   - verifyReader does not panic;
//   - the count never exceeds the number of '\n' bytes, because only a complete line is counted;
//   - tornTail is true only when the input is not empty and does not end in '\n', and with a nil error it is true exactly
//     then, because the final line without a '\n' is the Torn_Tail and nothing else is;
//   - an error from a reader that cannot fail wraps ErrCorrupt, and a defect reports no Torn_Tail;
//   - verifying the same bytes again gives the same count, the same tornTail and the same error text.
//
// The seed corpus lives in testdata/fuzz/FuzzAuditVerify/ and is replayed as one subtest per file by a plain go test. A
// failing input that a fuzz run finds is committed there. TestFuzzAuditVerifySeedCorpus builds the required seeds from
// the Append-backed fixtures of verify_test.go and fails if one is missing or differs.
func FuzzAuditVerify(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		records, torn, err := verifyReader(bytes.NewReader(data), nil)

		if newlines := bytes.Count(data, []byte{'\n'}); records < 0 || records > newlines {
			t.Fatalf("verifyReader counted %d records in %d bytes holding %d newlines", records, len(data), newlines)
		}
		endsInNewline := len(data) > 0 && data[len(data)-1] == '\n'
		if torn && (len(data) == 0 || endsInNewline) {
			t.Fatalf("verifyReader reported a Torn_Tail for %d bytes that are empty or end in a newline", len(data))
		}
		if err == nil && torn == (len(data) == 0 || endsInNewline) {
			t.Fatalf("verifyReader = (%d, torn %v, nil) for %d bytes, endsInNewline %v: torn must be true exactly when the input ends without a newline",
				records, torn, len(data), endsInNewline)
		}
		if err != nil {
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("verifyReader error %q does not wrap ErrCorrupt, and a bytes.Reader cannot fail", err)
			}
			if torn {
				t.Fatalf("verifyReader reported a Torn_Tail together with the defect %q", err)
			}
		}

		records2, torn2, err2 := verifyReader(bytes.NewReader(data), nil)
		if records2 != records || torn2 != torn || fzErrText(err2) != fzErrText(err) {
			t.Fatalf("the same %d bytes verified twice: (%d, %v, %q) then (%d, %v, %q)",
				len(data), records, torn, fzErrText(err), records2, torn2, fzErrText(err2))
		}
	})
}

// fzErrText is the text of err, or "<nil>" for a nil error, so two results compare as strings.
func fzErrText(err error) string {
	if err == nil {
		return "<nil>"
	}
	return err.Error()
}

// ---------------------------------------------------------------------------------------------------------------------
// The seed corpus.

// fzSeedDir is the corpus directory of FuzzAuditVerify, relative to the package directory.
var fzSeedDir = filepath.Join("testdata", "fuzz", "FuzzAuditVerify")

// fzUpdateSeeds rewrites the seed files from fzSeeds: go test ./internal/audit -run TestFuzzAuditVerifySeedCorpus
// -update-fuzz-seeds. A normal run only reads them.
var fzUpdateSeeds = flag.Bool("update-fuzz-seeds", false, "rewrite the FuzzAuditVerify seed files from the fixtures")

// fzSeed is one required seed: the file name, the input bytes, and the exact result verifyReader must give for them.
// The result is what keeps a seed honest. A seed meant to be a defect that verifies cleanly, or a torn log that is
// whole, would still replay without failing, so the corpus test checks the verdict of each one.
type fzSeed struct {
	name string
	data []byte
	want vtWant
}

// fzDefectSeed names a seed built from one defect row of verify_test.go (vtAllDefects) applied to line idx (0-based) of
// a valid 3-line log. Task 4.3 lists the defect kinds, and there is one seed for each of them.
type fzDefectSeed struct {
	name string
	row  string
	idx  int
}

var fzDefectSeeds = []fzDefectSeed{
	{"invalid-json", "invalid JSON: object cut before its closing brace", 1},
	{"not-an-object-array", "not an object: array", 1},
	{"not-an-object-null", "not an object: null", 1},
	{"not-an-object-number", "not an object: number", 1},
	{"not-an-object-string", "not an object: string", 1},
	{"bytes-after-object", "bytes after the object: a letter", 1},
	{"unknown-field", "unknown field at the end", 1},
	{"duplicate-key", "duplicate key: seq", 1},
	{"different-key-order", "different key order: reversed", 1},
	{"added-white-space", "white space after the object", 1},
	{"seq-written-as-1-0", "seq written as 1.0", 0},
	{"seq-written-as-1e0", "seq written as 1e0", 0},
	{"first-seq-not-1", "first Seq is 2", 0},
	{"first-prev-not-genesis", "first Prev is other text", 0},
	{"seq-gap", "Seq gap of one", 1},
	{"prev-not-previous-hash", "Prev is a hash of zeros", 1},
	{"wrong-hash", "Hash with one digit changed", 1},
}

// fzDefectRow returns the row of vtAllDefects with the given name.
func fzDefectRow(t *testing.T, name string) vtDefect {
	t.Helper()
	for _, row := range vtAllDefects() {
		if row.name == name {
			return row
		}
	}
	t.Fatalf("verify_test.go has no defect row named %q", name)
	return vtDefect{}
}

// fzDefectLog returns the 3-line valid log with the row applied to line idx, and the result verifyReader must give.
func fzDefectLog(t *testing.T, valid [][]byte, rowName string, idx int, tail []byte) ([]byte, vtWant) {
	t.Helper()
	row := fzDefectRow(t, rowName)
	if !slices.Contains(row.positions(), idx) {
		t.Fatalf("defect row %q does not apply to line %d", rowName, idx+1)
	}
	lines := row.apply(t, valid, idx)
	if bytes.Equal(lines[idx], valid[idx]) {
		t.Fatalf("defect row %q left line %d unchanged", rowName, idx+1)
	}
	return vtJoin(lines, tail), vtWant{records: idx, line: idx + 1, kind: row.kind}
}

// fzSeeds builds every required seed, in file-name order within each group. All of them come from Append over an
// in-memory file and from the forging helpers of verify_test.go, so the bytes are real records with real hashes.
func fzSeeds(t *testing.T) []fzSeed {
	t.Helper()
	valid1 := vtLines(t, 1)
	valid3 := vtLines(t, 3)
	log3 := gcJoinLines(valid3)
	firstTwo := gcJoinLines(valid3[:2])
	last := valid3[2] // the third line, without its '\n'

	seeds := []fzSeed{
		{"empty-input", nil, vtWant{}},
		{"one-valid-line", gcJoinLines(valid1), vtWant{records: 1}},
		{"valid-log-three-records", log3, vtWant{records: 3}},

		// The truncation shapes of Requirement 10 criterion 1 and Property 14.
		{"truncation-first-line-half", slices.Clone(valid1[0][:len(valid1[0])/2]), vtWant{torn: true}},
		{"truncation-mid-line", slices.Concat(firstTwo, last[:len(last)/2]), vtWant{records: 2, torn: true}},
		{"truncation-one-byte-before-final-newline", slices.Clone(log3[:len(log3)-2]), vtWant{records: 2, torn: true}},
		{"truncation-final-newline-dropped", slices.Clone(log3[:len(log3)-1]), vtWant{records: 2, torn: true}},
		{"truncation-line-boundary", slices.Clone(firstTwo), vtWant{records: 2}},
		{"truncation-garbage-tail", slices.Concat(firstTwo, []byte("\x00\xff{{ not json \x7f")), vtWant{records: 2, torn: true}},
	}

	for _, d := range fzDefectSeeds {
		data, want := fzDefectLog(t, valid3, d.row, d.idx, nil)
		seeds = append(seeds, fzSeed{"defect-" + d.name, data, want})
	}
	// A defect in a complete line before a Torn_Tail is an error, not a torn log (Requirement 10 criterion 1).
	data, want := fzDefectLog(t, valid3, "Hash with one digit changed", 1, []byte(`{"seq":3,"time":"2026`))
	seeds = append(seeds, fzSeed{"defect-before-torn-tail", data, want})

	// A valid record whose line, counting its '\n', is LineCap+1 bytes: only the cap can reject it (Requirement 9
	// criterion 11). It is the one large seed, about 1 MiB.
	capLine := vtLongLine(t, 1, Genesis, LineCap+1)
	seeds = append(seeds, fzSeed{"line-cap-plus-one", vtJoin([][]byte{capLine}), vtWant{line: 1, kind: kindLineTooLong}})
	return seeds
}

// fzMarshalSeed returns the corpus file for data: the "go test fuzz v1" header and one []byte(...) line holding a Go
// string literal, the form the go command writes for a []byte argument.
func fzMarshalSeed(data []byte) string {
	return "go test fuzz v1\n[]byte(" + strconv.Quote(string(data)) + ")\n"
}

// fzParseSeed decodes a single-[]byte corpus file.
func fzParseSeed(file string) ([]byte, error) {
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

// fzWriteSeeds writes every seed file under dir, creating dir. It is the one place the corpus is written.
func fzWriteSeeds(t *testing.T, dir string, seeds []fzSeed) {
	t.Helper()
	// airlock:allow-host-fs the corpus directory is inside this package's testdata, not a project path
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll(%q) = %v", dir, err)
	}
	for _, s := range seeds {
		// airlock:allow-host-fs the corpus directory is inside this package's testdata, not a project path
		if err := os.WriteFile(filepath.Join(dir, s.name), []byte(fzMarshalSeed(s.data)), 0o644); err != nil {
			t.Fatalf("WriteFile(%q) = %v", s.name, err)
		}
	}
}

// TestFuzzAuditVerifySeedCorpus fails if a required seed file is missing, malformed or holds other bytes than the
// fixtures produce, and if verifyReader no longer gives the verdict the seed was made for. Deleting a file, editing one,
// or weakening a check that a defect seed targets therefore cannot go unnoticed behind a corpus that still replays.
func TestFuzzAuditVerifySeedCorpus(t *testing.T) {
	isolateEnv(t)
	seeds := fzSeeds(t)
	if *fzUpdateSeeds {
		fzWriteSeeds(t, fzSeedDir, seeds)
	}

	names := map[string]bool{}
	for _, s := range seeds {
		if names[s.name] {
			t.Fatalf("two seeds are named %q", s.name)
		}
		names[s.name] = true
	}

	for _, s := range seeds {
		t.Run(s.name, func(t *testing.T) {
			// airlock:allow-host-fs the corpus directory is inside this package's testdata, not a project path
			file, err := os.ReadFile(filepath.Join(fzSeedDir, s.name))
			if err != nil {
				t.Fatalf("%v (rewrite the seeds with -update-fuzz-seeds)", err)
			}
			got, err := fzParseSeed(string(file))
			if err != nil {
				t.Fatalf("seed file %s: %v", s.name, err)
			}
			if !bytes.Equal(got, s.data) {
				t.Fatalf("seed file %s holds %d bytes that differ from the %d bytes the fixtures produce (rewrite the seeds with -update-fuzz-seeds)",
					s.name, len(got), len(s.data))
			}
			records, torn, err := verifyReader(bytes.NewReader(got), nil)
			vtAssert(t, "verifyReader", records, torn, err, s.want)
		})
	}

	// The seeds must reach every way a log can end, not just be many: a clean log, a Torn_Tail and each defect kind.
	seen := map[string]bool{}
	for _, s := range seeds {
		switch {
		case s.want.line > 0:
			seen[s.want.kind] = true
		case s.want.torn:
			seen["torn tail"] = true
		case s.want.records > 0:
			seen["clean log"] = true
		default:
			seen["empty input"] = true
		}
	}
	for _, want := range []string{
		"empty input", "clean log", "torn tail",
		kindLineTooLong, kindMalformed, kindNonCanonical, kindSeq, kindPrev, kindHash,
	} {
		if !seen[want] {
			t.Errorf("no seed ends with %q", want)
		}
	}
	if n := len(seeds[len(seeds)-1].data); n != LineCap+1 {
		t.Errorf("the last seed is %d bytes, want %d (LineCap+1)", n, LineCap+1)
	}
}
