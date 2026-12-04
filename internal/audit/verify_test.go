package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"
)

// Unit tests of Verify (Requirements 9, 10 and 23 criterion 5). Every defect row is a table row with the exact result it
// must give: the 1-based line, the fixed kind and the count of lines that verified first. The expected error text is
// written out in full, so a row also shows that the text holds a line number and a kind and nothing else.
//
// Rows that need an otherwise valid log (a Seq gap, a Prev that does not chain, a wrong Hash) are forged with vtForge:
// the edited line is re-hashed where the row says so and every line after it is re-chained, so the row carries exactly
// one defect and only the check that row names can reject it. Without that, the hash check would reject the line first
// and the Seq and Prev checks would never be reached.

// vtMarker is distinctive text that tests put into record fields. An error from Verify must never contain it.
const vtMarker = "VT-MARKER-5c1e9a7d"

// vtRecs returns n records with fixed, varied fields: both phases, several ops, every named decision, a time with a
// fractional second on every other record, and paths holding a quote, a backslash, a newline, the characters that HTML
// escaping would change and multi-byte text.
func vtRecs(n int) []Record {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	phases := []string{"pkg:install", "agent:code"}
	ops := []string{"open", "write", "rename", "unlink", "read"}
	paths := []string{"src/index.js", ".env", `dir/with "quote"`, "line1\nline2", "<a>&b", "日本語/ファイル.txt", `back\slash`}
	decisions := []string{DecisionAllow, DecisionDeny, DecisionAllow, DecisionCanary, DecisionHidden, DecisionJournalError}
	recs := make([]Record, n)
	for i := range recs {
		recs[i] = Record{
			Time:     base.Add(time.Duration(i) * 1500 * time.Millisecond),
			Phase:    phases[i%len(phases)],
			Op:       ops[i%len(ops)],
			Path:     paths[i%len(paths)],
			Decision: decisions[i%len(decisions)],
			Detail:   fmt.Sprintf("detail %d", i),
		}
	}
	return recs
}

// vtLines returns the lines, without their '\n', of a valid log of n records built through Append in memory.
func vtLines(t *testing.T, n int) [][]byte {
	t.Helper()
	if n == 0 {
		return nil
	}
	return gcSplitLines(t, gcMemoryLog(t, vtRecs(n)))
}

func vtDecode(t *testing.T, line []byte) Record {
	t.Helper()
	var r Record
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatalf("vtDecode(%.80q) = %v", line, err)
	}
	return r
}

// vtEncode returns the canonical line of r without its '\n'.
func vtEncode(t *testing.T, r Record) []byte {
	t.Helper()
	b, err := encodeLine(r)
	if err != nil {
		t.Fatalf("encodeLine = %v", err)
	}
	return bytes.TrimSuffix(b, []byte{'\n'})
}

// vtHash returns the Hash that r must carry: the chain hash of r.Prev and the body of r.
func vtHash(t *testing.T, r Record) string {
	t.Helper()
	body, err := encodeBody(r)
	if err != nil {
		t.Fatalf("encodeBody = %v", err)
	}
	return chainHash(r.Prev, body)
}

// vtForge returns lines with line idx edited and re-chained. edit changes the decoded record. With rehash the edited
// record gets the Hash that matches its own fields, so only a Seq or Prev defect can reject it; without it the Hash is
// whatever edit left, which is a wrong Hash unless edit did not touch the record. Every line after idx keeps its fields,
// takes the Seq after the previous line and the previous line's Hash as Prev, and is re-hashed, so the log is valid
// from idx+1 on given the line before it, and the edited line is the only defect.
func vtForge(t *testing.T, lines [][]byte, idx int, edit func(*Record), rehash bool) [][]byte {
	t.Helper()
	out := make([][]byte, len(lines))
	var last Record
	for i, l := range lines {
		rec := vtDecode(t, l)
		switch {
		case i < idx:
			out[i] = slices.Clone(l)
			last = rec
			continue
		case i == idx:
			edit(&rec)
			if rehash {
				rec.Hash = vtHash(t, rec)
			}
		default:
			rec.Seq = last.Seq + 1
			rec.Prev = last.Hash
			rec.Hash = vtHash(t, rec)
		}
		out[i] = vtEncode(t, rec)
		last = rec
	}
	return out
}

// vtLongLine returns a valid line, without its '\n', that follows the record with Seq seq-1 and Hash prev, and that is
// exactly total bytes long counting the '\n'. The padding sits in Detail, after vtMarker.
func vtLongLine(t *testing.T, seq uint64, prev string, total int) []byte {
	t.Helper()
	mk := func(pad int) []byte {
		rec := Record{
			Seq: seq, Time: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC), Phase: "pkg:install", Op: "write",
			Path: "big", Decision: DecisionDeny, Detail: vtMarker + strings.Repeat("a", pad), Prev: prev,
		}
		rec.Hash = vtHash(t, rec)
		line, err := encodeLine(rec)
		if err != nil {
			t.Fatalf("encodeLine = %v", err)
		}
		return line
	}
	pad := total - len(mk(0))
	if pad < 0 {
		t.Fatalf("vtLongLine: %d bytes is shorter than the shortest line", total)
	}
	line := mk(pad)
	if len(line) != total {
		t.Fatalf("vtLongLine: built %d bytes, want %d", len(line), total)
	}
	return bytes.TrimSuffix(line, []byte{'\n'})
}

// vtJoin returns every line followed by '\n', then the extra bytes as they are (a Torn_Tail or more lines).
func vtJoin(lines [][]byte, extra ...[]byte) []byte {
	return slices.Concat(append([][]byte{gcJoinLines(lines)}, extra...)...)
}

// vtWant is the result Verify must give. line is the 1-based line of the defect, or 0 for no error, and then records
// and torn are the expected count and Torn_Tail flag. For a defect, kind is the fixed defect kind and records is the
// number of lines that verified first.
type vtWant struct {
	records int
	torn    bool
	line    int
	kind    string
}

// vtErrText is the exact text of the error Verify returns for a defect: the line number, the sentinel and the kind.
func vtErrText(line int, kind string) string {
	return fmt.Sprintf("audit: verify: line %d: %s: %s", line, ErrCorrupt, kind)
}

func vtAssert(t *testing.T, via string, records int, torn bool, err error, want vtWant) {
	t.Helper()
	if want.line == 0 {
		if err != nil || records != want.records || torn != want.torn {
			t.Fatalf("%s = (%d, %v, %v), want (%d, %v, nil)", via, records, torn, err, want.records, want.torn)
		}
		return
	}
	if err == nil {
		t.Fatalf("%s accepted the log as (%d, %v, nil), want an error for line %d: %s", via, records, torn, want.line, want.kind)
	}
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("%s error = %q, want errors.Is(err, ErrCorrupt)", via, err)
	}
	if records != want.records || torn {
		t.Fatalf("%s = (%d, %v, %q), want %d records verified and no Torn_Tail", via, records, torn, err, want.records)
	}
	if got, text := err.Error(), vtErrText(want.line, want.kind); got != text {
		t.Fatalf("%s error = %q, want %q", via, got, text)
	}
}

// vtWriteFile writes data to path with mode 0600.
func vtWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	// airlock:allow-host-fs the file lives in a test fixture directory under t.TempDir()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("WriteFile(%q) = %v", path, err)
	}
}

func vtChmod(t *testing.T, path string, mode fs.FileMode) {
	t.Helper()
	// airlock:allow-host-fs the file lives in a test fixture directory under t.TempDir()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatalf("Chmod(%q, %v) = %v", path, mode, err)
	}
}

// vtSnap is what a read-only check must leave alone: the bytes, size, mode and modification time of a file.
type vtSnap struct {
	data  []byte
	size  int64
	mode  fs.FileMode
	mtime time.Time
}

// vtSnapshot records path. It reads the bytes only when withData is set, so it also works on a file with mode 000.
func vtSnapshot(t *testing.T, path string, withData bool) vtSnap {
	t.Helper()
	// airlock:allow-host-fs the file lives in a test fixture directory under t.TempDir()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%q) = %v", path, err)
	}
	s := vtSnap{size: info.Size(), mode: info.Mode(), mtime: info.ModTime()}
	if withData {
		// airlock:allow-host-fs the file lives in a test fixture directory under t.TempDir()
		if s.data, err = os.ReadFile(path); err != nil {
			t.Fatalf("ReadFile(%q) = %v", path, err)
		}
	}
	return s
}

func (s vtSnap) requireSame(t *testing.T, after vtSnap) {
	t.Helper()
	if !bytes.Equal(s.data, after.data) || s.size != after.size || s.mode != after.mode || !s.mtime.Equal(after.mtime) {
		t.Fatalf("Verify changed the file: size %d -> %d, mode %v -> %v, mtime %v -> %v, same bytes: %v",
			s.size, after.size, s.mode, after.mode, s.mtime, after.mtime, bytes.Equal(s.data, after.data))
	}
}

// vtVerifyBoth gives data to verifyReader, then writes it to a file in dir and gives that to Verify. Both must give want,
// and Verify must leave the file as it was.
func vtVerifyBoth(t *testing.T, dir string, data []byte, want vtWant) {
	t.Helper()
	records, torn, err := verifyReader(bytes.NewReader(data), nil)
	vtAssert(t, "verifyReader", records, torn, err, want)

	path := filepath.Join(dir, "log.jsonl")
	vtWriteFile(t, path, data)
	before := vtSnapshot(t, path, true)
	records, torn, err = Verify(path)
	vtAssert(t, "Verify", records, torn, err, want)
	before.requireSame(t, vtSnapshot(t, path, true))
}

// ---------------------------------------------------------------------------------------------------------------------
// A valid log, an empty file, a file that cannot be read.

func TestVerifyValidLogs(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	for _, n := range []int{1, 2, 3, 12, 50} {
		t.Run(fmt.Sprintf("%d records", n), func(t *testing.T) {
			path := buildLog(t, freshDir(t, outer), vtRecs(n))
			before := vtSnapshot(t, path, true)
			if got := bytes.Count(before.data, []byte{'\n'}); got != n {
				t.Fatalf("the fixture holds %d lines, want %d", got, n)
			}

			records, torn, err := Verify(path)
			if records != n || torn || err != nil {
				t.Fatalf("Verify = (%d, %v, %v), want (%d, false, nil)", records, torn, err, n)
			}
			before.requireSame(t, vtSnapshot(t, path, true))

			records, torn, err = verifyReader(bytes.NewReader(before.data), nil)
			if records != n || torn || err != nil {
				t.Fatalf("verifyReader = (%d, %v, %v), want (%d, false, nil)", records, torn, err, n)
			}
		})
	}
}

func TestVerifyEmptyFile(t *testing.T) {
	isolateEnv(t)
	for name, path := range map[string]string{
		"created by Create and closed": buildLog(t, t.TempDir(), nil),
		"written empty":                filepath.Join(t.TempDir(), "empty.jsonl"),
	} {
		t.Run(name, func(t *testing.T) {
			if name == "written empty" {
				vtWriteFile(t, path, nil)
			}
			before := vtSnapshot(t, path, true)
			if before.size != 0 {
				t.Fatalf("the fixture has %d bytes, want an empty file", before.size)
			}
			records, torn, err := Verify(path)
			if records != 0 || torn || err != nil {
				t.Fatalf("Verify = (%d, %v, %v), want (0, false, nil)", records, torn, err)
			}
			before.requireSame(t, vtSnapshot(t, path, true))
		})
	}
	if records, torn, err := verifyReader(bytes.NewReader(nil), nil); records != 0 || torn || err != nil {
		t.Fatalf("verifyReader of no bytes = (%d, %v, %v), want (0, false, nil)", records, torn, err)
	}
}

// TestVerifyOpensReadOnly shows that Verify reads a file that grants no write permission: it never asks to write.
func TestVerifyOpensReadOnly(t *testing.T) {
	isolateEnv(t)
	path := buildLog(t, t.TempDir(), vtRecs(3))
	vtChmod(t, path, 0o400)
	t.Cleanup(func() { vtChmod(t, path, 0o600) })
	before := vtSnapshot(t, path, true)

	records, torn, err := Verify(path)
	if records != 3 || torn || err != nil {
		t.Fatalf("Verify of a mode 0400 file = (%d, %v, %v), want (3, false, nil)", records, torn, err)
	}
	before.requireSame(t, vtSnapshot(t, path, true))
	if before.mode.Perm() != 0o400 {
		t.Fatalf("mode = %v, want 0400", before.mode.Perm())
	}
}

func TestVerifyMissingFile(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "nothing.jsonl")

	records, torn, err := Verify(path)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Verify of a missing file = %v, want an error wrapping fs.ErrNotExist", err)
	}
	if errors.Is(err, ErrCorrupt) {
		t.Fatalf("Verify of a missing file = %q, which wraps ErrCorrupt, but says nothing about the chain", err)
	}
	if records != 0 || torn {
		t.Fatalf("Verify of a missing file = (%d, %v, _), want (0, false, _)", records, torn)
	}
	// airlock:allow-host-fs the directory is a test fixture under t.TempDir()
	if entries, rerr := os.ReadDir(dir); rerr != nil || len(entries) != 0 {
		t.Fatalf("Verify left %v in the directory (err %v), want it empty: Verify must not create the file", entries, rerr)
	}
}

func TestVerifyUnreadableFile(t *testing.T) {
	isolateEnv(t)
	if os.Geteuid() == 0 {
		t.Skip("root reads a file with mode 000, so the file is not unreadable")
	}
	path := buildLog(t, t.TempDir(), vtRecs(2))
	want := vtSnapshot(t, path, true)
	vtChmod(t, path, 0)
	t.Cleanup(func() { vtChmod(t, path, 0o600) })
	before := vtSnapshot(t, path, false)

	records, torn, err := Verify(path)
	if err == nil || !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("Verify of a mode 000 file = %v, want an error wrapping fs.ErrPermission", err)
	}
	if errors.Is(err, ErrCorrupt) {
		t.Fatalf("Verify of an unreadable file = %q, which wraps ErrCorrupt", err)
	}
	if records != 0 || torn {
		t.Fatalf("Verify of an unreadable file = (%d, %v, _), want (0, false, _)", records, torn)
	}
	before.requireSame(t, vtSnapshot(t, path, false))

	vtChmod(t, path, 0o600)
	after := vtSnapshot(t, path, true)
	if !bytes.Equal(want.data, after.data) || want.size != after.size {
		t.Fatalf("the bytes of the file changed")
	}
}

// TestVerifyReadErrors covers the two ways a read fails after the open succeeded: the path names a directory, and a
// reader returns an error after valid lines.
func TestVerifyReadErrors(t *testing.T) {
	isolateEnv(t)
	t.Run("a directory", func(t *testing.T) {
		records, torn, err := Verify(t.TempDir())
		if err == nil || !errors.Is(err, syscall.EISDIR) {
			t.Fatalf("Verify of a directory = %v, want an error wrapping EISDIR", err)
		}
		if errors.Is(err, ErrCorrupt) {
			t.Fatalf("Verify of a directory = %q, which wraps ErrCorrupt", err)
		}
		if records != 0 || torn {
			t.Fatalf("Verify of a directory = (%d, %v, _), want (0, false, _)", records, torn)
		}
	})
	t.Run("a reader that fails after valid lines", func(t *testing.T) {
		r := io.MultiReader(bytes.NewReader(gcJoinLines(vtLines(t, 3))), iotest.ErrReader(errInjected))
		_, torn, err := verifyReader(r, nil)
		if err == nil || !errors.Is(err, errInjected) {
			t.Fatalf("verifyReader = %v, want an error wrapping the read error", err)
		}
		if errors.Is(err, ErrCorrupt) || torn {
			t.Fatalf("verifyReader = (_, %v, %q), want no Torn_Tail and an error that does not wrap ErrCorrupt", torn, err)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------------
// The fixed vocabulary of the error text.

func TestVerifyKindStrings(t *testing.T) {
	kinds := []struct{ got, want string }{
		{kindLineTooLong, "line too long"},
		{kindMalformed, "malformed JSON"},
		{kindNonCanonical, "non-canonical encoding"},
		{kindSeq, "sequence number out of order"},
		{kindSeqOverflow, "sequence number overflow"},
		{kindPrev, "prev does not chain"},
		{kindHash, "hash mismatch"},
	}
	seen := map[string]bool{}
	for _, k := range kinds {
		if k.got != k.want {
			t.Errorf("kind = %q, want %q", k.got, k.want)
		}
		if seen[k.got] {
			t.Errorf("kind %q is used twice", k.got)
		}
		seen[k.got] = true
	}
	if got, want := corrupt(7, kindHash).Error(), "audit: verify: line 7: audit: log is corrupt: hash mismatch"; got != want {
		t.Errorf("corrupt(7, kindHash) = %q, want %q", got, want)
	}
	if !errors.Is(corrupt(1, kindSeq), ErrCorrupt) {
		t.Error("corrupt(1, kindSeq) does not wrap ErrCorrupt")
	}
}

// TestVerifySeqDefect pins the Seq rule: the first record carries 1, each later record carries the previous Seq plus 1,
// and nothing can follow Seq math.MaxUint64, so the wrap to 0 never passes (Requirement 9 criteria 7 and 8).
func TestVerifySeqDefect(t *testing.T) {
	const max = uint64(math.MaxUint64)
	tests := []struct {
		name      string
		last, got uint64
		want      string
	}{
		{"first record carries 1", 0, 1, ""},
		{"first record carries 0", 0, 0, kindSeq},
		{"first record carries 2", 0, 2, kindSeq},
		{"first record carries the largest value", 0, max, kindSeq},
		{"next Seq", 5, 6, ""},
		{"repeated Seq", 5, 5, kindSeq},
		{"earlier Seq", 5, 4, kindSeq},
		{"Seq 1 again", 5, 1, kindSeq},
		{"gap of one", 5, 7, kindSeq},
		{"large gap", 5, 5000, kindSeq},
		{"last step before the largest value", max - 2, max - 1, ""},
		{"the largest value", max - 1, max, ""},
		{"gap before the largest value", max - 2, max, kindSeq},
		{"after the largest value, Seq 0", max, 0, kindSeqOverflow},
		{"after the largest value, Seq 1", max, 1, kindSeqOverflow},
		{"after the largest value, the largest value", max, max, kindSeqOverflow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := seqDefect(tc.last, tc.got); got != tc.want {
				t.Fatalf("seqDefect(%d, %d) = %q, want %q", tc.last, tc.got, got, tc.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// One row per defect (Requirement 9 criteria 5 to 10 and Requirement 10 criteria 1 and 2).

// vtEdit rewrites one line, given without its '\n'. It receives a private copy and may return it, changed, or a new slice.
type vtEdit func(t *testing.T, line []byte) []byte

func vtLit(s string) vtEdit { return func(*testing.T, []byte) []byte { return []byte(s) } }

func vtAppendText(s string) vtEdit {
	return func(_ *testing.T, l []byte) []byte { return append(l, s...) }
}

// vtSwap replaces the first occurrence of old with repl and fails when the line has none.
func vtSwap(old, repl string) vtEdit {
	return func(t *testing.T, l []byte) []byte {
		t.Helper()
		if !bytes.Contains(l, []byte(old)) {
			t.Fatalf("the line %.60q has no %q", l, old)
		}
		return bytes.Replace(l, []byte(old), []byte(repl), 1)
	}
}

// vtSeqSuffix writes extra text straight after the digits of seq: 1 becomes 1.0 or 1e0.
func vtSeqSuffix(suffix string) vtEdit {
	return func(t *testing.T, l []byte) []byte {
		t.Helper()
		const key = `"seq":`
		i := bytes.Index(l, []byte(key))
		if i < 0 {
			t.Fatalf("the line %.60q has no seq", l)
		}
		j := i + len(key)
		for j < len(l) && l[j] >= '0' && l[j] <= '9' {
			j++
		}
		return slices.Concat(l[:j], []byte(suffix), l[j:])
	}
}

// vtTimeEdit rewrites the text of the time value: f gets the text without its quotes.
func vtTimeEdit(f func(text string) string) vtEdit {
	return func(t *testing.T, l []byte) []byte {
		t.Helper()
		const key = `"time":"`
		i := bytes.Index(l, []byte(key))
		if i < 0 {
			t.Fatalf("the line %.60q has no time", l)
		}
		start := i + len(key)
		end := start + bytes.IndexByte(l[start:], '"')
		return slices.Concat(l[:start], []byte(f(string(l[start:end]))), l[end:])
	}
}

// vtRecordKeys are the nine keys in their canonical order.
var vtRecordKeys = []string{"seq", "time", "phase", "op", "path", "decision", "detail", "prev", "hash"}

func vtReversed(keys []string) []string {
	out := slices.Clone(keys)
	slices.Reverse(out)
	return out
}

// vtReorder writes the line's nine members, values untouched, in the given key order.
func vtReorder(order []string) vtEdit {
	return func(t *testing.T, l []byte) []byte {
		t.Helper()
		var m map[string]json.RawMessage
		if err := json.Unmarshal(l, &m); err != nil || len(m) != len(order) {
			t.Fatalf("the line %.60q does not hold the %d keys: %v", l, len(order), err)
		}
		var b bytes.Buffer
		b.WriteByte('{')
		for i, k := range order {
			raw, ok := m[k]
			if !ok {
				t.Fatalf("the line has no key %q", k)
			}
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, "%q:", k)
			b.Write(raw)
		}
		b.WriteByte('}')
		return b.Bytes()
	}
}

func vtRaw(edit vtEdit) func(*testing.T, [][]byte, int) [][]byte {
	return func(t *testing.T, lines [][]byte, i int) [][]byte {
		t.Helper()
		out := slices.Clone(lines)
		out[i] = edit(t, slices.Clone(lines[i]))
		return out
	}
}

// vtChain forges line i with edit (see vtForge). edit also gets every original record, to copy a Hash from.
func vtChain(rehash bool, edit func(t *testing.T, r *Record, orig []Record, i int)) func(*testing.T, [][]byte, int) [][]byte {
	return func(t *testing.T, lines [][]byte, i int) [][]byte {
		t.Helper()
		orig := make([]Record, len(lines))
		for j, l := range lines {
			orig[j] = vtDecode(t, l)
		}
		return vtForge(t, lines, i, func(r *Record) { edit(t, r, orig, i) }, rehash)
	}
}

// vtDefect is one defect that Verify must find. apply returns the 3-line valid log with the defect in line i (0-based).
// at lists the lines that take the defect; nil means all three.
type vtDefect struct {
	name  string
	at    []int
	apply func(t *testing.T, lines [][]byte, i int) [][]byte
	kind  string
}

func (d vtDefect) positions() []int {
	if d.at == nil {
		return []int{0, 1, 2}
	}
	return d.at
}

// The rows are split by the criterion of Requirement 9 that rejects them, one function and one test each, so a test
// that fails when a check is removed is named for that check.
var (
	vtFirstLine  = []int{0}
	vtLaterLines = []int{1, 2}
	vtThirdLine  = []int{2}
	vtZeros      = strings.Repeat("0", 64)
)

func vtRawRow(name string, edit vtEdit, kind string) vtDefect {
	return vtDefect{name: name, apply: vtRaw(edit), kind: kind}
}

func vtChainRow(name string, at []int, rehash bool, kind string, edit func(t *testing.T, r *Record, orig []Record, i int)) vtDefect {
	return vtDefect{name: name, at: at, apply: vtChain(rehash, edit), kind: kind}
}

// vtPlain adapts an edit that needs only the record.
func vtPlain(f func(r *Record)) func(*testing.T, *Record, []Record, int) {
	return func(_ *testing.T, r *Record, _ []Record, _ int) { f(r) }
}

// vtAllDefects is every row, in criterion order.
func vtAllDefects() []vtDefect {
	return slices.Concat(vtDecodeDefects(), vtCanonicalDefects(), vtFirstRecordDefects(), vtSeqDefects(), vtPrevDefects(), vtHashDefects())
}

// vtDecodeDefects: Requirement 9 criterion 5, the line is not exactly one JSON object that decodes into a Record.
func vtDecodeDefects() []vtDefect {
	raw := vtRawRow
	return []vtDefect{
		raw("invalid JSON: object cut before its closing brace", func(_ *testing.T, l []byte) []byte { return l[:len(l)-1] }, kindMalformed),
		raw("invalid JSON: plain text", vtLit("not json"), kindMalformed),
		raw("invalid JSON: trailing comma", func(_ *testing.T, l []byte) []byte { return append(l[:len(l)-1], ',', '}') }, kindMalformed),
		raw("invalid JSON: empty line", vtLit(""), kindMalformed),
		raw("not an object: array", vtLit("[]"), kindMalformed),
		raw("not an object: null", vtLit("null"), kindNonCanonical),
		raw("not an object: number", vtLit("1"), kindMalformed),
		raw("not an object: string", vtLit(`"x"`), kindMalformed),
		raw("empty object", vtLit("{}"), kindNonCanonical),
		raw("bytes after the object: a letter", vtAppendText("x"), kindMalformed),
		raw("bytes after the object: a second object", func(_ *testing.T, l []byte) []byte { return slices.Concat(l, l) }, kindMalformed),
		raw("bytes after the object: a closing brace", vtAppendText("}"), kindMalformed),
		raw("seq written as 1.0", vtSeqSuffix(".0"), kindMalformed),
		raw("seq written as 1e0", vtSeqSuffix("e0"), kindMalformed),
	}
}

// vtCanonicalDefects: Requirement 9 criterion 6, the bytes differ from the canonical encoding of the record they decode to.
// Each decodes to a record that chains and hashes correctly, so only the byte-for-byte comparison can reject it.
func vtCanonicalDefects() []vtDefect {
	raw := vtRawRow
	return []vtDefect{
		raw("white space after the object", vtAppendText(" "), kindNonCanonical),
		raw("carriage return after the object", vtAppendText("\r"), kindNonCanonical),
		raw("white space after the opening brace", vtSwap("{", "{ "), kindNonCanonical),
		raw("tab after the opening brace", vtSwap("{", "{\t"), kindNonCanonical),
		raw("white space after a colon", vtSwap(`"seq":`, `"seq": `), kindNonCanonical),
		raw("white space after a comma", vtSwap(",", ", "), kindNonCanonical),
		raw("white space before the closing brace", func(_ *testing.T, l []byte) []byte { return append(l[:len(l)-1], ' ', '}') }, kindNonCanonical),
		raw("unknown field at the end", func(_ *testing.T, l []byte) []byte { return append(l[:len(l)-1], []byte(`,"extra":1}`)...) }, kindNonCanonical),
		raw("unknown field at the start", vtSwap("{", `{"extra":1,`), kindNonCanonical),
		raw("duplicate key: seq", func(t *testing.T, l []byte) []byte {
			i := bytes.IndexByte(l, ',')
			return slices.Concat(l[:i], []byte{','}, l[1:i], l[i:])
		}, kindNonCanonical),
		raw("duplicate key: hash", func(t *testing.T, l []byte) []byte {
			h := bytes.LastIndex(l, []byte(`,"hash":"`))
			return slices.Concat(l[:len(l)-1], l[h:len(l)-1], []byte{'}'})
		}, kindNonCanonical),
		raw("different key order: reversed", vtReorder(vtReversed(vtRecordKeys)), kindNonCanonical),
		raw("different key order: hash first", vtReorder(append([]string{"hash"}, vtRecordKeys[:8]...)), kindNonCanonical),
		raw("key in a different letter case", vtSwap(`"seq":`, `"Seq":`), kindNonCanonical),
		raw("time with a zero added to the fraction", vtTimeEdit(func(s string) string {
			if strings.Contains(s, ".") {
				return strings.TrimSuffix(s, "Z") + "0Z"
			}
			return strings.TrimSuffix(s, "Z") + ".0Z"
		}), kindNonCanonical),
		raw("time written with +00:00", vtTimeEdit(func(s string) string { return strings.TrimSuffix(s, "Z") + "+00:00" }), kindNonCanonical),
	}
}

// vtFirstRecordDefects: Requirement 9 criterion 7, the first record carries a Seq other than 1 or a Prev other than the
// Genesis value. The edited line is re-hashed, so the Hash is right for what it says.
func vtFirstRecordDefects() []vtDefect {
	chain, plain, first := vtChainRow, vtPlain, vtFirstLine
	return []vtDefect{
		chain("first Seq is 2", first, true, kindSeq, plain(func(r *Record) { r.Seq = 2 })),
		chain("first Seq is 0", first, true, kindSeq, plain(func(r *Record) { r.Seq = 0 })),
		chain("first Seq is the largest uint64", first, true, kindSeq, plain(func(r *Record) { r.Seq = math.MaxUint64 })),
		chain("first Prev is empty", first, true, kindPrev, plain(func(r *Record) { r.Prev = "" })),
		chain("first Prev is other text", first, true, kindPrev, plain(func(r *Record) { r.Prev = "not-the-genesis-value" })),
		chain("first Prev is the Genesis value and more", first, true, kindPrev, plain(func(r *Record) { r.Prev = Genesis + "x" })),
		chain("first Prev is a hash", first, true, kindPrev, plain(func(r *Record) { r.Prev = vtZeros })),
	}
}

// vtSeqDefects: Requirement 9 criterion 8, a later Seq other than the previous Seq plus 1. The edited line is re-hashed and
// the lines after it continue from it, so the log has no other defect.
func vtSeqDefects() []vtDefect {
	chain, plain, later := vtChainRow, vtPlain, vtLaterLines
	return []vtDefect{
		chain("Seq gap of one", later, true, kindSeq, plain(func(r *Record) { r.Seq++ })),
		chain("Seq gap of a thousand", later, true, kindSeq, plain(func(r *Record) { r.Seq += 1000 })),
		chain("Seq repeats the previous record's", later, true, kindSeq, plain(func(r *Record) { r.Seq-- })),
		chain("Seq restarts at 1", later, true, kindSeq, plain(func(r *Record) { r.Seq = 1 })),
		chain("Seq is 0", later, true, kindSeq, plain(func(r *Record) { r.Seq = 0 })),
		chain("Seq is the largest uint64", later, true, kindSeq, plain(func(r *Record) { r.Seq = math.MaxUint64 })),
	}
}

// vtPrevDefects: Requirement 9 criterion 9, a Prev other than the Hash of the previous record. The edited line is re-hashed.
func vtPrevDefects() []vtDefect {
	chain, plain, later := vtChainRow, vtPlain, vtLaterLines
	return []vtDefect{
		chain("Prev is the Genesis value", later, true, kindPrev, plain(func(r *Record) { r.Prev = Genesis })),
		chain("Prev is a hash of zeros", later, true, kindPrev, plain(func(r *Record) { r.Prev = vtZeros })),
		chain("Prev is empty", later, true, kindPrev, plain(func(r *Record) { r.Prev = "" })),
		chain("Prev is the previous Hash in upper case", later, true, kindPrev,
			func(_ *testing.T, r *Record, orig []Record, i int) { r.Prev = strings.ToUpper(orig[i-1].Hash) }),
		chain("Prev is the previous record's Prev", later, true, kindPrev,
			func(_ *testing.T, r *Record, orig []Record, i int) { r.Prev = orig[i-1].Prev }),
		chain("Prev is the Hash of the record two before", vtThirdLine, true, kindPrev,
			func(_ *testing.T, r *Record, orig []Record, i int) { r.Prev = orig[i-2].Hash }),
	}
}

// vtHashDefects: Requirement 9 criterion 10, a Hash other than the SHA-256 value of Prev and the body. Only the Hash or a
// field changes, and the lines after it are chained to what the edited line now says.
func vtHashDefects() []vtDefect {
	chain, plain := vtChainRow, vtPlain
	return []vtDefect{
		chain("Hash with one digit changed", nil, false, kindHash, func(_ *testing.T, r *Record, _ []Record, _ int) {
			last := len(r.Hash) - 1
			d := byte('0')
			if r.Hash[last] == '0' {
				d = '1'
			}
			r.Hash = r.Hash[:last] + string(d)
		}),
		chain("Hash is empty", nil, false, kindHash, plain(func(r *Record) { r.Hash = "" })),
		chain("Hash is cut to 63 characters", nil, false, kindHash, plain(func(r *Record) { r.Hash = r.Hash[:63] })),
		chain("Hash in upper case", nil, false, kindHash, plain(func(r *Record) { r.Hash = strings.ToUpper(r.Hash) })),
		chain("Hash of the body without Prev", nil, false, kindHash, func(t *testing.T, r *Record, _ []Record, _ int) {
			body, err := encodeBody(*r)
			if err != nil {
				t.Fatalf("encodeBody = %v", err)
			}
			r.Hash = chainHash("", body)
		}),
		chain("Hash of another record", nil, false, kindHash,
			func(_ *testing.T, r *Record, orig []Record, i int) { r.Hash = orig[(i+1)%len(orig)].Hash }),
		chain("Path changed and Hash left", nil, false, kindHash, plain(func(r *Record) { r.Path = "tampered/" + r.Path })),
		chain("Decision changed and Hash left", nil, false, kindHash, plain(func(r *Record) { r.Decision = "tampered" })),
		chain("Time moved and Hash left", nil, false, kindHash, plain(func(r *Record) { r.Time = r.Time.Add(time.Second) })),
	}
}

// vtRunDefects checks every row at the first, the middle and the last line of a 3-line log (the lines its at lists), with
// tail written after the log. Verify must give an error that wraps ErrCorrupt, the count of lines that verified before
// the defect, no Torn_Tail, and the text for that line and kind, whether the tail is empty or a Torn_Tail.
func vtRunDefects(t *testing.T, rows []vtDefect, tail []byte) {
	t.Helper()
	isolateEnv(t)
	valid := vtLines(t, 3)
	for _, row := range rows {
		for _, i := range row.positions() {
			t.Run(fmt.Sprintf("%s at line %d", row.name, i+1), func(t *testing.T) {
				lines := row.apply(t, valid, i)
				if bytes.Equal(lines[i], valid[i]) {
					t.Fatalf("the row left line %d unchanged", i+1)
				}
				vtVerifyBoth(t, t.TempDir(), vtJoin(lines, tail), vtWant{records: i, line: i + 1, kind: row.kind})
			})
		}
	}
}

// Requirement 9 criterion 5: a complete line that is not exactly one JSON object that decodes into a Record.
func TestVerifyRejectsALineThatDoesNotDecode(t *testing.T) { vtRunDefects(t, vtDecodeDefects(), nil) }

// Requirement 9 criterion 6: a line that decodes and chains, but is not the canonical encoding of what it decodes to.
func TestVerifyRejectsANonCanonicalLine(t *testing.T) { vtRunDefects(t, vtCanonicalDefects(), nil) }

// Requirement 9 criterion 7: a first record with a Seq other than 1 or a Prev other than the Genesis value.
func TestVerifyRejectsAFirstRecordThatDoesNotStartTheChain(t *testing.T) {
	vtRunDefects(t, vtFirstRecordDefects(), nil)
}

// Requirement 9 criterion 8: a later record whose Seq is not the previous Seq plus 1.
func TestVerifyRejectsASeqThatIsNotTheNext(t *testing.T) { vtRunDefects(t, vtSeqDefects(), nil) }

// Requirement 9 criterion 9: a record whose Prev is not the Hash of the record before it.
func TestVerifyRejectsAPrevThatDoesNotChain(t *testing.T) { vtRunDefects(t, vtPrevDefects(), nil) }

// Requirement 9 criterion 10: a record whose Hash is not the SHA-256 value of its Prev and body.
func TestVerifyRejectsAWrongHash(t *testing.T) { vtRunDefects(t, vtHashDefects(), nil) }

// Requirement 10 criteria 1 and 2: every row again, with a Torn_Tail after the log. The complete lines before the
// Torn_Tail are checked in full, so each defect is found at the same line with the same count.
func TestVerifyChecksEveryLineBeforeATornTail(t *testing.T) {
	vtRunDefects(t, vtAllDefects(), []byte("\x00torn{"))
}

// TestVerifyDefectRowsAreForgedCleanly checks the forging helper that the Seq, Prev and Hash rows rely on: a forge with no
// edit gives back the valid log byte for byte, and a forge that sets the Seq to the value the chain expects verifies.
// A row built on it therefore has the one defect it names, and removing the check that finds it lets the log through.
func TestVerifyDefectRowsAreForgedCleanly(t *testing.T) {
	valid := vtLines(t, 3)
	for i := range valid {
		lines := vtForge(t, valid, i, func(*Record) {}, true)
		if !slices.EqualFunc(lines, valid, bytes.Equal) {
			t.Fatalf("vtForge at line %d with no edit changed the log", i+1)
		}
		records, torn, err := verifyReader(bytes.NewReader(gcJoinLines(lines)), nil)
		if records != 3 || torn || err != nil {
			t.Fatalf("a forged log without an edit = (%d, %v, %v), want (3, false, nil)", records, torn, err)
		}
	}
	// A Seq edit that is followed by re-chained lines verifies once the Seq is what the chain expects.
	for i := 1; i < 3; i++ {
		lines := vtForge(t, valid, i, func(r *Record) { r.Seq = uint64(i) + 1 }, true)
		if records, torn, err := verifyReader(bytes.NewReader(gcJoinLines(lines)), nil); records != 3 || torn || err != nil {
			t.Fatalf("a forged log with the right Seq at line %d = (%d, %v, %v), want (3, false, nil)", i+1, records, torn, err)
		}
	}
}

// TestVerifyReportsTheFirstDefect puts defects in lines 10 and 12 of a 12-line log, and then in lines 3 and 7, and
// expects the first one, with a count of the lines before it.
func TestVerifyReportsTheFirstDefect(t *testing.T) {
	isolateEnv(t)
	valid := vtLines(t, 12)

	lines := vtForge(t, valid, 9, func(r *Record) { r.Path = "tampered" }, false)
	lines[11] = append(lines[11], ' ')
	vtVerifyBoth(t, t.TempDir(), gcJoinLines(lines), vtWant{records: 9, line: 10, kind: kindHash})

	lines = vtForge(t, valid, 2, func(r *Record) { r.Seq += 5 }, true)
	lines[6] = []byte("not json")
	vtVerifyBoth(t, t.TempDir(), gcJoinLines(lines), vtWant{records: 2, line: 3, kind: kindSeq})
}

// TestVerifyDefectBeforeTornTailIsAnError: a complete line with a defect that comes before a Torn_Tail is an error, not a
// torn log (Requirement 10 criteria 1 and 2). The same log with the defect repaired is accepted with the Torn_Tail.
func TestVerifyDefectBeforeTornTailIsAnError(t *testing.T) {
	isolateEnv(t)
	valid := vtLines(t, 4)
	tail := []byte(`{"seq":5,"time":"2026`)

	vtVerifyBoth(t, t.TempDir(), vtJoin(valid, tail), vtWant{records: 4, torn: true})

	cases := []struct {
		name string
		idx  int
		kind string
		make func() [][]byte
	}{
		{"wrong hash in the first line", 0, kindHash, func() [][]byte {
			return vtForge(t, valid, 0, func(r *Record) { r.Detail = "tampered" }, false)
		}},
		{"wrong hash in the last complete line", 3, kindHash, func() [][]byte {
			return vtForge(t, valid, 3, func(r *Record) { r.Detail = "tampered" }, false)
		}},
		{"Seq gap in the last complete line", 3, kindSeq, func() [][]byte {
			return vtForge(t, valid, 3, func(r *Record) { r.Seq++ }, true)
		}},
		{"Prev that does not chain in a middle line", 1, kindPrev, func() [][]byte {
			return vtForge(t, valid, 1, func(r *Record) { r.Prev = Genesis }, true)
		}},
		{"line that is not JSON in a middle line", 2, kindMalformed, func() [][]byte {
			lines := slices.Clone(valid)
			lines[2] = []byte("garbage")
			return lines
		}},
		{"line that is not canonical in the last complete line", 3, kindNonCanonical, func() [][]byte {
			lines := slices.Clone(valid)
			lines[3] = append(slices.Clone(lines[3]), ' ')
			return lines
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vtVerifyBoth(t, t.TempDir(), vtJoin(tc.make(), tail), vtWant{records: tc.idx, line: tc.idx + 1, kind: tc.kind})
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// Torn_Tail (Requirement 10 criteria 8 and 9).

func TestVerifyTornTail(t *testing.T) {
	isolateEnv(t)
	for n := 0; n <= 3; n++ {
		lines := vtLines(t, n)
		next := vtLines(t, n+1)[n] // the line a complete log would hold next, valid and chained
		tampered := vtForge(t, vtLines(t, n+1), n, func(r *Record) { r.Path = "tampered" }, false)[n]
		tails := []struct {
			name string
			tail []byte
		}{
			{"one byte", []byte("{")},
			{"white space", []byte("  ")},
			{"garbage", []byte("\x00\xff{{ not json \x7f")},
			{"JSON array", []byte("[]")},
			{"half of the next record", slices.Clone(next[:len(next)/2])},
			{"all of the next record but its newline", slices.Clone(next)},
			{"the next record and a carriage return", append(slices.Clone(next), '\r')},
			{"a next record with a wrong hash", slices.Clone(tampered)},
		}
		for _, tl := range tails {
			t.Run(fmt.Sprintf("%d complete lines then %s", n, tl.name), func(t *testing.T) {
				// The tail is not counted and not decoded: the count is the complete lines, with no error, even when
				// the tail is a whole record or a record that would be a defect.
				vtVerifyBoth(t, t.TempDir(), vtJoin(lines, tl.tail), vtWant{records: n, torn: true})
			})
		}

		// The same defective record with its newline is a defect: only the missing newline spared it.
		t.Run(fmt.Sprintf("%d complete lines then a wrong hash with a newline", n), func(t *testing.T) {
			vtVerifyBoth(t, t.TempDir(), vtJoin(lines, tampered, []byte{'\n'}), vtWant{records: n, line: n + 1, kind: kindHash})
		})
		// The same record whole is counted.
		t.Run(fmt.Sprintf("%d complete lines then the next record with a newline", n), func(t *testing.T) {
			vtVerifyBoth(t, t.TempDir(), vtJoin(lines, next, []byte{'\n'}), vtWant{records: n + 1})
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The line cap (Requirement 9 criterion 11 and Requirement 10 criterion 3).

func TestVerifyLineCap(t *testing.T) {
	isolateEnv(t)
	good := vtLines(t, 2)
	last := vtDecode(t, good[1])
	atCap := vtLongLine(t, 3, last.Hash, LineCap)
	overCap := vtLongLine(t, 3, last.Hash, LineCap+1)
	junk := func(total int) []byte { return append(bytes.Repeat([]byte{'a'}, total-1), '\n') } // total bytes with the '\n'
	tampered := vtForge(t, good, 1, func(r *Record) { r.Path = "tampered" }, false)

	tests := []struct {
		name string
		data []byte
		want vtWant
	}{
		{"valid line of exactly LineCap bytes", vtJoin(append(slices.Clone(good), atCap)), vtWant{records: 3}},
		{"valid line of exactly LineCap bytes, then a torn tail", vtJoin(append(slices.Clone(good), atCap), []byte("zz")), vtWant{records: 3, torn: true}},
		{"valid line of LineCap+1 bytes", vtJoin(append(slices.Clone(good), overCap)), vtWant{records: 2, line: 3, kind: kindLineTooLong}},
		{"valid line of LineCap+1 bytes, then a torn tail", vtJoin(append(slices.Clone(good), overCap), []byte("zz")), vtWant{records: 2, line: 3, kind: kindLineTooLong}},
		{"valid line of LineCap+1 bytes as the first line", vtJoin([][]byte{vtLongLine(t, 1, Genesis, LineCap+1)}), vtWant{line: 1, kind: kindLineTooLong}},
		{"junk line of LineCap bytes is within the cap", vtJoin(good, junk(LineCap)), vtWant{records: 2, line: 3, kind: kindMalformed}},
		{"junk line of LineCap+1 bytes is over the cap", vtJoin(good, junk(LineCap+1)), vtWant{records: 2, line: 3, kind: kindLineTooLong}},
		{"torn tail of exactly LineCap bytes", vtJoin(good, bytes.Repeat([]byte{'a'}, LineCap)), vtWant{records: 2, torn: true}},
		{"torn tail of LineCap+1 bytes", vtJoin(good, bytes.Repeat([]byte{'a'}, LineCap+1)), vtWant{records: 2, line: 3, kind: kindLineTooLong}},
		{"torn tail of LineCap+1 bytes as the only line", bytes.Repeat([]byte{'a'}, LineCap+1), vtWant{line: 1, kind: kindLineTooLong}},
		{"a defect before a torn tail over the cap is the defect that is reported", vtJoin(tampered, bytes.Repeat([]byte{'a'}, LineCap+1)), vtWant{records: 1, line: 2, kind: kindHash}},
		{"an over-long line hides what follows it", vtJoin(append(slices.Clone(good), overCap), []byte("garbage\n")), vtWant{records: 2, line: 3, kind: kindLineTooLong}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			vtVerifyBoth(t, t.TempDir(), tc.data, tc.want)
		})
	}
}

// vtCountReader counts the bytes read through it.
type vtCountReader struct {
	r io.Reader
	n int
}

func (c *vtCountReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// vtRepeatReader yields left copies of b.
type vtRepeatReader struct {
	b    byte
	left int
}

func (r *vtRepeatReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, io.EOF
	}
	n := min(len(p), r.left)
	for i := range p[:n] {
		p[i] = r.b
	}
	r.left -= n
	return n, nil
}

// TestVerifyStopsReadingAtTheLineCap feeds an over-long line through a reader that counts what it hands out. The stream
// is far longer than the cap, so a verifier that read it all, or that read on after the cap, reads more than LineCap plus
// one read buffer past the lines before it, and fails (Requirement 9 criterion 11).
func TestVerifyStopsReadingAtTheLineCap(t *testing.T) {
	good := gcJoinLines(vtLines(t, 2))
	fill := LineCap + 8*verifyBufSize
	later := gcJoinLines(vtLines(t, 5))

	tests := []struct {
		name        string
		prefix      []byte
		fill        int
		suffix      []byte
		wantRecords int
	}{
		{"no newline ever follows", good, fill, nil, 2},
		{"a newline long after the cap, then valid lines", good, fill, append([]byte{'\n'}, later...), 2},
		{"the first line", nil, fill, nil, 0},
		{"a line of exactly LineCap+1 bytes", good, LineCap, []byte{'\n'}, 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cr := &vtCountReader{r: io.MultiReader(bytes.NewReader(tc.prefix), &vtRepeatReader{b: 'a', left: tc.fill}, bytes.NewReader(tc.suffix))}
			records, torn, err := verifyReader(cr, nil)
			vtAssert(t, "verifyReader", records, torn, err, vtWant{records: tc.wantRecords, line: tc.wantRecords + 1, kind: kindLineTooLong})

			if limit := len(tc.prefix) + LineCap + verifyBufSize; cr.n > limit {
				t.Fatalf("verifyReader read %d bytes, want at most %d: the lines before the long one, LineCap and one read buffer", cr.n, limit)
			}
			if floor := len(tc.prefix) + LineCap; cr.n <= floor {
				t.Fatalf("verifyReader read only %d bytes, but it cannot call a line too long before it has read more than %d", cr.n, floor)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The error text (Requirement 9 criterion 12).

// TestVerifyErrorTextCarriesNoLogContent places vtMarker in every text field of every record, and into the field a
// defect sits in, then checks each defect kind: the error holds the 1-based line and the fixed kind, and none of the
// marker, the line, its hash, its prev or its time.
func TestVerifyErrorTextCarriesNoLogContent(t *testing.T) {
	isolateEnv(t)
	recs := vtRecs(3)
	for i := range recs {
		recs[i].Phase = vtMarker + "-phase"
		recs[i].Op = vtMarker + "-op"
		recs[i].Path = vtMarker + `-"path"\`
		recs[i].Decision = vtMarker + "-decision"
		recs[i].Detail = vtMarker + "-detail"
	}
	valid := gcSplitLines(t, gcMemoryLog(t, recs))
	orig := make([]Record, len(valid))
	for i, l := range valid {
		orig[i] = vtDecode(t, l)
	}
	nonCanonical := slices.Clone(valid)
	nonCanonical[1] = append(slices.Clone(nonCanonical[1]), ' ')
	malformed := slices.Clone(valid)
	malformed[1] = valid[1][:len(valid[1])-1]

	tests := []struct {
		name string
		data []byte
		line int
		kind string
	}{
		{"malformed JSON", gcJoinLines(malformed), 2, kindMalformed},
		{"non-canonical encoding", gcJoinLines(nonCanonical), 2, kindNonCanonical},
		{"sequence number out of order", gcJoinLines(vtForge(t, valid, 1, func(r *Record) { r.Seq = 9 }, true)), 2, kindSeq},
		{"prev holds the marker", gcJoinLines(vtForge(t, valid, 1, func(r *Record) { r.Prev = vtMarker + "-prev" }, true)), 2, kindPrev},
		{"hash holds the marker", gcJoinLines(vtForge(t, valid, 1, func(r *Record) { r.Hash = vtMarker + "-hash" }, false)), 2, kindHash},
		{"field changed after hashing", gcJoinLines(vtForge(t, valid, 2, func(r *Record) { r.Detail = vtMarker + "-changed" }, false)), 3, kindHash},
		{"line too long", vtJoin(append(slices.Clone(valid[:2]), vtLongLine(t, 3, orig[1].Hash, LineCap+1))), 3, kindLineTooLong},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			records, torn, err := verifyReader(bytes.NewReader(tc.data), nil)
			vtAssert(t, "verifyReader", records, torn, err, vtWant{records: tc.line - 1, line: tc.line, kind: tc.kind})

			bad := orig[tc.line-1]
			forbidden := []string{vtMarker, string(valid[tc.line-1]), bad.Hash, bad.Prev, bad.Time.Format(time.RFC3339Nano), bad.Path, bad.Detail}
			for _, s := range forbidden {
				if s != "" && strings.Contains(err.Error(), s) {
					t.Errorf("the error %q contains %.40q from the log", err, s)
				}
			}
			if !strings.Contains(err.Error(), fmt.Sprintf("line %d:", tc.line)) || !strings.HasSuffix(err.Error(), ": "+tc.kind) {
				t.Errorf("the error %q does not state line %d and the kind %q", err, tc.line, tc.kind)
			}
		})
	}
}
