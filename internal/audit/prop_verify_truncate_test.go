package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Property 14 checks that Verify handles every truncation of a valid log exactly. Each check builds a valid log of 0 to
// 50 records and cuts it at a byte offset k. The result must depend on the retained bytes alone: a nil error, a count
// equal to the number of '\n' bytes in data[:k], and a tornTail that is true exactly when something follows the last
// '\n'. The tail is neither counted nor decoded, so a tail that is a whole record minus its final '\n' is not counted,
// and it is counted once the '\n' is appended.
//
// The answer is worked out from the retained bytes with bytes.Count and bytes.LastIndexByte (truncOracle), never from
// Verify, and is compared with verifyReader over data[:k] and, for a sample of offsets, with Verify on a real file.
//
// A log of up to truncExhaustiveBytes bytes is cut at every offset from 0 to its size. A larger log is cut at the offsets
// where verifiers go wrong: 0, the size, the middle of the first line, the last line and three drawn lines, the bytes on
// each side of the end of each of those lines, and offsets drawn at random (every cut makes verifyReader allocate its
// read buffer, so a cut at every offset in each of 1,000 checks would take minutes under -race). The sweep tests cut
// a 50-record log, and a 12-record log with a changed line, at every offset, once.
//
// Three more cases ride on the same log:
//   - a defect before a torn tail (Requirement 10 criteria 1 and 2): the corruption generator (task 4.2) damages one
//     complete line (a changed byte, or a deleted, swapped or repeated line, or a line written in another form), and the
//     log is cut at offsets around and after that line. Once the cut keeps the whole defective line, Verify must report
//     it, with the count of lines before it and the defect kind the generator names, whether a torn tail follows or
//     not. A cut that leaves the defective line incomplete makes it a torn tail, which is not decoded, so the answer is
//     the one for a valid log;
//   - a tail longer than LineCap (Requirement 10 criterion 3): valid lines followed by LineCap+1 bytes with no '\n' must
//     give an error wrapping ErrCorrupt that names the next line and "line too long", and the count of the lines before
//     it; a tail of exactly LineCap bytes, and one of LineCap-1, is a torn tail;
//   - the completion of a tail (Requirement 10 criteria 8 and 9): the log cut one byte before a line's '\n' counts the
//     lines before that line, and the same bytes with the '\n' appended count the line too.
//
// The property counts the cases it reaches and fails when a run misses one. A tail of a megabyte is put on one check
// in four, and TestProp14LongTornTail runs every tail length. Every helper here starts with "trunc".

// truncWant is what verifyReader or Verify must return for a prefix of a log.
type truncWant struct {
	records int
	torn    bool
	// errLine is the 1-based line of the defect that must be reported, or 0 when the error must be nil.
	errLine int
	// errKind is the fixed defect kind the error text must name, or "" when any kind will do.
	errKind string
}

// truncOracle works out what prefix must give, from its bytes alone. defect is the 0-based index of a line of the full
// log that is defective, or -1 when every line is valid, and kind is the fixed defect kind that its error must name, or
// "" for any kind. The first defect that the verifier reaches ends it, so the defective line counts only when the prefix
// holds it whole, '\n' included; before that it is a torn tail or not there, and nothing is decoded.
func truncOracle(prefix []byte, defect int, kind string) truncWant {
	complete := bytes.Count(prefix, []byte{'\n'})
	if defect >= 0 && complete > defect {
		return truncWant{records: defect, errLine: defect + 1, errKind: kind}
	}
	tail := prefix[bytes.LastIndexByte(prefix, '\n')+1:]
	return truncWant{records: complete, torn: len(tail) > 0}
}

// truncLineEnds returns, for every '\n' in data, the offset just past it: the size of the log up to and including each
// complete line.
func truncLineEnds(data []byte) []int {
	var ends []int
	for off := 0; ; {
		i := bytes.IndexByte(data[off:], '\n')
		if i < 0 {
			return ends
		}
		off += i + 1
		ends = append(ends, off)
	}
}

// truncShow quotes b for a failure message, keeping the first and last bytes of a long value.
func truncShow(b []byte) string {
	const keep = 90
	if len(b) <= 2*keep {
		return fmt.Sprintf("%q", b)
	}
	return fmt.Sprintf("%q...%q (%d bytes)", b[:keep], b[len(b)-keep:], len(b))
}

// truncPrefixInput describes a prefix of a log for a failure message: its size, the '\n' bytes it holds and the tail
// after the last of them.
func truncPrefixInput(prefix []byte) string {
	tail := prefix[bytes.LastIndexByte(prefix, '\n')+1:]
	return fmt.Sprintf("the first %d bytes, which hold %d '\\n' and end in a tail of %d bytes: %s",
		len(prefix), bytes.Count(prefix, []byte{'\n'}), len(tail), truncShow(tail))
}

// truncCompare returns nil when (records, torn, err) is what want says, and otherwise an error that names the mismatch
// and the input, which is described by input. via names the function under test.
func truncCompare(via, input string, records int, torn bool, err error, want truncWant) error {
	problem := ""
	switch {
	case want.errLine == 0:
		if err != nil || records != want.records || torn != want.torn {
			problem = fmt.Sprintf("want (%d, %v, nil)", want.records, want.torn)
		}
	case !errors.Is(err, ErrCorrupt):
		problem = fmt.Sprintf("want (%d, false, an error wrapping ErrCorrupt)", want.records)
	case !strings.Contains(err.Error(), fmt.Sprintf("verify: line %d: ", want.errLine)):
		problem = fmt.Sprintf("want an error that names line %d", want.errLine)
	case want.errKind != "" && !strings.Contains(err.Error(), want.errKind):
		problem = fmt.Sprintf("want an error that names the defect kind %q", want.errKind)
	case records != want.records || torn:
		problem = fmt.Sprintf("want a count of %d and no torn tail with the error", want.records)
	}
	if problem == "" {
		return nil
	}
	return fmt.Errorf("%s over %s = (%d, %v, %v), %s", via, input, records, torn, err, problem)
}

// truncCheckMem runs verifyReader over data[:k] and compares the result with the oracle.
func truncCheckMem(data []byte, k, defect int, kind string) error {
	prefix := data[:k]
	records, torn, err := verifyReader(bytes.NewReader(prefix), nil)
	return truncCompare("verifyReader", truncPrefixInput(prefix), records, torn, err, truncOracle(prefix, defect, kind))
}

// truncCheckFile writes data[:k] to path, runs Verify on the file and compares the result with the oracle.
func truncCheckFile(path string, data []byte, k, defect int, kind string) error {
	prefix := data[:k]
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	if err := os.WriteFile(path, prefix, 0o600); err != nil {
		return fmt.Errorf("writing the fixture: %w", err)
	}
	records, torn, err := Verify(path)
	return truncCompare("Verify", truncPrefixInput(prefix), records, torn, err, truncOracle(prefix, defect, kind))
}

// truncExhaustiveBytes is the largest log, in bytes, that a check cuts at every offset: about one record to three. A
// larger log is cut at a sample of offsets. Every cut makes verifyReader allocate its 64 KiB read buffer, so cutting a
// large log everywhere in each of 1,000 checks would take minutes under -race. The 50-record and 12-record logs of the
// two sweep tests are cut at every offset.
const truncExhaustiveBytes = 700

// truncSampleOffsets returns the offsets at which a log too large to cut everywhere is cut, in ascending order: 0 and
// the size, and for the first line, the last line and up to three drawn lines, the middle of the line and the three
// bytes at and next to its end (one byte before the '\n', just past it, and one byte into the next line), plus 4 to 8
// offsets drawn at random.
func truncSampleOffsets(rt *rapid.T, size int, ends []int) []int {
	set := map[int]bool{0: true, size: true}
	add := func(k int) {
		if k >= 0 && k <= size {
			set[k] = true
		}
	}
	probe := func(j int) {
		start := 0
		if j > 0 {
			start = ends[j-1]
		}
		add(start + (ends[j]-start)/2)
		add(ends[j] - 1)
		add(ends[j])
		add(ends[j] + 1)
	}
	if len(ends) > 0 {
		probe(0)
		probe(len(ends) - 1)
		for _, j := range rapid.SliceOfN(rapid.IntRange(0, len(ends)-1), 0, 3).Draw(rt, "probed lines") {
			probe(j)
		}
	}
	for _, k := range rapid.SliceOfN(rapid.IntRange(0, size), 4, 8).Draw(rt, "random cuts") {
		add(k)
	}
	offsets := make([]int, 0, len(set))
	for k := range set {
		offsets = append(offsets, k)
	}
	slices.Sort(offsets)
	return offsets
}

// truncAllOffsets returns 0 to size.
func truncAllOffsets(size int) []int {
	offsets := make([]int, size+1)
	for k := range offsets {
		offsets[k] = k
	}
	return offsets
}

// truncDefectOffsets returns the offsets at which a log with a defective line j is cut, in ascending order: inside the
// defective line (its middle and one byte before its '\n'), at its end and one byte past it, in the middle of the next
// line and one byte before its '\n', at the end of the log and one byte before, and three drawn offsets.
func truncDefectOffsets(rt *rapid.T, size int, ends []int, j int) []int {
	start := 0
	if j > 0 {
		start = ends[j-1]
	}
	set := map[int]bool{}
	add := func(k int) {
		if k >= 0 && k <= size {
			set[k] = true
		}
	}
	add(start + 1)
	add(start + (ends[j]-start)/2)
	add(ends[j] - 1)
	add(ends[j])
	add(ends[j] + 1)
	if j+1 < len(ends) {
		add(ends[j] + (ends[j+1]-ends[j])/2)
		add(ends[j+1] - 1)
		add(ends[j+1])
	}
	add(size)
	add(size - 1)
	for _, k := range rapid.SliceOfN(rapid.IntRange(0, size), 3, 3).Draw(rt, "defect cuts") {
		add(k)
	}
	offsets := make([]int, 0, len(set))
	for k := range set {
		offsets = append(offsets, k)
	}
	slices.Sort(offsets)
	return offsets
}

// truncFill returns n bytes made of pattern repeated, which holds no '\n'.
func truncFill(n int, pattern []byte) []byte {
	b := make([]byte, n)
	for off := 0; off < n; off += len(pattern) {
		copy(b[off:], pattern)
	}
	return b
}

// truncDrawPattern draws 1 to 16 arbitrary bytes other than '\n', for a tail to repeat.
func truncDrawPattern(rt *rapid.T) []byte {
	values := rapid.SliceOfN(rapid.IntRange(0, 254), 1, 16).Draw(rt, "tail pattern")
	pattern := make([]byte, len(values))
	for i, v := range values {
		if v >= '\n' {
			v++ // skip the newline byte: 0 to 9 stay, 10 to 254 become 11 to 255
		}
		pattern[i] = byte(v)
	}
	return pattern
}

// truncLongTail is a tail with no '\n' that follows the valid lines in the long-tail case.
type truncLongTail struct {
	name   string
	length int
	// accepted is true when the tail is a torn tail, and false when it is too long.
	accepted bool
}

// truncLongTails are the tail lengths around LineCap, and one that is longer than LineCap and the read buffer.
var truncLongTails = []truncLongTail{
	{"LineCap-1 bytes", LineCap - 1, true},
	{"exactly LineCap bytes", LineCap, true},
	{"LineCap+1 bytes", LineCap + 1, false},
	{"LineCap plus more than the read buffer", LineCap + verifyBufSize + 7, false},
}

// truncWantLongTail is what the valid lines (a count of lines) followed by the tail must give.
func truncWantLongTail(lines int, tail truncLongTail) truncWant {
	if tail.accepted {
		return truncWant{records: lines, torn: true}
	}
	return truncWant{records: lines, errLine: lines + 1, errKind: "line too long"}
}

// truncTailBytes returns the longest tail of truncLongTails filled from pattern, for the cases to slice.
func truncTailBytes(pattern []byte) []byte {
	longest := 0
	for _, tl := range truncLongTails {
		longest = max(longest, tl.length)
	}
	return truncFill(longest, pattern)
}

// truncDrawIndex draws an index below n, with the first and the last index drawn more often than chance gives.
func truncDrawIndex(rt *rapid.T, n int, label string) int {
	switch rapid.IntRange(0, 3).Draw(rt, label+" kind") {
	case 0:
		return 0
	case 1:
		return n - 1
	default:
		return rapid.IntRange(0, n-1).Draw(rt, label)
	}
}

// truncNote counts, in seen, what a cut at offset k of a log of the given size and line ends is.
func truncNote(seen map[string]int, k, size int, ends []int, endSet map[int]bool) {
	switch {
	case k == 0:
		seen["cut at 0"]++
	case k == size:
		seen["cut at the end of the log"]++
	case endSet[k]:
		seen["cut on a line boundary"]++
	default:
		seen["cut inside a line"]++
	}
	if endSet[k+1] {
		seen["cut one byte before a newline"]++
		if k+1 == ends[len(ends)-1] {
			seen["cut one byte before the final newline"]++
		}
	}
	if k > 0 && endSet[k-1] {
		seen["cut one byte past a line boundary"]++
	}
}

// truncDefect is a valid log with one complete line made defective, and what Verify must say about it.
type truncDefect struct {
	// name says what was done to which line, for a failure message.
	name string
	// log is the damaged log. It ends in '\n'.
	log []byte
	// line is the 1-based line of the first defect. kind is the fixed defect kind the error names, or "" for any.
	line int
	kind string
}

// truncForged are the defects that the corruption generator cannot make. Every one of its corruptions changes bytes
// without computing a new Hash, so the first check that sees the line rejects it, and the checks after that one never
// run on it. A forged line is a Record that is canonical and carries a valid Hash for its own contents, and breaks
// exactly one rule, so only the check for that rule rejects it. "not JSON" is a line that no check but the decoder sees.
var truncForged = []string{"forged prev", "forged seq", "forged hash", "not JSON"}

// truncForge replaces line j (0-based) of the valid log data with a line that breaks one rule, as name says, and returns
// the damaged log. The expected defect kinds are written out here and not read from verify.go, so that a change to a
// kind there fails the test.
func truncForge(rt *rapid.T, data []byte, j int, name string) truncDefect {
	rt.Helper()
	lines := gcSplitLines(rt, data)
	var rec Record
	if err := json.Unmarshal(lines[j], &rec); err != nil {
		rt.Fatalf("line %d of the valid log does not decode: %v", j+1, err)
	}
	rehash := func(r Record) []byte {
		body, err := encodeBody(r)
		if err != nil {
			rt.Fatalf("encodeBody = %v", err)
		}
		r.Hash = chainHash(r.Prev, body)
		line, err := encodeLine(r)
		if err != nil {
			rt.Fatalf("encodeLine = %v", err)
		}
		return line[:len(line)-1]
	}
	kind := ""
	switch name {
	case "forged prev":
		rec.Prev = strings.Repeat("0", 64) // neither Genesis nor the Hash of the record before
		lines[j] = rehash(rec)
		kind = "prev does not chain"
	case "forged seq":
		rec.Seq += uint64(rapid.IntRange(1, 3).Draw(rt, "seq step")) // the right Hash for the wrong Seq
		lines[j] = rehash(rec)
		kind = "sequence number out of order"
	case "forged hash":
		rec.Hash = strings.Repeat("f", 64)
		line, err := encodeLine(rec)
		if err != nil {
			rt.Fatalf("encodeLine = %v", err)
		}
		lines[j] = line[:len(line)-1]
		kind = "hash mismatch"
	case "not JSON":
		lines[j] = []byte("this is not a JSON object")
		kind = "malformed JSON"
	default:
		rt.Fatalf("unknown forged defect %q", name)
	}
	return truncDefect{
		name: fmt.Sprintf("%s of line %d of %d", name, j+1, len(lines)),
		log:  gcJoinLines(lines), line: j + 1, kind: kind,
	}
}

// truncDrawDefect draws one defect for the valid log data of n lines (n of at least 1): one corruption of the generator
// of task 4.2 or one forged line, and counts the kind in seen.
func truncDrawDefect(rt *rapid.T, data []byte, n int, seen map[string]int) truncDefect {
	rt.Helper()
	var names []string
	for _, kind := range allCorruptKinds {
		if kind.minLines() <= n {
			names = append(names, kind.String())
		}
	}
	names = append(names, truncForged...)
	name := rapid.SampledFrom(names).Draw(rt, "defect")
	seen["defect: "+name]++
	if slices.Contains(truncForged, name) {
		return truncForge(rt, data, truncDrawIndex(rt, n, "forged line"), name)
	}
	for _, kind := range allCorruptKinds {
		if kind.String() == name {
			c := corruptLog(rt, data, kind)
			return truncDefect{name: c.String(), log: c.Corrupted, line: c.WantLine, kind: c.WantKind}
		}
	}
	rt.Fatalf("unknown defect %q", name)
	return truncDefect{}
}

// truncKindChecks is the fewest checks for which a run must have drawn every kind of defect. With 100 checks, the
// default, a kind that is drawn one time in nine is missed about once in 100,000 runs. rapid runs 20 under -short.
const truncKindChecks = 100

// truncRequired are the cases a run of the property must have reached.
var truncRequired = []string{
	"an empty log", "a log of records",
	"cut at 0", "cut at the end of the log", "cut on a line boundary", "cut inside a line",
	"cut one byte before a newline", "cut one byte before the final newline", "cut one byte past a line boundary",
	"every offset cut", "a sample of offsets cut",
	"a real file",
	"a tail that is a whole record minus its newline, not counted", "the same tail counted once its newline is appended",
	"a defect before a torn tail", "a defect before a line boundary", "a cut before the end of the defective line",
	"a tail of LineCap bytes or fewer accepted", "a tail longer than LineCap rejected",
	"defect: byteFlip", "defect: deleteLine", "defect: swapLines", "defect: repeatLine", "defect: reRender",
	"defect: forged prev", "defect: forged seq", "defect: forged hash", "defect: not JSON",
}

// Feature: quota-audit-journal, Property 14: Verify handles every truncation of a valid log exactly
func TestProp14VerifyHandlesEveryTruncationExactly(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	seen := map[string]int{}
	var checks int

	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		checks++
		opts := recordOpts{
			invalidUTF8: rapid.Bool().Draw(rt, "invalidUTF8"),
			chainJunk:   rapid.Bool().Draw(rt, "chainJunk"),
		}
		n := gcDrawLogSize(rt, 0)
		recs := genRecords(opts, n, n).Draw(rt, "records")
		data := gcMemoryLog(rt, recs)
		size := len(data)
		ends := truncLineEnds(data)
		if len(ends) != n || (n > 0 && ends[n-1] != size) {
			rt.Fatalf("the generated log has %d lines and %d bytes, want %d lines ending the file", len(ends), size, n)
		}
		endSet := make(map[int]bool, len(ends))
		for _, e := range ends {
			endSet[e] = true
		}
		describe := fmt.Sprintf("a log of %d records and %d bytes", n, size)
		if n == 0 {
			seen["an empty log"]++
		} else {
			seen["a log of records"]++
		}

		// Cut the valid log, in memory.
		var offsets []int
		if size <= truncExhaustiveBytes {
			offsets = truncAllOffsets(size)
			seen["every offset cut"]++
		} else {
			offsets = truncSampleOffsets(rt, size, ends)
			seen["a sample of offsets cut"]++
		}
		for _, k := range offsets {
			if len(ends) > 0 {
				truncNote(seen, k, size, ends, endSet)
			}
			if err := truncCheckMem(data, k, -1, ""); err != nil {
				rt.Fatalf("%s: %v", describe, err)
			}
		}

		// Cut the valid log into a real file and run Verify on it. 0, the whole log, one byte before the final newline,
		// the middle of a drawn line and one drawn offset.
		fileCuts := map[int]bool{0: true, size: true, rapid.IntRange(0, size).Draw(rt, "file cut"): true}
		if n > 0 {
			j := truncDrawIndex(rt, n, "file line")
			start := 0
			if j > 0 {
				start = ends[j-1]
			}
			fileCuts[ends[n-1]-1] = true
			fileCuts[start+(ends[j]-start)/2] = true
		}
		path := filepath.Join(dir, "truncated.jsonl")
		for _, k := range slices.Sorted(maps.Keys(fileCuts)) {
			if err := truncCheckFile(path, data, k, -1, ""); err != nil {
				rt.Fatalf("%s: %v", describe, err)
			}
			seen["a real file"]++
		}

		// A tail that is a whole record minus its newline is not counted, and is counted once the newline is appended.
		if n > 0 {
			for _, j := range []int{n - 1, truncDrawIndex(rt, n, "completed line")} {
				cut := data[:ends[j]-1]
				records, torn, err := verifyReader(bytes.NewReader(cut), nil)
				if records != j || !torn || err != nil {
					rt.Fatalf("%s: verifyReader over line %d without its newline = (%d, %v, %v), want (%d, true, nil)\n  tail: %s",
						describe, j+1, records, torn, err, j, truncShow(cut[len(cut)-min(len(cut), 120):]))
				}
				seen["a tail that is a whole record minus its newline, not counted"]++
				completed := append(slices.Clone(cut), '\n')
				records, torn, err = verifyReader(bytes.NewReader(completed), nil)
				if records != j+1 || torn || err != nil {
					rt.Fatalf("%s: verifyReader over line %d with its newline appended = (%d, %v, %v), want (%d, false, nil)",
						describe, j+1, records, torn, err, j+1)
				}
				seen["the same tail counted once its newline is appended"]++
			}
		}

		// One complete line is made defective, and the log is cut around and after that line. A cut that keeps the whole
		// defective line must report it, with the count of the lines before it, whether a torn tail follows or not. A cut
		// that leaves it incomplete makes it a torn tail, which is not decoded.
		if n > 0 {
			d := truncDrawDefect(rt, data, n, seen)
			broken, brokenEnds := d.log, truncLineEnds(d.log)
			brokenEndSet := make(map[int]bool, len(brokenEnds))
			for _, e := range brokenEnds {
				brokenEndSet[e] = true
			}
			j := d.line - 1
			if j >= len(brokenEnds) {
				rt.Fatalf("%s, %s: the damaged log has %d lines, but the defect is on line %d", describe, d.name, len(brokenEnds), d.line)
			}
			for _, k := range truncDefectOffsets(rt, len(broken), brokenEnds, j) {
				switch {
				case k < brokenEnds[j]:
					seen["a cut before the end of the defective line"]++
				case brokenEndSet[k]:
					seen["a defect before a line boundary"]++
				default:
					seen["a defect before a torn tail"]++
				}
				if err := truncCheckMem(broken, k, j, d.kind); err != nil {
					rt.Fatalf("%s, %s: %v", describe, d.name, err)
				}
			}
			// The same through a real file, with a torn tail after the defect when the log has a line after it.
			if err := truncCheckFile(path, broken, min(brokenEnds[j]+1, len(broken)), j, d.kind); err != nil {
				rt.Fatalf("%s, %s: %v", describe, d.name, err)
			}
		}

		// Valid lines followed by a tail with no newline that is around LineCap bytes long, or longer. Each tail is about
		// a megabyte, so only one check in four has one, with a drawn length. TestProp14LongTornTail covers every length.
		if rapid.IntRange(0, 3).Draw(rt, "long tail check") == 0 {
			tl := rapid.SampledFrom(truncLongTails).Draw(rt, "long tail")
			tail := truncFill(tl.length, truncDrawPattern(rt))
			records, torn, err := verifyReader(io.MultiReader(bytes.NewReader(data), bytes.NewReader(tail)), nil)
			input := fmt.Sprintf("%s followed by a tail of %s", describe, tl.name)
			if err := truncCompare("verifyReader", input, records, torn, err, truncWantLongTail(n, tl)); err != nil {
				rt.Fatal(err)
			}
			if tl.accepted {
				seen["a tail of LineCap bytes or fewer accepted"]++
			} else {
				seen["a tail longer than LineCap rejected"]++
			}
		}
	})

	if checks == 0 {
		t.Fatal("rapid ran no checks")
	}
	for _, name := range truncRequired {
		if strings.HasPrefix(name, "defect: ") && checks < truncKindChecks {
			continue // nine kinds are not all drawn in the 20 checks of a -short run
		}
		if seen[name] == 0 {
			t.Errorf("%d checks never reached %q, so the property did not cover it", checks, name)
		}
	}
}

// truncSweepAll cuts data at every offset from 0 to its size on every CPU and returns the failure at the lowest offset.
func truncSweepAll(data []byte, defect int, kind string) error {
	errs := make([]error, len(data)+1)
	workers := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := w; k <= len(data); k += workers {
				errs[k] = truncCheckMem(data, k, defect, kind)
			}
		}()
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

// TestProp14EveryOffsetOfAMaximalLog cuts a log of 50 records, the most Property 14 covers, at every offset from 0 to
// its size. The records hold hostile strings and bytes that are not valid UTF-8. It skips under -short, because the cost
// grows with the square of the log and -race multiplies it.
func TestProp14EveryOffsetOfAMaximalLog(t *testing.T) {
	if testing.Short() {
		t.Skip("cuts a 50-record log at every offset")
	}
	isolateEnv(t)
	recs := genRecords(recordOpts{invalidUTF8: true, chainJunk: true}, gcMaxLines, gcMaxLines).Example(7)
	data := gcMemoryLog(t, recs)
	ends := truncLineEnds(data)
	if len(ends) != gcMaxLines || ends[len(ends)-1] != len(data) {
		t.Fatalf("the fixture has %d lines and %d bytes, want %d lines ending the file", len(ends), len(data), gcMaxLines)
	}
	t.Logf("cutting a log of %d records and %d bytes at each of %d offsets", len(ends), len(data), len(data)+1)
	if err := truncSweepAll(data, -1, ""); err != nil {
		t.Fatal(err)
	}
}

// TestProp14EveryOffsetWithAChangedLine cuts a log of 12 records at every offset from 0 to its size, once for each of
// three logs in which one complete line (the first, one in the middle and the last) has one byte changed. A cut that
// keeps the whole changed line must report it, with the count of the lines before it, whether a torn tail follows or
// not (Requirement 10 criteria 1 and 2); a cut inside the changed line makes it a torn tail, and must not.
func TestProp14EveryOffsetWithAChangedLine(t *testing.T) {
	isolateEnv(t)
	const lines = 12
	data := gcMemoryLog(t, genRecords(recordOpts{invalidUTF8: true, chainJunk: true}, lines, lines).Example(11))
	ends := truncLineEnds(data)
	if len(ends) != lines {
		t.Fatalf("the fixture has %d lines, want %d", len(ends), lines)
	}
	for _, defect := range []int{0, lines / 2, lines - 1} {
		t.Run(fmt.Sprintf("line %d changed", defect+1), func(t *testing.T) {
			start := 0
			if defect > 0 {
				start = ends[defect-1]
			}
			broken := slices.Clone(data)
			pos := start + (ends[defect]-start)/2
			broken[pos] ^= 0x01
			if broken[pos] == '\n' {
				t.Fatalf("the changed byte became a newline at offset %d", pos)
			}
			if err := truncSweepAll(broken, defect, ""); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestProp14LongTornTail puts every tail length around LineCap after 0 to 3 valid lines, with no newline in the tail:
// LineCap-1 and LineCap bytes are a torn tail, and LineCap+1 bytes and more than LineCap plus the read buffer are an
// error that names the next line and "line too long" (Requirement 10 criterion 3). It runs each case through
// verifyReader and, because the property does not put a megabyte on disk, through Verify on a real file.
func TestProp14LongTornTail(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "long-tail.jsonl")
	data := gcMemoryLog(t, genRecords(recordOpts{}, 3, 3).Example(3))
	ends := truncLineEnds(data)
	if len(ends) != 3 {
		t.Fatalf("the fixture has %d lines, want 3", len(ends))
	}
	tailBytes := truncTailBytes([]byte(`{"seq":1,"x":"`))

	for lines := 0; lines <= len(ends); lines++ {
		valid := data[:0]
		if lines > 0 {
			valid = data[:ends[lines-1]]
		}
		for _, tl := range truncLongTails {
			t.Run(fmt.Sprintf("%d lines then %s", lines, tl.name), func(t *testing.T) {
				want := truncWantLongTail(lines, tl)
				input := fmt.Sprintf("%d valid lines followed by a tail of %s", lines, tl.name)
				whole := slices.Concat(valid, tailBytes[:tl.length])

				records, torn, err := verifyReader(bytes.NewReader(whole), nil)
				if err := truncCompare("verifyReader", input, records, torn, err, want); err != nil {
					t.Fatal(err)
				}

				// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
				if err := os.WriteFile(path, whole, 0o600); err != nil {
					t.Fatal(err)
				}
				records, torn, err = Verify(path)
				if err := truncCompare("Verify", input, records, torn, err, want); err != nil {
					t.Fatal(err)
				}
			})
		}
	}
}

// TestProp14OracleAndComparison shows that the oracle gives the answers the requirements state on hand-made inputs, and
// that the comparison fails on every kind of wrong answer. Without it, an oracle and a comparison that agreed with any
// result would let the property pass for any verifier.
func TestProp14OracleAndComparison(t *testing.T) {
	oracle := []struct {
		name   string
		prefix string
		defect int
		kind   string
		want   truncWant
	}{
		{"empty", "", -1, "", truncWant{}},
		{"no newline", "abc", -1, "", truncWant{torn: true}},
		{"one line", "abc\n", -1, "", truncWant{records: 1}},
		{"one line and a tail", "abc\nde", -1, "", truncWant{records: 1, torn: true}},
		{"two lines", "abc\nde\n", -1, "", truncWant{records: 2}},
		{"a bare newline is a complete line", "\n", -1, "", truncWant{records: 1}},
		{"a defect not yet reached", "abc\nde", 1, "", truncWant{records: 1, torn: true}},
		{"a defect cut off before its newline", "abc\n", 1, "", truncWant{records: 1}},
		{"a defect held whole at the end", "abc\nde\n", 1, "", truncWant{records: 1, errLine: 2}},
		{"a defect with a kind", "abc\nde\n", 1, "hash mismatch", truncWant{records: 1, errLine: 2, errKind: "hash mismatch"}},
		{"a kind is not asked of a defect not yet reached", "abc\nde", 1, "hash mismatch", truncWant{records: 1, torn: true}},
		{"a defect held whole, then a tail", "abc\nde\nf", 1, "", truncWant{records: 1, errLine: 2}},
		{"a defect in the first line", "abc\n", 0, "", truncWant{errLine: 1}},
		{"a first-line defect, tail only", "abc", 0, "", truncWant{torn: true}},
	}
	for _, tc := range oracle {
		t.Run("oracle: "+tc.name, func(t *testing.T) {
			if got := truncOracle([]byte(tc.prefix), tc.defect, tc.kind); got != tc.want {
				t.Fatalf("truncOracle(%q, %d, %q) = %+v, want %+v", tc.prefix, tc.defect, tc.kind, got, tc.want)
			}
		})
	}

	corrupt := fmt.Errorf("audit: verify: line 3: %w: hash mismatch", ErrCorrupt)
	compare := []struct {
		name    string
		records int
		torn    bool
		err     error
		want    truncWant
		wantErr bool // the comparison must report a mismatch
	}{
		{"exact answer for a valid prefix", 2, true, nil, truncWant{records: 2, torn: true}, false},
		{"exact answer for a defect", 2, false, corrupt, truncWant{records: 2, errLine: 3, errKind: "hash mismatch"}, false},
		{"a kind that need not be named", 2, false, corrupt, truncWant{records: 2, errLine: 3}, false},
		{"one record too many", 3, true, nil, truncWant{records: 2, torn: true}, true},
		{"one record too few", 1, true, nil, truncWant{records: 2, torn: true}, true},
		{"a torn tail missed", 2, false, nil, truncWant{records: 2, torn: true}, true},
		{"a torn tail invented", 2, true, nil, truncWant{records: 2}, true},
		{"an error for a valid prefix", 2, true, corrupt, truncWant{records: 2, torn: true}, true},
		{"no error for a defect", 2, false, nil, truncWant{records: 2, errLine: 3}, true},
		{"an error that does not wrap ErrCorrupt", 2, false, errors.New("audit: verify: line 3: hash mismatch"), truncWant{records: 2, errLine: 3}, true},
		{"an error on the wrong line", 2, false, corrupt, truncWant{records: 2, errLine: 4}, true},
		{"an error of the wrong kind", 2, false, corrupt, truncWant{records: 2, errLine: 3, errKind: "line too long"}, true},
		{"the wrong count with an error", 3, false, corrupt, truncWant{records: 2, errLine: 3}, true},
		{"a torn tail reported with an error", 2, true, corrupt, truncWant{records: 2, errLine: 3}, true},
	}
	for _, tc := range compare {
		t.Run("comparison: "+tc.name, func(t *testing.T) {
			err := truncCompare("verifyReader", "a fixed input", tc.records, tc.torn, tc.err, tc.want)
			if tc.wantErr && err == nil {
				t.Fatal("truncCompare accepted a wrong answer")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("truncCompare rejected the right answer: %v", err)
			}
		})
	}
}
