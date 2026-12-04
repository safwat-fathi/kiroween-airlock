package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"pgregory.net/rapid"
)

// The corruption generator: it takes a valid log and damages it in one way that Verify must reject. Property 12 (tamper
// detection), Property 13 (error text), Property 14 (truncation) and the Verify unit and fuzz seeds build on it.
//
// What it draws, in order: the number of records (1 to 50, weighted toward 1, 2, 50 and small logs); the kind of
// corruption (only kinds that fit the log: deleting and swapping need 2 lines); the corrupted line, with the first
// line, the last line the kind may touch and the lines between them each drawn a third of the time; then the details.
//
//	byteFlip    one byte of the file becomes a different value. Any offset, except the last line's '\n'.
//	deleteLine  one complete line other than the last is removed.
//	swapLines   two different lines trade places.
//	repeatLine  one line is written twice in a row.
//	reRender    one line is re-rendered as valid JSON that decodes to the same Record, byte for byte different.
//
// Why each one is a defect, and where Verify must report it (the corruption carries both as WantLine and WantKind):
//
//	deleteLine, swapLines, repeatLine  the Seq of the first changed line is not the one expected, so the verdict is
//	    "sequence number out of order" at that line (for repeatLine the second copy).
//	reRender  the line decodes and chains, so only the byte-for-byte canonical comparison can reject it, and the verdict
//	    is "non-canonical encoding". TestGenCorruptReRenderPassesEveryCheckExceptCanonical shows that a verifier without
//	    that comparison accepts every one of them, with one exception. A time written in an offset other than zero, with
//	    no other change, decodes to a Time that keeps its offset, and encoding/json writes that Time back in the same
//	    spelling, so the canonical comparison passes. The body then differs from the one the hash covers, and the verdict
//	    is "hash mismatch" at the same line.
//	byteFlip  the line is malformed, non-canonical, or canonical with a different Record, which breaks Seq, Prev or Hash.
//	    A flip to or from '\n' changes where the line ends and is always "malformed JSON". The first defective line is
//	    always the line that holds the changed byte.
//
// The one flip class that Verify cannot reject is the final '\n' of the file: changing it turns the last complete line
// into a Torn_Tail, which Verify tolerates by design (Requirement 10 criterion 1). The generator never produces it, and
// TestGenCorruptLastNewlineIsTheOnlyAcceptedFlip shows that it is the only one.
//
// The re-rendered forms are the ones that encoding/json decodes to the same Record (Unmarshal, with unknown fields
// allowed, keys matched without regard to case, the last of a repeated key winning):
//
//	formKeyOrder        the nine keys in a different order
//	formWhitespace      space, tab or CR around the braces, keys, colons, commas, or after the object
//	formExtraField      a field that is not part of Record, with any JSON value
//	formDuplicateField  a key written twice: an identical copy anywhere, or a decoy value before the real one
//	formKeyCase         a key such as "Seq" or "HASH"
//	formStringEscape    a character written as \u00XX, as a surrogate pair, as \/, or as the raw U+2028
//	formTimeFormat      the same instant as +00:00, -00:00, another offset, or with trailing zeros in the fraction
//
// There is no different number format. The only number in a Record is Seq, a uint64, and encoding/json decodes only the
// plain digits into one: 1.0, 1e0, 1E0, +1, 01 and -0 all fail to decode (TestGenCorruptNumberFormatsDoNotDecode). Those
// spellings are rejected as malformed JSON, which is a Verify unit test row (task 4.3), not a re-rendering. The time
// field gives the number-like variants: trailing zeros in the fractional seconds.
//
// A rapid property that uses it looks like this:
//
//	func TestPropN(t *testing.T) {
//		isolateEnv(t)
//		outer := t.TempDir()
//		rapid.Check(t, func(rt *rapid.T) {
//			c := genCorruption(outer).Draw(rt, "corruption")
//			c.requireRejected(rt, freshDir(rt, outer))
//		})
//	}

// corruptKind names one way of damaging a valid log.
type corruptKind int

const (
	byteFlip corruptKind = iota
	deleteLine
	swapLines
	repeatLine
	reRender
)

// allCorruptKinds lists every kind, in constant order.
var allCorruptKinds = []corruptKind{byteFlip, deleteLine, swapLines, repeatLine, reRender}

func (k corruptKind) String() string {
	switch k {
	case byteFlip:
		return "byteFlip"
	case deleteLine:
		return "deleteLine"
	case swapLines:
		return "swapLines"
	case repeatLine:
		return "repeatLine"
	case reRender:
		return "reRender"
	}
	return fmt.Sprintf("corruptKind(%d)", int(k))
}

// minLines is the fewest lines a log needs for the kind to apply: a log of one line has no line to delete that is not the
// last, and no two lines to swap.
func (k corruptKind) minLines() int {
	if k == deleteLine || k == swapLines {
		return 2
	}
	return 1
}

// linePos is the position class of a line in a log: the first line, the last complete line, or one in between. A log of
// one line has its only line in both the first and the last class.
type linePos int

const (
	posFirst linePos = iota
	posInterior
	posLast
)

// allLinePos lists every position class, in constant order.
var allLinePos = []linePos{posFirst, posInterior, posLast}

func (p linePos) String() string {
	switch p {
	case posFirst:
		return "first"
	case posInterior:
		return "interior"
	case posLast:
		return "last"
	}
	return fmt.Sprintf("linePos(%d)", int(p))
}

// reachablePositions returns the position classes that corruptions of the kind can touch. deleteLine never touches the
// last line: deleting it leaves a valid, shorter log, so the task excludes it. Every other kind reaches all three.
func reachablePositions(k corruptKind) []linePos {
	if k == deleteLine {
		return []linePos{posFirst, posInterior}
	}
	return allLinePos
}

// reRenderForm names one way of writing a line differently while it keeps decoding to the same Record.
type reRenderForm int

const (
	formKeyOrder reRenderForm = iota
	formWhitespace
	formExtraField
	formDuplicateField
	formKeyCase
	formStringEscape
	formTimeFormat
)

// allReRenderForms lists every form, in constant order.
var allReRenderForms = []reRenderForm{
	formKeyOrder, formWhitespace, formExtraField, formDuplicateField, formKeyCase, formStringEscape, formTimeFormat,
}

func (f reRenderForm) String() string {
	switch f {
	case formKeyOrder:
		return "formKeyOrder"
	case formWhitespace:
		return "formWhitespace"
	case formExtraField:
		return "formExtraField"
	case formDuplicateField:
		return "formDuplicateField"
	case formKeyCase:
		return "formKeyCase"
	case formStringEscape:
		return "formStringEscape"
	case formTimeFormat:
		return "formTimeFormat"
	}
	return fmt.Sprintf("reRenderForm(%d)", int(f))
}

// Where in its line a byteFlip lands (corruption.Where).
const (
	flipOpenBrace  = "opening brace"
	flipCloseBrace = "closing brace"
	flipNewline    = "newline of a line that is not the last"
	flipSeq        = "seq digits"
	flipTime       = "time text"
	flipPrev       = "prev text"
	flipHash       = "hash digits"
	flipAnyByte    = "any byte"
)

// allFlipWhere lists every value corruption.Where takes for a byteFlip.
var allFlipWhere = []string{flipOpenBrace, flipCloseBrace, flipNewline, flipSeq, flipTime, flipPrev, flipHash, flipAnyByte}

// What a byteFlip changes the byte into (corruption.How).
const (
	newArbitrary  = "arbitrary byte"
	newBitFlip    = "single bit flip"
	newSameClass  = "same-class byte"
	newStructural = "structural byte"
	newNonASCII   = "non-ASCII byte"
)

// allFlipHow lists every value corruption.How takes for a byteFlip.
var allFlipHow = []string{newArbitrary, newBitFlip, newSameClass, newStructural, newNonASCII}

// gcMaxLines is the most records a generated log holds. The fewest is 1.
const gcMaxLines = 50

// corruption is one damaged log and everything a test needs to judge Verify's verdict on it.
//
// Lines are numbered from 0 in this struct and from 1 in Verify's error text. Original always verifies and is never
// changed. Corrupted is never equal to Original and always ends in '\n'.
type corruption struct {
	Kind corruptKind
	// Forms is the non-empty set of forms applied to the line, in allReRenderForms order. reRender only.
	Forms []reRenderForm

	// N is the number of lines in Original, 1 to 50. OrigLines is Original split on '\n', each element without its '\n'.
	N         int
	OrigLines [][]byte
	Original  []byte
	Corrupted []byte

	// Line is the 0-based index, in Original, of the corrupted line: the line that holds the changed byte, the line that
	// was deleted, the lower of the two swapped lines, the line that was repeated, or the line that was re-rendered.
	Line int
	// Other is the higher index of the two swapped lines, and -1 for every other kind.
	Other int
	// Offset is the offset in Original, and in Corrupted, of the changed byte. -1 unless Kind is byteFlip. OldByte and
	// NewByte are its values before and after, and are never equal. Where and How say where in the line the byte is and
	// how its new value was chosen: they are values of allFlipWhere and allFlipHow.
	Offset           int
	OldByte, NewByte byte
	Where, How       string
	// ReRendered is the line that replaced OrigLines[Line], without its '\n'. reRender only.
	ReRendered []byte

	// WantLine is the 1-based line number Verify must name, which is also one more than the records it must report as
	// verified. WantKind is the fixed defect kind it must name, or "" when any defect kind will do (a byteFlip).
	WantLine int
	WantKind string
}

// touched returns the indices of the lines the corruption changes in Original, lowest first.
func (c corruption) touched() []int {
	if c.Other >= 0 {
		return []int{c.Line, c.Other}
	}
	return []int{c.Line}
}

// positions returns the position classes of the touched lines, without repeats, in allLinePos order.
func (c corruption) positions() []linePos { return gcPositions(c.N, c.touched()...) }

func (c corruption) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%v of line %d of %d", c.Kind, c.Line, c.N)
	switch c.Kind {
	case byteFlip:
		fmt.Fprintf(&b, " (offset %d, %#x -> %#x, %s, %s)", c.Offset, c.OldByte, c.NewByte, c.Where, c.How)
	case swapLines:
		fmt.Fprintf(&b, " with line %d", c.Other)
	case reRender:
		fmt.Fprintf(&b, " (%v) now %q", c.Forms, c.ReRendered)
	}
	fmt.Fprintf(&b, "; Verify must report line %d", c.WantLine)
	if c.WantKind != "" {
		fmt.Fprintf(&b, " as %q", c.WantKind)
	}
	return b.String()
}

// gcPositions returns the position classes of the given line indices in a log of n lines.
func gcPositions(n int, idxs ...int) []linePos {
	var seen [3]bool
	for _, i := range idxs {
		if i == 0 {
			seen[posFirst] = true
		}
		if i > 0 && i < n-1 {
			seen[posInterior] = true
		}
		if i == n-1 {
			seen[posLast] = true
		}
	}
	var out []linePos
	for _, p := range allLinePos {
		if seen[p] {
			out = append(out, p)
		}
	}
	return out
}

// gcWantLine is the 1-based line Verify names for a corruption of the kind at line (0-based). A repeated line is a defect
// at its second copy. Every other corruption is a defect at the first changed line.
func gcWantLine(k corruptKind, line int) int {
	if k == repeatLine {
		return line + 2
	}
	return line + 1
}

// validate recomputes the corrupted bytes from Original and the fields of c, and returns an error naming the first thing
// that does not hold. It checks the definition of each kind and nothing about Verify, so a test can call it on any
// corruption, including one that was built by hand. The generator calls it on every result.
func (c corruption) validate() error {
	if n := len(c.Original); n == 0 || c.Original[n-1] != '\n' {
		return errors.New("Original is empty or does not end in a newline")
	}
	lines := bytes.Split(c.Original[:len(c.Original)-1], []byte{'\n'})
	if len(lines) != c.N || c.N < c.Kind.minLines() || c.N > gcMaxLines {
		return fmt.Errorf("Original has %d lines and N is %d, want N equal to the lines and between %d and %d for %v",
			len(lines), c.N, c.Kind.minLines(), gcMaxLines, c.Kind)
	}
	if len(c.OrigLines) != c.N {
		return fmt.Errorf("OrigLines has %d elements, want %d", len(c.OrigLines), c.N)
	}
	for i := range lines {
		if !bytes.Equal(c.OrigLines[i], lines[i]) {
			return fmt.Errorf("OrigLines[%d] differs from line %d of Original", i, i)
		}
	}
	if bytes.Equal(c.Original, c.Corrupted) {
		return errors.New("Corrupted equals Original, so nothing was corrupted")
	}
	if n := len(c.Corrupted); n == 0 || c.Corrupted[n-1] != '\n' {
		return errors.New("Corrupted is empty or does not end in a newline")
	}
	if c.Line < 0 || c.Line >= c.N {
		return fmt.Errorf("Line is %d, want 0 to %d", c.Line, c.N-1)
	}
	if c.Kind != swapLines && c.Other != -1 {
		return fmt.Errorf("Other is %d for %v, want -1", c.Other, c.Kind)
	}
	if c.Kind != byteFlip && c.Offset != -1 {
		return fmt.Errorf("Offset is %d for %v, want -1", c.Offset, c.Kind)
	}
	if c.WantLine != gcWantLine(c.Kind, c.Line) {
		return fmt.Errorf("WantLine is %d, want %d", c.WantLine, gcWantLine(c.Kind, c.Line))
	}

	var want []byte
	switch c.Kind {
	case byteFlip:
		if c.Offset < 0 || c.Offset >= len(c.Original)-1 {
			return fmt.Errorf("Offset %d is outside the file or is its final newline (file of %d bytes)", c.Offset, len(c.Original))
		}
		if c.OldByte != c.Original[c.Offset] || c.OldByte == c.NewByte {
			return fmt.Errorf("OldByte %#x and NewByte %#x must differ, and OldByte must be the byte at offset %d (%#x)",
				c.OldByte, c.NewByte, c.Offset, c.Original[c.Offset])
		}
		if got := gcLineOf(lines, c.Offset); got != c.Line {
			return fmt.Errorf("offset %d is in line %d, but Line is %d", c.Offset, got, c.Line)
		}
		want = slices.Clone(c.Original)
		want[c.Offset] = c.NewByte
	case deleteLine:
		if c.Line > c.N-2 {
			return fmt.Errorf("deleting line %d of %d: only a line other than the last may be deleted", c.Line, c.N)
		}
		want = gcJoinLines(slices.Delete(slices.Clone(lines), c.Line, c.Line+1))
	case swapLines:
		if c.Other <= c.Line || c.Other >= c.N {
			return fmt.Errorf("swap of lines %d and %d, want 0 <= Line < Other < %d", c.Line, c.Other, c.N)
		}
		if bytes.Equal(lines[c.Line], lines[c.Other]) {
			return fmt.Errorf("lines %d and %d are the same bytes, so swapping them changes nothing", c.Line, c.Other)
		}
		swapped := slices.Clone(lines)
		swapped[c.Line], swapped[c.Other] = swapped[c.Other], swapped[c.Line]
		want = gcJoinLines(swapped)
	case repeatLine:
		want = gcJoinLines(slices.Insert(slices.Clone(lines), c.Line+1, lines[c.Line]))
	case reRender:
		if len(c.Forms) == 0 {
			return errors.New("a reRender carries no Forms")
		}
		if bytes.IndexByte(c.ReRendered, '\n') >= 0 {
			return fmt.Errorf("the re-rendered line holds a newline: %q", c.ReRendered)
		}
		if bytes.Equal(c.ReRendered, lines[c.Line]) {
			return errors.New("the re-rendered line equals the original line")
		}
		var before, after Record
		if err := json.Unmarshal(lines[c.Line], &before); err != nil {
			return fmt.Errorf("the original line does not decode: %w", err)
		}
		if err := json.Unmarshal(c.ReRendered, &after); err != nil {
			return fmt.Errorf("the re-rendered line %q does not decode: %w", c.ReRendered, err)
		}
		if !gcSameRecord(before, after) {
			return fmt.Errorf("the re-rendered line %q decodes to %+v, not the original %+v", c.ReRendered, after, before)
		}
		out := slices.Clone(lines)
		out[c.Line] = c.ReRendered
		want = gcJoinLines(out)
	default:
		return fmt.Errorf("unknown kind %v", c.Kind)
	}
	if !bytes.Equal(c.Corrupted, want) {
		return fmt.Errorf("Corrupted is not what %v at line %d of Original gives", c.Kind, c.Line)
	}
	return nil
}

// writeCorrupted writes c.Corrupted to a new file named corrupt.jsonl in dir (mode 0600) and returns its path. dir
// must exist and must not hold that name; give each check its own directory from freshDir.
func (c corruption) writeCorrupted(tb rapid.TB, dir string) string {
	tb.Helper()
	path := filepath.Join(dir, "corrupt.jsonl")
	// airlock:allow-host-fs the file lives in a test fixture directory under t.TempDir()
	if err := os.WriteFile(path, c.Corrupted, 0o600); err != nil {
		tb.Fatalf("writeCorrupted: %v", err)
	}
	return path
}

// requireRejected writes the corrupted log to dir and ends the test through tb unless Verify rejects it as the corruption
// says it must: see checkVerdict.
func (c corruption) requireRejected(tb rapid.TB, dir string) {
	tb.Helper()
	records, tornTail, err := Verify(c.writeCorrupted(tb, dir))
	c.checkVerdict(tb, "Verify", records, tornTail, err)
}

// checkVerdict ends the test through tb unless (records, tornTail, err) is the verdict the corruption demands: an error
// that satisfies errors.Is(err, ErrCorrupt), no Torn_Tail, exactly WantLine-1 records verified before the defect, a
// message that begins with the 1-based line number of the first defective line, and, when WantKind is set, ends with
// that defect kind. via names the function that gave the verdict.
func (c corruption) checkVerdict(tb rapid.TB, via string, records int, tornTail bool, err error) {
	tb.Helper()
	if err == nil {
		tb.Fatalf("%s accepted the corrupted log (%d records, tornTail=%v): %v", via, records, tornTail, c)
	}
	if !errors.Is(err, ErrCorrupt) {
		tb.Fatalf("%s error = %q, want errors.Is(err, ErrCorrupt): %v", via, err, c)
	}
	if tornTail || records != c.WantLine-1 {
		tb.Fatalf("%s = (%d, %v, %v), want %d records verified and no torn tail: %v", via, records, tornTail, err, c.WantLine-1, c)
	}
	if prefix := fmt.Sprintf("audit: verify: line %d: ", c.WantLine); !strings.HasPrefix(err.Error(), prefix) {
		tb.Fatalf("%s error = %q, want it to begin %q: %v", via, err, prefix, c)
	}
	if c.WantKind != "" && !strings.HasSuffix(err.Error(), ": "+c.WantKind) {
		tb.Fatalf("%s error = %q, want it to end with the defect kind %q: %v", via, err, c.WantKind, c)
	}
}

// genCorruption returns a generator for corruptions of every kind, over logs built with Create and Append in a fresh
// directory under outer (the t.TempDir() of the test that calls rapid.Check). Verify the result with requireRejected.
//
// Building a log in a real file costs an fsync for every record that is not an allow. A check of up to 50 records takes
// about 50 ms under -race on the development machine, so -rapid.checks=1000 takes about a minute. Pass the empty string
// for outer to build the same bytes in memory instead (TestGenCorruptFileLogMatchesMemoryLog shows they are identical).
func genCorruption(outer string) *rapid.Generator[corruption] {
	return genCorruptionOf(outer, allCorruptKinds...)
}

// genCorruptionOf is genCorruption limited to the given kinds. It draws the log size first and then a kind among those
// that fit the size, so a generator limited to deleteLine or swapLines draws logs of 2 to 50 lines and never rejects a
// draw.
//
// With outer set to the empty string the valid log is built in memory, through the same Log.Append over a memFile and
// without any file or fsync, so a test can draw thousands of examples with Generator.Example(seed). Every other use
// passes a real directory.
func genCorruptionOf(outer string, kinds ...corruptKind) *rapid.Generator[corruption] {
	if len(kinds) == 0 {
		panic("genCorruptionOf: no kinds")
	}
	lowest := kinds[0].minLines()
	for _, k := range kinds {
		lowest = min(lowest, k.minLines())
	}
	return rapid.Custom(func(t *rapid.T) corruption {
		n := gcDrawLogSize(t, lowest)
		var fit []corruptKind
		for _, k := range kinds {
			if k.minLines() <= n {
				fit = append(fit, k)
			}
		}
		kind := rapid.SampledFrom(fit).Draw(t, "kind")
		recs := genRecords(recordOpts{}, n, n).Draw(t, "records")
		if outer == "" {
			return corruptLog(t, gcMemoryLog(t, recs), kind)
		}
		return corruptLog(t, gcFileLog(t, outer, recs), kind)
	})
}

// gcDrawLogSize draws the number of records, from lo to gcMaxLines, with the smallest sizes and the largest drawn more
// often than chance gives.
func gcDrawLogSize(t *rapid.T, lo int) int {
	switch rapid.IntRange(0, 4).Draw(t, "sizeKind") {
	case 0:
		return lo
	case 1:
		return min(lo+1, gcMaxLines)
	case 2:
		return gcMaxLines
	case 3:
		return rapid.IntRange(lo, 8).Draw(t, "smallSize")
	default:
		return rapid.IntRange(lo, gcMaxLines).Draw(t, "anySize")
	}
}

// gcFileLog builds a valid log of recs through Create and Append, in a fresh directory under outer, and returns the bytes
// of the file.
func gcFileLog(tb rapid.TB, outer string, recs []Record) []byte {
	tb.Helper()
	path := buildLog(tb, freshDir(tb, outer), recs)
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("gcFileLog: %v", err)
	}
	return data
}

// gcMemoryLog builds a valid log of recs through Append over a memFile and returns its bytes.
func gcMemoryLog(tb rapid.TB, recs []Record) []byte {
	tb.Helper()
	m := newMemFile()
	l := newLog(m, 0)
	for i, r := range recs {
		if err := l.Append(r); err != nil {
			tb.Fatalf("gcMemoryLog: Append of record %d of %d = %v", i+1, len(recs), err)
		}
	}
	if err := l.Close(); err != nil {
		tb.Fatalf("gcMemoryLog: Close = %v", err)
	}
	return m.bytes()
}

// gcSplitLines splits file bytes into lines without their '\n'. Each line is a copy. The data must end in '\n'.
func gcSplitLines(tb rapid.TB, data []byte) [][]byte {
	tb.Helper()
	if len(data) == 0 || data[len(data)-1] != '\n' {
		tb.Fatalf("gcSplitLines: %d bytes that do not end in a newline", len(data))
	}
	lines := bytes.Split(data[:len(data)-1], []byte{'\n'})
	for i := range lines {
		lines[i] = slices.Clone(lines[i])
	}
	return lines
}

// gcJoinLines is the inverse of gcSplitLines: every line followed by one '\n'.
func gcJoinLines(lines [][]byte) []byte {
	var out []byte
	for _, l := range lines {
		out = append(out, l...)
		out = append(out, '\n')
	}
	return out
}

// gcLineStart returns the offset of the first byte of line idx.
func gcLineStart(lines [][]byte, idx int) int {
	off := 0
	for _, l := range lines[:idx] {
		off += len(l) + 1
	}
	return off
}

// gcLineOf returns the index of the line that holds the byte at offset off, its '\n' included.
func gcLineOf(lines [][]byte, off int) int {
	for i, l := range lines {
		if off < len(l)+1 {
			return i
		}
		off -= len(l) + 1
	}
	return len(lines)
}

// gcDrawIndex draws an index from lo to hi inclusive. The lowest index, the highest and an index strictly between them
// are each drawn a third of the time (with nothing between, one of the two ends), so the first line, the last line the
// caller may touch and the interior are all reached.
func gcDrawIndex(t *rapid.T, label string, lo, hi int) int {
	if lo == hi {
		return lo
	}
	switch rapid.IntRange(0, 2).Draw(t, label+" class") {
	case 0:
		return lo
	case 1:
		return hi
	}
	if hi-lo < 2 {
		if rapid.Bool().Draw(t, label+" end") {
			return hi
		}
		return lo
	}
	return rapid.IntRange(lo+1, hi-1).Draw(t, label)
}

// corruptLog draws one corruption of the given kind from a valid log. data is the file's bytes, of 1 to 50 lines, at least
// kind.minLines() of them, and must verify. A failure inside is a defect in the generator or in Append or Verify, never
// in the log being tested, and ends the test through t.
func corruptLog(t *rapid.T, data []byte, kind corruptKind) corruption {
	t.Helper()
	return corruptLogWith(t, data, kind, nil)
}

// corruptLogWith is corruptLog with the re-rendering forms chosen by the caller. A nil forms draws them. It is ignored for
// every kind but reRender.
func corruptLogWith(t *rapid.T, data []byte, kind corruptKind, forms []reRenderForm) corruption {
	t.Helper()
	lines := gcSplitLines(t, data)
	n := len(lines)
	if n < kind.minLines() || n > gcMaxLines {
		t.Fatalf("corruptLog: a log of %d lines cannot take %v (want %d to %d)", n, kind, kind.minLines(), gcMaxLines)
	}
	if records, tornTail, err := verifyReader(bytes.NewReader(data), nil); err != nil || tornTail || records != n {
		t.Fatalf("corruptLog: the valid log does not verify: (%d, %v, %v) for %d lines", records, tornTail, err, n)
	}

	c := corruption{Kind: kind, N: n, OrigLines: lines, Original: slices.Clone(data), Other: -1, Offset: -1}
	switch kind {
	case byteFlip:
		c.Line = gcDrawIndex(t, "flip line", 0, n-1)
		line := lines[c.Line]
		off, where := gcDrawFlipOffset(t, line, c.Line == n-1)
		old := byte('\n')
		if off < len(line) {
			old = line[off]
		}
		nb, how := gcDrawNewByte(t, old)
		c.Offset = gcLineStart(lines, c.Line) + off
		c.OldByte, c.NewByte, c.Where, c.How = old, nb, where, how
		c.Corrupted = slices.Clone(data)
		c.Corrupted[c.Offset] = nb
		if old == '\n' || nb == '\n' {
			c.WantKind = kindMalformed // the line now ends somewhere else, or two lines run together
		}
	case deleteLine:
		c.Line = gcDrawIndex(t, "delete line", 0, n-2)
		c.Corrupted = gcJoinLines(slices.Delete(slices.Clone(lines), c.Line, c.Line+1))
		c.WantKind = kindSeq
	case swapLines:
		c.Line = gcDrawIndex(t, "swap lower line", 0, n-2)
		c.Other = gcDrawIndex(t, "swap higher line", c.Line+1, n-1)
		swapped := slices.Clone(lines)
		swapped[c.Line], swapped[c.Other] = swapped[c.Other], swapped[c.Line]
		c.Corrupted = gcJoinLines(swapped)
		c.WantKind = kindSeq
	case repeatLine:
		c.Line = gcDrawIndex(t, "repeat line", 0, n-1)
		c.Corrupted = gcJoinLines(slices.Insert(slices.Clone(lines), c.Line+1, lines[c.Line]))
		c.WantKind = kindSeq
	case reRender:
		c.Line = gcDrawIndex(t, "re-render line", 0, n-1)
		if forms == nil {
			forms = gcDrawForms(t)
		}
		c.Forms = gcSortedForms(forms)
		c.ReRendered, c.WantKind = gcReRender(t, lines[c.Line], c.Forms)
		out := slices.Clone(lines)
		out[c.Line] = c.ReRendered
		c.Corrupted = gcJoinLines(out)
	default:
		t.Fatalf("corruptLog: unknown kind %v", kind)
	}
	c.WantLine = gcWantLine(kind, c.Line)
	if err := c.validate(); err != nil {
		t.Fatalf("corruptLog: generator defect: %v: %v", err, c)
	}
	return c
}

// gcSortedForms returns the distinct forms in allReRenderForms order.
func gcSortedForms(forms []reRenderForm) []reRenderForm {
	var out []reRenderForm
	for _, f := range allReRenderForms {
		if slices.Contains(forms, f) {
			out = append(out, f)
		}
	}
	return out
}

// gcDrawForms draws a non-empty set of forms: a single form six times in ten, otherwise a random set.
func gcDrawForms(t *rapid.T) []reRenderForm {
	if rapid.IntRange(0, 9).Draw(t, "formMode") < 6 {
		return []reRenderForm{rapid.SampledFrom(allReRenderForms).Draw(t, "form")}
	}
	mask := rapid.IntRange(1, 1<<len(allReRenderForms)-1).Draw(t, "formMask")
	var forms []reRenderForm
	for i, f := range allReRenderForms {
		if mask&(1<<i) != 0 {
			forms = append(forms, f)
		}
	}
	return forms
}

// gcSpan is the half-open range [lo, hi) of offsets in a line.
type gcSpan struct{ lo, hi int }

// gcFlipSpans finds the value of the seq, time, prev and hash fields in a canonical line, by name. A field it cannot
// find is left out.
func gcFlipSpans(line []byte) map[string]gcSpan {
	spans := map[string]gcSpan{}
	add := func(name string, lo, hi int) {
		if lo >= 0 && lo < hi && hi <= len(line) {
			spans[name] = gcSpan{lo, hi}
		}
	}
	const seqOpen, timeOpen, prevOpen, hashOpen = `{"seq":`, `,"time":"`, `,"prev":"`, `,"hash":"`
	if bytes.HasPrefix(line, []byte(seqOpen)) {
		if end := bytes.Index(line, []byte(timeOpen)); end >= 0 {
			add(flipSeq, len(seqOpen), end)
			start := end + len(timeOpen)
			if q := bytes.IndexByte(line[start:], '"'); q >= 0 {
				add(flipTime, start, start+q)
			}
		}
	}
	if h := bytes.LastIndex(line, []byte(hashOpen)); h >= 0 {
		add(flipHash, h+len(hashOpen), len(line)-len(`"}`))
		if p := bytes.LastIndex(line[:h], []byte(prevOpen)); p >= 0 {
			add(flipPrev, p+len(prevOpen), h-len(`"`))
		}
	}
	return spans
}

// gcDrawFlipOffset draws the offset, inside the line, of the byte to change. The offset len(line) is the line's '\n'. It is
// not offered for the last line of the file: changing that byte turns the line into a Torn_Tail, which Verify accepts.
func gcDrawFlipOffset(t *rapid.T, line []byte, last bool) (offset int, where string) {
	t.Helper()
	spans := gcFlipSpans(line)
	var avail []string
	for _, w := range allFlipWhere {
		if _, ok := spans[w]; ok || w == flipOpenBrace || w == flipCloseBrace || w == flipAnyByte || (w == flipNewline && !last) {
			avail = append(avail, w)
		}
	}
	where = rapid.SampledFrom(avail).Draw(t, "flip where")
	switch where {
	case flipOpenBrace:
		return 0, where
	case flipCloseBrace:
		return len(line) - 1, where
	case flipNewline:
		return len(line), where
	case flipAnyByte:
		hi := len(line)
		if last {
			hi--
		}
		return rapid.IntRange(0, hi).Draw(t, "flip offset"), where
	}
	s := spans[where]
	return rapid.IntRange(s.lo, s.hi-1).Draw(t, "flip offset"), where
}

// gcStructuralBytes are the bytes that most change the shape of a line: the line end, the string and escape delimiters,
// the braces, the separators, white space, NUL and the largest byte.
var gcStructuralBytes = []byte{'\n', '"', '\\', '{', '}', ',', ':', ' ', '\t', '\r', 0x00, 0xff}

// gcDrawNewByte draws a value different from old: an arbitrary byte, a single bit flip, a structural byte, a byte of 0x80
// or more, or a byte of the same class (a hex digit for a hex digit, the other letter case for a letter) so that the
// result often still looks like valid JSON of the same shape.
func gcDrawNewByte(t *rapid.T, old byte) (nb byte, how string) {
	t.Helper()
	switch rapid.IntRange(0, 4).Draw(t, "new byte kind") {
	case 0:
		nb, how = rapid.Byte().Draw(t, "arbitrary byte"), newArbitrary
	case 1:
		nb, how = old^(1<<uint(rapid.IntRange(0, 7).Draw(t, "bit"))), newBitFlip
	case 2:
		nb, how = gcSameClassByte(t, old)
	case 3:
		nb, how = rapid.SampledFrom(gcStructuralBytes).Draw(t, "structural byte"), newStructural
	default:
		nb, how = byte(rapid.IntRange(0x80, 0xff).Draw(t, "non-ASCII byte")), newNonASCII
	}
	if nb == old {
		nb ^= 0x01
	}
	return nb, how
}

// gcSameClassByte returns a byte of the same class as old that is not old, and newSameClass. A lower-case hex digit
// becomes another hex digit or, for a-f, its upper-case letter; any other letter changes case; any other byte has one
// bit flipped.
func gcSameClassByte(t *rapid.T, old byte) (byte, string) {
	t.Helper()
	const hexDigits = "0123456789abcdef"
	isLetter := (old >= 'a' && old <= 'z') || (old >= 'A' && old <= 'Z')
	at := strings.IndexByte(hexDigits, old)
	switch {
	case at >= 0 && (!isLetter || rapid.Bool().Draw(t, "hex or case")):
		nb := hexDigits[rapid.IntRange(0, len(hexDigits)-1).Draw(t, "other hex digit")]
		if nb == old {
			nb = hexDigits[(at+1)%len(hexDigits)]
		}
		return nb, newSameClass
	case isLetter:
		return old ^ 0x20, newSameClass
	}
	return old ^ (1 << uint(rapid.IntRange(0, 7).Draw(t, "bit"))), newSameClass
}

// gcSameRecord reports whether a and b are the same Record: the same instant for Time, which Equal compares and ==
// does not, and the same value in every other field.
func gcSameRecord(a, b Record) bool {
	if !a.Time.Equal(b.Time) {
		return false
	}
	a.Time, b.Time = time.Time{}, time.Time{}
	return a == b
}

// The re-rendering model. A line is parsed into its pairs, each with the raw text of its key and value and the white
// space around them, so a form changes one aspect and render writes the object back out. With no form applied, render
// gives the original line.

// gcFields are the keys of a Record, in the order the encoder writes them.
var gcFields = []string{"seq", "time", "phase", "op", "path", "decision", "detail", "prev", "hash"}

// gcPair is one key and value of the object and the white space that surrounds them.
type gcPair struct {
	field string // the Record field the pair sets, or "" for an added field that is not part of Record
	real  bool   // true for the pair that holds the Record's value; false for a decoy or an identical copy
	key   string // the key as written, with its quotes
	val   string // the value as written

	beforeKey, afterKey, afterColon, afterVal string
}

type gcLayout struct {
	lead  string // white space before the object
	pairs []gcPair
	trail string // white space after the object
}

func (l gcLayout) render() []byte {
	var b bytes.Buffer
	b.WriteString(l.lead)
	b.WriteByte('{')
	for i, p := range l.pairs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(p.beforeKey)
		b.WriteString(p.key)
		b.WriteString(p.afterKey)
		b.WriteByte(':')
		b.WriteString(p.afterColon)
		b.WriteString(p.val)
		b.WriteString(p.afterVal)
	}
	b.WriteByte('}')
	b.WriteString(l.trail)
	return b.Bytes()
}

// gcParseLayout parses a canonical line, without its '\n', into its nine pairs in the order of the line.
func gcParseLayout(tb rapid.TB, line []byte) gcLayout {
	tb.Helper()
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil {
		tb.Fatalf("gcParseLayout: %q does not decode: %v", line, err)
	}
	var l gcLayout
	for _, f := range gcFields {
		v, ok := raw[f]
		if !ok {
			tb.Fatalf("gcParseLayout: %q has no field %q", line, f)
		}
		l.pairs = append(l.pairs, gcPair{field: f, real: true, key: `"` + f + `"`, val: string(v)})
	}
	if len(raw) != len(gcFields) {
		tb.Fatalf("gcParseLayout: %q has %d keys, want %d", line, len(raw), len(gcFields))
	}
	return l
}

// gcReRender returns line written differently, in every one of the given forms, so that it still decodes to the same
// Record, and the defect kind Verify must report for it. line is a canonical line without its '\n'. The kind is
// kindNonCanonical, except for a time in another offset and nothing else: encoding/json writes that Time back in the same
// spelling, so the canonical comparison passes and the hash, taken over a body with a different time text, does not
// (kindHash). It ends the test through t when the result does not decode to the same Record, equals line, or holds a
// '\n', which is a defect in the form and not in the log.
func gcReRender(t *rapid.T, line []byte, forms []reRenderForm) (out []byte, wantKind string) {
	t.Helper()
	var rec Record
	if err := json.Unmarshal(line, &rec); err != nil {
		t.Fatalf("gcReRender: %q does not decode: %v", line, err)
	}
	l := gcParseLayout(t, line)
	has := func(f reRenderForm) bool { return slices.Contains(forms, f) }
	if has(formStringEscape) {
		gcApplyEscape(t, &l)
	}
	wantKind = kindNonCanonical
	if has(formTimeFormat) {
		if keptByEncoder := gcApplyTime(t, &l, rec.Time); keptByEncoder && len(forms) == 1 {
			wantKind = kindHash
		}
	}
	if has(formKeyCase) {
		gcApplyKeyCase(t, &l)
	}
	if has(formKeyOrder) {
		gcApplyKeyOrder(t, &l)
	}
	if has(formExtraField) {
		gcApplyExtraField(t, &l)
	}
	if has(formDuplicateField) {
		gcApplyDuplicate(t, &l)
	}
	if has(formWhitespace) {
		gcApplyWhitespace(t, &l)
	}
	out = l.render()

	var got Record
	switch err := json.Unmarshal(out, &got); {
	case err != nil:
		t.Fatalf("gcReRender: forms %v turned %q into %q, which does not decode: %v", forms, line, out, err)
	case !gcSameRecord(got, rec):
		t.Fatalf("gcReRender: forms %v turned %q into %q, which decodes to %+v, not %+v", forms, line, out, got, rec)
	case bytes.Equal(out, line):
		t.Fatalf("gcReRender: forms %v left %q unchanged", forms, line)
	case bytes.IndexByte(out, '\n') >= 0:
		t.Fatalf("gcReRender: forms %v put a newline in %q", forms, out)
	}
	return out, wantKind
}

// gcApplyKeyOrder writes the keys in an order other than the canonical one. It runs before any pair is added.
func gcApplyKeyOrder(t *rapid.T, l *gcLayout) {
	t.Helper()
	identity := make([]int, len(l.pairs))
	for i := range identity {
		identity[i] = i
	}
	order := rapid.Permutation(identity).Draw(t, "key order")
	if slices.Equal(order, identity) {
		order[0], order[1] = order[1], order[0]
	}
	pairs := make([]gcPair, len(order))
	for i, j := range order {
		pairs[i] = l.pairs[j]
	}
	l.pairs = pairs
}

// gcApplyKeyCase writes one to three keys with at least one upper-case letter, such as "Seq" or "hASH". encoding/json
// matches keys to fields without regard to case.
func gcApplyKeyCase(t *rapid.T, l *gcLayout) {
	t.Helper()
	for i, count := 0, rapid.IntRange(1, 3).Draw(t, "key case count"); i < count; i++ {
		p := &l.pairs[rapid.IntRange(0, len(l.pairs)-1).Draw(t, "key case pair")]
		name := []byte(p.field)
		forced := rapid.IntRange(0, len(name)-1).Draw(t, "forced upper")
		for j := range name {
			if j == forced || rapid.Bool().Draw(t, "upper") {
				name[j] -= 'a' - 'A'
			}
		}
		p.key = `"` + string(name) + `"`
	}
}

// gcExtraKeys are names of fields that are not part of Record. None equals a Record key under case folding, which
// encoding/json applies, so an added field never sets one.
var gcExtraKeys = []string{
	`"extra"`, `"x"`, `"_"`, `"id"`, `"meta"`, `"hash2"`, `"seq2"`, `"note"`, `"a b"`, `"é"`, `"日本"`, `"k\u0041"`, `""`,
	`"__proto__"`,
}

// gcExtraValues are JSON values for an added field: every kind of value, nested ones, a number that overflows every Go
// type, and strings that look like part of a record.
var gcExtraValues = []string{
	`1`, `-0`, `1.5e3`, `0.1`, `true`, `false`, `null`, `""`, `"x"`, `"\u0000"`, `[]`, `[1,2,[3]]`, `{}`, `{"a":{"b":null}}`,
	`12345678901234567890123`, `"seq"`, `{"seq":2,"hash":"x"}`,
}

// gcApplyExtraField adds one to three fields that are not part of Record, at random places.
func gcApplyExtraField(t *rapid.T, l *gcLayout) {
	t.Helper()
	for i, count := 0, rapid.IntRange(1, 3).Draw(t, "extra count"); i < count; i++ {
		p := gcPair{
			key: rapid.SampledFrom(gcExtraKeys).Draw(t, "extra key"),
			val: rapid.SampledFrom(gcExtraValues).Draw(t, "extra value"),
		}
		l.pairs = slices.Insert(l.pairs, rapid.IntRange(0, len(l.pairs)).Draw(t, "extra at"), p)
	}
}

// gcDecoys are values for a repeated key that encoding/json accepts for the field and then overwrites with the later,
// real value. A null leaves the field alone, and any of them before the real pair is overwritten by it.
func gcDecoys(field string) []string {
	switch field {
	case "seq":
		return []string{`0`, `7`, `null`, `18446744073709551615`}
	case "time":
		return []string{`null`, `"2000-01-01T00:00:00Z"`}
	}
	return []string{`null`, `""`, `"decoy"`, `"\u0000"`}
}

// gcApplyDuplicate writes one or two Record keys twice: either an identical copy anywhere, or a decoy value before the
// real pair. The last occurrence of every key is then the real value or an identical copy of it, which is what
// encoding/json keeps.
func gcApplyDuplicate(t *rapid.T, l *gcLayout) {
	t.Helper()
	for i, count := 0, rapid.IntRange(1, 2).Draw(t, "duplicate count"); i < count; i++ {
		var reals []int
		for j, p := range l.pairs {
			if p.real {
				reals = append(reals, j)
			}
		}
		ri := rapid.SampledFrom(reals).Draw(t, "duplicate of")
		dup := gcPair{field: l.pairs[ri].field, key: l.pairs[ri].key}
		var at int
		if rapid.Bool().Draw(t, "decoy") {
			dup.val = rapid.SampledFrom(gcDecoys(dup.field)).Draw(t, "decoy value")
			at = rapid.IntRange(0, ri).Draw(t, "decoy at")
		} else {
			dup.val = l.pairs[ri].val
			at = rapid.IntRange(0, len(l.pairs)).Draw(t, "copy at")
		}
		l.pairs = slices.Insert(l.pairs, at, dup)
	}
}

// gcApplyWhitespace adds at least one run of 1 to 3 JSON white space characters other than '\n' (a '\n' would end the
// line): in one place, or in any of the places before the object, after it, and around every key, colon, value and comma.
func gcApplyWhitespace(t *rapid.T, l *gcLayout) {
	t.Helper()
	slots := []*string{&l.lead, &l.trail}
	for i := range l.pairs {
		p := &l.pairs[i]
		slots = append(slots, &p.beforeKey, &p.afterKey, &p.afterColon, &p.afterVal)
	}
	space := rapid.StringOfN(rapid.SampledFrom([]rune{' ', '\t', '\r'}), 1, 3, -1)
	if rapid.Bool().Draw(t, "one place") {
		*slots[rapid.IntRange(0, len(slots)-1).Draw(t, "place")] = space.Draw(t, "space")
		return
	}
	forced := rapid.IntRange(0, len(slots)-1).Draw(t, "forced place")
	for i, s := range slots {
		if i == forced || rapid.Bool().Draw(t, "place used") {
			*s = space.Draw(t, "space")
		}
	}
}

// gcEscapeAlternatives returns the other ways to write r inside a JSON string that decode to r, given the one way the
// encoder writes it (canon): \uXXXX in lower and upper case, a surrogate pair for a rune above U+FFFF, the short
// escapes, \/, and the raw U+2028 and U+2029, which the encoder always escapes. It is empty for a rune with no other
// spelling, such as NUL.
func gcEscapeAlternatives(r rune, canon string) []string {
	var alts []string
	add := func(s string) {
		if s != canon && !slices.Contains(alts, s) {
			alts = append(alts, s)
		}
	}
	if r <= 0xFFFF {
		add(fmt.Sprintf(`\u%04x`, r))
		add(fmt.Sprintf(`\u%04X`, r))
	} else {
		hi, lo := utf16.EncodeRune(r)
		add(fmt.Sprintf(`\u%04x\u%04x`, hi, lo))
		add(fmt.Sprintf(`\u%04X\u%04X`, hi, lo))
	}
	switch r {
	case '"':
		add(`\"`)
	case '\\':
		add(`\\`)
	case '/':
		add(`\/`)
	case '\b':
		add(`\b`)
	case '\f':
		add(`\f`)
	case '\n':
		add(`\n`)
	case '\r':
		add(`\r`)
	case '\t':
		add(`\t`)
	case 0x2028, 0x2029:
		add(string(r))
	}
	return alts
}

// gcCanonicalPiece returns how the encoder writes one rune inside a string, without the quotes.
func gcCanonicalPiece(tb rapid.TB, r rune) string {
	tb.Helper()
	b, err := encodeJSON(string(r))
	if err != nil {
		tb.Fatalf("gcCanonicalPiece: %v", err)
	}
	quoted := string(bytes.TrimSuffix(b, []byte{'\n'}))
	return quoted[1 : len(quoted)-1]
}

// gcApplyEscape rewrites one string field with at least one rune spelled another way. The time field is not eligible,
// because time.Time.UnmarshalJSON does not process escapes. The hash field always qualifies: it is 64 hex digits.
func gcApplyEscape(t *rapid.T, l *gcLayout) {
	t.Helper()
	type change struct {
		runes []rune
		alts  [][]string // per rune; empty when the rune has no other spelling
		canon []string
	}
	candidates := map[int]change{}
	var order []int
	for i, p := range l.pairs {
		if !p.real || p.field == "seq" || p.field == "time" {
			continue
		}
		var s string
		if err := json.Unmarshal([]byte(p.val), &s); err != nil {
			t.Fatalf("gcApplyEscape: %s value %q does not decode as a string: %v", p.field, p.val, err)
		}
		ch := change{runes: []rune(s)}
		hasAlt := false
		for _, r := range ch.runes {
			canon := gcCanonicalPiece(t, r)
			alts := gcEscapeAlternatives(r, canon)
			ch.canon = append(ch.canon, canon)
			ch.alts = append(ch.alts, alts)
			hasAlt = hasAlt || len(alts) > 0
		}
		if hasAlt {
			candidates[i] = ch
			order = append(order, i)
		}
	}
	if len(order) == 0 {
		t.Fatalf("gcApplyEscape: no string field has a rune with another spelling")
	}
	pi := rapid.SampledFrom(order).Draw(t, "escape field")
	ch := candidates[pi]
	var changeable []int
	for i, alts := range ch.alts {
		if len(alts) > 0 {
			changeable = append(changeable, i)
		}
	}
	forced := rapid.SampledFrom(changeable).Draw(t, "forced rune")
	var b strings.Builder
	b.WriteByte('"')
	for i := range ch.runes {
		piece := ch.canon[i]
		if len(ch.alts[i]) > 0 && (i == forced || rapid.Bool().Draw(t, "escape rune")) {
			piece = rapid.SampledFrom(ch.alts[i]).Draw(t, "spelling")
		}
		b.WriteString(piece)
	}
	b.WriteByte('"')
	l.pairs[pi].val = b.String()
}

// The zone spellings gcTimeText writes.
const (
	zoneZ         = iota // Z, as the encoder writes UTC
	zonePlusZero         // +00:00
	zoneMinusZero        // -00:00
	zoneOffset           // another offset, in whole minutes
)

// gcTimeText writes the instant at as an RFC 3339 string with the given zone spelling and the given number of fractional
// digits. offsetMinutes is used only for zoneOffset. digits must be at least the number of digits the encoder writes
// (the nanoseconds without trailing zeros), so the instant is exact, and at most 9. With digits 0 and no nanoseconds
// there is no fraction.
func gcTimeText(at time.Time, zone, offsetMinutes, digits int) string {
	at = at.UTC()
	local, suffix := at, "Z"
	switch zone {
	case zonePlusZero:
		suffix = "+00:00"
	case zoneMinusZero:
		suffix = "-00:00"
	case zoneOffset:
		local = at.Add(time.Duration(offsetMinutes) * time.Minute)
		sign, m := '+', offsetMinutes
		if m < 0 {
			sign, m = '-', -m
		}
		suffix = fmt.Sprintf("%c%02d:%02d", sign, m/60, m%60)
	}
	s := local.Format("2006-01-02T15:04:05")
	if digits > 0 {
		s += "." + fmt.Sprintf("%09d", at.Nanosecond())[:digits]
	}
	return s + suffix
}

// gcApplyTime writes the time field as the same instant in a spelling other than the encoder's. It reports whether the
// spelling is one that encoding/json writes back unchanged for the Time it decodes to: an offset other than zero, with
// the digits the encoder would write. With any other zone spelling, or with trailing zeros, the decoded Time encodes
// differently.
func gcApplyTime(t *rapid.T, l *gcLayout, at time.Time) (keptByEncoder bool) {
	t.Helper()
	minDigits := len(strings.TrimRight(fmt.Sprintf("%09d", at.UTC().Nanosecond()), "0"))
	digits := minDigits
	if rapid.Bool().Draw(t, "pad fraction") {
		digits = rapid.IntRange(minDigits, 9).Draw(t, "fraction digits")
	}
	zone := rapid.IntRange(zoneZ, zoneOffset).Draw(t, "zone")
	offset := 0
	if zone == zoneOffset {
		offset = rapid.IntRange(-14*60, 14*60).Draw(t, "offset minutes")
		if y := at.UTC().Add(time.Duration(offset) * time.Minute).Year(); offset == 0 || y < 1 || y > 9999 {
			zone = zonePlusZero // no other offset keeps the year four digits
		}
	}
	if zone == zoneZ && digits == minDigits {
		zone = zonePlusZero // the encoder's own spelling: change the zone
	}
	for i := range l.pairs {
		if l.pairs[i].real && l.pairs[i].field == "time" {
			l.pairs[i].val = `"` + gcTimeText(at, zone, offset, digits) + `"`
			return zone == zoneOffset && digits == minDigits
		}
	}
	t.Fatalf("gcApplyTime: no time pair")
	return false
}

// ---------------------------------------------------------------------------------------------------------------------
// Self-tests

// gcSweepExamples is how many seeded examples the sweep tests draw. Example(seed) is deterministic, so the coverage
// counts are the same on every run and the tests cannot flake.
const gcSweepExamples = 2000

// gcSweepSeed is the seed of example i of the sweeps. It is offset so the sweeps draw different examples from the ones
// gen_records_test.go draws.
func gcSweepSeed(i int) int { return 7_000_000 + i }

func TestGenCorruptSweepReachesEveryKindPositionAndForm(t *testing.T) {
	g := genCorruption("")
	type kp struct {
		kind corruptKind
		pos  linePos
	}
	reached := map[kp]int{}
	kinds := map[corruptKind]int{}
	forms := map[reRenderForm]int{}
	where := map[string]int{}
	how := map[string]int{}
	var sameClassInHash, flippedToNewline, flippedFromNewline, sizes1, sizes2, sizes50, lastRepeated, reRenderHash int
	minN, maxN := gcMaxLines, 0

	for i := 0; i < gcSweepExamples; i++ {
		c := g.Example(gcSweepSeed(i))
		if err := c.validate(); err != nil {
			t.Fatalf("example %d: %v: %v", i, err, c)
		}
		records, tornTail, err := verifyReader(bytes.NewReader(c.Corrupted), nil)
		c.checkVerdict(t, "verifyReader", records, tornTail, err)

		kinds[c.Kind]++
		for _, p := range c.positions() {
			reached[kp{c.Kind, p}]++
		}
		minN, maxN = min(minN, c.N), max(maxN, c.N)
		switch c.N {
		case 1:
			sizes1++
		case 2:
			sizes2++
		case gcMaxLines:
			sizes50++
		}
		switch c.Kind {
		case byteFlip:
			where[c.Where]++
			how[c.How]++
			if c.Where == flipHash && c.How == newSameClass {
				sameClassInHash++
			}
			if c.NewByte == '\n' {
				flippedToNewline++
			}
			if c.OldByte == '\n' {
				flippedFromNewline++
			}
		case repeatLine:
			if c.Line == c.N-1 {
				lastRepeated++
			}
		case reRender:
			for _, f := range c.Forms {
				forms[f]++
			}
			if c.WantKind == kindHash {
				reRenderHash++
			}
		}
	}

	for _, k := range allCorruptKinds {
		if kinds[k] == 0 {
			t.Errorf("%d examples never produced %v", gcSweepExamples, k)
		}
		reach := reachablePositions(k)
		for _, p := range allLinePos {
			got := reached[kp{k, p}]
			switch {
			case slices.Contains(reach, p) && got == 0:
				t.Errorf("%d examples never produced %v at the %v line", gcSweepExamples, k, p)
			case !slices.Contains(reach, p) && got != 0:
				t.Errorf("%v reached the %v line %d times, but that position is excluded for it", k, p, got)
			}
		}
	}
	for _, f := range allReRenderForms {
		if forms[f] == 0 {
			t.Errorf("%d examples never applied %v", gcSweepExamples, f)
		}
	}
	for _, w := range allFlipWhere {
		if where[w] == 0 {
			t.Errorf("no byteFlip landed at %q", w)
		}
	}
	for _, h := range allFlipHow {
		if how[h] == 0 {
			t.Errorf("no byteFlip chose its new byte as a %q", h)
		}
	}
	for name, n := range map[string]int{
		"a same-class byte in the hash digits":   sameClassInHash,
		"a byte changed into a newline":          flippedToNewline,
		"a newline changed into another byte":    flippedFromNewline,
		"a log of 1 line":                        sizes1,
		"a log of 2 lines":                       sizes2,
		"a log of 50 lines":                      sizes50,
		"a repeat of the last line":              lastRepeated,
		"a re-render that only the hash rejects": reRenderHash,
	} {
		if n == 0 {
			t.Errorf("%d examples never produced %s", gcSweepExamples, name)
		}
	}
	if minN != 1 || maxN != gcMaxLines {
		t.Errorf("log sizes ran from %d to %d, want 1 to %d", minN, maxN, gcMaxLines)
	}
}

// TestGenCorruptKindsFitTheirLogs checks the sizes: deleting and swapping always get logs of 2 or more lines, and a
// generator limited to one kind still produces it.
func TestGenCorruptKindsFitTheirLogs(t *testing.T) {
	for _, k := range allCorruptKinds {
		g := genCorruptionOf("", k)
		for i := 0; i < 100; i++ {
			c := g.Example(gcSweepSeed(i))
			if c.Kind != k {
				t.Fatalf("a generator limited to %v produced %v", k, c.Kind)
			}
			if c.N < k.minLines() || c.N > gcMaxLines {
				t.Fatalf("%v got a log of %d lines, want %d to %d", k, c.N, k.minLines(), gcMaxLines)
			}
		}
	}
}

// TestGenCorruptPropertyVerifyRejects is the generator driven by rapid.Check: logs of 1 to 50 records built through
// Create and Append in real files, the corrupted log written to a real file, and Verify's verdict checked against what
// the corruption demands. It counts the kinds and fails on any that never came up.
func TestGenCorruptPropertyVerifyRejects(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	seen := map[corruptKind]int{}

	rapid.Check(t, func(rt *rapid.T) {
		c := genCorruption(outer).Draw(rt, "corruption")
		seen[c.Kind]++
		c.requireRejected(rt, freshDir(rt, outer))
	})

	for _, k := range allCorruptKinds {
		if seen[k] == 0 {
			t.Errorf("no check produced %v", k)
		}
	}
}

// TestGenCorruptFileLogMatchesMemoryLog shows that the logs built in memory, which the sweeps use, are byte for byte the
// logs that Create and Append write to a real file, which genCorruption(outer) uses.
func TestGenCorruptFileLogMatchesMemoryLog(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		recs := genRecords(recordOpts{}, 1, 5).Draw(rt, "records")
		fromFile, fromMemory := gcFileLog(rt, outer, recs), gcMemoryLog(rt, recs)
		if !bytes.Equal(fromFile, fromMemory) {
			rt.Fatalf("the file holds %q, the in-memory log %q", fromFile, fromMemory)
		}
	})
}

// TestGenCorruptLastNewlineIsTheOnlyAcceptedFlip changes every byte of a two-record log to each of the 255 other values
// and finds that Verify accepts exactly one class: the final '\n', which turns the last line into a Torn_Tail.
// Everything else is rejected with ErrCorrupt. The records hold characters that stress the encoding: a newline, quotes,
// a backslash, a character outside ASCII, a fraction in the time.
func TestGenCorruptLastNewlineIsTheOnlyAcceptedFlip(t *testing.T) {
	isolateEnv(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 6_000_000, time.UTC)
	data := gcMemoryLog(t, []Record{
		{Time: at, Phase: "pkg:install", Op: "write", Path: "a\nb\"c\\d é.txt", Decision: DecisionDeny, Detail: "<&>"},
		{Time: at.Add(time.Hour), Phase: "agent:code", Op: "read", Path: ".env", Decision: DecisionCanary},
	})
	lines := gcSplitLines(t, data)
	last := len(data) - 1
	if data[last] != '\n' || len(lines) != 2 {
		t.Fatalf("fixture is not two lines ending in a newline")
	}

	// Every value for the final newline, and for every other byte the values most likely to get through: each single bit
	// flip, the structural bytes, the neighbours of the byte, a hex digit, a letter and the extremes.
	valuesFor := func(off int) []int {
		if off == last {
			all := make([]int, 256)
			for v := range all {
				all[v] = v
			}
			return all
		}
		old := data[off]
		vals := []int{int(old) + 1, int(old) - 1, 0x80, 0xff, '0', '9', 'a', 'f', 'A', 'Z', 'x'}
		for bit := 0; bit < 8; bit++ {
			vals = append(vals, int(old^(1<<uint(bit))))
		}
		for _, b := range gcStructuralBytes {
			vals = append(vals, int(b))
		}
		return vals
	}

	accepted := map[int]int{} // offset -> number of values accepted
	for off := range data {
		for _, v := range valuesFor(off) {
			if v < 0 || v > 255 || byte(v) == data[off] {
				continue
			}
			mutated := slices.Clone(data)
			mutated[off] = byte(v)
			records, torn, err := verifyReader(bytes.NewReader(mutated), nil)
			if err == nil {
				accepted[off]++
				if off != last || !torn || records != 1 {
					t.Fatalf("offset %d -> %#x accepted as (%d, %v, nil), want only the final newline to be accepted, as a torn tail after 1 record",
						off, v, records, torn)
				}
				continue
			}
			if !errors.Is(err, ErrCorrupt) {
				t.Fatalf("offset %d -> %#x: error %q does not wrap ErrCorrupt", off, v, err)
			}
		}
	}
	if got := accepted[last]; got != 255 {
		t.Errorf("the final newline was accepted for %d of 255 other values, want all of them", got)
	}
	if len(accepted) != 1 {
		t.Errorf("flips were accepted at %d offsets, want exactly the final newline: %v", len(accepted), accepted)
	}
}

// TestGenCorruptNeverFlipsTheFinalNewline draws byte flips of the last line only, and finds that none touches the final
// '\n' of the file and that every other offset of that line can be reached, the '\n' of the line before it included.
func TestGenCorruptNeverFlipsTheFinalNewline(t *testing.T) {
	g := genCorruptionOf("", byteFlip)
	var lastLine, atClosingBrace int
	for i := 0; i < 600; i++ {
		c := g.Example(gcSweepSeed(i))
		if c.Offset == len(c.Original)-1 {
			t.Fatalf("example %d flips the final newline: %v", i, c)
		}
		if c.Line == c.N-1 {
			lastLine++
			if c.Offset == len(c.Original)-2 {
				atClosingBrace++
			}
		}
	}
	if lastLine == 0 || atClosingBrace == 0 {
		t.Errorf("flips of the last line: %d, of its closing brace: %d, want both above zero", lastLine, atClosingBrace)
	}
}

// TestGenCorruptEveryFormAlone applies each re-rendering form by itself. validate (run by the generator) shows that the
// line decodes to the same Record and differs in bytes; here Verify must reject it as non-canonical at that line.
func TestGenCorruptEveryFormAlone(t *testing.T) {
	for _, f := range allReRenderForms {
		t.Run(f.String(), func(t *testing.T) {
			g := rapid.Custom(func(rt *rapid.T) corruption {
				recs := genRecords(recordOpts{}, 1, 5).Draw(rt, "records")
				return corruptLogWith(rt, gcMemoryLog(rt, recs), reRender, []reRenderForm{f})
			})
			for i := 0; i < 400; i++ {
				c := g.Example(gcSweepSeed(i))
				if !slices.Equal(c.Forms, []reRenderForm{f}) {
					t.Fatalf("asked for %v alone, got %v", f, c.Forms)
				}
				records, tornTail, err := verifyReader(bytes.NewReader(c.Corrupted), nil)
				c.checkVerdict(t, "verifyReader", records, tornTail, err)
			}
		})
	}
}

// gcLenientVerify is Verify without the canonical comparison: it accepts any JSON that decodes to a Record and chains.
// It has the same Seq, Prev and Hash checks as Verify, written out here.
func gcLenientVerify(data []byte) error {
	prev := Genesis
	for i, line := range bytes.SplitAfter(data, []byte{'\n'}) {
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal(bytes.TrimSuffix(line, []byte{'\n'}), &rec); err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		body, err := encodeBody(rec)
		if err != nil {
			return fmt.Errorf("line %d: %w", i+1, err)
		}
		switch {
		case rec.Seq != uint64(i+1):
			return fmt.Errorf("line %d: seq %d", i+1, rec.Seq)
		case rec.Prev != prev:
			return fmt.Errorf("line %d: prev %q", i+1, rec.Prev)
		case rec.Hash != chainHash(rec.Prev, body):
			return fmt.Errorf("line %d: hash %q", i+1, rec.Hash)
		}
		prev = rec.Hash
	}
	return nil
}

// TestGenCorruptReRenderPassesEveryCheckExceptCanonical shows a re-rendered log is a real test of the canonical
// comparison: decoding, Seq, Prev and Hash all pass, and Verify still rejects it. Without that comparison it would be
// accepted, so a Verify that drops it fails the tamper property. The exception is a time in an offset other than zero:
// the decoded Time keeps the offset, so the body that the hash covers changes, and a verifier without the canonical
// comparison rejects the log on its hash. When nothing else was changed (WantKind kindHash) Verify itself rejects it on
// the hash, because the canonical comparison passes.
func TestGenCorruptReRenderPassesEveryCheckExceptCanonical(t *testing.T) {
	if err := gcLenientVerify(gcMemoryLog(t, []Record{{Time: time.Unix(1_700_000_000, 0), Decision: DecisionDeny}})); err != nil {
		t.Fatalf("gcLenientVerify rejects a valid log: %v", err)
	}
	g := genCorruptionOf("", reRender)
	var canonicalOnly, offsetTime, hashOnly int
	for i := 0; i < 600; i++ {
		c := g.Example(gcSweepSeed(i))
		var rec Record
		if err := json.Unmarshal(c.ReRendered, &rec); err != nil {
			t.Fatalf("example %d: %v", i, err)
		}
		lenient := gcLenientVerify(c.Corrupted)
		if _, offset := rec.Time.Zone(); offset == 0 {
			canonicalOnly++
			if lenient != nil {
				t.Fatalf("example %d: a verifier with no canonical comparison rejects the re-rendered log: %v: %v", i, lenient, c)
			}
		} else {
			offsetTime++
			if lenient == nil || !strings.Contains(lenient.Error(), "hash") {
				t.Fatalf("example %d: want a verifier with no canonical comparison to reject a time in another offset on its hash, got %v: %v",
					i, lenient, c)
			}
		}
		if c.WantKind == kindHash {
			hashOnly++
		}
		if _, _, err := verifyReader(bytes.NewReader(c.Corrupted), nil); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("example %d: verifyReader = %v, want ErrCorrupt: %v", i, err, c)
		}
	}
	if canonicalOnly == 0 || offsetTime == 0 || hashOnly == 0 {
		t.Errorf("re-rendered logs: %d rejected only by the canonical comparison, %d with a time in another offset, %d rejected only by the hash; want all above zero",
			canonicalOnly, offsetTime, hashOnly)
	}
	// The same verifier does reject every other kind, so the sweep above is not vacuous in the other direction.
	for _, k := range []corruptKind{deleteLine, swapLines, repeatLine} {
		g := genCorruptionOf("", k)
		for i := 0; i < 100; i++ {
			c := g.Example(gcSweepSeed(i))
			if gcLenientVerify(c.Corrupted) == nil {
				t.Fatalf("a verifier with no canonical comparison accepts %v", c)
			}
		}
	}
}

func TestGenCorruptLayoutRendersTheOriginalLine(t *testing.T) {
	g := genRecords(recordOpts{}, 1, 6)
	for i := 0; i < 300; i++ {
		for _, line := range gcSplitLines(t, gcMemoryLog(t, g.Example(gcSweepSeed(i)))) {
			if got := gcParseLayout(t, line).render(); !bytes.Equal(got, line) {
				t.Fatalf("render of the parsed layout = %q, want the original %q", got, line)
			}
		}
	}
}

// TestGenCorruptNumberFormatsDoNotDecode records why there is no number-format re-rendering: encoding/json decodes only
// plain digits into the uint64 Seq. Each spelling here fails to decode, so a log that used one would be malformed
// JSON to Verify and not a re-rendering of the same Record. If a Go release starts to accept one, this test fails and
// the generator can gain a number form.
func TestGenCorruptNumberFormatsDoNotDecode(t *testing.T) {
	for _, seq := range []string{`1.0`, `1e0`, `1E0`, `1e+0`, `+1`, `01`, `-0`, `1.`, `0x1`, `"1"`, `1.5`, `-1`} {
		var rec Record
		if err := json.Unmarshal([]byte(`{"seq":`+seq+`}`), &rec); err == nil {
			t.Errorf("seq written as %s decodes to %d, so the generator can re-render Seq in that format", seq, rec.Seq)
		}
	}
	var rec Record
	if err := json.Unmarshal([]byte(`{"seq":1}`), &rec); err != nil || rec.Seq != 1 {
		t.Errorf("plain digits decode to (%d, %v), want (1, nil)", rec.Seq, err)
	}
}

func TestGenCorruptTimeText(t *testing.T) {
	half := time.Date(2026, 1, 2, 3, 4, 5, 500_000_000, time.UTC)
	whole := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	tests := []struct {
		name          string
		at            time.Time
		zone, offset  int
		digits        int
		want          string
		sameAsEncoder bool
	}{
		{"canonical half second", half, zoneZ, 0, 1, "2026-01-02T03:04:05.5Z", true},
		{"canonical whole second", whole, zoneZ, 0, 0, "2026-01-02T03:04:05Z", true},
		{"plus zero", half, zonePlusZero, 0, 1, "2026-01-02T03:04:05.5+00:00", false},
		{"minus zero, padded", half, zoneMinusZero, 0, 3, "2026-01-02T03:04:05.500-00:00", false},
		{"offset east, nine digits", half, zoneOffset, 330, 9, "2026-01-02T08:34:05.500000000+05:30", false},
		{"offset west", half, zoneOffset, -90, 1, "2026-01-02T01:34:05.5-01:30", false},
		{"whole second with a fraction", whole, zoneZ, 0, 3, "2026-01-02T03:04:05.000Z", false},
		{"offset over midnight", whole, zoneOffset, 14 * 60, 0, "2026-01-02T17:04:05+14:00", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := gcTimeText(tc.at, tc.zone, tc.offset, tc.digits)
			if got != tc.want {
				t.Fatalf("gcTimeText = %q, want %q", got, tc.want)
			}
			var back time.Time
			if err := json.Unmarshal([]byte(`"`+got+`"`), &back); err != nil || !back.Equal(tc.at) {
				t.Fatalf("%q decodes to (%v, %v), want the instant %v", got, back, err, tc.at)
			}
			enc, err := json.Marshal(tc.at)
			if err != nil {
				t.Fatal(err)
			}
			if same := string(enc) == `"`+got+`"`; same != tc.sameAsEncoder {
				t.Fatalf("%q equals the encoder's %s: %v, want %v", got, enc, same, tc.sameAsEncoder)
			}
		})
	}
}

// TestGenCorruptValidateRejectsBrokenResults shows validate can fail: each row changes a valid corruption in one way that
// the definition of its kind forbids.
func TestGenCorruptValidateRejectsBrokenResults(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	recs := []Record{
		{Time: at, Phase: "pkg:install", Op: "open", Path: "a", Decision: DecisionAllow},
		{Time: at, Phase: "pkg:install", Op: "write", Path: "b", Decision: DecisionDeny},
		{Time: at, Phase: "agent:code", Op: "read", Path: ".env", Decision: DecisionCanary},
	}
	data := gcMemoryLog(t, recs)
	lines := gcSplitLines(t, data)
	base := func(kind corruptKind) corruption {
		return corruption{Kind: kind, N: 3, OrigLines: lines, Original: data, Other: -1, Offset: -1, WantLine: 2, Line: 1}
	}
	flipped := func() corruption {
		c := base(byteFlip)
		c.Offset = gcLineStart(lines, 1) + 2
		c.OldByte, c.NewByte = data[c.Offset], 'X'
		c.Corrupted = slices.Clone(data)
		c.Corrupted[c.Offset] = 'X'
		return c
	}
	deleted := func() corruption {
		c := base(deleteLine)
		c.Corrupted = gcJoinLines([][]byte{lines[0], lines[2]})
		return c
	}
	swapped := func() corruption {
		c := base(swapLines)
		c.Other = 2
		c.Corrupted = gcJoinLines([][]byte{lines[0], lines[2], lines[1]})
		return c
	}
	repeated := func() corruption {
		c := base(repeatLine)
		c.WantLine = 3
		c.Corrupted = gcJoinLines([][]byte{lines[0], lines[1], lines[1], lines[2]})
		return c
	}
	rendered := func() corruption {
		c := base(reRender)
		c.Forms = []reRenderForm{formWhitespace}
		c.ReRendered = append([]byte(" "), lines[1]...)
		c.Corrupted = gcJoinLines([][]byte{lines[0], c.ReRendered, lines[2]})
		return c
	}
	for _, c := range []corruption{flipped(), deleted(), swapped(), repeated(), rendered()} {
		if err := c.validate(); err != nil {
			t.Fatalf("the valid %v corruption fails validate: %v", c.Kind, err)
		}
	}

	tests := []struct {
		name string
		make func() corruption
		edit func(c *corruption)
	}{
		{"nothing changed", flipped, func(c *corruption) { c.Corrupted = slices.Clone(c.Original) }},
		{"flip to the same value", flipped, func(c *corruption) { c.NewByte = c.OldByte; c.Corrupted = slices.Clone(c.Original) }},
		{"two bytes changed", flipped, func(c *corruption) { c.Corrupted[c.Offset+1] ^= 1 }},
		{"flip of the final newline", flipped, func(c *corruption) {
			c.Offset = len(c.Original) - 1
			c.OldByte, c.NewByte, c.Line, c.WantLine = '\n', 'X', 2, 3
			c.Corrupted = slices.Clone(c.Original)
			c.Corrupted[c.Offset] = 'X'
		}},
		{"flip in another line than Line", flipped, func(c *corruption) { c.Line, c.WantLine = 0, 1 }},
		{"delete the last line", deleted, func(c *corruption) {
			c.Line, c.WantLine = 2, 3
			c.Corrupted = gcJoinLines([][]byte{lines[0], lines[1]})
		}},
		{"deleted the wrong line", deleted, func(c *corruption) { c.Corrupted = gcJoinLines([][]byte{lines[1], lines[2]}) }},
		{"swap a line with itself", swapped, func(c *corruption) { c.Other = c.Line }},
		{"swap leaves the order", swapped, func(c *corruption) { c.Corrupted = slices.Clone(c.Original) }},
		{"repeat that repeats nothing", repeated, func(c *corruption) { c.Corrupted = slices.Clone(c.Original) }},
		{"repeat of another line", repeated, func(c *corruption) { c.Corrupted = gcJoinLines([][]byte{lines[0], lines[0], lines[1], lines[2]}) }},
		{"WantLine of the wrong line", repeated, func(c *corruption) { c.WantLine = 2 }},
		{"re-render with no forms", rendered, func(c *corruption) { c.Forms = nil }},
		{"re-render that changes the Record", rendered, func(c *corruption) {
			c.ReRendered = bytes.Replace(lines[1], []byte(`"op":"write"`), []byte(`"op":"WRITE"`), 1)
			c.Corrupted = gcJoinLines([][]byte{lines[0], c.ReRendered, lines[2]})
		}},
		{"re-render that is not JSON", rendered, func(c *corruption) {
			c.ReRendered = []byte("{")
			c.Corrupted = gcJoinLines([][]byte{lines[0], c.ReRendered, lines[2]})
		}},
		{"re-render with a newline", rendered, func(c *corruption) {
			c.ReRendered = append(slices.Clone(lines[1][:len(lines[1])-1]), '\n', '}')
			c.Corrupted = gcJoinLines([][]byte{lines[0], c.ReRendered, lines[2]})
		}},
		{"re-render equal to the original", rendered, func(c *corruption) {
			c.ReRendered = slices.Clone(lines[1])
			c.Corrupted = slices.Clone(c.Original)
		}},
		{"Corrupted without a final newline", flipped, func(c *corruption) { c.Corrupted = c.Corrupted[:len(c.Corrupted)-1] }},
		{"N that is not the line count", flipped, func(c *corruption) { c.N = 2 }},
		{"Other set on a flip", flipped, func(c *corruption) { c.Other = 2 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.make()
			c.Corrupted = slices.Clone(c.Corrupted)
			tc.edit(&c)
			if err := c.validate(); err == nil {
				t.Fatalf("validate accepted a broken corruption: %v", c)
			}
		})
	}
}

// TestGenCorruptCheckVerdictCanFail shows requireRejected and checkVerdict end the test when Verify's verdict is not the
// one the corruption demands: an accepted log, the wrong line, the wrong kind, a torn tail, and an error that is not
// ErrCorrupt.
func TestGenCorruptCheckVerdictCanFail(t *testing.T) {
	isolateEnv(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	valid := gcMemoryLog(t, []Record{{Time: at, Decision: DecisionAllow}, {Time: at, Decision: DecisionDeny}})
	lines := gcSplitLines(t, valid)
	deleted := corruption{
		Kind: deleteLine, N: 2, OrigLines: lines, Original: valid, Other: -1, Offset: -1, Line: 0, WantLine: 1, WantKind: kindSeq,
		Corrupted: gcJoinLines(lines[1:]),
	}
	if err := deleted.validate(); err != nil {
		t.Fatal(err)
	}
	deleted.requireRejected(t, t.TempDir()) // passes: the real verdict is what the corruption states

	fails := func(name string, c corruption) {
		t.Helper()
		spy := &spyTB{TB: t}
		func() {
			defer func() { _ = recover() }()
			c.requireRejected(spy, t.TempDir())
		}()
		if !spy.fatal {
			t.Errorf("requireRejected did not fail: %s", name)
		}
	}
	accepted := deleted
	accepted.Corrupted = valid
	fails("a log Verify accepts", accepted)

	wrongLine := deleted
	wrongLine.WantLine = 2
	fails("the wrong line", wrongLine)

	wrongKind := deleted
	wrongKind.WantKind = kindHash
	fails("the wrong defect kind", wrongKind)

	torn := deleted
	torn.Corrupted = valid[:len(valid)-1]
	fails("a torn tail", torn)

	spy := &spyTB{TB: t}
	func() {
		defer func() { _ = recover() }()
		deleted.checkVerdict(spy, "test", 0, false, errors.New("permission denied"))
	}()
	if !spy.fatal {
		t.Error("checkVerdict accepted an error that does not wrap ErrCorrupt")
	}
}
