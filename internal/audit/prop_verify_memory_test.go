package audit

import (
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Property 15 checks that the memory Verify holds does not grow with the number of records in the log (Requirement 10
// criterion 5). The checks run verifyReader over a generating reader, memGen, that builds a valid chained log one line
// at a time as the reader asks for bytes, so a log of a million records needs no file and no memory beyond one line.
// Every line is valid: memGen computes it as Append does (next Seq, Prev from the previous Hash, time in UTC, body, hash,
// line) with the same encodeBody, chainHash and encodeLine, and it cycles through a few fixed records.
//
// What is measured. verifyStats holds two figures. peakLine is the most bytes of one line read so far. peakHeld is
// peakLine's bytes plus the read-ahead in the read buffer. The checks assert, for every run:
//
//   - verifyReader returns (count, false, nil);
//   - peakLine is exactly the length of the longest line memGen emitted. memGen measures the length from the bytes it
//     built, and verifyReader from the fragments it read, so the two share no code. A peak that grew with the number of
//     lines read, as it would if the line buffer were never reset, shows here;
//   - peakLine and peakHeld are at most LineCap plus the read buffer, peakHeld is at most peakLine plus the read buffer,
//     and when every line fits in the read buffer peakHeld is at most the read buffer, because the line and the
//     read-ahead are then both inside the one buffer;
//
// and for two counts of one run configuration, peakLine is equal. "The same for every count" has one exception that
// comes from the format and not from the reader: the line length depends on the number of digits of Seq. Two counts
// with the same highest Seq digit count have the same longest line, so for those peakLine must be identical. Counts
// with more digits may have a longer peak, by one byte per extra digit. The two counts the property draws are both at
// least 10^(digits-1) + k, where k is the number of fixed records memGen cycles through, so the last k lines of each
// run carry digits-digit Seq values and every fixed record has appeared at its longest. Below that, the longest fixed
// record may not have reached the full digit count yet. The first line has Prev = Genesis, which is shorter than the 64
// hex digits of every later Prev, so it is never the longest line once there is a second.
//
// What the stats cannot see. A mutant that kept every line in a slice would not change verifyStats, because the figures
// count only what the reader notes. TestProp15HeapDoesNotGrow therefore measures the live heap itself: it forces a
// collection at ten evenly spaced points while verifyReader runs and compares the largest live heap of a
// 1,000-record run with that of a 100,000-record run.
//
// Cost. Under -race one record takes about 180 microseconds to generate and verify (7 without it), because the checks
// run the real decoder and encoder. The property therefore draws counts up to memMaxCount, so that 1,000 checks finish
// in about a minute, and the large counts get one run each: TestProp15MillionRecords verifies 1,000,000 records (about
// three minutes under -race, skipped with -short) and TestProp15HeapDoesNotGrow 100,000. A growth that scales with the
// count shows at a count of a few hundred, so the property does not need the large counts to see it.
// Every helper here starts with "mem".

const (
	// memMaxCount is the largest record count the property draws.
	memMaxCount = 2000
	// memCloseCounts is how far above the smallest allowed count the property's second run may be, so that the two
	// counts it compares are far apart without making every check run two large logs.
	memCloseCounts = 20
	// memMaxVariants is the most fixed records memGen cycles through in the property.
	memMaxVariants = 4
	// memHeapSlack is the growth of the live heap that the heap test allows between a small and a large log, in bytes.
	memHeapSlack = 4 << 20
	// memMillion is the largest record count of the task.
	memMillion = 1_000_000
)

var (
	// memChunks are the most bytes one Read of memGen returns. 0 means no limit, so one Read fills the whole read buffer
	// with lines and the reader sees the most read-ahead it can. The others give the reader short reads.
	memChunks = []int{0, 0, 97, 4096}
	// memDigitPool is the digit counts of the highest Seq that the property draws. Smaller logs come up more often, so
	// that 1,000 checks stay fast.
	memDigitPool = []int{1, 1, 2, 2, 2, 3, 3, 3, 3, 4}
	// memFixed is the one record the million-record, heap and bound tests repeat.
	memFixed = Record{
		Time:     time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		Phase:    "pkg:install",
		Op:       "write",
		Path:     "node_modules/left-pad/index.js",
		Decision: DecisionDeny,
		Detail:   "matched rule write.deny",
	}
)

// memGen is an io.Reader that produces a valid chained log of total records, one line at a time, as it is read. It keeps
// the previous Hash and the unread part of the current line, and nothing else, so its own memory does not grow with
// total.
type memGen struct {
	variants []Record // the fixed records, used in turn; Seq, Prev and Hash are overwritten
	total    int      // the number of records to produce
	chunk    int      // the most bytes one Read returns; 0 means no limit beyond len(p)

	made    int    // records built so far
	prev    string // Hash of the last record built, Genesis before the first
	pending []byte // the part of the current line not yet read
	maxLine int    // the length in bytes of the longest line built so far, '\n' included

	onBuild func(made int) // called just before record made+1 is built; may be nil
}

func newMemGen(variants []Record, total, chunk int) *memGen {
	return &memGen{variants: variants, total: total, chunk: chunk, prev: Genesis}
}

// build makes the next line the way Append does.
func (g *memGen) build() ([]byte, error) {
	if g.onBuild != nil {
		g.onBuild(g.made)
	}
	r := g.variants[g.made%len(g.variants)]
	r.Seq = uint64(g.made) + 1
	r.Prev = g.prev
	r.Time = r.Time.UTC()
	r.Hash = ""
	body, err := encodeBody(r)
	if err != nil {
		return nil, fmt.Errorf("memGen: encode the body of record %d: %w", r.Seq, err)
	}
	r.Hash = chainHash(r.Prev, body)
	line, err := encodeLine(r)
	if err != nil {
		return nil, fmt.Errorf("memGen: encode record %d: %w", r.Seq, err)
	}
	g.made++
	g.prev = r.Hash
	g.maxLine = max(g.maxLine, len(line))
	return line, nil
}

// Read fills p with as many bytes of the log as it can, up to the chunk limit, and returns io.EOF when the log is used
// up. A line that does not fit is carried over to the next call.
func (g *memGen) Read(p []byte) (int, error) {
	if g.chunk > 0 && len(p) > g.chunk {
		p = p[:g.chunk]
	}
	n := 0
	for n < len(p) {
		if len(g.pending) == 0 {
			if g.made == g.total {
				break
			}
			line, err := g.build()
			if err != nil {
				return n, err
			}
			g.pending = line
		}
		c := copy(p[n:], g.pending)
		g.pending = g.pending[c:]
		n += c
	}
	if n == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	return n, nil
}

// memResult is what one run of verifyReader over a memGen gives.
type memResult struct {
	records int
	torn    bool
	err     error
	stats   verifyStats
	gen     *memGen
}

// memRun verifies a generated log of count records made by cycling through variants.
func memRun(variants []Record, count, chunk int, onBuild func(made int)) memResult {
	g := newMemGen(variants, count, chunk)
	g.onBuild = onBuild
	res := memResult{gen: g}
	res.records, res.torn, res.err = verifyReader(g, &res.stats)
	return res
}

// memCheck ends the test through tb unless the run verified count records and its peaks are the ones the property
// allows. what names the run in the failure message.
func memCheck(tb rapid.TB, res memResult, count int, what string) {
	tb.Helper()
	if res.records != count || res.torn || res.err != nil {
		tb.Fatalf("%s: verifyReader = (%d, %v, %v), want (%d, false, nil)", what, res.records, res.torn, res.err, count)
	}
	st := res.stats
	if st.peakLine != res.gen.maxLine {
		tb.Fatalf("%s: peakLine = %d, but the longest line of the log has %d bytes", what, st.peakLine, res.gen.maxLine)
	}
	limit := LineCap + verifyBufSize
	if st.peakLine > limit || st.peakHeld > limit {
		tb.Fatalf("%s: peakLine = %d and peakHeld = %d, want both at most LineCap + the read buffer = %d", what, st.peakLine, st.peakHeld, limit)
	}
	if st.peakHeld < st.peakLine {
		tb.Fatalf("%s: peakHeld = %d is below peakLine = %d, but the held bytes include the line", what, st.peakHeld, st.peakLine)
	}
	if st.peakHeld > st.peakLine+verifyBufSize {
		tb.Fatalf("%s: peakHeld = %d is more than peakLine = %d plus the read buffer %d", what, st.peakHeld, st.peakLine, verifyBufSize)
	}
	if res.gen.maxLine <= verifyBufSize && st.peakHeld > verifyBufSize {
		tb.Fatalf("%s: every line fits the read buffer, yet peakHeld = %d is above the read buffer %d", what, st.peakHeld, verifyBufSize)
	}
}

// memPow10 returns 10 to the power n.
func memPow10(n int) int {
	p := 1
	for ; n > 0; n-- {
		p *= 10
	}
	return p
}

// memMinCount is the smallest count whose longest line is the same as that of every larger count with the same number
// of Seq digits, for a log that cycles through k fixed records: the last k lines then have digits-digit Seq values (the
// first line, with the shorter Genesis Prev, is not among them unless it is the only one with that many digits).
func memMinCount(digits, k int) int {
	return memPow10(digits-1) + k
}

// Feature: quota-audit-journal, Property 15: Verify memory use does not grow with the log
func TestProp15VerifyMemoryDoesNotGrowWithTheLog(t *testing.T) {
	seen := map[string]int{}
	var checks int

	rapid.Check(t, func(rt *rapid.T) {
		checks++
		variants := genRecords(recordOpts{}, 1, memMaxVariants).Draw(rt, "records to cycle through")
		chunk := rapid.SampledFrom(memChunks).Draw(rt, "read size")
		digits := rapid.SampledFrom(memDigitPool).Draw(rt, "digits of the highest Seq")
		lo, hi := memMinCount(digits, len(variants)), min(memPow10(digits)-1, memMaxCount)
		c1 := rapid.IntRange(lo, hi).Draw(rt, "first count")
		c2 := rapid.IntRange(lo, min(hi, lo+memCloseCounts)).Draw(rt, "second count")
		small := rapid.IntRange(1, 12).Draw(rt, "small count")

		seen[fmt.Sprintf("digits %d", digits)]++
		seen[fmt.Sprintf("read size %d", chunk)]++
		if len(variants) > 1 {
			seen["several fixed records"]++
		}

		ctx := fmt.Sprintf("%d fixed records, read size %d", len(variants), chunk)
		r1 := memRun(variants, c1, chunk, nil)
		memCheck(rt, r1, c1, fmt.Sprintf("%d records (%s)", c1, ctx))
		r2 := memRun(variants, c2, chunk, nil)
		memCheck(rt, r2, c2, fmt.Sprintf("%d records (%s)", c2, ctx))
		if r1.stats.peakLine != r2.stats.peakLine {
			rt.Fatalf("peakLine is %d for %d records and %d for %d records, but both highest Seq values have %d digits (%s), so the peak must not depend on the count",
				r1.stats.peakLine, c1, r2.stats.peakLine, c2, digits, ctx)
		}
		if r1.stats.peakHeld > r1.stats.peakLine || r2.stats.peakHeld > r2.stats.peakLine {
			seen["read-ahead held beyond the line"]++
		}

		// A log shorter than the minimum above has no equality to check, but the bounds and the exact peak hold.
		rs := memRun(variants, small, chunk, nil)
		memCheck(rt, rs, small, fmt.Sprintf("%d records (%s)", small, ctx))
	})

	if checks == 0 {
		t.Fatal("rapid ran no checks")
	}
	var missed []string
	for _, d := range []int{1, 2, 3, 4} {
		missed = append(missed, fmt.Sprintf("digits %d", d))
	}
	for _, c := range memChunks {
		missed = append(missed, fmt.Sprintf("read size %d", c))
	}
	missed = append(missed, "several fixed records", "read-ahead held beyond the line")
	for _, name := range missed {
		if seen[name] == 0 {
			t.Errorf("%d checks never reached %q, so the property did not cover it", checks, name)
		}
	}
}

// TestProp15MillionRecords runs the largest count of the property, 1,000,000 records, once. The one fixed record makes
// the longest line the last one, with a seven-digit Seq. A ten-record log has a two-digit Seq as its highest, so its
// longest line is exactly five bytes shorter: the log grew a hundred thousand times and the peak by the five digits of
// Seq.
func TestProp15MillionRecords(t *testing.T) {
	if testing.Short() {
		t.Skip("verifies 1,000,000 records")
	}
	variants := []Record{memFixed}
	big := memRun(variants, memMillion, 0, nil)
	memCheck(t, big, memMillion, "1,000,000 records")
	ref := memRun(variants, 10, 0, nil)
	memCheck(t, ref, 10, "10 records")

	const extraDigits = 7 - 2
	if got, want := big.stats.peakLine, ref.stats.peakLine+extraDigits; got != want {
		t.Errorf("peakLine = %d for 1,000,000 records and %d for 10 records, want a difference of %d (the extra Seq digits)",
			got, ref.stats.peakLine, extraDigits)
	}
}

// TestProp15LongLinesStayWithinTheBound runs lines longer than the read buffer, one of them within a few bytes of
// LineCap, so that the bound LineCap plus the read buffer is tested against lines that come near it and not only against
// lines of a few hundred bytes. The line buffer path (a line that spans several fills of the read buffer) is the one
// that holds the most.
func TestProp15LongLinesStayWithinTheBound(t *testing.T) {
	// probe finds the length of a line with an empty Detail and a one-digit Seq above 1, which is the line length the
	// detail text adds to.
	probe := memFixed
	probe.Detail = ""
	pg := newMemGen([]Record{probe}, 2, 0)
	for pg.made < 2 {
		if _, err := pg.build(); err != nil {
			t.Fatal(err)
		}
	}
	base := pg.maxLine

	nearCap := memFixed
	nearCap.Detail = strings.Repeat("x", LineCap-base-16)
	spill := memFixed
	spill.Detail = strings.Repeat("y", 2*verifyBufSize+5)

	for _, tc := range []struct {
		name     string
		variants []Record
		count    int
		minLine  int // the longest line must be at least this long, or the test would not reach the bound
	}{
		{"lines of more than two read buffers", []Record{spill}, 5, 2 * verifyBufSize},
		{"lines within 16 bytes of LineCap", []Record{nearCap}, 4, LineCap - 16},
		{"short and near-cap lines mixed", []Record{memFixed, nearCap, spill}, 7, LineCap - 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := memRun(tc.variants, tc.count, 0, nil)
			memCheck(t, res, tc.count, tc.name)
			if res.gen.maxLine < tc.minLine || res.gen.maxLine > LineCap {
				t.Fatalf("longest line = %d bytes, want from %d to LineCap = %d", res.gen.maxLine, tc.minLine, LineCap)
			}
		})
	}
}

// memHeapGrowth verifies a log of count records and returns the largest live heap seen while it ran, minus the live heap
// before it started, in bytes. It forces a collection at ten evenly spaced points and reads HeapAlloc just after, so the
// figure is what verifyReader and the generator still reference at that moment and not what they have already let go.
// A reader that kept the lines it had checked would show them here.
func memHeapGrowth(count int) (int64, error) {
	var ms runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms)
	base := ms.HeapAlloc
	peak := base

	step := max(count/10, 1)
	res := memRun([]Record{memFixed}, count, 0, func(made int) {
		if made == 0 || made%step != 0 {
			return
		}
		runtime.GC()
		runtime.ReadMemStats(&ms)
		peak = max(peak, ms.HeapAlloc)
	})
	if res.records != count || res.torn || res.err != nil {
		return 0, fmt.Errorf("verifyReader over %d records = (%d, %v, %v), want (%d, false, nil)", count, res.records, res.torn, res.err, count)
	}
	return int64(peak) - int64(base), nil
}

// memHeapGrew reports whether the heap growth of a large log is more than memHeapSlack above that of a small one.
func memHeapGrew(small, large int64) bool {
	return large-small > memHeapSlack
}

// TestProp15HeapDoesNotGrow is the sanity check on the figures verifyStats cannot give: the live heap during a
// verification of 100,000 records is no more than a small constant above the live heap during one of 1,000. A copy of a
// 100,000-line log is about 30 MiB, so a reader that kept the lines would exceed the slack many times over.
func TestProp15HeapDoesNotGrow(t *testing.T) {
	small, err := memHeapGrowth(1_000)
	if err != nil {
		t.Fatal(err)
	}
	large, err := memHeapGrowth(100_000)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("live heap growth while verifying: %d bytes for 1,000 records, %d bytes for 100,000 records", small, large)
	if memHeapGrew(small, large) {
		t.Errorf("live heap grew by %d bytes for 1,000 records and by %d for 100,000, a difference of more than %d bytes",
			small, large, memHeapSlack)
	}
}

// TestProp15ChecksCanFail shows that the checks above can fail: each row damages a good result in one way, and memCheck
// or memHeapGrew must reject it. Without it, a check that accepted everything would make Property 15 pass vacuously.
func TestProp15ChecksCanFail(t *testing.T) {
	good := func() memResult {
		res := memRun([]Record{memFixed}, 50, 0, nil)
		if res.records != 50 || res.torn || res.err != nil {
			t.Fatalf("the fixture run = (%d, %v, %v), want (50, false, nil)", res.records, res.torn, res.err)
		}
		return res
	}
	memCheck(t, good(), 50, "an undamaged run")

	tests := []struct {
		name   string
		damage func(res *memResult)
	}{
		{"wrong record count", func(res *memResult) { res.records-- }},
		{"torn tail reported", func(res *memResult) { res.torn = true }},
		{"error returned", func(res *memResult) { res.err = io.ErrUnexpectedEOF }},
		{"peakLine above the longest line", func(res *memResult) { res.stats.peakLine++ }},
		{"peakLine below the longest line", func(res *memResult) { res.stats.peakLine-- }},
		{"peakLine above LineCap plus the read buffer", func(res *memResult) {
			res.gen.maxLine = LineCap + verifyBufSize + 1
			res.stats.peakLine = res.gen.maxLine
		}},
		{"peakHeld above LineCap plus the read buffer", func(res *memResult) { res.stats.peakHeld = LineCap + verifyBufSize + 1 }},
		{"peakHeld below peakLine", func(res *memResult) { res.stats.peakHeld = res.stats.peakLine - 1 }},
		{"peakHeld more than a read buffer beyond the line", func(res *memResult) {
			res.gen.maxLine = 2 * verifyBufSize
			res.stats.peakLine = res.gen.maxLine
			res.stats.peakHeld = res.stats.peakLine + verifyBufSize + 1
		}},
		{"peakHeld above the read buffer for short lines", func(res *memResult) { res.stats.peakHeld = verifyBufSize + 1 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := good()
			tc.damage(&res)
			spy := &spyTB{TB: t}
			func() {
				defer func() { _ = recover() }()
				memCheck(spy, res, 50, tc.name)
			}()
			if !spy.fatal {
				t.Fatal("memCheck accepted a damaged run")
			}
		})
	}

	heap := []struct {
		name         string
		small, large int64
		want         bool
	}{
		{"equal growth", 100 << 10, 100 << 10, false},
		{"a smaller large run", 500 << 10, 100 << 10, false},
		{"exactly the slack", 0, memHeapSlack, false},
		{"one byte above the slack", 0, memHeapSlack + 1, true},
		{"a log kept in memory", 100 << 10, 30 << 20, true},
	}
	for _, tc := range heap {
		t.Run("heap: "+tc.name, func(t *testing.T) {
			if got := memHeapGrew(tc.small, tc.large); got != tc.want {
				t.Fatalf("memHeapGrew(%d, %d) = %v, want %v", tc.small, tc.large, got, tc.want)
			}
		})
	}
}
