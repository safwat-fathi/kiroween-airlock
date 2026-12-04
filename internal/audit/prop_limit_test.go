package audit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 10 drives Append against a size limit until it first returns ErrFull and checks every call against the size
// the file had just before it. The size is read from outside the Log (os.Stat on a real file, the byte count of a
// memFile), never from the Log's own fields, so a miscounting Log cannot agree with itself. Every helper here starts
// with "lim".
//
// Two targets run the same check. The real file made by Create is the one the requirements name. Its records all have
// Decision "allow", because a non-allow record costs one fsync (F_FULLFSYNC on macOS) and a run appends hundreds of
// records. The memFile target keeps the generated decisions and counts Write and Sync calls, so "no write and no
// Sync at the limit" is checked with real fsync decisions in play.

const (
	limMin = 1
	limMax = 100_000
	// limRefusals is how many extra Append calls follow the first ErrFull. Each must be refused and change nothing.
	limRefusals = 3
)

// limTarget is one Log under test with views of the file that do not go through the Log.
type limTarget struct {
	name     string
	log      *Log
	size     func() int64              // the file's size in bytes
	snapshot func() []byte             // the file's bytes
	writes   func() int                // Write calls so far; nil when the target cannot count them
	syncs    func() int                // Sync calls so far; nil when the target cannot count them
	verify   func() (int, bool, error) // the Verifier run over the file
}

// limRealTarget makes a real log file under dir with Create.
func limRealTarget(tb rapid.TB, dir string) limTarget {
	tb.Helper()
	path := filepath.Join(dir, logFileName)
	l, err := Create(path)
	if err != nil {
		tb.Fatalf("Create(%q) = %v", path, err)
	}
	return limTarget{
		name: "real file",
		log:  l,
		size: func() int64 {
			// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
			info, err := os.Stat(path)
			if err != nil {
				tb.Fatalf("Stat(%q) = %v", path, err)
			}
			return info.Size()
		},
		snapshot: func() []byte {
			// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
			data, err := os.ReadFile(path)
			if err != nil {
				tb.Fatalf("ReadFile(%q) = %v", path, err)
			}
			return data
		},
		verify: func() (int, bool, error) { return Verify(path) },
	}
}

// limMemSize returns the number of bytes m holds, without the copy that m.bytes makes.
func limMemSize(m *memFile) int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.landed))
}

// limMemTarget makes a Log over a memFile.
func limMemTarget() limTarget {
	m := newMemFile()
	return limTarget{
		name:     "memFile",
		log:      newLog(m, 0),
		size:     func() int64 { return limMemSize(m) },
		snapshot: m.bytes,
		writes:   func() int { return len(m.writeCalls()) },
		syncs:    m.syncCalls,
		verify:   func() (int, bool, error) { return verifyReader(bytes.NewReader(m.bytes()), nil) },
	}
}

// limCumulative appends recs in a cycle to a Log with no limit and returns the file size after each append, for every
// size up to limMax. The sizes are the same ones a log with a limit sees, because the encoding is deterministic.
func limCumulative(tb rapid.TB, recs []Record) []int64 {
	tb.Helper()
	m := newMemFile()
	l := newLog(m, 0)
	var cum []int64
	for i := 0; ; i++ {
		if err := l.Append(recs[i%len(recs)]); err != nil {
			tb.Fatalf("dry run: Append %d = %v", i+1, err)
		}
		n := limMemSize(m)
		if n > limMax {
			return cum
		}
		cum = append(cum, n)
	}
}

// limCheck is the whole of Property 10 for one target. It sets the limit, appends until the first ErrFull, checks each
// call against the size just before it, makes limRefusals more calls, and runs the Verifier. It returns the number of
// Append calls that returned nil and the file size when the log was full. It then lifts the limit and appends one more
// record, so a refused call that had moved Seq or Prev would show as a chain defect.
func limCheck(tb rapid.TB, tg limTarget, recs []Record, limit int64) (succeeded int, final int64) {
	tb.Helper()
	closed := false
	defer func() {
		if !closed {
			_ = tg.log.Close() // cleanup after a failed check; the failure being reported is the one that matters
		}
	}()
	tg.log.SetLimit(limit)

	// refuse makes one Append call at a size at or above the limit. It must return ErrFull and change nothing.
	refuse := func(what string, rec Record) {
		tb.Helper()
		before := tg.size()
		snap := tg.snapshot()
		var writesBefore, syncsBefore int
		if tg.writes != nil {
			writesBefore = tg.writes()
		}
		if tg.syncs != nil {
			syncsBefore = tg.syncs()
		}
		err := tg.log.Append(rec)
		if !errors.Is(err, ErrFull) {
			tb.Fatalf("%s: %s: Append with size %d >= limit %d = %v, want ErrFull", tg.name, what, before, limit, err)
		}
		if after := tg.size(); after != before {
			tb.Fatalf("%s: %s: the size changed from %d to %d on ErrFull", tg.name, what, before, after)
		}
		if got := tg.snapshot(); !bytes.Equal(got, snap) {
			tb.Fatalf("%s: %s: the file's bytes changed on ErrFull (%d bytes before, %d after)", tg.name, what, len(snap), len(got))
		}
		if tg.writes != nil {
			if got := tg.writes(); got != writesBefore {
				tb.Fatalf("%s: %s: %d Write calls before ErrFull, %d after, want no write", tg.name, what, writesBefore, got)
			}
		}
		if tg.syncs != nil {
			if got := tg.syncs(); got != syncsBefore {
				tb.Fatalf("%s: %s: %d Sync calls before ErrFull, %d after, want no sync", tg.name, what, syncsBefore, got)
			}
		}
	}

	for i := 0; ; i++ {
		rec := recs[i%len(recs)]
		before := tg.size()
		if before >= limit {
			refuse(fmt.Sprintf("call %d, the first at size %d", i+1, before), rec)
			break
		}
		if err := tg.log.Append(rec); err != nil {
			tb.Fatalf("%s: call %d at size %d < limit %d = %v, want nil (a record is written whole even when it crosses the limit)",
				tg.name, i+1, before, limit, err)
		}
		after := tg.size()
		if after <= before || after-before > LineCap {
			tb.Fatalf("%s: call %d at size %d < limit %d took the size to %d, want one line of 1 to %d bytes",
				tg.name, i+1, before, limit, after, LineCap)
		}
		succeeded++
	}
	for j := 1; j <= limRefusals; j++ {
		refuse(fmt.Sprintf("refusal %d of %d after the first", j, limRefusals), recs[(succeeded+j)%len(recs)])
	}

	final = tg.size()
	if n, torn, err := tg.verify(); err != nil || torn || n != succeeded {
		tb.Fatalf("%s: Verify after ErrFull = (%d, %v, %v), want (%d, false, nil)", tg.name, n, torn, err, succeeded)
	}
	if final >= limit+LineCap {
		tb.Fatalf("%s: final size %d, want less than limit %d + LineCap %d", tg.name, final, limit, LineCap)
	}

	tg.log.SetLimit(0)
	if err := tg.log.Append(recs[0]); err != nil {
		tb.Fatalf("%s: Append after SetLimit(0) = %v, want nil", tg.name, err)
	}
	closed = true
	if err := tg.log.Close(); err != nil {
		tb.Fatalf("%s: Close = %v", tg.name, err)
	}
	if n, torn, err := tg.verify(); err != nil || torn || n != succeeded+1 {
		tb.Fatalf("%s: Verify after lifting the limit and appending once = (%d, %v, %v), want (%d, false, nil); "+
			"a refused Append must not change Seq or Prev", tg.name, n, torn, err, succeeded+1)
	}
	return succeeded, final
}

// limPad draws how many bytes to add to a record's Detail, so the line lengths and the record that crosses the limit
// vary: none, a few, some, and a few thousand.
func limPad() *rapid.Generator[int] {
	return rapid.OneOf(rapid.Just(0), rapid.IntRange(1, 200), rapid.IntRange(0, 3000), rapid.IntRange(0, 20_000))
}

// Feature: quota-audit-journal, Property 10: The size limit is enforced exactly at the boundary
func TestProp10SizeLimitIsEnforcedExactlyAtTheBoundary(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	var checks, exact, crossed, boundary int

	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)

		recs := genRecords(recordOpts{}, 1, 8).Draw(rt, "records")
		pads := rapid.SliceOfN(limPad(), len(recs), len(recs)).Draw(rt, "pads")
		for i := range recs {
			recs[i].Detail += strings.Repeat("p", pads[i])
		}
		// The real file takes allow records only (see the comment at the top); the memFile target keeps the decisions.
		allow := slices.Clone(recs)
		for i := range allow {
			allow[i].Decision = DecisionAllow
		}

		// Mode 0 draws a limit from 1 to 100,000, small ones often. Modes 1 and 2 put it next to the size the file has
		// after k records: one byte under it (record k crosses by a byte), on it (the file ends exactly at the limit)
		// or one byte over it (record k+1 crosses).
		mode := rapid.IntRange(0, 2).Draw(rt, "mode")
		arbitrary := rapid.OneOf(rapid.Int64Range(limMin, 300), rapid.Int64Range(limMin, limMax)).Draw(rt, "limit")
		frac := rapid.Float64Range(0, 1).Draw(rt, "k")
		delta := int64(rapid.IntRange(-1, 1).Draw(rt, "delta"))
		limitFor := func(rs []Record) int64 {
			if mode == 0 {
				return arbitrary
			}
			cum := limCumulative(rt, rs)
			if len(cum) == 0 {
				return arbitrary
			}
			k := min(int(frac*float64(len(cum))), len(cum)-1)
			return min(max(cum[k]+delta, limMin), limMax)
		}

		realLimit := limitFor(allow)
		succeeded, final := limCheck(rt, limRealTarget(rt, dir), allow, realLimit)
		limCheck(rt, limMemTarget(), recs, limitFor(recs))

		if succeeded < 1 {
			rt.Fatalf("no Append succeeded at limit %d, but the size starts at 0 and the limit is at least 1", realLimit)
		}
		checks++
		if mode != 0 {
			boundary++
		}
		switch {
		case final == realLimit:
			exact++
		case final > realLimit:
			crossed++
		}
	})

	if checks == 0 {
		t.Error("no check reached ErrFull")
	}
	if exact == 0 {
		t.Errorf("no check of %d ended with the size exactly equal to the limit (%d boundary checks)", checks, boundary)
	}
	if crossed == 0 {
		t.Errorf("no check of %d ended with a record that took the size past the limit", checks)
	}
}
