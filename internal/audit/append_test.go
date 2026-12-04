package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tests for Append, Close, SetLimit and the fsync rule (Requirements 5.1, 5.2, 5.3, 5.5, 5.8, 6.2 to 6.6, 7.1 to 7.4 and
// 8.1 to 8.4). They drive a Log over memFile, which counts the Write, Sync and Close calls and can fail the Nth one, and
// over a real file made by Create where a test needs the bytes on disk. Every helper here starts with "ap" and every
// test with "TestAppend", so the other test files of the package do not collide with them.

// apAt is the Time every fixture record carries. Append stores it in UTC, which it already is.
var apAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// apRec returns a record with the given Decision and fixed text in the other caller-supplied fields.
func apRec(decision string) Record {
	return Record{Time: apAt, Phase: "pkg:install", Op: "open", Path: "src/index.js", Decision: decision, Detail: "fixture"}
}

// apMustAppend appends r and ends the test on an error.
func apMustAppend(tb testing.TB, l *Log, r Record) {
	tb.Helper()
	if err := l.Append(r); err != nil {
		tb.Fatalf("Append(decision %q) = %v, want nil", r.Decision, err)
	}
}

// apDecode returns the records of data, which must be whole lines. It reports the byte count and never the bytes, because
// a cap test holds a line of a mebibyte.
func apDecode(tb testing.TB, data []byte) []Record {
	tb.Helper()
	var out []Record
	rest := data
	for len(rest) > 0 {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			tb.Fatalf("apDecode: %d trailing bytes with no newline", len(rest))
		}
		var r Record
		if err := json.Unmarshal(rest[:i], &r); err != nil {
			tb.Fatalf("apDecode: line %d does not decode: %v", len(out)+1, err)
		}
		out = append(out, r)
		rest = rest[i+1:]
	}
	return out
}

// apSnap is what a memFile has seen so far: the call counts and the bytes a real file would hold.
type apSnap struct {
	writes, syncs, closes int
	data                  []byte
}

func apTake(m *memFile) apSnap {
	return apSnap{writes: len(m.writeCalls()), syncs: m.syncCalls(), closes: m.closeCalls(), data: m.bytes()}
}

// apAssertUnchanged fails when m has seen a Write, Sync or Close since s, or holds different bytes (Requirement 23.5).
func apAssertUnchanged(tb testing.TB, m *memFile, s apSnap, what string) {
	tb.Helper()
	if got := len(m.writeCalls()); got != s.writes {
		tb.Errorf("%s: %d Write calls, want %d", what, got, s.writes)
	}
	if got := m.syncCalls(); got != s.syncs {
		tb.Errorf("%s: %d Sync calls, want %d", what, got, s.syncs)
	}
	if got := m.closeCalls(); got != s.closes {
		tb.Errorf("%s: %d Close calls, want %d", what, got, s.closes)
	}
	if !bytes.Equal(m.bytes(), s.data) {
		tb.Errorf("%s: the file holds %d bytes, want the %d it held before", what, len(m.bytes()), len(s.data))
	}
}

// apLineLen returns the length of the line that r gets when it is appended to a fresh log after the records in prior, which
// must be the records the real log holds, so that Seq and Prev have the same width.
func apLineLen(tb testing.TB, prior []Record, r Record) int {
	tb.Helper()
	m := newMemFile()
	l := newLog(m, 0)
	for _, p := range prior {
		apMustAppend(tb, l, p)
	}
	apMustAppend(tb, l, r)
	w := m.writeCalls()
	return len(w[len(w)-1])
}

// apPadTo returns r with a Detail of ASCII 'a' bytes sized so that its line is want bytes long after prior. Each 'a' is one
// byte of JSON, so the arithmetic is exact. A test that needs the line to be exact checks the length of the Write.
func apPadTo(tb testing.TB, prior []Record, r Record, want int) Record {
	tb.Helper()
	r.Detail = ""
	base := apLineLen(tb, prior, r)
	if base > want {
		tb.Fatalf("apPadTo: the record needs %d bytes before any padding, want a line of %d", base, want)
	}
	r.Detail = strings.Repeat("a", want-base)
	return r
}

// apWantErr fails unless errors.Is(err, want) and errors.Is(err, each of notWant) is false.
func apWantErr(tb testing.TB, what string, err, want error, notWant ...error) {
	tb.Helper()
	if !errors.Is(err, want) {
		tb.Fatalf("%s = %v, want errors.Is(err, %v)", what, err, want)
	}
	for _, n := range notWant {
		if errors.Is(err, n) {
			tb.Errorf("%s = %v, which must not be %v", what, err, n)
		}
	}
}

// apReadFile reads a test file. Fixtures and snapshots may use os directly.
func apReadFile(tb testing.TB, path string) []byte {
	tb.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

// apCreate makes a real log under a fresh directory of the test.
func apCreate(t *testing.T) (*Log, string) {
	t.Helper()
	isolateEnv(t)
	path := filepath.Join(t.TempDir(), logFileName)
	l, err := Create(path)
	if err != nil {
		t.Fatalf("Create(%q) = %v", path, err)
	}
	return l, path
}

// ---- Seq and Prev (Requirements 5.1, 5.2, 5.3) ----

func TestAppendSeqStartsAtOneAndGrowsByOne(t *testing.T) {
	m := newMemFile()
	l := newLog(m, 0)
	for i := 0; i < 12; i++ {
		d := DecisionAllow
		if i%3 == 0 {
			d = DecisionDeny
		}
		apMustAppend(t, l, apRec(d))
	}
	recs := apDecode(t, m.bytes())
	if len(recs) != 12 {
		t.Fatalf("the file holds %d records, want 12", len(recs))
	}
	for i, r := range recs {
		if want := uint64(i + 1); r.Seq != want {
			t.Errorf("record %d has Seq %d, want %d", i+1, r.Seq, want)
		}
	}
}

func TestAppendIgnoresCallerSeqPrevAndHash(t *testing.T) {
	m := newMemFile()
	l := newLog(m, 0)
	junkHash := strings.Repeat("f", 64)
	for i, seq := range []uint64{0, 99, math.MaxUint64, 2, 1} {
		r := apRec(DecisionAllow)
		r.Seq = seq
		r.Prev = "caller-prev-" + strconv.Itoa(i)
		r.Hash = junkHash
		apMustAppend(t, l, r)
	}
	recs := apDecode(t, m.bytes())
	if len(recs) != 5 {
		t.Fatalf("the file holds %d records, want 5", len(recs))
	}
	for i, r := range recs {
		if want := uint64(i + 1); r.Seq != want {
			t.Errorf("record %d has Seq %d, want %d (the caller's Seq must be ignored)", i+1, r.Seq, want)
		}
		if strings.HasPrefix(r.Prev, "caller-prev-") {
			t.Errorf("record %d kept the caller's Prev %q", i+1, r.Prev)
		}
		if r.Hash == junkHash {
			t.Errorf("record %d kept the caller's Hash", i+1)
		}
	}
	if recs[0].Prev != Genesis {
		t.Errorf("first Prev = %q, want Genesis %q", recs[0].Prev, Genesis)
	}
}

func TestAppendFirstPrevIsGenesis(t *testing.T) {
	for _, d := range []string{DecisionAllow, DecisionDeny} {
		t.Run(d, func(t *testing.T) {
			m := newMemFile()
			apMustAppend(t, newLog(m, 0), apRec(d))
			recs := apDecode(t, m.bytes())
			if len(recs) != 1 {
				t.Fatalf("the file holds %d records, want 1", len(recs))
			}
			if recs[0].Prev != Genesis {
				t.Errorf("first Prev = %q, want Genesis %q", recs[0].Prev, Genesis)
			}
			if recs[0].Prev == "" {
				t.Error("first Prev is empty")
			}
		})
	}
}

func TestAppendLaterPrevIsPreviousHash(t *testing.T) {
	m := newMemFile()
	l := newLog(m, 0)
	decisions := []string{DecisionAllow, DecisionDeny, DecisionAllow, DecisionAllow, DecisionCanary, "", DecisionAllow}
	for _, d := range decisions {
		apMustAppend(t, l, apRec(d))
	}
	recs := apDecode(t, m.bytes())
	if len(recs) != len(decisions) {
		t.Fatalf("the file holds %d records, want %d", len(recs), len(decisions))
	}
	seen := map[string]bool{}
	for i, r := range recs {
		if r.Hash == "" || r.Hash == Genesis {
			t.Errorf("record %d has Hash %q", i+1, r.Hash)
		}
		if seen[r.Hash] {
			t.Errorf("record %d repeats an earlier Hash", i+1)
		}
		seen[r.Hash] = true
		if i == 0 {
			continue
		}
		if r.Prev != recs[i-1].Hash {
			t.Errorf("record %d has Prev %q, want the Hash of record %d, %q", i+1, r.Prev, i, recs[i-1].Hash)
		}
	}
	// The whole chain is a log Verify accepts: the Prev values above are the ones that the Hash values cover.
	if n, torn, err := verifyReader(bytes.NewReader(m.bytes()), nil); n != len(decisions) || torn || err != nil {
		t.Errorf("verifyReader = (%d, %v, %v), want (%d, false, nil)", n, torn, err, len(decisions))
	}
}

// ---- One Write per Append (Requirement 5.5) ----

func TestAppendMakesOneWritePerRecord(t *testing.T) {
	hostile := apRec(DecisionDeny)
	hostile.Path = "x\ny\rz\x00\"\\"
	hostile.Detail = "line1\nline2\r\nline3\x00\"\\" + string(rune(0x2028))
	recs := []Record{
		apRec(DecisionAllow), apRec(DecisionDeny), hostile, apRec(""), apRec("Allow"), apRec(DecisionAllow), apRec(DecisionHidden),
	}

	m := newMemFile()
	l := newLog(m, 0)
	for i, r := range recs {
		before := len(m.writeCalls())
		apMustAppend(t, l, r)
		if got := len(m.writeCalls()) - before; got != 1 {
			t.Fatalf("Append %d made %d Write calls, want 1", i+1, got)
		}
	}
	calls := m.writeCalls()
	for i, line := range calls {
		if n := bytes.Count(line, []byte{'\n'}); n != 1 || line[len(line)-1] != '\n' {
			t.Errorf("Write %d holds %d newlines and ends in %q, want exactly one, last", i+1, n, line[len(line)-1:])
		}
	}
	if !bytes.Equal(bytes.Join(calls, nil), m.bytes()) {
		t.Error("the bytes of the Write calls differ from the bytes the file holds")
	}
	if got := len(apDecode(t, m.bytes())); got != len(recs) {
		t.Errorf("the file holds %d records, want %d", got, len(recs))
	}
}

// ---- The line cap (Requirement 5.8) ----

func TestAppendLineCapBoundary(t *testing.T) {
	for _, priors := range []int{0, 2} {
		t.Run("after "+strconv.Itoa(priors)+" records", func(t *testing.T) {
			prior := make([]Record, priors)
			for i := range prior {
				prior[i] = apRec(DecisionAllow)
			}
			primed := func() (*memFile, *Log) {
				m := newMemFile()
				l := newLog(m, 0)
				for _, p := range prior {
					apMustAppend(t, l, p)
				}
				return m, l
			}
			// A deny record, so that a refused record that still synced would show.
			exact := apPadTo(t, prior, apRec(DecisionDeny), LineCap)
			over := exact
			over.Detail += "a" // one more byte of JSON: the line is LineCap+1

			t.Run("a line of exactly LineCap bytes is written", func(t *testing.T) {
				m, l := primed()
				before := apTake(m)
				apMustAppend(t, l, exact)

				calls := m.writeCalls()
				if len(calls) != before.writes+1 {
					t.Fatalf("%d Write calls, want %d", len(calls), before.writes+1)
				}
				line := calls[len(calls)-1]
				if len(line) != LineCap {
					t.Fatalf("the line is %d bytes, want exactly LineCap %d", len(line), LineCap)
				}
				if line[len(line)-1] != '\n' {
					t.Error("the line does not end in a newline")
				}
				if got := m.syncCalls(); got != before.syncs+1 {
					t.Errorf("%d Sync calls, want %d (the record is a deny)", got, before.syncs+1)
				}
				recs := apDecode(t, m.bytes())
				if len(recs) != priors+1 || recs[priors].Seq != uint64(priors+1) {
					t.Errorf("the file holds %d records, the last with Seq %d, want %d records", len(recs), recs[len(recs)-1].Seq, priors+1)
				}
			})

			t.Run("one byte more is refused and the next record takes its place", func(t *testing.T) {
				m, l := primed()
				before := apTake(m)

				err := l.Append(over)
				apWantErr(t, "Append of a line of LineCap+1 bytes", err, errLineTooLong, ErrFull, ErrClosed)
				apAssertUnchanged(t, m, before, "after the refused record")

				apMustAppend(t, l, apRec(DecisionAllow))
				recs := apDecode(t, m.bytes())
				if len(recs) != priors+1 {
					t.Fatalf("the file holds %d records, want %d", len(recs), priors+1)
				}
				next := recs[priors]
				if want := uint64(priors + 1); next.Seq != want {
					t.Errorf("the record after the refused one has Seq %d, want %d", next.Seq, want)
				}
				wantPrev := Genesis
				if priors > 0 {
					wantPrev = recs[priors-1].Hash
				}
				if next.Prev != wantPrev {
					t.Errorf("the record after the refused one has Prev %q, want %q", next.Prev, wantPrev)
				}
			})
		})
	}
}

func TestAppendLineCapOnARealFile(t *testing.T) {
	l, path := apCreate(t)
	first := apRec(DecisionAllow)
	apMustAppend(t, l, first)
	afterFirst := apReadFile(t, path)

	exact := apPadTo(t, []Record{first}, apRec(DecisionDeny), LineCap)
	over := exact
	over.Detail += "a"

	apWantErr(t, "Append of a line of LineCap+1 bytes", l.Append(over), errLineTooLong, ErrFull, ErrClosed)
	if got := apReadFile(t, path); !bytes.Equal(got, afterFirst) {
		t.Fatalf("the file holds %d bytes after the refused record, want the %d it held before", len(got), len(afterFirst))
	}

	apMustAppend(t, l, exact)
	if err := l.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	if got, want := len(apReadFile(t, path)), len(afterFirst)+LineCap; got != want {
		t.Errorf("the file holds %d bytes, want %d (the first line plus a line of exactly LineCap)", got, want)
	}
	if n, torn, err := Verify(path); n != 2 || torn || err != nil {
		t.Errorf("Verify = (%d, %v, %v), want (2, false, nil)", n, torn, err)
	}
}

// ---- Failure latches the log (Requirement 6.2) ----

func TestAppendFailureLatchesTheLog(t *testing.T) {
	disk := errors.New("fixture: disk on fire")
	tests := []struct {
		name      string
		file      *memFile
		cause     error
		before    []string // Decisions of the Appends that succeed first
		failing   string   // Decision of the Append that fails
		wantSyncs int      // Sync calls once the failing Append has returned
	}{
		{"the first write fails", newMemFile().failNthWrite(1, nil), errInjected, nil, DecisionAllow, 0},
		{"the write of a deny fails and is not synced", newMemFile().failNthWrite(1, disk), disk, nil, DecisionDeny, 0},
		{"a later write fails", newMemFile().failNthWrite(3, nil), errInjected, []string{DecisionAllow, DecisionAllow}, DecisionAllow, 0},
		{"a short write", newMemFile().shortNthWrite(2), io.ErrShortWrite, []string{DecisionAllow}, DecisionDeny, 0},
		{"the first sync fails", newMemFile().failNthSync(1, nil), errInjected, nil, DecisionDeny, 1},
		{"a later sync fails with its own cause", newMemFile().failNthSync(2, disk), disk, []string{DecisionAllow, DecisionDeny}, DecisionCanary, 2},
	}
	later := []string{DecisionAllow, DecisionDeny, "", DecisionCanary, DecisionAllow}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.file
			l := newLog(m, 0)
			for _, d := range tc.before {
				apMustAppend(t, l, apRec(d))
			}

			err := l.Append(apRec(tc.failing))
			apWantErr(t, "the failing Append", err, tc.cause, ErrClosed, ErrFull)
			if got := m.syncCalls(); got != tc.wantSyncs {
				t.Errorf("%d Sync calls after the failing Append, want %d", got, tc.wantSyncs)
			}

			failed := apTake(m)
			for i, d := range later {
				err := l.Append(apRec(d))
				apWantErr(t, "Append "+strconv.Itoa(i+1)+" after the failure (decision "+strconv.Quote(d)+")", err, tc.cause, ErrClosed, ErrFull)
				apAssertUnchanged(t, m, failed, "after Append "+strconv.Itoa(i+1)+" following the failure")
			}

			// The descriptor can still be released: a latched log is open.
			if err := l.Close(); err != nil {
				t.Errorf("Close of a latched log = %v, want nil", err)
			}
			if got := m.closeCalls(); got != 1 {
				t.Errorf("%d Close calls, want 1", got)
			}
		})
	}
}

// ---- Close (Requirements 6.3 to 6.6) ----

func TestAppendCloseSyncsThenCloses(t *testing.T) {
	m := newMemFile()
	l := newLog(m, 0)
	apMustAppend(t, l, apRec(DecisionAllow))
	apMustAppend(t, l, apRec(DecisionAllow))
	if got := m.syncCalls(); got != 0 {
		t.Fatalf("%d Sync calls before Close, want 0", got)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if got, want := m.callOrder(), []string{callWrite, callWrite, callSync, callClose}; !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q (Close syncs, then closes)", got, want)
	}
}

func TestAppendCloseOfAnEmptyLog(t *testing.T) {
	m := newMemFile()
	if err := newLog(m, 0).Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if got, want := m.callOrder(), []string{callSync, callClose}; !slices.Equal(got, want) {
		t.Errorf("calls = %q, want %q", got, want)
	}
}

func TestAppendCloseWithAFailedSyncStillClosesTheDescriptor(t *testing.T) {
	syncErr := errors.New("fixture: sync failed")
	tests := []struct {
		name   string
		file   *memFile
		cause  error
		before []string
	}{
		{"fresh log, default cause", newMemFile().failNthSync(1, nil), errInjected, nil},
		{"fresh log, own cause", newMemFile().failNthSync(1, syncErr), syncErr, nil},
		{"after a deny that synced", newMemFile().failNthSync(2, syncErr), syncErr, []string{DecisionAllow, DecisionDeny}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.file
			l := newLog(m, 0)
			for _, d := range tc.before {
				apMustAppend(t, l, apRec(d))
			}
			before := apTake(m)

			err := l.Close()
			apWantErr(t, "Close", err, tc.cause, ErrClosed)
			if got := m.closeCalls(); got != before.closes+1 {
				t.Errorf("%d Close calls, want %d: the descriptor must be closed even when the sync failed", got, before.closes+1)
			}
			if got := m.syncCalls(); got != before.syncs+1 {
				t.Errorf("%d Sync calls, want %d", got, before.syncs+1)
			}
			if got := len(m.writeCalls()); got != before.writes {
				t.Errorf("Close wrote: %d Write calls, want %d", got, before.writes)
			}
			if !bytes.Equal(m.bytes(), before.data) {
				t.Error("Close changed the bytes of the file")
			}
			if got := m.callOrder(); got[len(got)-2] != callSync || got[len(got)-1] != callClose {
				t.Errorf("last calls = %q, want sync then close", got[len(got)-2:])
			}
		})
	}
}

func TestAppendCloseReportsACloseError(t *testing.T) {
	closeErr := errors.New("fixture: close failed")
	syncErr := errors.New("fixture: sync failed")

	t.Run("close fails", func(t *testing.T) {
		m := newMemFile().failNthClose(1, closeErr)
		apWantErr(t, "Close", newLog(m, 0).Close(), closeErr, ErrClosed)
		if m.syncCalls() != 1 || m.closeCalls() != 1 {
			t.Errorf("Sync calls %d and Close calls %d, want 1 and 1", m.syncCalls(), m.closeCalls())
		}
	})
	t.Run("sync and close both fail and both are reported", func(t *testing.T) {
		m := newMemFile().failNthSync(1, syncErr).failNthClose(1, closeErr)
		err := newLog(m, 0).Close()
		apWantErr(t, "Close", err, syncErr, ErrClosed)
		apWantErr(t, "Close", err, closeErr, ErrClosed)
	})
}

func TestAppendSecondCloseReturnsErrClosedAndClosesNothing(t *testing.T) {
	tests := []struct {
		name string
		file *memFile
	}{
		{"first Close succeeded", newMemFile()},
		{"first Close failed to sync", newMemFile().failNthSync(1, nil)},
		{"first Close failed to close", newMemFile().failNthClose(1, nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.file
			l := newLog(m, 0)
			apMustAppend(t, l, apRec(DecisionAllow))
			_ = l.Close() // its result is the subject of other tests; here only the state it leaves matters
			after := apTake(m)

			for i := 0; i < 2; i++ {
				apWantErr(t, "Close number "+strconv.Itoa(i+2), l.Close(), ErrClosed)
				apAssertUnchanged(t, m, after, "after the repeated Close")
			}
		})
	}
}

func TestAppendAfterCloseReturnsErrClosedAndWritesNothing(t *testing.T) {
	tests := []struct {
		name string
		file *memFile
	}{
		{"clean Close", newMemFile()},
		{"Close whose sync failed", newMemFile().failNthSync(1, nil)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.file
			l := newLog(m, 0)
			apMustAppend(t, l, apRec(DecisionAllow))
			_ = l.Close()
			after := apTake(m)

			for _, d := range []string{DecisionAllow, DecisionDeny, ""} {
				apWantErr(t, "Append (decision "+strconv.Quote(d)+") after Close", l.Append(apRec(d)), ErrClosed, ErrFull)
				apAssertUnchanged(t, m, after, "after the Append that followed Close")
			}
		})
	}
}

func TestAppendCloseOnARealFile(t *testing.T) {
	l, path := apCreate(t)
	apMustAppend(t, l, apRec(DecisionAllow))
	apMustAppend(t, l, apRec(DecisionDeny))
	if err := l.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	closed := apReadFile(t, path)

	apWantErr(t, "second Close", l.Close(), ErrClosed)
	apWantErr(t, "Append after Close", l.Append(apRec(DecisionDeny)), ErrClosed)
	if got := apReadFile(t, path); !bytes.Equal(got, closed) {
		t.Errorf("the file holds %d bytes after the refused calls, want the %d it held before", len(got), len(closed))
	}
	if n, torn, err := Verify(path); n != 2 || torn || err != nil {
		t.Errorf("Verify = (%d, %v, %v), want (2, false, nil)", n, torn, err)
	}
}

// ---- The fsync rule (Requirements 7.1 to 7.4) ----

func TestAppendFsyncTable(t *testing.T) {
	tests := []struct {
		name     string
		decision string
		wantSync bool
	}{
		{"allow", "allow", false},
		{"Allow", "Allow", true},
		{"ALLOW", "ALLOW", true},
		{"allow with a leading space", " allow", true},
		{"the empty string", "", true},
		{"deny", "deny", true},
		{"canary", "canary", true},
		{"hidden", "hidden", true},
		{"journal-error", "journal-error", true},
		{"other", "other", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newMemFile()
			l := newLog(m, 0)
			apMustAppend(t, l, apRec(tc.decision))

			// Append has returned, so a sync that is owed has already been made.
			want, wantOrder := 0, []string{callWrite}
			if tc.wantSync {
				want, wantOrder = 1, []string{callWrite, callSync}
			}
			if got := m.syncCalls(); got != want {
				t.Errorf("decision %q: %d Sync calls, want %d", tc.decision, got, want)
			}
			if got := m.callOrder(); !slices.Equal(got, wantOrder) {
				t.Errorf("decision %q: calls = %q, want %q (the sync follows the write)", tc.decision, got, wantOrder)
			}
			if got := len(m.writeCalls()); got != 1 {
				t.Errorf("decision %q: %d Write calls, want 1", tc.decision, got)
			}
		})
	}
}

func TestAppendMakesNoSyncForAThousandAllows(t *testing.T) {
	m := newMemFile()
	l := newLog(m, 0)
	for i := 0; i < 1000; i++ {
		apMustAppend(t, l, apRec("allow"))
	}
	if got := m.syncCalls(); got != 0 {
		t.Errorf("%d Sync calls during 1,000 allow appends, want 0", got)
	}
	if got := len(m.writeCalls()); got != 1000 {
		t.Errorf("%d Write calls, want 1000", got)
	}
	if n, torn, err := verifyReader(bytes.NewReader(m.bytes()), nil); n != 1000 || torn || err != nil {
		t.Errorf("verifyReader = (%d, %v, %v), want (1000, false, nil)", n, torn, err)
	}
	// The one sync of the run is the one Close makes.
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	if got := m.syncCalls(); got != 1 {
		t.Errorf("%d Sync calls after Close, want 1", got)
	}
}

// ---- The size limit (Requirements 8.1 to 8.4) ----

func TestAppendSetLimitValues(t *testing.T) {
	tests := []struct {
		name    string
		limit   int64
		removes bool // the value leaves the log without a limit
	}{
		{"1", 1, false},
		{"a large value", 1 << 40, true},
		{"MaxInt64", math.MaxInt64, true},
		{"0", 0, true},
		{"-1", -1, true},
		{"MinInt64", math.MinInt64, true},
	}
	for _, tc := range tests {
		t.Run("fresh log, limit "+tc.name, func(t *testing.T) {
			m := newMemFile()
			l := newLog(m, 0)
			l.SetLimit(tc.limit)

			// The size is 0, below any limit, so the first record is written whole even when it is longer than the limit.
			apMustAppend(t, l, apRec(DecisionDeny))
			recs := apDecode(t, m.bytes())
			if len(recs) != 1 || recs[0].Seq != 1 {
				t.Fatalf("the file holds %d records after the first Append, want 1 whole record with Seq 1", len(recs))
			}

			if !tc.removes {
				written := apTake(m)
				apWantErr(t, "second Append", l.Append(apRec(DecisionDeny)), ErrFull, ErrClosed)
				apAssertUnchanged(t, m, written, "after the refused Append")
				return
			}
			for i := 0; i < 20; i++ {
				apMustAppend(t, l, apRec(DecisionAllow))
			}
			if got := len(apDecode(t, m.bytes())); got != 21 {
				t.Errorf("the file holds %d records, want 21: the log has no limit", got)
			}
		})
		if !tc.removes {
			continue
		}
		t.Run("a reached limit is removed by "+tc.name, func(t *testing.T) {
			m := newMemFile()
			l := newLog(m, 0)
			l.SetLimit(1)
			apMustAppend(t, l, apRec(DecisionAllow))
			apWantErr(t, "Append at the limit", l.Append(apRec(DecisionAllow)), ErrFull)

			l.SetLimit(tc.limit)
			for i := 0; i < 5; i++ {
				apMustAppend(t, l, apRec(DecisionAllow))
			}
			if got := len(apDecode(t, m.bytes())); got != 6 {
				t.Errorf("the file holds %d records, want 6", got)
			}
		})
	}
}

// TestAppendLimitIsReachedAtSizeEqualToLimit checks the boundary of Requirement 8.4: at Log_Size equal to Log_Limit the log
// is full, one byte below it is not.
func TestAppendLimitIsReachedAtSizeEqualToLimit(t *testing.T) {
	first := apRec(DecisionAllow)
	n := int64(apLineLen(t, nil, first))

	tests := []struct {
		name     string
		limit    int64
		wantFull bool
	}{
		{"limit one above the size", n + 1, false},
		{"limit equal to the size", n, true},
		{"limit one below the size", n - 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newMemFile()
			l := newLog(m, 0)
			apMustAppend(t, l, first)
			firstHash := apDecode(t, m.bytes())[0].Hash
			l.SetLimit(tc.limit)
			before := apTake(m)

			err := l.Append(apRec(DecisionDeny))
			if tc.wantFull {
				apWantErr(t, "Append at size >= limit", err, ErrFull, ErrClosed)
				apAssertUnchanged(t, m, before, "after the refused Append")

				// Seq and Prev did not move: with the limit lifted the next record is number 2 and chains from the first.
				l.SetLimit(0)
				apMustAppend(t, l, apRec(DecisionAllow))
				recs := apDecode(t, m.bytes())
				if len(recs) != 2 || recs[1].Seq != 2 || recs[1].Prev != firstHash {
					t.Errorf("after the refusal the next record is %+v, want Seq 2 and Prev %q", recs[len(recs)-1], firstHash)
				}
				return
			}

			if err != nil {
				t.Fatalf("Append below the limit = %v, want nil", err)
			}
			// The record crossed the limit and was written whole, with the sync a deny owes.
			if got := len(m.writeCalls()); got != before.writes+1 {
				t.Errorf("%d Write calls, want %d", got, before.writes+1)
			}
			if got := m.syncCalls(); got != before.syncs+1 {
				t.Errorf("%d Sync calls, want %d", got, before.syncs+1)
			}
			recs := apDecode(t, m.bytes())
			if len(recs) != 2 || recs[1].Seq != 2 {
				t.Errorf("the file holds %d records, want 2 whole records", len(recs))
			}
			apWantErr(t, "Append after the limit was crossed", l.Append(apRec(DecisionAllow)), ErrFull)
		})
	}
}

// TestAppendLimitCountsTheSizeTheLogStartedWith checks the same boundary against the size newLog is given, so the size
// need not be built up by appends.
func TestAppendLimitCountsTheSizeTheLogStartedWith(t *testing.T) {
	const start = 100
	tests := []struct {
		name     string
		limit    int64
		wantFull bool
	}{
		{"limit one above the size", start + 1, false},
		{"limit equal to the size", start, true},
		{"limit one below the size", start - 1, true},
		{"limit 1", 1, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := newMemFile()
			l := newLog(m, start)
			l.SetLimit(tc.limit)

			err := l.Append(apRec(DecisionDeny))
			if tc.wantFull {
				apWantErr(t, "Append", err, ErrFull)
				apAssertUnchanged(t, m, apSnap{}, "after the refused Append")
				return
			}
			if err != nil {
				t.Fatalf("Append = %v, want nil", err)
			}
			if got := len(m.writeCalls()); got != 1 {
				t.Errorf("%d Write calls, want 1", got)
			}
		})
	}
}

func TestAppendLimitLeavesARealFileUnchanged(t *testing.T) {
	l, path := apCreate(t)
	l.SetLimit(1)
	apMustAppend(t, l, apRec(DecisionDeny)) // size 0 is below the limit: written whole
	full := apReadFile(t, path)
	if len(full) <= 1 {
		t.Fatalf("the first line is %d bytes, want a whole line that is longer than the limit", len(full))
	}
	firstHash := apDecode(t, full)[0].Hash

	for _, d := range []string{DecisionAllow, DecisionDeny} {
		apWantErr(t, "Append at the limit (decision "+d+")", l.Append(apRec(d)), ErrFull, ErrClosed)
		if got := apReadFile(t, path); !bytes.Equal(got, full) {
			t.Fatalf("the file holds %d bytes after the refused Append, want the %d it held before", len(got), len(full))
		}
	}

	l.SetLimit(0)
	apMustAppend(t, l, apRec(DecisionAllow))
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	recs := apDecode(t, apReadFile(t, path))
	if len(recs) != 2 || recs[1].Seq != 2 || recs[1].Prev != firstHash {
		t.Errorf("the next record after the refusals is %+v, want Seq 2 and Prev %q", recs[len(recs)-1], firstHash)
	}
	if n, torn, err := Verify(path); n != 2 || torn || err != nil {
		t.Errorf("Verify = (%d, %v, %v), want (2, false, nil)", n, torn, err)
	}
}

// ---- The log stores what the caller gives it (Requirement 5.7 and the audit/secret boundary) ----

// apFakeSecrets are key-shaped strings that are not keys. Append must store them as given: redacting is the caller's job.
// Each row carries the marker that the secret scan looks for.
var apFakeSecrets = []struct{ name, text string }{
	// airlock:allow-secret fake fixture proving audit stores caller text unchanged
	{"anthropic-shaped key", "sk-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKE"},                     // airlock:allow-secret fake fixture proving audit stores caller text unchanged
	{"github-shaped token", "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKEFAKE"},                   // airlock:allow-secret fake fixture proving audit stores caller text unchanged
	{"aws-shaped key id", "AKIAFAKEFAKEFAKE1234"},                                         // airlock:allow-secret fake fixture proving audit stores caller text unchanged
	{"private key block", "-----BEGIN PRIVATE KEY-----\nFAKE\n-----END PRIVATE KEY-----"}, // airlock:allow-secret fake fixture proving audit stores caller text unchanged
}

func TestAppendStoresAKeyShapedDetailVerbatim(t *testing.T) {
	for _, tc := range apFakeSecrets {
		t.Run(tc.name, func(t *testing.T) {
			m := newMemFile()
			r := apRec(DecisionDeny)
			r.Detail = tc.text
			apMustAppend(t, newLog(m, 0), r)

			recs := apDecode(t, m.bytes())
			if len(recs) != 1 {
				t.Fatalf("the file holds %d records, want 1", len(recs))
			}
			if recs[0].Detail != tc.text {
				t.Errorf("stored Detail = %q, want the caller's text %q", recs[0].Detail, tc.text)
			}
			if !strings.Contains(tc.text, "\n") && !bytes.Contains(m.bytes(), []byte(tc.text)) {
				t.Errorf("the line does not contain %q verbatim", tc.text)
			}
			if bytes.Contains(m.bytes(), []byte("REDACTED")) {
				t.Error("the line holds a redaction marker; the log must not rewrite caller text")
			}
		})
	}
}
