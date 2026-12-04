//go:build darwin

package journal

// Property 20 drives BeforeModify over 1 to 20 regular files under a Pre_Image_Budget and compares every call with a
// model that holds only the remaining byte count and the next Pre_Image number:
//
//	size <= remaining   the call succeeds, remaining drops by size, pre/ gains exactly one file of size bytes holding the
//	                    file's bytes, and undo.jsonl gains exactly one modify record with that size and Pre number
//	size >  remaining   the call returns quota.ErrFull (and never a permission error, so no open was tried), remaining and
//	                    the next Pre number stay as they were, and pre/, undo.jsonl and the project are byte-identical
//	grown file          the file gets more bytes in the window between Stat and the open. The take had already
//	                    succeeded, so remaining still drops by the Stat size (nothing is refunded, Requirement 13
//	                    criterion 13 and Decision D-6); the call fails with errGrew, pre/ and undo.jsonl are unchanged,
//	                    and the Pre_Image number the call took is not handed out again
//
// "No byte read" (criterion 6) is observed three ways: a mode 000 file that is too big for the budget must give
// quota.ErrFull and not EACCES, which an open before the take would give; the testAfterStat seam, which runs after the
// take and before the open, must not run for a refused file; and pre/ must not change. The seam is installed once on
// the outer test (bgInstallSeam) and dispatches on the path through bgSeam, which every check resets. Every helper
// here starts with "bg".

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"

	"airlock/internal/quota"
)

const (
	bgMaxFiles = 20
	bgMaxSize  = 4096
	bgMaxGrow  = 64
)

// ---------------------------------------------------------------------------------------------------------------------
// The testAfterStat seam
// ---------------------------------------------------------------------------------------------------------------------

// bgGrowth is what the seam appends to the host file of one project path.
type bgGrowth struct {
	abs   string // host path of the file
	extra []byte // the bytes to append
}

// bgSeamState is the state that the one testAfterStat function, installed on the outer test, dispatches on. A check
// resets it and arms it for the files that must grow. The Journal calls the seam on the goroutine of the check, and the
// mutex only guards against a future caller on another goroutine.
type bgSeamState struct {
	mu    sync.Mutex
	grow  map[string]bgGrowth // project path -> growth
	calls map[string]int      // project path -> number of times the seam ran for it
	err   error               // the first failure of the seam itself
}

var bgSeam bgSeamState

// reset forgets every armed growth, call count and failure.
func (s *bgSeamState) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grow, s.calls, s.err = map[string]bgGrowth{}, map[string]int{}, nil
}

// arm makes the seam append extra to the host file abs when it runs for the project path path.
func (s *bgSeamState) arm(path, abs string, extra []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grow[path] = bgGrowth{abs: abs, extra: extra}
}

// afterStat is the testAfterStat function: it counts the call for path and, when path is armed, appends to the file.
func (s *bgSeamState) afterStat(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.calls == nil {
		return // a test other than Property 20 reached the seam with no check running
	}
	s.calls[path]++
	g, ok := s.grow[path]
	if !ok {
		return
	}
	f, err := os.OpenFile(g.abs, os.O_WRONLY|os.O_APPEND, 0)
	if err == nil {
		_, err = f.Write(g.extra)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil && s.err == nil {
		s.err = fmt.Errorf("the seam could not append to %q: %w", path, err)
	}
}

// callCount returns how many times the seam ran for path since the last reset.
func (s *bgSeamState) callCount(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[path]
}

// failure returns the first failure of the seam, or nil.
func (s *bgSeamState) failure() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

// bgInstallSeam sets bgSeam.afterStat as the testAfterStat seam until t ends. Call it once, on the outer test.
func bgInstallSeam(t testTB) {
	t.Helper()
	bgSeam.reset()
	withAfterStat(t, bgSeam.afterStat)
	t.Cleanup(bgSeam.reset)
}

// ---------------------------------------------------------------------------------------------------------------------
// Generators
// ---------------------------------------------------------------------------------------------------------------------

// bgFile is one generated file.
type bgFile struct {
	name  string
	size  int
	data  []byte      // exactly size bytes
	mode  os.FileMode // permission bits; 0 for a file that is too big for the budget and must not be opened
	extra []byte      // appended between Stat and the open; nil when the file does not grow
}

// bgFill returns n pseudo-random bytes from the stream of seed.
func bgFill(seed, stream uint64, n int) []byte {
	r := rand.New(rand.NewPCG(seed, stream))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return b
}

// bgDrawLimit draws a budget limit from 1 to 16,384, with extra weight on small limits and on the byte counts around a
// whole file.
func bgDrawLimit(rt *rapid.T) int64 {
	switch rapid.IntRange(0, 5).Draw(rt, "limit-kind") {
	case 0:
		return rapid.Int64Range(1, 64).Draw(rt, "limit")
	case 1:
		return rapid.SampledFrom([]int64{1, 4095, 4096, 4097, 8192, 16384}).Draw(rt, "limit")
	default:
		return rapid.Int64Range(1, 16384).Draw(rt, "limit")
	}
}

// bgDrawSize draws a file size from 0 to 4,096 with extra weight on 0, on 1, and on the sizes next to the remaining
// budget rem: rem - 1, rem (the exact fit) and rem + 1.
func bgDrawSize(rt *rapid.T, rem int64) int {
	switch k := rapid.IntRange(0, 11).Draw(rt, "size-kind"); k {
	case 0:
		return 0
	case 1:
		return 1
	case 2, 3:
		if rem <= bgMaxSize {
			return int(rem)
		}
	case 4:
		if rem >= 1 && rem-1 <= bgMaxSize {
			return int(rem - 1)
		}
	case 5:
		if rem+1 <= bgMaxSize {
			return int(rem + 1)
		}
	case 6:
		return rapid.IntRange(0, 64).Draw(rt, "small-size")
	}
	return rapid.IntRange(0, bgMaxSize).Draw(rt, "size")
}

// bgDrawFile draws file number i for a budget that has rem bytes left. A file too big for rem may be mode 000, so that
// an open before the take would fail with a permission error. A file that fits may grow after Stat, and then has a
// mode its owner can write.
func bgDrawFile(rt *rapid.T, i int, rem int64) bgFile {
	f := bgFile{name: fmt.Sprintf("f%02d", i)}
	f.size = bgDrawSize(rt, rem)
	seed := rapid.Uint64().Draw(rt, "seed")
	f.data = bgFill(seed, uint64(2*i), f.size)

	switch {
	case int64(f.size) > rem:
		f.mode = rapid.SampledFrom([]os.FileMode{0, 0, 0o644, 0o600, 0o400}).Draw(rt, "mode")
	case rapid.IntRange(0, 5).Draw(rt, "grow") == 0:
		f.mode = rapid.SampledFrom([]os.FileMode{0o644, 0o600, 0o755, 0o640}).Draw(rt, "mode")
		k := rapid.IntRange(1, bgMaxGrow).Draw(rt, "grow-bytes")
		f.extra = bgFill(seed, uint64(2*i+1), k)
	default:
		f.mode = rapid.SampledFrom([]os.FileMode{0o644, 0o600, 0o755, 0o640, 0o400, 0o444}).Draw(rt, "mode")
	}
	return f
}

// ---------------------------------------------------------------------------------------------------------------------
// Coverage
// ---------------------------------------------------------------------------------------------------------------------

// bgCoverage counts the cases the property reaches across the whole run.
type bgCoverage struct {
	saved, errFull, exactFit, zeroSize, zeroSizeExhausted, grown, grownEmpty, unreadableTooBig atomic.Int64
}

// require fails t for every case that the run never reached.
func (c *bgCoverage) require(t *testing.T) {
	t.Helper()
	t.Logf("cases: saved=%d errFull=%d exactFit=%d zeroSize=%d zeroSizeOnExhaustedBudget=%d grown=%d grownEmpty=%d unreadableTooBig=%d",
		c.saved.Load(), c.errFull.Load(), c.exactFit.Load(), c.zeroSize.Load(), c.zeroSizeExhausted.Load(),
		c.grown.Load(), c.grownEmpty.Load(), c.unreadableTooBig.Load())
	for _, g := range []struct {
		name string
		n    *atomic.Int64
	}{
		{"a file too big for the budget (quota.ErrFull)", &c.errFull},
		{"a file that exactly fits the remaining budget", &c.exactFit},
		{"a zero-size file", &c.zeroSize},
		{"a file that grew after Stat", &c.grown},
		{"a mode 000 file too big for the budget", &c.unreadableTooBig},
	} {
		if g.n.Load() == 0 {
			t.Errorf("the run never reached the case %q", g.name)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------------
// The property
// ---------------------------------------------------------------------------------------------------------------------

// bgModel is the expected state of one check.
type bgModel struct {
	limit   int64
	rem     int64  // the expected Remaining of the budget
	nextPre uint64 // the number the next Pre_Image is created with
	taken   int64  // the sum of the Stat sizes of every file whose take succeeded, grown files included
	saved   []bgSaved
	tree    treeSnapshot // the expected project tree
}

// bgSaved is one successful save.
type bgSaved struct {
	num  uint64
	size int64
}

// Feature: quota-audit-journal, Property 20: BeforeModify spends exactly what it copies, and only when the budget allows it
//
// **Validates: Requirements 13.6, 13.7, 13.13**
func TestProp20BudgetConservation(t *testing.T) {
	isolateEnv(t)
	noSync(t)
	bgInstallSeam(t)
	outer := t.TempDir()
	var cov bgCoverage

	rapid.Check(t, func(rt *rapid.T) {
		bgCheck(rt, outer, &cov)
	})
	if t.Failed() {
		return
	}
	cov.require(t)
}

// bgCheck is one check: a fresh Journal under a fresh budget, and 1 to 20 files saved in order.
func bgCheck(rt *rapid.T, outer string, cov *bgCoverage) {
	limit := bgDrawLimit(rt)
	n := rapid.IntRange(1, bgMaxFiles).Draw(rt, "files")

	budget := quota.New(limit)
	fx := newJournalIn(rt, freshDir(rt, outer), journalOpts{budget: budget, noUndoSync: true})
	bgSeam.reset()
	m := &bgModel{
		limit: limit, rem: limit, nextPre: 1,
		tree: treeSnapshot{".": {Kind: kindDir, Perm: 0o755}},
	}
	if got, limited := budget.Remaining(); !limited || got != limit {
		rt.Fatalf("a new budget of %d reports Remaining %d (limited %v)", limit, got, limited)
	}

	for i := 0; i < n; i++ {
		bgCall(rt, fx, budget, m, bgDrawFile(rt, i, m.rem), cov)
	}
	bgFinish(rt, fx, budget, m)
}

// bgCall adds f to the project, saves it through BeforeModify and compares the outcome with the model.
func bgCall(rt *rapid.T, fx *journalFixture, budget *quota.Budget, m *bgModel, f bgFile, cov *bgCoverage) {
	rt.Helper()
	size := int64(f.size)
	desc := fmt.Sprintf("file %s (size %d, mode %04o, grows %v) with %d of %d bytes left", f.name, f.size, f.mode, f.extra != nil, m.rem, m.limit)

	abs := addFile(rt, fx.Project, f.name, f.data, f.mode)
	m.tree[f.name] = treeEntry{Kind: kindFile, Perm: f.mode, Data: string(f.data)}
	if f.extra != nil {
		bgSeam.arm(f.name, abs, f.extra)
	}

	tooBig := size > m.rem
	sessBefore := snapshotSession(rt, fx.Session)
	var treeBefore treeSnapshot
	if tooBig || f.extra != nil {
		treeBefore = snapshotTree(rt, fx.Project)
	}
	num := m.nextPre

	err := fx.J.BeforeModify(f.name)

	if ferr := bgSeam.failure(); ferr != nil {
		rt.Fatalf("%s: %v", desc, ferr)
	}
	sessAfter := snapshotSession(rt, fx.Session)
	wantCalls := 1
	if tooBig {
		wantCalls = 0
	}
	if got := bgSeam.callCount(f.name); got != wantCalls {
		rt.Fatalf("%s: the testAfterStat seam ran %d times, want %d (it runs after the take and before the open)", desc, got, wantCalls)
	}

	switch {
	case tooBig:
		if !errors.Is(err, quota.ErrFull) {
			rt.Fatalf("%s: BeforeModify = %v, want an error wrapping quota.ErrFull", desc, err)
		}
		if errors.Is(err, fs.ErrPermission) || errors.Is(err, errGrew) {
			rt.Fatalf("%s: BeforeModify = %v, want quota.ErrFull alone: the file must not be opened", desc, err)
		}
		requireEqualSnapshots(rt, "the Session_Dir after a refused save of "+desc, sessBefore, sessAfter)
		requireEqualSnapshots(rt, "the project after a refused save of "+desc, treeBefore, snapshotTree(rt, fx.Project))
		if got := stateOf(fx.J, f.name); got != stateNone {
			rt.Fatalf("%s: refused, but the Entry_State is %v, want none", desc, got)
		}
		cov.errFull.Add(1)
		if f.mode == 0 {
			cov.unreadableTooBig.Add(1)
		}

	case f.extra != nil:
		if !errors.Is(err, errGrew) || errors.Is(err, quota.ErrFull) {
			rt.Fatalf("%s: BeforeModify = %v, want an error wrapping errGrew and not quota.ErrFull", desc, err)
		}
		requireEqualSnapshots(rt, "the Session_Dir after a save that failed on a grown file, "+desc, sessBefore, sessAfter)
		grown := maps.Clone(treeBefore)
		e := grown[f.name]
		e.Data += string(f.extra)
		grown[f.name] = e
		requireEqualSnapshots(rt, "the project after a save that failed on a grown file ("+desc+")", grown, snapshotTree(rt, fx.Project))
		if got := stateOf(fx.J, f.name); got != stateNone {
			rt.Fatalf("%s: failed, but the Entry_State is %v, want none", desc, got)
		}
		m.tree[f.name] = e
		m.rem -= size // spent and never refunded
		m.taken += size
		m.nextPre++ // the number was taken for the partial Pre_Image and is not handed out again
		cov.grown.Add(1)
		if f.size == 0 {
			cov.grownEmpty.Add(1)
		}

	default:
		if err != nil {
			rt.Fatalf("%s: BeforeModify = %v, want nil", desc, err)
		}
		bgCheckSaved(rt, desc, fx, sessBefore, sessAfter, f, num)
		if got := stateOf(fx.J, f.name); got != stateSaved {
			rt.Fatalf("%s: saved, but the Entry_State is %v, want saved", desc, got)
		}
		exhausted := m.rem == 0
		m.rem -= size
		m.taken += size
		m.nextPre++
		m.saved = append(m.saved, bgSaved{num: num, size: size})
		cov.saved.Add(1)
		if size > 0 && m.rem == 0 {
			cov.exactFit.Add(1)
		}
		if size == 0 {
			cov.zeroSize.Add(1)
			if exhausted {
				cov.zeroSizeExhausted.Add(1)
			}
		}
	}

	if got, limited := budget.Remaining(); !limited || got != m.rem {
		rt.Fatalf("%s: Remaining = %d (limited %v), want %d", desc, got, limited, m.rem)
	}
	if got := bgNextPre(fx.J); got != m.nextPre {
		rt.Fatalf("%s: the next Pre_Image number is %d, want %d", desc, got, m.nextPre)
	}
}

// bgNextPre returns the number the next Pre_Image gets, under the Journal lock.
func bgNextPre(j *Journal) uint64 {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.nextPre
}

// bgCheckSaved checks a successful save of f as Pre_Image number num: pre/ gained exactly that file, with the file's
// bytes and 0600, and undo.jsonl gained exactly one modify record. Nothing else in the Session_Dir changed.
func bgCheckSaved(rt *rapid.T, desc string, fx *journalFixture, before, after sessionSnapshot, f bgFile, num uint64) {
	rt.Helper()
	if before.Kind != after.Kind || before.Perm != after.Perm || before.UndoKind != after.UndoKind ||
		before.UndoPerm != after.UndoPerm || before.PreKind != after.PreKind || before.PrePerm != after.PrePerm ||
		!maps.Equal(before.Other, after.Other) {
		rt.Fatalf("%s: a save changed something in the Session_Dir other than pre/ and undo.jsonl", desc)
	}

	// pre/ gained exactly one file.
	name := preName(num)
	if len(after.Pre) != len(before.Pre)+1 {
		rt.Fatalf("%s: pre/ went from %d to %d files, want exactly one more", desc, len(before.Pre), len(after.Pre))
	}
	for k, v := range before.Pre {
		if after.Pre[k] != v {
			rt.Fatalf("%s: the Pre_Image %s changed: %s -> %s", desc, k, v, after.Pre[k])
		}
	}
	sum := sha256.Sum256(f.data)
	got, ok := after.Pre[name]
	want := sessionFile{Kind: kindFile, Perm: 0o600, Size: int64(f.size), SHA256: hex.EncodeToString(sum[:])}
	if !ok || got != want {
		rt.Fatalf("%s: pre/%s is %v (present %v), want %v", desc, name, got, ok, want)
	}
	content, err := os.ReadFile(filepath.Join(fx.Session, preDirName, name))
	if err != nil || !bytes.Equal(content, f.data) {
		rt.Fatalf("%s: pre/%s holds %d bytes (read error %v), want the file's %d bytes", desc, name, len(content), err, len(f.data))
	}

	// undo.jsonl gained exactly one line, and it is the modify record of this file.
	if !strings.HasPrefix(after.Undo, before.Undo) {
		rt.Fatalf("%s: undo.jsonl did not keep its earlier bytes", desc)
	}
	tail := after.Undo[len(before.Undo):]
	if !strings.HasSuffix(tail, "\n") || strings.Count(tail, "\n") != 1 {
		rt.Fatalf("%s: undo.jsonl gained %q, want exactly one line", desc, tail)
	}
	rec, err := decodeUndo([]byte(tail))
	if err != nil {
		rt.Fatalf("%s: the new undo.jsonl line does not decode: %v", desc, err)
	}
	mode, size := uint32(f.mode.Perm()), uint64(f.size)
	wantRec := undoRecord{Kind: undoKindModify, Path: f.name, Type: undoTypeFile, Mode: &mode, Size: &size, Pre: &num}
	if rec.Kind != wantRec.Kind || rec.Path != wantRec.Path || rec.Type != wantRec.Type ||
		rec.Target != "" || rec.From != "" || rec.To != "" ||
		rec.Mode == nil || *rec.Mode != mode || rec.Size == nil || *rec.Size != size || rec.Pre == nil || *rec.Pre != num {
		rt.Fatalf("%s: the new record is %+v, want a modify record of %s with mode %04o, size %d and pre %d", desc, rec, f.name, mode, size, num)
	}
}

// bgFinish checks what the whole run must add up to.
func bgFinish(rt *rapid.T, fx *journalFixture, budget *quota.Budget, m *bgModel) {
	rt.Helper()

	// The budget spent exactly the sum of the Stat sizes whose take succeeded, grown files included.
	rem, limited := budget.Remaining()
	if !limited || m.limit-rem != m.taken {
		rt.Fatalf("budget %d with %d left (limited %v): spent %d, want the sum of the taken sizes %d", m.limit, rem, limited, m.limit-rem, m.taken)
	}

	// The Pre_Images on disk are the saved files and nothing else, and their total never exceeds the limit.
	sess := snapshotSession(rt, fx.Session)
	if len(sess.Pre) != len(m.saved) {
		rt.Fatalf("pre/ holds %d files, want %d", len(sess.Pre), len(m.saved))
	}
	var total int64
	recs := readUndo(rt, fx.J)
	if len(recs) != len(m.saved) {
		rt.Fatalf("undo.jsonl holds %d records, want %d", len(recs), len(m.saved))
	}
	for i, s := range m.saved {
		pre, ok := sess.Pre[preName(s.num)]
		if !ok || pre.Size != s.size {
			rt.Fatalf("pre/%s is %v (present %v), want %d bytes", preName(s.num), pre, ok, s.size)
		}
		if r := recs[i]; r.Pre == nil || *r.Pre != s.num || r.Size == nil || int64(*r.Size) != s.size {
			rt.Fatalf("record %d is %+v, want pre %d and size %d", i+1, r, s.num, s.size)
		}
		total += pre.Size
	}
	if total > m.limit {
		rt.Fatalf("the Pre_Images hold %d bytes in total, over the limit %d", total, m.limit)
	}

	requireEqualSnapshots(rt, "the project after the run", m.tree, snapshotTree(rt, fx.Project))
}
