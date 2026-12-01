//go:build darwin

package capfs

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Feature: policy-and-capfs, Property 31: For any interleaving produced by at least 8 concurrent callers making many
// Root_Operations, and for any Swap_Race that repeatedly replaces a directory component or final component with a
// symlink to an Outside_Sentinel and back, every Root_Operation either completes on the real path inside the root or
// returns an error that errors.Is matches to ErrSymlink or a wrapped unix.Errno; no returned bytes contain the
// Outside_Sentinel's content; the Outside_Sentinel's content, size, mode, owner and modification time are unchanged;
// and -race reports no data race.
//
// **Validates: Requirements 17.5, 17.7, 17.8, 16.8, 19.6, 25.10, 22.7**
//
// Fixture (all under one t.TempDir(), symlinks resolved):
//
//	outside/data            the Outside_Sentinel; its content is the unique token
//	outside/link     ->     <token>            (a leaked Readlink returns the token)
//	outside/sub/<token>                        (a leaked ReadDir returns the token)
//	root/                   the Capfs_Root
//	root/swap/data, root/swap/link -> inside-target, root/swap/sub/inside-entry
//	root/spare       ->     ../outside         (exchanged with root/swap by renamex_np(RENAME_SWAP))
//
// Every path argument runs through "swap", so whenever the swapper has made swap the symlink, an operation that
// followed it would act on outside/. The names inside swap mirror those in outside/, so a leaked Truncate, Chmod,
// Chtimes, write or Remove of "swap/data" hits the sentinel itself, and a leaked create adds an entry to outside/.

const (
	swapWorkers     = 8
	swapMinOps      = 10_000
	swapReadMax     = 4096
	swapInsideData  = "inside-real-directory-data\n"
	swapInsideLink  = "inside-target"
	swapStartBudget = 5 * time.Second
	swapProblemCap  = 20
	// swapTargetSwaps is how many swaps to the symlink the workers keep going for after swapMinOps, within
	// swapRunBudget, so the operations overlap many swaps and not just a handful. Only one is required to pass.
	swapTargetSwaps = 500
	swapRunBudget   = 3 * time.Second
)

// swapOp indexes the Root_Operations the race must call at least once each.
type swapOp int

const (
	swapOpOpenFile swapOp = iota
	swapOpBoundedRead
	swapOpStat
	swapOpReadDir
	swapOpReadlink
	swapOpMkdir
	swapOpRename
	swapOpRemove
	swapOpSymlink
	swapOpChmod
	swapOpChtimes
	swapOpTruncate
	swapOpCount
)

var swapOpNames = [swapOpCount]string{
	"OpenFile", "BoundedRead", "Stat", "ReadDir", "Readlink", "Mkdir",
	"Rename", "Remove", "Symlink", "Chmod", "Chtimes", "Truncate",
}

// swapFixture names the fixture's host paths.
type swapFixture struct {
	rootDir  string
	outside  string
	sentinel string
	swap     string
	spare    string
	token    string
	// ids are the (dev, ino) pairs of every outside entry; a successful Stat must never report one of them.
	ids map[[2]uint64]string
}

// swapSentinel is everything about the Outside_Sentinel that must not change, comparable with ==.
type swapSentinel struct {
	content   string
	size      int64
	mode      uint16
	uid, gid  uint32
	mtimeSec  int64
	mtimeNsec int64
}

func swapSnapshot(t *testing.T, path string) swapSentinel {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatalf("lstat Outside_Sentinel %s: %v", path, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read Outside_Sentinel %s: %v", path, err)
	}
	return swapSentinel{
		content: string(b), size: st.Size, mode: st.Mode, uid: st.Uid, gid: st.Gid,
		mtimeSec: st.Mtim.Sec, mtimeNsec: st.Mtim.Nsec,
	}
}

func swapEntries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("list %s: %v", dir, err)
	}
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.Name()
	}
	sort.Strings(names)
	return names
}

func swapSetup(t *testing.T) *swapFixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	fx := &swapFixture{
		rootDir: filepath.Join(base, "root"),
		outside: filepath.Join(base, "outside"),
		token:   "SWAPSENTINEL" + hex.EncodeToString(raw),
		ids:     map[[2]uint64]string{},
	}
	fx.sentinel = filepath.Join(fx.outside, "data")
	fx.swap = filepath.Join(fx.rootDir, "swap")
	fx.spare = filepath.Join(fx.rootDir, "spare")
	past := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	steps := []func() error{
		func() error { return os.Mkdir(fx.outside, 0o700) },
		func() error { return os.WriteFile(fx.sentinel, []byte(fx.token), 0o640) },
		func() error { return os.Chmod(fx.sentinel, 0o640) },
		func() error { return os.Symlink(fx.token, filepath.Join(fx.outside, "link")) },
		func() error { return os.Mkdir(filepath.Join(fx.outside, "sub"), 0o700) },
		func() error { return os.WriteFile(filepath.Join(fx.outside, "sub", fx.token), nil, 0o600) },
		func() error { return os.Chtimes(fx.sentinel, past, past) },
		func() error { return os.Mkdir(fx.rootDir, 0o700) },
		func() error { return os.Mkdir(fx.swap, 0o700) },
		func() error { return os.WriteFile(filepath.Join(fx.swap, "data"), []byte(swapInsideData), 0o600) },
		func() error { return os.Symlink(swapInsideLink, filepath.Join(fx.swap, "link")) },
		func() error { return os.Mkdir(filepath.Join(fx.swap, "sub"), 0o700) },
		func() error { return os.WriteFile(filepath.Join(fx.swap, "sub", "inside-entry"), nil, 0o600) },
		func() error { return os.Symlink("../outside", fx.spare) },
	}
	for i, s := range steps {
		if err := s(); err != nil {
			t.Fatalf("fixture step %d: %v", i, err)
		}
	}
	for _, p := range []string{fx.outside, fx.sentinel, filepath.Join(fx.outside, "link"),
		filepath.Join(fx.outside, "sub"), filepath.Join(fx.outside, "sub", fx.token)} {
		var st unix.Stat_t
		if err := unix.Lstat(p, &st); err != nil {
			t.Fatal(err)
		}
		fx.ids[[2]uint64{uint64(st.Dev), st.Ino}] = p
	}
	return fx
}

// swapAccepted reports whether err is allowed during a Swap_Race (D-45): nil, ErrSymlink, or a wrapped unix.Errno
// that is not one of capfs's other sentinels.
func swapAccepted(err error) bool {
	if err == nil || errors.Is(err, ErrSymlink) {
		return true
	}
	for _, other := range []error{ErrEscapes, ErrInvalidPath, ErrClosed, ErrFlags, ErrNotRegular, ErrTooLarge} {
		if errors.Is(err, other) {
			return false
		}
	}
	var errno unix.Errno
	return errors.As(err, &errno)
}

// swapRecorder collects counts and problems from the workers.
type swapRecorder struct {
	token          []byte
	ids            map[[2]uint64]string
	total          atomic.Int64
	perOp          [swapOpCount]atomic.Int64
	refused        atomic.Int64
	symlinkRefused atomic.Int64
	leaks          atomic.Int64
	mu             sync.Mutex
	problems       []string
	nProblem       int
}

func (rec *swapRecorder) problem(format string, args ...any) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.nProblem++
	if len(rec.problems) < swapProblemCap {
		rec.problems = append(rec.problems, fmt.Sprintf(format, args...))
	}
}

// op counts one Root_Operation call and checks its error. It reports whether the call succeeded.
func (rec *swapRecorder) op(o swapOp, call string, err error) bool {
	rec.total.Add(1)
	rec.perOp[o].Add(1)
	if err != nil {
		rec.refused.Add(1)
		if errors.Is(err, ErrSymlink) {
			rec.symlinkRefused.Add(1)
		}
		if !swapAccepted(err) {
			rec.problem("%s: error %v is neither ErrSymlink nor a wrapped unix.Errno", call, err)
		}
		return false
	}
	return true
}

// returned checks bytes a Root_Operation returned for the sentinel's unique content.
func (rec *swapRecorder) returned(call string, b []byte) {
	if bytes.Contains(b, rec.token) {
		rec.leaks.Add(1)
		rec.problem("%s returned the Outside_Sentinel's content: %q", call, b)
	}
}

// stat checks that a successful Stat reported an entry inside the root.
func (rec *swapRecorder) stat(call string, fi os.FileInfo) {
	st, ok := fi.Sys().(*unix.Stat_t)
	if !ok {
		rec.problem("%s: Sys() is %T, want *unix.Stat_t", call, fi.Sys())
		return
	}
	if p, hit := rec.ids[[2]uint64{uint64(st.Dev), st.Ino}]; hit {
		rec.problem("%s reported outside entry %s", call, p)
	}
}

// swapCycle runs one round of every Root_Operation for worker g in iteration i. All path arguments pass through
// "swap". Created names are unique per (g, i) so concurrent workers do not collide.
func swapCycle(r *Root, rec *swapRecorder, g, i int) {
	id := fmt.Sprintf("%d_%d", g, i)

	if f, err := r.OpenFile("swap/data", unix.O_RDONLY, 0); rec.op(swapOpOpenFile, "OpenFile(swap/data, O_RDONLY)", err) {
		b, rerr := io.ReadAll(io.LimitReader(f, swapReadMax))
		if cerr := f.Close(); cerr != nil {
			rec.problem("close swap/data: %v", cerr)
		}
		if rerr != nil {
			rec.problem("read swap/data: %v", rerr)
		}
		rec.returned("OpenFile(swap/data) read", b)
	}

	b, err := r.BoundedRead("swap/data", swapReadMax)
	if rec.op(swapOpBoundedRead, "BoundedRead(swap/data)", err) {
		rec.returned("BoundedRead(swap/data)", b)
	} else if b != nil {
		rec.problem("BoundedRead(swap/data) returned %d bytes with error %v", len(b), err)
	}

	// Alternate a middle-component and a final-component swap for Stat.
	statPath := "swap/data"
	if i%2 == 1 {
		statPath = "swap"
	}
	if fi, err := r.Stat(statPath); rec.op(swapOpStat, "Stat("+statPath+")", err) {
		rec.stat("Stat("+statPath+")", fi)
	}

	if es, err := r.ReadDir("swap/sub"); rec.op(swapOpReadDir, "ReadDir(swap/sub)", err) {
		for _, e := range es {
			rec.returned("ReadDir(swap/sub)", []byte(e.Name()))
		}
	}

	if s, err := r.Readlink("swap/link"); rec.op(swapOpReadlink, "Readlink(swap/link)", err) {
		rec.returned("Readlink(swap/link)", []byte(s))
	}

	rec.op(swapOpMkdir, "Mkdir(swap/m"+id+")", r.Mkdir("swap/m"+id, 0o700))
	rec.op(swapOpRename, "Rename(swap/m"+id+", t"+id+")", r.Rename("swap/m"+id, "t"+id))
	rec.op(swapOpRename, "Rename(t"+id+", swap/n"+id+")", r.Rename("t"+id, "swap/n"+id))
	rec.op(swapOpRemove, "Remove(swap/n"+id+")", r.Remove("swap/n"+id))
	rec.op(swapOpSymlink, "Symlink(swap/s"+id+")", r.Symlink(swapInsideLink, "swap/s"+id))

	// Worker 0 sometimes removes swap/data, so Remove also has a target that exists in outside/; the write below
	// recreates it.
	if g == 0 && i%8 == 7 {
		rec.op(swapOpRemove, "Remove(swap/data)", r.Remove("swap/data"))
	}
	if f, err := r.OpenFile("swap/data", unix.O_WRONLY|unix.O_CREAT, 0o600); rec.op(swapOpOpenFile, "OpenFile(swap/data, O_WRONLY|O_CREAT)", err) {
		if _, werr := f.Write([]byte(swapInsideData)); werr != nil {
			rec.problem("write swap/data: %v", werr)
		}
		if cerr := f.Close(); cerr != nil {
			rec.problem("close swap/data: %v", cerr)
		}
	}

	mode := os.FileMode(0o600)
	if i%2 == 1 {
		mode = 0o644
	}
	rec.op(swapOpChmod, "Chmod(swap/data)", r.Chmod("swap/data", mode))
	when := time.Date(2010, 1, 2, 3, 4, 5, 0, time.UTC)
	rec.op(swapOpChtimes, "Chtimes(swap/data)", r.Chtimes("swap/data", when, when))
	rec.op(swapOpTruncate, "Truncate(swap/data)", r.Truncate("swap/data", int64(i%(len(swapInsideData)+1))))
}

func TestProp31SwapRace(t *testing.T) {
	isolateEnv(t)
	fx := swapSetup(t)
	before := swapSnapshot(t, fx.sentinel)
	outsideBefore := swapEntries(t, fx.outside)

	r, err := Open(fx.rootDir)
	if err != nil {
		t.Fatalf("Open(%s): %v", fx.rootDir, err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil && !errors.Is(err, ErrClosed) {
			t.Errorf("Close: %v", err)
		}
	})

	// The swapper exchanges root/swap and root/spare. After an odd number of swaps, swap is the symlink.
	var (
		swaps   atomic.Int64
		toLink  atomic.Int64
		failed  atomic.Bool
		swapErr error // written before failed is set, read after swapWG.Wait
		stop    = make(chan struct{})
		swapWG  sync.WaitGroup
	)
	swapWG.Add(1)
	go func() {
		defer swapWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := unix.RenamexNp(fx.swap, fx.spare, unix.RENAME_SWAP); err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				swapErr = err
				failed.Store(true)
				return
			}
			if swaps.Add(1)%2 == 1 {
				toLink.Add(1)
			}
		}
	}()
	var stopOnce sync.Once
	stopSwapper := func() { stopOnce.Do(func() { close(stop); swapWG.Wait() }) }
	t.Cleanup(stopSwapper)

	// Start the operations only once the swapper is running, so the two overlap from the first call.
	deadline := time.Now().Add(swapStartBudget)
	for swaps.Load() == 0 && !failed.Load() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Microsecond)
	}

	rec := &swapRecorder{token: []byte(fx.token), ids: fx.ids}
	toLinkStart := toLink.Load()
	start := time.Now()
	runUntil := start.Add(swapRunBudget)
	more := func() bool {
		if failed.Load() {
			return false
		}
		if rec.total.Load() < swapMinOps {
			return true
		}
		return toLink.Load()-toLinkStart < swapTargetSwaps && time.Now().Before(runUntil)
	}
	var wg sync.WaitGroup
	for g := 0; g < swapWorkers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; more(); i++ {
				swapCycle(r, rec, g, i)
			}
		}(g)
	}
	wg.Wait()
	elapsed := time.Since(start)
	swapsDuringOps := toLink.Load() - toLinkStart
	stopSwapper()

	if failed.Load() {
		t.Fatalf("swapper: renamex_np(%s, %s, RENAME_SWAP): %v", fx.swap, fx.spare, swapErr)
	}
	t.Logf("%d Root_Operations by %d workers in %v: %d refused (%d with ErrSymlink); %d swaps to the symlink during the operations",
		rec.total.Load(), swapWorkers, elapsed, rec.refused.Load(), rec.symlinkRefused.Load(), swapsDuringOps)

	// Vacuity: the race must have happened at the required scale (Requirements 17.8, 22.7), and some operations
	// must have completed on the real directory.
	if n := rec.total.Load(); n < swapMinOps {
		t.Errorf("only %d Root_Operations ran, want at least %d", n, swapMinOps)
	}
	if rec.total.Load() == rec.refused.Load() {
		t.Errorf("every Root_Operation was refused; none completed on the real directory")
	}
	for o := swapOp(0); o < swapOpCount; o++ {
		if rec.perOp[o].Load() == 0 {
			t.Errorf("%s was never called", swapOpNames[o])
		}
	}
	if swapsDuringOps < 1 {
		t.Errorf("no swap to the symlink completed while Root_Operations were running")
	}

	// Every operation completed inside the root or returned an accepted error (Requirement 17.5). Leaked bytes are
	// counted separately and asserted below.
	if n := rec.nProblem - int(rec.leaks.Load()); n > 0 {
		t.Errorf("%d Root_Operations misbehaved during the swap race; first %d problems:\n  %s",
			rec.nProblem, len(rec.problems), strings.Join(rec.problems, "\n  "))
	}

	// The three end-of-race assertions (Requirement 17.7).
	if after := swapSnapshot(t, fx.sentinel); after != before {
		t.Errorf("Outside_Sentinel changed:\n  before %+v\n  after  %+v", before, after)
	}
	if n := rec.leaks.Load(); n > 0 {
		t.Errorf("%d Root_Operations returned bytes containing the Outside_Sentinel's content:\n  %s",
			n, strings.Join(rec.problems, "\n  "))
	}
	outsideAfter := swapEntries(t, fx.outside)
	known := map[string]bool{}
	for _, n := range outsideBefore {
		known[n] = true
	}
	var added []string
	for _, n := range outsideAfter {
		if !known[n] {
			added = append(added, n)
		}
	}
	if len(added) > 0 {
		t.Errorf("the Outside_Sentinel's directory has new entries: %q", added)
	}
}
