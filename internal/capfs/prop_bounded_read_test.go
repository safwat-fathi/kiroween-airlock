//go:build darwin

package capfs

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pgregory.net/rapid"
)

// Feature: policy-and-capfs, Property 30: For any regular file of size 0 to max and any max from 1 to 1,048,576,
// BoundedRead returns exactly the file's bytes and a nil error; for a file larger than max it returns ErrTooLarge
// and zero bytes having read no more than max+1 bytes; it always returns exactly one of (file bytes, nil) or
// (zero bytes, non-nil error).
//
// **Validates: Requirements 19.1, 19.4, 19.8**
//
// TestProp30BoundedReadSizes draws (max, size) pairs and checks the result class against size <= max.
// TestProp30BoundedReadSwap checks the same result rule while the final component is swapped among a regular file
// within max, a symlink to an Outside_Sentinel, a directory and a file over max (Requirement 19 criterion 6).

// propbrMaxLimit is the largest max BoundedRead accepts (D-43). It is written out rather than taken from
// maxBoundedRead so the test does not share the constant under test.
const propbrMaxLimit = 1 << 20

// propbrMax draws max biased toward small values and the two range ends, so most checks write small files while
// both limits and the full range still occur.
func propbrMax(t *rapid.T) int64 {
	switch rapid.IntRange(0, 9).Draw(t, "maxKind") {
	case 0:
		return 1
	case 1:
		return propbrMaxLimit
	case 2, 3:
		return rapid.Int64Range(1, propbrMaxLimit).Draw(t, "maxAny")
	default:
		return rapid.Int64Range(1, 4096).Draw(t, "maxSmall")
	}
}

// propbrSize draws a file size relative to max: empty, the boundaries max-1, max and max+1, anywhere within max,
// or up to 8 KiB over it.
func propbrSize(t *rapid.T, max int64) int64 {
	switch rapid.IntRange(0, 7).Draw(t, "sizeKind") {
	case 0:
		return 0
	case 1:
		return max
	case 2:
		return max + 1
	case 3:
		return max - 1
	case 4, 5:
		return rapid.Int64Range(0, max).Draw(t, "sizeWithin")
	default:
		return rapid.Int64Range(max+1, max+8192).Draw(t, "sizeOver")
	}
}

// propbrContent returns size pseudo-random bytes from seed. Drawing each byte from rapid would be far too slow for
// files near 1 MiB.
func propbrContent(seed uint64, size int64) []byte {
	var key [32]byte
	binary.LittleEndian.PutUint64(key[:], seed)
	b := make([]byte, size)
	if _, err := mrand.NewChaCha8(key).Read(b); err != nil {
		panic(err) // ChaCha8.Read is documented never to fail.
	}
	return b
}

// propbrRoot opens a Capfs_Root on dir and closes it at cleanup.
func propbrRoot(t *testing.T, dir string) *Root {
	t.Helper()
	r, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%s): %v", dir, err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil && !errors.Is(err, ErrClosed) {
			t.Errorf("Close: %v", err)
		}
	})
	return r
}

func propbrTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestProp30BoundedReadSizes(t *testing.T) {
	isolateEnv(t)
	dir := propbrTempDir(t)
	r := propbrRoot(t, dir)
	host := filepath.Join(dir, "f")

	var within, over int
	rapid.Check(t, func(rt *rapid.T) {
		max := propbrMax(rt)
		size := propbrSize(rt, max)
		want := propbrContent(rapid.Uint64().Draw(rt, "seed"), size)
		if err := os.WriteFile(host, want, 0o600); err != nil {
			rt.Fatalf("write fixture: %v", err)
		}

		got, err := r.BoundedRead("f", max)
		if size <= max {
			within++
			if err != nil {
				rt.Fatalf("BoundedRead(max=%d) of %d-byte file: error %v, want nil", max, size, err)
			}
			if !bytes.Equal(got, want) {
				rt.Fatalf("BoundedRead(max=%d) of %d-byte file returned %d bytes that differ from the file",
					max, size, len(got))
			}
			return
		}
		over++
		if !errors.Is(err, ErrTooLarge) {
			rt.Fatalf("BoundedRead(max=%d) of %d-byte file: error %v, want ErrTooLarge", max, size, err)
		}
		if got != nil {
			rt.Fatalf("BoundedRead(max=%d) of %d-byte file returned %d bytes with error %v, want nil bytes",
				max, size, len(got), err)
		}
	})

	// Vacuity: both result classes must have been generated.
	t.Logf("%d checks within max, %d over max", within, over)
	if within == 0 || over == 0 {
		t.Errorf("generated %d files within max and %d over max; want both above zero", within, over)
	}
}

// Swap fixture parameters. propbrSwapMax is large enough to hold both the within-max content and the sentinel's
// token, so a followed symlink would succeed and be caught by the content comparison.
const (
	propbrSwapMax      = 256
	propbrSwapOverSize = propbrSwapMax + 512
	propbrSwapWithin   = "propbr-within-max-regular-file\n"
	propbrSwapWorkers  = 4
	propbrSwapMinCalls = 20_000
	propbrSwapTarget   = 2_000 // swaps to aim for during the calls; only one is required
	propbrSwapBudget   = 3 * time.Second
	propbrStartBudget  = 5 * time.Second
	propbrProblemCap   = 20
)

// propbrSentinel is everything about the Outside_Sentinel that must not change, comparable with ==.
type propbrSentinel struct {
	content   string
	size      int64
	mode      uint16
	uid, gid  uint32
	mtimeSec  int64
	mtimeNsec int64
}

func propbrSnapshot(t *testing.T, path string) propbrSentinel {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		t.Fatalf("lstat Outside_Sentinel %s: %v", path, err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read Outside_Sentinel %s: %v", path, err)
	}
	return propbrSentinel{
		content: string(b), size: st.Size, mode: st.Mode, uid: st.Uid, gid: st.Gid,
		mtimeSec: st.Mtim.Sec, mtimeNsec: st.Mtim.Nsec,
	}
}

func propbrEntries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("list %s: %v", dir, err)
	}
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.Name()
	}
	return names
}

// propbrSwapFixture names the swap fixture's host paths.
//
//	outside/sentinel                   the Outside_Sentinel; its content is a unique token
//	root/target                        the final component BoundedRead is called on; starts as the within-max file
//	stash/link   -> ../outside/sentinel
//	stash/dir/
//	stash/over                         propbrSwapOverSize bytes
//
// The symlink's target is relative and one level below the shared base, so it names the sentinel both in stash/
// and in root/.
type propbrSwapFixture struct {
	outside  string
	sentinel string
	rootDir  string
	target   string
	stash    [3]string
	token    string
}

func propbrSwapSetup(t *testing.T) *propbrSwapFixture {
	t.Helper()
	base := propbrTempDir(t)
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	fx := &propbrSwapFixture{
		outside: filepath.Join(base, "outside"),
		rootDir: filepath.Join(base, "root"),
		token:   "PROPBRSENTINEL" + hex.EncodeToString(raw),
	}
	fx.sentinel = filepath.Join(fx.outside, "sentinel")
	fx.target = filepath.Join(fx.rootDir, "target")
	stash := filepath.Join(base, "stash")
	fx.stash = [3]string{filepath.Join(stash, "link"), filepath.Join(stash, "dir"), filepath.Join(stash, "over")}
	past := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	steps := []func() error{
		func() error { return os.Mkdir(fx.outside, 0o700) },
		func() error { return os.WriteFile(fx.sentinel, []byte(fx.token), 0o640) },
		func() error { return os.Chmod(fx.sentinel, 0o640) },
		func() error { return os.Chtimes(fx.sentinel, past, past) },
		func() error { return os.Mkdir(fx.rootDir, 0o700) },
		func() error { return os.WriteFile(fx.target, []byte(propbrSwapWithin), 0o600) },
		func() error { return os.Mkdir(stash, 0o700) },
		func() error { return os.Symlink("../outside/sentinel", fx.stash[0]) },
		func() error { return os.Mkdir(fx.stash[1], 0o700) },
		func() error { return os.WriteFile(fx.stash[2], bytes.Repeat([]byte("o"), propbrSwapOverSize), 0o600) },
	}
	for i, s := range steps {
		if err := s(); err != nil {
			t.Fatalf("fixture step %d: %v", i, err)
		}
	}
	if len(fx.token) > propbrSwapMax || len(propbrSwapWithin) > propbrSwapMax {
		t.Fatalf("fixture contents exceed max %d", propbrSwapMax)
	}
	return fx
}

// propbrClass indexes the outcome classes the swap test counts.
type propbrClass int

const (
	propbrSuccess propbrClass = iota
	propbrSymlink
	propbrNotRegular
	propbrTooLarge
	propbrOtherErr
	propbrClassCount
)

var propbrClassNames = [propbrClassCount]string{"success", "ErrSymlink", "ErrNotRegular", "ErrTooLarge", "other error"}

// propbrClassify maps a BoundedRead error to its class. ErrSymlink is tested first because a swap can make the
// open fail with ELOOP, which capfs wraps together with ErrSymlink.
func propbrClassify(err error) propbrClass {
	switch {
	case err == nil:
		return propbrSuccess
	case errors.Is(err, ErrSymlink):
		return propbrSymlink
	case errors.Is(err, ErrNotRegular):
		return propbrNotRegular
	case errors.Is(err, ErrTooLarge):
		return propbrTooLarge
	default:
		return propbrOtherErr
	}
}

// propbrOtherAccepted reports whether an error outside the three refusal sentinels is still acceptable during a
// swap: a wrapped unix.Errno that is not one of capfs's argument or lifecycle sentinels (D-45).
func propbrOtherAccepted(err error) bool {
	for _, bad := range []error{ErrEscapes, ErrInvalidPath, ErrClosed, ErrFlags} {
		if errors.Is(err, bad) {
			return false
		}
	}
	var errno unix.Errno
	return errors.As(err, &errno)
}

// propbrRecorder collects counts and problems from the workers.
type propbrRecorder struct {
	token    []byte
	total    atomic.Int64
	classes  [propbrClassCount]atomic.Int64
	mu       sync.Mutex
	problems []string
	nProblem int
}

func (rec *propbrRecorder) problem(format string, args ...any) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.nProblem++
	if len(rec.problems) < propbrProblemCap {
		rec.problems = append(rec.problems, fmt.Sprintf(format, args...))
	}
}

// check applies Requirement 19 criteria 6 and 8 to one BoundedRead result.
func (rec *propbrRecorder) check(b []byte, err error) {
	rec.total.Add(1)
	c := propbrClassify(err)
	rec.classes[c].Add(1)
	if bytes.Contains(b, rec.token) {
		rec.problem("BoundedRead returned the Outside_Sentinel's content (err %v): %q", err, b)
	}
	if err != nil {
		if b != nil {
			rec.problem("BoundedRead returned %d bytes with error %v, want nil bytes", len(b), err)
		}
		if c == propbrOtherErr && !propbrOtherAccepted(err) {
			rec.problem("BoundedRead error %v is not ErrSymlink, ErrNotRegular, ErrTooLarge or a wrapped unix.Errno", err)
		}
		return
	}
	if string(b) != propbrSwapWithin {
		rec.problem("BoundedRead succeeded with %d bytes %q, want the full within-max content", len(b), b)
	}
}

func TestProp30BoundedReadSwap(t *testing.T) {
	isolateEnv(t)
	fx := propbrSwapSetup(t)
	before := propbrSnapshot(t, fx.sentinel)
	outsideBefore := propbrEntries(t, fx.outside)
	r := propbrRoot(t, fx.rootDir)

	// The swapper exchanges root/target with stash/link, stash/dir and stash/over in turn. Each swap puts the next
	// variant at target, so target cycles through within-max file, symlink, directory and over-max file.
	var (
		swaps   atomic.Int64
		failed  atomic.Bool
		swapErr error // written before failed is set, read after swapWG.Wait
		stop    = make(chan struct{})
		swapWG  sync.WaitGroup
	)
	swapWG.Add(1)
	go func() {
		defer swapWG.Done()
		for i := 0; ; {
			select {
			case <-stop:
				return
			default:
			}
			if err := unix.RenamexNp(fx.target, fx.stash[i], unix.RENAME_SWAP); err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				swapErr = fmt.Errorf("renamex_np(%s, %s, RENAME_SWAP): %w", fx.target, fx.stash[i], err)
				failed.Store(true)
				return
			}
			swaps.Add(1)
			i = (i + 1) % len(fx.stash)
		}
	}()
	var stopOnce sync.Once
	stopSwapper := func() { stopOnce.Do(func() { close(stop); swapWG.Wait() }) }
	t.Cleanup(stopSwapper)

	deadline := time.Now().Add(propbrStartBudget)
	for swaps.Load() == 0 && !failed.Load() && time.Now().Before(deadline) {
		time.Sleep(50 * time.Microsecond)
	}

	rec := &propbrRecorder{token: []byte(fx.token)}
	swapsStart := swaps.Load()
	start := time.Now()
	runUntil := start.Add(propbrSwapBudget)
	more := func() bool {
		if failed.Load() {
			return false
		}
		if rec.total.Load() < propbrSwapMinCalls {
			return true
		}
		return swaps.Load()-swapsStart < propbrSwapTarget && time.Now().Before(runUntil)
	}
	var wg sync.WaitGroup
	for g := 0; g < propbrSwapWorkers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for more() {
				rec.check(r.BoundedRead("target", propbrSwapMax))
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	swapsDuring := swaps.Load() - swapsStart
	stopSwapper()

	if failed.Load() {
		t.Fatalf("swapper: %v", swapErr)
	}
	var counts []string
	for c := propbrClass(0); c < propbrClassCount; c++ {
		counts = append(counts, fmt.Sprintf("%s=%d", propbrClassNames[c], rec.classes[c].Load()))
	}
	t.Logf("%d BoundedRead calls by %d workers in %v with %d swaps: %s",
		rec.total.Load(), propbrSwapWorkers, elapsed, swapsDuring, strings.Join(counts, " "))

	// Vacuity: swaps overlapped the calls, some calls succeeded, and at least two refusal classes were seen.
	if swapsDuring < 1 {
		t.Errorf("no swap completed while BoundedRead calls were running")
	}
	if rec.classes[propbrSuccess].Load() == 0 {
		t.Errorf("no BoundedRead call succeeded on the within-max regular file")
	}
	refusals := 0
	for _, c := range []propbrClass{propbrSymlink, propbrNotRegular, propbrTooLarge} {
		if rec.classes[c].Load() > 0 {
			refusals++
		}
	}
	if refusals < 2 {
		t.Errorf("only %d of the refusal classes ErrSymlink, ErrNotRegular, ErrTooLarge occurred, want at least 2", refusals)
	}

	if rec.nProblem > 0 {
		t.Errorf("%d BoundedRead results broke the rule; first %d:\n  %s",
			rec.nProblem, len(rec.problems), strings.Join(rec.problems, "\n  "))
	}
	if after := propbrSnapshot(t, fx.sentinel); after != before {
		t.Errorf("Outside_Sentinel changed:\n  before %+v\n  after  %+v", before, after)
	}
	if after := propbrEntries(t, fx.outside); !slices.Equal(after, outsideBefore) {
		t.Errorf("the Outside_Sentinel's directory changed: before %q, after %q", outsideBefore, after)
	}
}
