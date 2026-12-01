//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Tests for BoundedRead (Requirement 19 criteria 1 to 5, 7 and 8; Requirement 22 criterion 6). Criterion 6 under a
// swapping goroutine is Property 31 in prop_swap_race_test.go; this file covers the growing-file part of criterion 4.

const (
	breadSmallMax = 4096
	breadSecret   = "OUTSIDE-SENTINEL-SECRET\n"
)

// breadFixture is a root holding one entry of every kind BoundedRead must handle, a separate outside directory with
// a sentinel file and a FIFO, and a second root on /dev for the device cases.
type breadFixture struct {
	root    *Root
	closed  *Root  // a Root on the same directory, already closed
	dev     *Root  // a Root on /dev
	blkName string // a block device under /dev
	dir     string // host path of root's directory (the cwd while the fixture is in use)
	outside string // host directory outside the root
	files   map[string][]byte
}

// breadPattern returns n bytes whose value depends on the offset, so a shifted or partial read never compares equal.
func breadPattern(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

func breadWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0o640); err != nil {
		t.Fatal(err)
	}
}

// breadFDCount returns the number of open descriptors in this process, as listed by /dev/fd.
func breadFDCount(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatalf("list /dev/fd: %v", err)
	}
	return len(ents)
}

// breadBlockDevice returns the name of a block device directly under /dev.
func breadBlockDevice(t *testing.T) string {
	t.Helper()
	ents, err := os.ReadDir("/dev")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.Type()&os.ModeDevice != 0 && e.Type()&os.ModeCharDevice == 0 {
			return e.Name()
		}
	}
	t.Fatal("no block device under /dev")
	return ""
}

func breadOpen(t *testing.T, hostPath string) *Root {
	t.Helper()
	r, err := Open(hostPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", hostPath, err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

// breadSetup builds the fixture and changes into the root directory so the Unix socket can be bound by a relative
// name (a sun_path is limited to 104 bytes and t.TempDir paths are long).
func breadSetup(t *testing.T) *breadFixture {
	t.Helper()
	isolateEnv(t)
	base := t.TempDir()
	f := &breadFixture{
		dir:     filepath.Join(base, "root"),
		outside: filepath.Join(base, "outside"),
		files: map[string][]byte{
			"empty":     {},
			"small":     []byte("hello\n"),
			"one":       []byte("a"),
			"two":       []byte("ab"),
			"exact":     breadPattern(breadSmallMax),
			"over":      breadPattern(breadSmallMax + 1),
			"mib":       breadPattern(maxBoundedRead),
			"mib-over":  breadPattern(maxBoundedRead + 1),
			"sub/inner": []byte("inner\n"),
		},
	}
	for _, d := range []string{f.dir, f.outside, filepath.Join(f.dir, "sub"), filepath.Join(f.dir, "dir")} {
		if err := os.Mkdir(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range f.files {
		breadWrite(t, filepath.Join(f.dir, name), data)
	}
	breadWrite(t, filepath.Join(f.outside, "secret"), []byte(breadSecret))
	for _, p := range []string{filepath.Join(f.dir, "fifo"), filepath.Join(f.outside, "fifo")} {
		if err := unix.Mkfifo(p, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{
		"link-outside":      filepath.Join(f.outside, "secret"),
		"link-outside-rel":  "../outside/secret",
		"link-inside":       "small",
		"link-dangling":     "missing-target",
		"link-outside-dir":  f.outside,
		"link-inside-dir":   "sub",
		"link-outside-fifo": filepath.Join(f.outside, "fifo"),
	}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(f.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(f.dir)
	ln, err := net.Listen("unix", "sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	f.root = breadOpen(t, f.dir)
	closed, err := Open(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	f.closed = closed
	f.dev = breadOpen(t, "/dev")
	f.blkName = breadBlockDevice(t)
	return f
}

// breadCase is one call and its expected outcome: want is the content for a success, or wantErr the error
// errors.Is must match.
type breadCase struct {
	name    string
	root    func(f *breadFixture) *Root
	path    string
	max     int64
	want    []byte
	wantErr error
}

func breadMain(f *breadFixture) *Root   { return f.root }
func breadDev(f *breadFixture) *Root    { return f.dev }
func breadClosed(f *breadFixture) *Root { return f.closed }

// breadCases lists every criterion. The device paths are resolved against the fixture by breadResolve.
func breadCases(f *breadFixture) []breadCase {
	cs := []breadCase{
		// Criterion 1: regular files from 0 bytes up to and including max, at both ends of the max range.
		{"empty", breadMain, "empty", breadSmallMax, f.files["empty"], nil},
		{"empty max 1", breadMain, "empty", 1, f.files["empty"], nil},
		{"small", breadMain, "small", breadSmallMax, f.files["small"], nil},
		{"exactly max", breadMain, "exact", breadSmallMax, f.files["exact"], nil},
		{"max 1 one byte", breadMain, "one", 1, f.files["one"], nil},
		{"exactly 1 MiB at max 1 MiB", breadMain, "mib", maxBoundedRead, f.files["mib"], nil},
		{"nested", breadMain, "sub/inner", breadSmallMax, f.files["sub/inner"], nil},
		// Criterion 4: max+1 bytes is rejected.
		{"max+1", breadMain, "over", breadSmallMax, nil, ErrTooLarge},
		{"max 1 two bytes", breadMain, "two", 1, nil, ErrTooLarge},
		{"1 MiB+1 at max 1 MiB", breadMain, "mib-over", maxBoundedRead, nil, ErrTooLarge},
		{"exactly max at max-1", breadMain, "exact", breadSmallMax - 1, nil, ErrTooLarge},
		// Criterion 2: final-component symlinks, whatever they point at. A middle symlink is refused too.
		{"final symlink outside", breadMain, "link-outside", breadSmallMax, nil, ErrSymlink},
		{"final symlink outside relative", breadMain, "link-outside-rel", breadSmallMax, nil, ErrSymlink},
		{"final symlink inside", breadMain, "link-inside", breadSmallMax, nil, ErrSymlink},
		{"final symlink dangling", breadMain, "link-dangling", breadSmallMax, nil, ErrSymlink},
		{"final symlink to dir", breadMain, "link-inside-dir", breadSmallMax, nil, ErrSymlink},
		{"final symlink to FIFO", breadMain, "link-outside-fifo", breadSmallMax, nil, ErrSymlink},
		{"middle symlink outside", breadMain, "link-outside-dir/secret", breadSmallMax, nil, ErrSymlink},
		{"middle symlink inside", breadMain, "link-inside-dir/inner", breadSmallMax, nil, ErrSymlink},
		// Criterion 3: every non-regular type.
		{"directory", breadMain, "dir", breadSmallMax, nil, ErrNotRegular},
		{"FIFO no writer", breadMain, "fifo", breadSmallMax, nil, ErrNotRegular},
		{"Unix socket", breadMain, "sock", breadSmallMax, nil, ErrNotRegular},
		{"character device", breadDev, "null", breadSmallMax, nil, ErrNotRegular},
		{"block device", breadDev, f.blkName, breadSmallMax, nil, ErrNotRegular},
		// Ordinary failures still follow criterion 8.
		{"missing", breadMain, "missing", breadSmallMax, nil, unix.ENOENT},
		{"closed root", breadClosed, "small", breadSmallMax, nil, ErrClosed},
		{"escaping path", breadMain, "../outside/secret", breadSmallMax, nil, ErrEscapes},
	}
	// Criterion 5: an out-of-range max is EINVAL before anything is opened. On a missing path, a symlink, a FIFO and
	// a closed root, any open or stat would have produced ENOENT, ErrSymlink, ErrNotRegular or ErrClosed instead.
	for _, max := range []int64{0, -1, maxBoundedRead + 1, math.MinInt64, math.MaxInt64} {
		for _, c := range []struct {
			root func(f *breadFixture) *Root
			path string
		}{
			{breadMain, "small"}, {breadMain, "missing"}, {breadMain, "link-outside"}, {breadMain, "fifo"},
			{breadClosed, "small"},
		} {
			cs = append(cs, breadCase{"bad max " + c.path, c.root, c.path, max, nil, unix.EINVAL})
		}
	}
	return cs
}

// breadCall runs one case and fails t unless the result matches it: (content, nil) for a success, (nil, err) with
// errors.Is(err, wantErr) otherwise. Every call must return within 1 s, which covers the FIFO with no writer.
func breadCall(t *testing.T, f *breadFixture, c breadCase) {
	t.Helper()
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	r := c.root(f)
	go func() {
		b, err := r.BoundedRead(c.path, c.max)
		done <- result{b, err}
	}()
	var res result
	select {
	case res = <-done:
	case <-time.After(time.Second):
		t.Fatalf("%s: BoundedRead(%q, %d) did not return within 1 s", c.name, c.path, c.max)
	}
	if c.wantErr == nil {
		if res.err != nil {
			t.Fatalf("%s: BoundedRead(%q, %d) error = %v, want nil", c.name, c.path, c.max, res.err)
		}
		if !bytes.Equal(res.b, c.want) {
			t.Fatalf("%s: BoundedRead(%q, %d) = %d bytes, want exactly the file's %d bytes", c.name, c.path, c.max,
				len(res.b), len(c.want))
		}
		return
	}
	if !errors.Is(res.err, c.wantErr) {
		t.Fatalf("%s: BoundedRead(%q, %d) error = %v, want %v", c.name, c.path, c.max, res.err, c.wantErr)
	}
	if res.b != nil {
		t.Fatalf("%s: BoundedRead(%q, %d) returned %d bytes (non-nil) with error %v, want nil", c.name, c.path,
			c.max, len(res.b), res.err)
	}
}

// breadSnap records what a read must never change: every regular file's bytes, and the mode and mtime of every
// entry, in the root and the outside directory.
func breadSnap(t *testing.T, f *breadFixture) map[string]string {
	t.Helper()
	snap := map[string]string{}
	for _, d := range []string{f.dir, f.outside, filepath.Join(f.dir, "sub")} {
		ents, err := os.ReadDir(d)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range ents {
			p := filepath.Join(d, e.Name())
			fi, err := os.Lstat(p)
			if err != nil {
				t.Fatal(err)
			}
			v := fi.Mode().String() + " " + fi.ModTime().String()
			if fi.Mode().IsRegular() {
				data, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				v += " " + string(data)
			}
			snap[p] = v
		}
	}
	return snap
}

func breadAssertSnap(t *testing.T, f *breadFixture, before map[string]string) {
	t.Helper()
	after := breadSnap(t, f)
	for p, v := range before {
		if after[p] != v {
			t.Errorf("%s changed by BoundedRead", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s created by BoundedRead", p)
		}
	}
}

// TestBoundedReadCases checks every criterion's outcome once per case, and that no file in or outside the root
// changed.
func TestBoundedReadCases(t *testing.T) {
	f := breadSetup(t)
	before := breadSnap(t, f)
	for _, c := range breadCases(f) {
		t.Run(c.name, func(t *testing.T) { breadCall(t, f, c) })
	}
	breadAssertSnap(t, f, before)
}

// TestBoundedReadEmptyFile checks the 0-byte case explicitly: zero bytes and a nil error (criterion 1).
func TestBoundedReadEmptyFile(t *testing.T) {
	f := breadSetup(t)
	b, err := f.root.BoundedRead("empty", 1)
	if err != nil || len(b) != 0 {
		t.Fatalf("BoundedRead(empty, 1) = (%d bytes, %v), want (0 bytes, nil)", len(b), err)
	}
}

// TestBoundedReadSymlinkTargetNotOpened shows no byte is read from a symlink's target (criterion 2): the target is
// a FIFO with a writer blocked in open(O_WRONLY), which returns as soon as anything opens the FIFO for reading.
func TestBoundedReadSymlinkTargetNotOpened(t *testing.T) {
	f := breadSetup(t)
	fifo := filepath.Join(f.outside, "fifo")
	opened := make(chan *os.File, 1)
	go func() {
		w, err := os.OpenFile(fifo, os.O_WRONLY, 0)
		if err != nil {
			opened <- nil
			return
		}
		opened <- w
	}()
	// Release the writer at cleanup by opening the read side ourselves.
	t.Cleanup(func() {
		r, err := os.OpenFile(fifo, os.O_RDONLY|unix.O_NONBLOCK, 0)
		if err == nil {
			defer r.Close()
		}
		if w := <-opened; w != nil {
			w.Close()
		}
	})
	time.Sleep(50 * time.Millisecond) // let the writer reach open

	for _, max := range []int64{1, breadSmallMax, maxBoundedRead} {
		breadCall(t, f, breadCase{"final symlink to FIFO", breadMain, "link-outside-fifo", max, nil, ErrSymlink})
	}
	select {
	case <-opened:
		t.Fatal("the FIFO behind the symlink was opened for reading")
	case <-time.After(100 * time.Millisecond):
	}
}

// TestBoundedReadGrowingFile checks criterion 4 when the file grows between the size check and the read. A writer
// goroutine toggles the file between exactly max bytes and max plus 64 MiB (a sparse extension, so the toggle is
// cheap and the bytes below max never change). Each call must return either exactly the max-byte content or
// ErrTooLarge with nil bytes, and must never buffer anywhere near the 64 MiB extension: the Go heap allocated during
// a call is the observable bound on how much was read. A call that allocated at least max bytes and still returned
// ErrTooLarge read the file after the extension appeared, so the growth window was exercised; the test requires
// that to happen.
func TestBoundedReadGrowingFile(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	const (
		max      = maxBoundedRead
		growBy   = 64 << 20
		allocCap = 16 << 20 // far below growBy; reading max+1 bytes through io.ReadAll allocates a few MiB
	)
	base := breadPattern(max)
	host := filepath.Join(dir, "grow")
	breadWrite(t, host, base)
	r := breadOpen(t, dir)

	w, err := os.OpenFile(host, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	wfd := int(w.Fd())

	var stop atomic.Bool
	var writeErrs, toggles atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for !stop.Load() {
			if unix.Ftruncate(wfd, max+growBy) != nil {
				writeErrs.Add(1)
			}
			if unix.Ftruncate(wfd, max) != nil {
				writeErrs.Add(1)
			}
			toggles.Add(1)
		}
	}()

	var ok, tooLarge, grewDuringRead int
	deadline := time.Now().Add(10 * time.Second)
	var m0, m1 runtime.MemStats
	for calls := 0; calls < 20000 && time.Now().Before(deadline); calls++ {
		if grewDuringRead >= 3 && ok >= 3 {
			break
		}
		runtime.ReadMemStats(&m0)
		b, err := r.BoundedRead("grow", max)
		runtime.ReadMemStats(&m1)
		alloc := m1.TotalAlloc - m0.TotalAlloc
		if alloc > allocCap {
			stop.Store(true)
			wg.Wait()
			t.Fatalf("call %d allocated %d bytes, want at most %d: more than max+1 bytes were read", calls, alloc, allocCap)
		}
		switch {
		case err == nil:
			if !bytes.Equal(b, base) {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("call %d returned %d bytes, want exactly the %d-byte content", calls, len(b), max)
			}
			ok++
		case errors.Is(err, ErrTooLarge):
			if b != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("call %d returned %d bytes with %v, want nil", calls, len(b), err)
			}
			tooLarge++
			if alloc >= max {
				grewDuringRead++
			}
		default:
			stop.Store(true)
			wg.Wait()
			t.Fatalf("call %d error = %v, want nil or ErrTooLarge", calls, err)
		}
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("%d successes, %d ErrTooLarge (%d after growth during the read), %d toggles", ok, tooLarge,
		grewDuringRead, toggles.Load())
	if n := writeErrs.Load(); n != 0 {
		t.Fatalf("writer ftruncate failed %d times", n)
	}
	if ok == 0 || grewDuringRead == 0 {
		t.Fatalf("growth window not exercised: %d successes, %d ErrTooLarge after growth during the read, want both > 0",
			ok, grewDuringRead)
	}
}

// TestBoundedReadFDsClosed checks criterion 7: the process's descriptor count is the same before and after 1,000
// calls that cycle through every case above, successes and every error path alike.
func TestBoundedReadFDsClosed(t *testing.T) {
	f := breadSetup(t)
	cases := breadCases(f)
	for _, c := range cases { // warm up anything the runtime opens lazily
		breadCall(t, f, c)
	}
	breadFDCount(t)
	before := breadFDCount(t)
	for i := 0; i < 1000; i++ {
		breadCall(t, f, cases[i%len(cases)])
	}
	if after := breadFDCount(t); after != before {
		t.Fatalf("fd count = %d after 1,000 calls, want %d", after, before)
	}
}
