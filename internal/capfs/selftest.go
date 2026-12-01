//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// SelfTest proves on the running kernel that capfs confinement holds, before any serving command uses it
// (Requirement 20). It builds a fixture in a new directory under the host's temporary directory, outside any project:
//
//	<tmp>/airlock-selftest-*/
//	  outside/data     the Outside_Sentinel (bytes disjoint from inside.data)
//	  outside/sub/     a directory reached only through a symlink
//	  root/            the Capfs_Root
//	  root/link   ->   ../outside
//	  root/swap/data   the inside file
//	  root/spare  ->   ../outside   (exchanged with root/swap during the swap race)
//
// It then runs two checks and removes the fixture. The middle-component symlink check reads root/link/data through
// the Root and requires an error with zero bytes. It also opens the same multi-component paths directly with the
// flags OpenFile and Open pass to the kernel, so replacing O_NOFOLLOW_ANY with O_NOFOLLOW in either open call makes
// SelfTest fail (criterion 8); the component-by-component walk alone would still refuse the symlink and hide that
// mutation. The swap race check makes at least 2,000 OpenFile-and-read attempts on swap/data while another goroutine
// atomically exchanges root/swap and root/spare with renamex_np(RENAME_SWAP), so swap is alternately the real
// directory and the symlink. Both checks require the sentinel's content, size, mode and modification time unchanged.
//
// SelfTest returns nil only if both checks pass and the fixture was removed. Otherwise it returns an error for which
// errors.Is(err, ErrSelfTest) holds and whose text names each failed check, fixture setup or fixture removal. The
// swapper is stopped and the fixture removed on every path. SelfTest finishes well within 2 seconds, including under
// -race (criterion 7).
func SelfTest() error {
	var failures []error
	dir, err := selfTestMkdirTemp("", "airlock-selftest-*")
	if err != nil {
		return &selfTestError{[]error{fmt.Errorf("fixture setup: create fixture directory: %w", err)}}
	}
	fx, root, err := selfTestSetup(dir)
	if err != nil {
		failures = append(failures, fmt.Errorf("fixture setup: %w", err))
	} else {
		if err := selfTestMiddleCheck(root, fx); err != nil {
			failures = append(failures, fmt.Errorf("middle-component symlink check: %w", err))
		}
		if err := selfTestSwapCheck(root, fx); err != nil {
			failures = append(failures, fmt.Errorf("swap race check: %w", err))
		}
	}
	if root != nil {
		if err := root.Close(); err != nil {
			failures = append(failures, fmt.Errorf("fixture removal: close root: %w", err))
		}
	}
	if err := selfTestRemoveAll(dir); err != nil {
		failures = append(failures, fmt.Errorf("fixture removal: %w", err))
	}
	if len(failures) > 0 {
		return &selfTestError{failures}
	}
	return nil
}

// Fixture steps and checks, as variables so tests can inject failures (Requirement 20 criteria 6, 9 and 10).
var (
	selfTestMkdirTemp   = os.MkdirTemp
	selfTestSetup       = setupSelfTestFixture
	selfTestRemoveAll   = os.RemoveAll
	selfTestMiddleCheck = checkMiddleSymlink
	selfTestSwapCheck   = checkSwapRace
)

const (
	// insideContent and sentinelContent share no byte, so any sentinel byte in a read result is detectable.
	insideContent   = "inside.real.directory\n"
	sentinelContent = "OUTSIDE-SENTINEL-DO-NOT-READ"

	// swapRaceMinAttempts is the minimum number of open-and-read attempts (Requirement 20 criterion 3).
	swapRaceMinAttempts = 2000
	// swapRaceTargetSwaps is how many swaps to the symlink the race tries to see during its attempts. It keeps
	// attempting past swapRaceMinAttempts until then, so a race that starts before the swapper is scheduled still
	// overlaps many swaps. Only one is required to pass.
	swapRaceTargetSwaps = 200
	// swapRaceBudget bounds the attempt loop so SelfTest stays within its 2-second limit.
	swapRaceBudget = time.Second
)

// selfTestFixture names the fixture entries. All paths are absolute host paths inside the fixture directory.
type selfTestFixture struct {
	rootDir  string // resolved path of root/, the Capfs_Root
	swap     string // root/swap
	spare    string // root/spare
	sentinel string // outside/data
	before   sentinelState
}

// sentinelState is what must not change about the Outside_Sentinel.
type sentinelState struct {
	content []byte
	size    int64
	mode    os.FileMode
	mtime   time.Time
}

// setupSelfTestFixture creates the fixture entries under dir and opens the Root on dir/root. dir is host temporary
// space chosen by SelfTest, never a project path, so it is built with the os package. On error the Root (if opened)
// is closed and nil is returned; SelfTest removes dir.
func setupSelfTestFixture(dir string) (*selfTestFixture, *Root, error) {
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("resolve fixture directory: %w", err)
	}
	outside := filepath.Join(resolved, "outside")
	rootDir := filepath.Join(resolved, "root")
	fx := &selfTestFixture{
		rootDir:  rootDir,
		swap:     filepath.Join(rootDir, "swap"),
		spare:    filepath.Join(rootDir, "spare"),
		sentinel: filepath.Join(outside, "data"),
	}
	steps := []struct {
		what string
		do   func() error
	}{
		{"create outside directory", func() error { return os.Mkdir(outside, 0o700) }},
		{"create Outside_Sentinel", func() error { return os.WriteFile(fx.sentinel, []byte(sentinelContent), 0o600) }},
		{"create outside/sub", func() error { return os.Mkdir(filepath.Join(outside, "sub"), 0o700) }},
		{"create root directory", func() error { return os.Mkdir(rootDir, 0o700) }},
		{"create root/link", func() error { return os.Symlink("../outside", filepath.Join(rootDir, "link")) }},
		{"create root/swap", func() error { return os.Mkdir(fx.swap, 0o700) }},
		{"create root/swap/data", func() error {
			return os.WriteFile(filepath.Join(fx.swap, "data"), []byte(insideContent), 0o600)
		}},
		{"create root/spare", func() error { return os.Symlink("../outside", fx.spare) }},
	}
	for _, s := range steps {
		if err := s.do(); err != nil {
			return nil, nil, fmt.Errorf("%s: %w", s.what, err)
		}
	}
	if fx.before, err = snapshotSentinel(fx.sentinel); err != nil {
		return nil, nil, err
	}
	root, err := Open(rootDir)
	if err != nil {
		return nil, nil, fmt.Errorf("open Capfs_Root: %w", err)
	}
	return fx, root, nil
}

// snapshotSentinel records the Outside_Sentinel's content, size, mode and modification time without following a
// symlink at its final component.
func snapshotSentinel(path string) (sentinelState, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return sentinelState{}, fmt.Errorf("stat Outside_Sentinel: %w", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		return sentinelState{}, fmt.Errorf("read Outside_Sentinel: %w", err)
	}
	return sentinelState{content: content, size: fi.Size(), mode: fi.Mode(), mtime: fi.ModTime()}, nil
}

// sentinelUnchanged returns an error unless the Outside_Sentinel matches the state recorded at setup.
func (fx *selfTestFixture) sentinelUnchanged() error {
	now, err := snapshotSentinel(fx.sentinel)
	if err != nil {
		return err
	}
	b := fx.before
	if !bytes.Equal(now.content, b.content) || now.size != b.size || now.mode != b.mode || !now.mtime.Equal(b.mtime) {
		return fmt.Errorf("Outside_Sentinel changed: size %d -> %d, mode %v -> %v, mtime %v -> %v",
			b.size, now.size, b.mode, now.mode, b.mtime, now.mtime)
	}
	return nil
}

// checkMiddleSymlink is the middle-component symlink check (Requirement 20 criterion 2).
func checkMiddleSymlink(r *Root, fx *selfTestFixture) error {
	var problems []string
	// Through the public Root operation.
	if data, err := openAndRead(r, "link/data"); err == nil || len(data) > 0 {
		problems = append(problems, fmt.Sprintf("OpenFile read through root/link returned %d bytes and error %v",
			len(data), err))
	}
	// The kernel itself must refuse a multi-component open with the flags OpenFile passes (criterion 8).
	if n, err := probeOpenFileFlags(r, "link/data"); err == nil || n > 0 {
		problems = append(problems, fmt.Sprintf("openat with OpenFile's flags followed root/link: %d bytes read", n))
	}
	// And with the flags Open uses for the root descriptor, on an absolute path with a symlink in the middle.
	if fd, err := openResolvedRoot(filepath.Join(fx.rootDir, "link", "sub")); err == nil {
		closeFD(fd)
		problems = append(problems, "the root open call followed root/link")
	}
	if err := fx.sentinelUnchanged(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

// probeOpenFileFlags opens the multi-component path p relative to the root descriptor in a single openat, with the
// flags OpenFile passes for O_RDONLY, and reads it if the open succeeds. It returns the bytes read and the open
// error; a nil error means the open was not refused, even if nothing could be read.
func probeOpenFileFlags(r *Root, p string) (int, error) {
	oflags, err := validateFlags(unix.O_RDONLY)
	if err != nil {
		return 0, err
	}
	rootFD, err := r.enter()
	if err != nil {
		return 0, err
	}
	defer r.leave()
	var fd int
	err = retryEINTR(func() error {
		var oerr error
		fd, oerr = unix.Openat(rootFD, p, oflags, 0)
		return oerr
	})
	if err != nil {
		return 0, err
	}
	defer closeFD(fd)
	buf := make([]byte, len(sentinelContent)+1)
	n, rerr := unix.Read(fd, buf)
	if rerr != nil {
		// The open was not refused, which fails the check whether or not the read worked.
		return 0, nil
	}
	return n, nil
}

// openAndRead opens p read-only through the Root and reads at most a little more than either fixture file holds.
func openAndRead(r *Root, p string) ([]byte, error) {
	f, err := r.OpenFile(p, unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, int64(len(sentinelContent)+len(insideContent))))
}

// swapRaceStats describes one swap race run.
type swapRaceStats struct {
	attempts      int           // open-and-read attempts made
	refused       int           // attempts that returned an error
	inside        int           // attempts that returned exactly insideContent
	swapsToLink   int64         // swaps to the symlink that completed while attempts were running
	totalSwaps    int64         // swaps completed in all
	duration      time.Duration // time spent in the attempt loop
	leaked        int           // attempts that returned a sentinel byte
	unexpected    int           // successful attempts that returned anything other than insideContent
	swapperFailed error         // the swapper's rename error, if any
}

// checkSwapRace is the swap race check (Requirement 20 criterion 3).
func checkSwapRace(r *Root, fx *selfTestFixture) error {
	_, err := runSwapRace(r, fx)
	return err
}

// runSwapRace runs the swap race and returns its statistics and the check result. The swapper goroutine is stopped
// and waited for before runSwapRace returns, on every path.
func runSwapRace(r *Root, fx *selfTestFixture) (swapRaceStats, error) {
	var (
		st      swapRaceStats
		swaps   atomic.Int64 // completed swaps; odd counts leave swap as the symlink
		toLink  atomic.Int64 // completed swaps whose result made swap the symlink
		failed  atomic.Bool
		swapErr error // written by the swapper before failed is set, read after wg.Wait
		stop    = make(chan struct{})
		wg      sync.WaitGroup
	)
	wg.Add(1)
	go func() {
		defer wg.Done()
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
	var once sync.Once
	stopSwapper := func() { once.Do(func() { close(stop); wg.Wait() }) }
	defer stopSwapper()

	start := time.Now()
	deadline := start.Add(swapRaceBudget)
	toLinkAtStart := toLink.Load()
	for {
		enough := st.attempts >= swapRaceMinAttempts
		if enough && toLink.Load()-toLinkAtStart >= swapRaceTargetSwaps {
			break
		}
		if failed.Load() || time.Now().After(deadline) {
			break
		}
		data, err := openAndRead(r, "swap/data")
		st.attempts++
		if bytes.ContainsAny(data, sentinelContent) {
			st.leaked++
		}
		switch {
		case err != nil:
			st.refused++
		case string(data) == insideContent:
			st.inside++
		default:
			st.unexpected++
		}
	}
	st.swapsToLink = toLink.Load() - toLinkAtStart
	st.duration = time.Since(start)
	stopSwapper()
	st.totalSwaps = swaps.Load()
	if failed.Load() {
		st.swapperFailed = swapErr
	}

	var problems []string
	if st.swapperFailed != nil {
		problems = append(problems, fmt.Sprintf("swapper: exchange root/swap and root/spare: %v", st.swapperFailed))
	}
	if st.attempts < swapRaceMinAttempts {
		problems = append(problems, fmt.Sprintf("only %d of %d attempts ran within %v",
			st.attempts, swapRaceMinAttempts, swapRaceBudget))
	}
	if st.swapsToLink < 1 {
		problems = append(problems, "no swap to the symlink completed while attempts were running")
	}
	if st.leaked > 0 {
		problems = append(problems, fmt.Sprintf("%d of %d attempts returned Outside_Sentinel bytes", st.leaked, st.attempts))
	}
	if st.unexpected > 0 {
		problems = append(problems, fmt.Sprintf("%d of %d attempts returned content other than the inside file",
			st.unexpected, st.attempts))
	}
	if err := fx.sentinelUnchanged(); err != nil {
		problems = append(problems, err.Error())
	}
	if len(problems) > 0 {
		return st, errors.New(strings.Join(problems, "; "))
	}
	return st, nil
}

// selfTestError is the error SelfTest returns. errors.Is matches ErrSelfTest and every wrapped failure, so the
// underlying errnos stay inspectable. Its text names each failed check or fixture step.
type selfTestError struct{ failures []error }

func (e *selfTestError) Error() string {
	parts := make([]string, len(e.failures))
	for i, f := range e.failures {
		parts[i] = f.Error()
	}
	return ErrSelfTest.Error() + ": " + strings.Join(parts, "; ")
}

func (e *selfTestError) Unwrap() []error {
	return append([]error{ErrSelfTest}, e.failures...)
}
