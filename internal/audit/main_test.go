package audit

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// isolatedEnvVars are the variables that point airlock at real host state.
// HOME is deliberately absent: it is always set and excluded from the abort
// rule.
var isolatedEnvVars = [...]string{"AIRLOCK_STATE", "AIRLOCK_HOME", "AIRLOCK_CACHE"}

// TestMain aborts before any test runs when the invoking environment points
// one of isolatedEnvVars at an existing path (Requirement 23.3). Unset, empty
// and non-existent values run the suite normally.
func TestMain(m *testing.M) {
	if err := checkPresetEnv(os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "internal/audit tests: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// checkPresetEnv returns an error naming the first of isolatedEnvVars whose
// value is non-empty and names a path that os.Lstat finds. Lstat does not
// follow symlinks, so a dangling symlink counts as existing.
func checkPresetEnv(getenv func(string) string) error {
	for _, name := range isolatedEnvVars {
		v := getenv(name)
		if v == "" {
			continue
		}
		if _, err := os.Lstat(v); err == nil {
			return fmt.Errorf("%s=%q names an existing path; unset it or set it to a path that does not exist", name, v)
		}
	}
	return nil
}

// isolateEnv sets AIRLOCK_STATE, AIRLOCK_HOME and AIRLOCK_CACHE to distinct
// subpaths of a fresh t.TempDir() for the duration of t only (Requirement
// 23.3). The subpaths are not created. t.Setenv restores the previous values
// at cleanup and panics if t is parallel, so callers must not call t.Parallel.
//
// Every test that touches a file calls isolateEnv(t) first. A rapid property
// calls it on the outer *testing.T, before rapid.Check.
func isolateEnv(t *testing.T) {
	t.Helper()
	base := t.TempDir()
	for _, name := range isolatedEnvVars {
		t.Setenv(name, filepath.Join(base, strings.ToLower(strings.TrimPrefix(name, "AIRLOCK_"))))
	}
}

func TestCheckPresetEnv(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing-target"), dangling); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	tests := []struct {
		name    string
		env     map[string]string
		wantVar string // "" means no error
	}{
		{"all unset", map[string]string{}, ""},
		{"all empty", map[string]string{"AIRLOCK_STATE": "", "AIRLOCK_HOME": "", "AIRLOCK_CACHE": ""}, ""},
		{"all missing", map[string]string{"AIRLOCK_STATE": missing + "1", "AIRLOCK_HOME": missing + "2", "AIRLOCK_CACHE": missing + "3"}, ""},
		{"HOME ignored", map[string]string{"HOME": dir}, ""},
		{"state is dir", map[string]string{"AIRLOCK_STATE": dir}, "AIRLOCK_STATE"},
		{"home is file", map[string]string{"AIRLOCK_HOME": file}, "AIRLOCK_HOME"},
		{"cache is dangling symlink", map[string]string{"AIRLOCK_CACHE": dangling}, "AIRLOCK_CACHE"},
		{"one existing among missing", map[string]string{"AIRLOCK_STATE": missing, "AIRLOCK_HOME": dir, "AIRLOCK_CACHE": missing}, "AIRLOCK_HOME"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkPresetEnv(func(k string) string { return tc.env[k] })
			if tc.wantVar == "" {
				if err != nil {
					t.Fatalf("checkPresetEnv() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("checkPresetEnv() = nil, want error naming %s", tc.wantVar)
			}
			if !strings.Contains(err.Error(), tc.wantVar) {
				t.Fatalf("checkPresetEnv() = %q, want it to name %s", err, tc.wantVar)
			}
		})
	}
}

func TestIsolateEnv(t *testing.T) {
	isolateEnv(t)
	seen := map[string]bool{}
	for _, name := range isolatedEnvVars {
		v := os.Getenv(name)
		if !filepath.IsAbs(v) {
			t.Fatalf("%s=%q, want an absolute path", name, v)
		}
		if seen[v] {
			t.Fatalf("%s=%q duplicates another variable", name, v)
		}
		seen[v] = true
		if _, err := os.Lstat(v); err == nil {
			t.Fatalf("%s=%q exists, want a path that is not yet created", name, v)
		}
	}
	if err := checkPresetEnv(os.Getenv); err != nil {
		t.Fatalf("checkPresetEnv after isolateEnv = %v, want nil", err)
	}
}

// errInjected is the error memFile returns for a failure it was asked to inject, unless the caller supplies its own.
// A test asserts it with errors.Is on the error Append or Close returns.
var errInjected = errors.New("memFile: injected failure")

// The names memFile gives the calls it records, in memFile.callOrder.
const (
	callWrite = "write"
	callSync  = "sync"
	callClose = "close"
)

// memFile is a logFile that keeps everything in memory. It records every Write, counts Sync and Close calls, keeps the
// order of all three, and fails the Nth call of one kind on request, so a test can count fsyncs, inject write, sync and
// close errors, and see the exact bytes the Log wrote, without a file.
//
// Calls are numbered from 1 and counted whether they succeed or fail. A failure is injected for exactly the Nth call and
// no other: the calls before and after it behave normally. Build the failure with failNthWrite, failNthSync,
// failNthClose or shortNthWrite; each returns the memFile so they chain. A count of 0 or less never fails.
//
// memFile is safe for concurrent use. It does not model a closed descriptor: a call after Close is recorded like any
// other, so a test can see a Write or Sync that should not have happened.
type memFile struct {
	mu sync.Mutex

	order  []string // callWrite, callSync and callClose in call order
	writes [][]byte // the argument of every Write call, failed and short calls included, each a private copy
	landed []byte   // the bytes that a real file would hold: what each Write reported as written
	nWrite int
	nSync  int
	nClose int

	failWriteAt  int
	failSyncAt   int
	failCloseAt  int
	shortWriteAt int
	writeErr     error
	syncErr      error
	closeErr     error
}

var _ logFile = (*memFile)(nil)

func newMemFile() *memFile { return &memFile{} }

// failNthWrite makes the nth Write call return (0, err), write nothing and land nothing. A nil err means errInjected.
func (m *memFile) failNthWrite(n int, err error) *memFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failWriteAt, m.writeErr = n, orInjected(err)
	return m
}

// failNthSync makes the nth Sync call return err (nil means errInjected).
func (m *memFile) failNthSync(n int, err error) *memFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failSyncAt, m.syncErr = n, orInjected(err)
	return m
}

// failNthClose makes the nth Close call return err (nil means errInjected).
func (m *memFile) failNthClose(n int, err error) *memFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.failCloseAt, m.closeErr = n, orInjected(err)
	return m
}

// shortNthWrite makes the nth Write call report one byte fewer than it was given, with a nil error, as a short write
// does. Only the shorter prefix lands. A Write of no bytes is never short.
func (m *memFile) shortNthWrite(n int) *memFile {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.shortWriteAt = n
	return m
}

func orInjected(err error) error {
	if err == nil {
		return errInjected
	}
	return err
}

func (m *memFile) Write(p []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nWrite++
	m.order = append(m.order, callWrite)
	m.writes = append(m.writes, slices.Clone(p))
	if m.nWrite == m.failWriteAt {
		return 0, m.writeErr
	}
	n := len(p)
	if m.nWrite == m.shortWriteAt && n > 0 {
		n--
	}
	m.landed = append(m.landed, p[:n]...)
	return n, nil
}

func (m *memFile) Sync() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nSync++
	m.order = append(m.order, callSync)
	if m.nSync == m.failSyncAt {
		return m.syncErr
	}
	return nil
}

func (m *memFile) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nClose++
	m.order = append(m.order, callClose)
	if m.nClose == m.failCloseAt {
		return m.closeErr
	}
	return nil
}

// writeCalls returns the argument of every Write call so far, in order, failed and short calls included. Each element
// is a copy, so the caller may keep or change it.
func (m *memFile) writeCalls() [][]byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([][]byte, len(m.writes))
	for i, w := range m.writes {
		out[i] = slices.Clone(w)
	}
	return out
}

// bytes returns the content a real file would hold: the bytes of the Write calls that succeeded, in order.
func (m *memFile) bytes() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.landed)
}

// syncCalls returns the number of Sync calls so far, failed ones included.
func (m *memFile) syncCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nSync
}

// closeCalls returns the number of Close calls so far, failed ones included.
func (m *memFile) closeCalls() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.nClose
}

// callOrder returns callWrite, callSync and callClose for every call so far, in call order.
func (m *memFile) callOrder() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.order)
}

func TestMemFileRecordsAndCounts(t *testing.T) {
	m := newMemFile()
	if got := m.callOrder(); len(got) != 0 || m.syncCalls() != 0 || m.closeCalls() != 0 || len(m.writeCalls()) != 0 || len(m.bytes()) != 0 {
		t.Fatalf("new memFile is not empty: order=%q syncs=%d closes=%d", got, m.syncCalls(), m.closeCalls())
	}
	if n, err := m.Write([]byte("ab\n")); n != 3 || err != nil {
		t.Fatalf("Write = (%d, %v), want (3, nil)", n, err)
	}
	if err := m.Sync(); err != nil {
		t.Fatalf("Sync = %v, want nil", err)
	}
	if n, err := m.Write([]byte("c\n")); n != 2 || err != nil {
		t.Fatalf("second Write = (%d, %v), want (2, nil)", n, err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}

	if got, want := m.callOrder(), []string{callWrite, callSync, callWrite, callClose}; !slices.Equal(got, want) {
		t.Errorf("callOrder = %q, want %q", got, want)
	}
	if got := m.syncCalls(); got != 1 {
		t.Errorf("syncCalls = %d, want 1", got)
	}
	if got := m.closeCalls(); got != 1 {
		t.Errorf("closeCalls = %d, want 1", got)
	}
	if got, want := string(m.bytes()), "ab\nc\n"; got != want {
		t.Errorf("bytes = %q, want %q", got, want)
	}
	calls := m.writeCalls()
	if len(calls) != 2 || string(calls[0]) != "ab\n" || string(calls[1]) != "c\n" {
		t.Errorf("writeCalls = %q, want [\"ab\\n\" \"c\\n\"]", calls)
	}
}

func TestMemFileKeepsPrivateCopies(t *testing.T) {
	m := newMemFile()
	p := []byte("hello\n")
	if _, err := m.Write(p); err != nil {
		t.Fatal(err)
	}
	copy(p, "XXXXXX") // the caller reuses its buffer, as a Log may
	if got := string(m.writeCalls()[0]); got != "hello\n" {
		t.Errorf("recorded write = %q after the caller reused its buffer, want %q", got, "hello\n")
	}
	if got := string(m.bytes()); got != "hello\n" {
		t.Errorf("bytes = %q after the caller reused its buffer, want %q", got, "hello\n")
	}
	m.writeCalls()[0][0] = 'Z' // the caller changes what it was given back
	m.bytes()[0] = 'Z'
	if got := string(m.writeCalls()[0]); got != "hello\n" {
		t.Errorf("recorded write = %q after the caller changed a returned copy, want %q", got, "hello\n")
	}
	if got := string(m.bytes()); got != "hello\n" {
		t.Errorf("bytes = %q after the caller changed a returned copy, want %q", got, "hello\n")
	}
}

func TestMemFileFailsOnlyTheNthCall(t *testing.T) {
	custom := errors.New("disk on fire")
	tests := []struct {
		name string
		make func() *memFile
		call func(m *memFile) error
		want error
	}{
		{"write, default error", func() *memFile { return newMemFile().failNthWrite(2, nil) },
			func(m *memFile) error { _, err := m.Write([]byte("x")); return err }, errInjected},
		{"write, custom error", func() *memFile { return newMemFile().failNthWrite(2, custom) },
			func(m *memFile) error { _, err := m.Write([]byte("x")); return err }, custom},
		{"sync, default error", func() *memFile { return newMemFile().failNthSync(2, nil) },
			func(m *memFile) error { return m.Sync() }, errInjected},
		{"sync, custom error", func() *memFile { return newMemFile().failNthSync(2, custom) },
			func(m *memFile) error { return m.Sync() }, custom},
		{"close, default error", func() *memFile { return newMemFile().failNthClose(2, nil) },
			func(m *memFile) error { return m.Close() }, errInjected},
		{"close, custom error", func() *memFile { return newMemFile().failNthClose(2, custom) },
			func(m *memFile) error { return m.Close() }, custom},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := tc.make()
			var got []error
			for i := 0; i < 3; i++ {
				got = append(got, tc.call(m))
			}
			if got[0] != nil || got[2] != nil {
				t.Errorf("calls 1 and 3 = (%v, %v), want both nil", got[0], got[2])
			}
			if !errors.Is(got[1], tc.want) {
				t.Errorf("call 2 = %v, want errors.Is(err, %v)", got[1], tc.want)
			}
		})
	}

	t.Run("a failed write lands nothing but is recorded", func(t *testing.T) {
		m := newMemFile().failNthWrite(1, nil)
		if n, err := m.Write([]byte("lost\n")); n != 0 || !errors.Is(err, errInjected) {
			t.Fatalf("Write = (%d, %v), want (0, errInjected)", n, err)
		}
		if len(m.bytes()) != 0 {
			t.Errorf("bytes = %q, want none", m.bytes())
		}
		if got := m.writeCalls(); len(got) != 1 || string(got[0]) != "lost\n" {
			t.Errorf("writeCalls = %q, want the failed call recorded", got)
		}
	})

	t.Run("a failed sync and a failed close are counted", func(t *testing.T) {
		m := newMemFile().failNthSync(1, nil).failNthClose(1, nil)
		_ = m.Sync()
		_ = m.Close()
		if m.syncCalls() != 1 || m.closeCalls() != 1 {
			t.Errorf("syncCalls=%d closeCalls=%d, want 1 and 1", m.syncCalls(), m.closeCalls())
		}
	})

	t.Run("zero and negative never fail", func(t *testing.T) {
		m := newMemFile().failNthWrite(0, nil).failNthSync(-1, nil).failNthClose(0, nil).shortNthWrite(-5)
		for i := 0; i < 3; i++ {
			if n, err := m.Write([]byte("ab")); n != 2 || err != nil {
				t.Fatalf("Write %d = (%d, %v), want (2, nil)", i+1, n, err)
			}
			if err := m.Sync(); err != nil {
				t.Fatalf("Sync %d = %v", i+1, err)
			}
			if err := m.Close(); err != nil {
				t.Fatalf("Close %d = %v", i+1, err)
			}
		}
	})
}

func TestMemFileShortWrite(t *testing.T) {
	m := newMemFile().shortNthWrite(2)
	for i, want := range []int{3, 2, 3} {
		n, err := m.Write([]byte("abc"))
		if n != want || err != nil {
			t.Errorf("Write %d = (%d, %v), want (%d, nil)", i+1, n, err, want)
		}
	}
	if got, want := string(m.bytes()), "abc"+"ab"+"abc"; got != want {
		t.Errorf("bytes = %q, want %q (only the prefix of the short write lands)", got, want)
	}
	if n, err := newMemFile().shortNthWrite(1).Write(nil); n != 0 || err != nil {
		t.Errorf("short write of no bytes = (%d, %v), want (0, nil)", n, err)
	}
}

func TestMemFileConcurrentUse(t *testing.T) {
	m := newMemFile()
	const goroutines, each = 8, 50
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				_, _ = m.Write([]byte("x\n"))
				_ = m.Sync()
				_ = m.Close()
			}
		}()
	}
	wg.Wait()
	if got := len(m.writeCalls()); got != goroutines*each {
		t.Errorf("writeCalls = %d, want %d", got, goroutines*each)
	}
	if m.syncCalls() != goroutines*each || m.closeCalls() != goroutines*each {
		t.Errorf("syncCalls=%d closeCalls=%d, want %d each", m.syncCalls(), m.closeCalls(), goroutines*each)
	}
	if got := len(m.callOrder()); got != 3*goroutines*each {
		t.Errorf("callOrder has %d entries, want %d", got, 3*goroutines*each)
	}
}

// TestMemFileDrivesLog shows memFile is wired the way the Log uses it: it sees the one Write per Append, the Sync that
// follows a non-allow record, and the errors it is told to inject, wrapped.
func TestMemFileDrivesLog(t *testing.T) {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	t.Run("write then sync for deny, write only for allow, then sync and close", func(t *testing.T) {
		m := newMemFile()
		l := newLog(m, 0)
		if err := l.Append(Record{Time: at, Decision: DecisionAllow}); err != nil {
			t.Fatal(err)
		}
		if err := l.Append(Record{Time: at, Decision: DecisionDeny}); err != nil {
			t.Fatal(err)
		}
		if err := l.Close(); err != nil {
			t.Fatal(err)
		}
		want := []string{callWrite, callWrite, callSync, callSync, callClose}
		if got := m.callOrder(); !slices.Equal(got, want) {
			t.Errorf("callOrder = %q, want %q", got, want)
		}
		if n, _, err := verifyReader(strings.NewReader(string(m.bytes())), nil); n != 2 || err != nil {
			t.Errorf("verifyReader over the bytes memFile holds = (%d, %v), want (2, nil)", n, err)
		}
	})

	t.Run("an injected write error comes back wrapped and latches the log", func(t *testing.T) {
		m := newMemFile().failNthWrite(2, nil)
		l := newLog(m, 0)
		if err := l.Append(Record{Time: at, Decision: DecisionAllow}); err != nil {
			t.Fatal(err)
		}
		if err := l.Append(Record{Time: at, Decision: DecisionAllow}); !errors.Is(err, errInjected) {
			t.Fatalf("second Append = %v, want errors.Is(err, errInjected)", err)
		}
		before := len(m.writeCalls())
		if err := l.Append(Record{Time: at, Decision: DecisionAllow}); err == nil {
			t.Fatal("Append after a failed write = nil, want an error")
		}
		if got := len(m.writeCalls()); got != before {
			t.Errorf("writes after the latch = %d, want %d", got, before)
		}
	})

	t.Run("an injected short write is reported as io.ErrShortWrite", func(t *testing.T) {
		l := newLog(newMemFile().shortNthWrite(1), 0)
		if err := l.Append(Record{Time: at, Decision: DecisionAllow}); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("Append = %v, want errors.Is(err, io.ErrShortWrite)", err)
		}
	})

	t.Run("an injected close error comes back wrapped", func(t *testing.T) {
		m := newMemFile().failNthSync(1, nil).failNthClose(1, nil)
		err := newLog(m, 0).Close()
		if !errors.Is(err, errInjected) {
			t.Fatalf("Close = %v, want errors.Is(err, errInjected)", err)
		}
		if m.syncCalls() != 1 || m.closeCalls() != 1 {
			t.Errorf("syncCalls=%d closeCalls=%d, want the descriptor closed even though the sync failed", m.syncCalls(), m.closeCalls())
		}
	})
}
