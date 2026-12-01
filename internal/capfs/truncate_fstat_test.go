//go:build darwin

package capfs

import (
	"errors"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestTruncateFifoWithReader checks the fstat step of Truncate (Requirement 25 criterion 2). TestTruncateNotRegular
// only reaches types whose open already fails (a directory, a FIFO with no reader, a socket), so the check that the
// opened descriptor is a regular file never decides anything there. A FIFO with a reader lets the O_WRONLY|O_NONBLOCK
// open succeed, so only the fstat check can refuse it, with ErrNotRegular and nothing changed.
func TestTruncateFifoWithReader(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	if err := unix.Mkfifo(fifo, 0o640); err != nil {
		t.Fatal(err)
	}
	reader, err := unix.Open(fifo, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open the FIFO's read end: %v", err)
	}
	t.Cleanup(func() { unix.Close(reader) })
	r := opsOpenRoot(t, dir)
	opsCheckFDs(t)
	before := opsSnapshot(t, fifo)

	for _, size := range []int64{0, 5} {
		done := make(chan error, 1)
		go func() { done <- r.Truncate("fifo", size) }()
		select {
		case err := <-done:
			if !errors.Is(err, ErrNotRegular) {
				t.Errorf("Truncate(fifo, %d) = %v, want ErrNotRegular", size, err)
			}
		case <-time.After(time.Second):
			t.Fatalf("Truncate(fifo, %d) did not return within 1 s", size)
		}
	}
	opsAssertUnchanged(t, fifo, before)
}
