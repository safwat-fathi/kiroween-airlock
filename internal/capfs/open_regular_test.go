//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// orCall runs OpenRegular(path) on r and fails t if it does not return within 1 s, so a FIFO that blocks the open
// is a test failure rather than a hung package.
func orCall(t *testing.T, r *Root, path string) ([]byte, error) {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		f, err := r.OpenRegular(path)
		if err != nil {
			done <- result{nil, err}
			return
		}
		defer f.Close()
		data, err := io.ReadAll(f)
		done <- result{data, err}
	}()
	select {
	case res := <-done:
		return res.data, res.err
	case <-time.After(time.Second):
		t.Fatalf("OpenRegular(%q) did not return within 1 s", path)
		return nil, nil
	}
}

// TestOpenRegularCases checks that OpenRegular returns the bytes of a regular file and refuses a symlink in any
// component, a directory, a FIFO with no writer, a socket and a character device, each within 1 s, and that no
// call leaves a descriptor open.
func TestOpenRegularCases(t *testing.T) {
	f := breadSetup(t)
	opsCheckFDs(t)

	for _, name := range []string{"empty", "small", "mib-over", "sub/inner"} {
		got, err := orCall(t, f.root, name)
		if err != nil {
			t.Errorf("OpenRegular(%q) error = %v, want nil", name, err)
			continue
		}
		if !bytes.Equal(got, f.files[name]) {
			t.Errorf("OpenRegular(%q) read %d bytes, want the file's %d bytes", name, len(got), len(f.files[name]))
		}
	}

	tests := []struct {
		name string
		root *Root
		path string
		want error
		alt  error // an errno the open itself may return instead, as for Truncate
	}{
		{"final symlink inside", f.root, "link-inside", ErrSymlink, nil},
		{"final symlink outside", f.root, "link-outside", ErrSymlink, nil},
		{"final symlink to FIFO", f.root, "link-outside-fifo", ErrSymlink, nil},
		{"symlink in a middle component", f.root, "link-inside-dir/inner", ErrSymlink, nil},
		{"directory", f.root, "dir", ErrNotRegular, nil},
		{"FIFO with no writer", f.root, "fifo", ErrNotRegular, nil},
		{"socket", f.root, "sock", ErrNotRegular, unix.EOPNOTSUPP},
		{"character device", f.dev, "null", ErrNotRegular, nil},
		{"escaping path", f.root, "../outside/secret", ErrEscapes, nil},
		{"closed root", f.closed, "small", ErrClosed, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := orCall(t, tc.root, tc.path)
			if !errors.Is(err, tc.want) && (tc.alt == nil || !errors.Is(err, tc.alt)) {
				t.Fatalf("OpenRegular(%q) error = %v, want %v", tc.path, err, tc.want)
			}
			if got != nil {
				t.Fatalf("OpenRegular(%q) read %d bytes on error", tc.path, len(got))
			}
		})
	}
}

// TestOpenRegularBlockingCloexec checks that the returned descriptor has O_NONBLOCK cleared and FD_CLOEXEC set.
func TestOpenRegularBlockingCloexec(t *testing.T) {
	f := breadSetup(t)
	file, err := f.root.OpenRegular("small")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	// The flags are read through SyscallConn, because File.Fd itself would clear O_NONBLOCK.
	sc, err := file.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var fl, fd int
	var ferr, derr error
	if err := sc.Control(func(raw uintptr) {
		fl, ferr = unix.FcntlInt(raw, unix.F_GETFL, 0)
		fd, derr = unix.FcntlInt(raw, unix.F_GETFD, 0)
	}); err != nil {
		t.Fatal(err)
	}
	if ferr != nil || derr != nil {
		t.Fatalf("fcntl: %v, %v", ferr, derr)
	}
	if fl&unix.O_NONBLOCK != 0 {
		t.Errorf("F_GETFL = %#x, O_NONBLOCK still set", fl)
	}
	if fd&unix.FD_CLOEXEC == 0 {
		t.Errorf("F_GETFD = %#x, FD_CLOEXEC not set", fd)
	}
}
