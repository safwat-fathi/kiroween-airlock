//go:build darwin

package capfs

import (
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// maxBoundedRead is the largest max BoundedRead accepts: 1 MiB (D-43). A larger or smaller max is rejected, never
// clamped (Requirement 19 criterion 5).
const maxBoundedRead = 1 << 20

// BoundedRead returns the full content of the regular file at path if it holds at most max bytes. It exists so
// cmd/airlock can load a project's airlock.toml with the size and type checks the steering requires
// (Requirement 19).
//
// max outside 1..1,048,576 yields the wrapped EINVAL before anything is opened (criterion 5). The final component
// is first examined with fstatat(AT_SYMLINK_NOFOLLOW_ANY): a symlink yields ErrSymlink and a directory, FIFO,
// socket or device yields ErrNotRegular, so none of them is ever opened. The file is then opened once with
// O_RDONLY|O_NONBLOCK|O_NOFOLLOW_ANY|O_CLOEXEC (O_NONBLOCK keeps a FIFO swapped in with no writer from blocking
// the open) and the type and size are checked again with fstat on that descriptor. That fstat is the
// authoritative check: the bytes come from the same descriptor through an io.LimitReader of max+1 bytes, so a
// swap after the open cannot redirect the read and a file that grows after the fstat still yields ErrTooLarge
// with no more than max+1 bytes read (criteria 2 to 4 and 6).
//
// The descriptor is closed on every path (criterion 7). The result is either the file's bytes with a nil error
// (a 0-byte file gives an empty, non-nil slice) or nil bytes with a non-nil error (criteria 1 and 8).
func (r *Root) BoundedRead(path string, max int64) ([]byte, error) {
	if err := checkPaths(false, path); err != nil {
		return nil, err
	}
	if max < 1 || max > maxBoundedRead {
		return nil, fmt.Errorf("capfs: bounded read %q: max %d outside 1..%d: %w", path, max, maxBoundedRead, unix.EINVAL)
	}
	rootFD, err := r.enter()
	if err != nil {
		return nil, err
	}
	defer r.leave()
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return nil, err
	}
	defer d.close()

	var st unix.Stat_t
	if err := retryEINTR(func() error { return unix.Fstatat(d.fd, name, &st, atSymlinkNofollowAny) }); err != nil {
		return nil, symlinkError(d.fd, name, "bounded read", err)
	}
	if err := checkBoundedRead(path, &st, max); err != nil {
		return nil, err
	}

	var fd int
	err = retryEINTR(func() error {
		var oerr error
		fd, oerr = unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NONBLOCK|oNofollowAny|unix.O_CLOEXEC, 0)
		return oerr
	})
	if err != nil {
		return nil, symlinkError(d.fd, name, "bounded read", err)
	}
	defer closeFD(fd)
	if err := retryEINTR(func() error { return unix.Fstat(fd, &st) }); err != nil {
		return nil, fmt.Errorf("capfs: bounded read %q: stat: %w", path, err)
	}
	if err := checkBoundedRead(path, &st, max); err != nil {
		return nil, err
	}

	data, err := io.ReadAll(io.LimitReader(fdReader(fd), max+1))
	if err != nil {
		return nil, fmt.Errorf("capfs: bounded read %q: %w", path, err)
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("%w: bounded read %q: more than %d bytes", ErrTooLarge, path, max)
	}
	return data, nil
}

// checkBoundedRead refuses st unless it describes a regular file of at most max bytes. A symlink yields
// ErrSymlink, any other non-regular type ErrNotRegular, and a larger file ErrTooLarge.
func checkBoundedRead(path string, st *unix.Stat_t, max int64) error {
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFREG:
	case unix.S_IFLNK:
		return fmt.Errorf("%w: bounded read %q", ErrSymlink, path)
	default:
		return fmt.Errorf("%w: bounded read %q", ErrNotRegular, path)
	}
	if st.Size > max {
		return fmt.Errorf("%w: bounded read %q: %d bytes, limit %d", ErrTooLarge, path, st.Size, max)
	}
	return nil
}

// OpenRegular opens the regular file at path for reading, with no size limit. It exists for callers that read a
// project file of any size after a Stat, such as the journal's pre-image copy and diff, where a FIFO swapped in
// between the Stat and the open must not block the caller.
//
// The file is opened once with O_RDONLY|O_NONBLOCK|O_NOFOLLOW_ANY|O_CLOEXEC, so a symlink in any component yields
// ErrSymlink and a FIFO with no writer does not block the open. The type is then checked with fstat on that
// descriptor: a directory, FIFO, socket or device yields ErrNotRegular and the descriptor is closed. For a regular
// file O_NONBLOCK is cleared before the descriptor is returned, so the *os.File reads like any blocking file.
func (r *Root) OpenRegular(path string) (*os.File, error) {
	if err := checkPaths(false, path); err != nil {
		return nil, err
	}
	rootFD, err := r.enter()
	if err != nil {
		return nil, err
	}
	defer r.leave()
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return nil, err
	}
	defer d.close()

	var fd int
	err = retryEINTR(func() error {
		var oerr error
		fd, oerr = unix.Openat(d.fd, name, unix.O_RDONLY|unix.O_NONBLOCK|oNofollowAny|unix.O_CLOEXEC, 0)
		return oerr
	})
	if err != nil {
		return nil, symlinkError(d.fd, name, "open regular", err)
	}
	var st unix.Stat_t
	if err := retryEINTR(func() error { return unix.Fstat(fd, &st) }); err != nil {
		closeFD(fd)
		return nil, fmt.Errorf("capfs: open regular %q: stat: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		closeFD(fd)
		return nil, fmt.Errorf("%w: open regular %q", ErrNotRegular, path)
	}
	if err := unix.SetNonblock(fd, false); err != nil {
		closeFD(fd)
		return nil, fmt.Errorf("capfs: open regular %q: clear O_NONBLOCK: %w", path, err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// fdReader reads from a descriptor capfs owns, retrying EINTR. It never closes the descriptor.
type fdReader int

func (f fdReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	var n int
	err := retryEINTR(func() error {
		var rerr error
		n, rerr = unix.Read(int(f), p)
		return rerr
	})
	if err != nil {
		return 0, err
	}
	if n == 0 {
		return 0, io.EOF
	}
	return n, nil
}
