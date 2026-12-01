//go:build darwin

package capfs

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// Root holds one open directory descriptor for a project root. Every Root_Operation resolves its path arguments
// relative to that descriptor, one component at a time, so renaming the root, changing the working directory or
// planting a symlink below the root cannot redirect an operation (Requirements 16 and 17).
//
// A Root is safe for concurrent use. Close waits for operations already running to finish, then closes the
// descriptor; operations that start after Close return ErrClosed without a system call, so no operation can ever
// act on a later directory that reuses the descriptor number (Requirement 16 criteria 9, 12 and 13).
type Root struct {
	fd int

	// state packs the closed flag (closedBit) with the number of operations in flight (the low bits).
	state atomic.Uint64
	// drained is closed by the last operation to leave after Close set closedBit while operations were running.
	drained chan struct{}
}

const closedBit = uint64(1) << 63

// Open opens hostPath as a Root. Symlinks in hostPath itself are resolved first (for example /var to
// /private/var), because hostPath is trusted host input; confinement applies only to the path arguments of
// Root_Operations (D-41, Requirement 16 criterion 1). The resolved path is then opened as one directory
// descriptor with O_DIRECTORY, O_NOFOLLOW_ANY and O_CLOEXEC. The resolved path holds no symlink, so O_NOFOLLOW_ANY
// only refuses a symlink swapped into it between the two steps (Requirement 18 criterion 4). On failure Open
// returns a nil Root, leaks no descriptor, and wraps the underlying unix.Errno with %w (Requirement 16 criterion 2).
func Open(hostPath string) (*Root, error) {
	resolved, err := filepath.EvalSymlinks(hostPath)
	if err != nil {
		return nil, fmt.Errorf("capfs: resolve root %q: %w", hostPath, err)
	}
	fd, err := openResolvedRoot(resolved)
	if err != nil {
		return nil, fmt.Errorf("capfs: open root %q: %w", resolved, err)
	}
	return &Root{fd: fd, drained: make(chan struct{})}, nil
}

// openResolvedRoot opens resolved, a path with no symlink in it, as the root directory descriptor with
// O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC. A symlink in any component, which can only have been swapped in
// after filepath.EvalSymlinks, fails with ELOOP or ENOTDIR (Requirement 18 criterion 4).
func openResolvedRoot(resolved string) (int, error) {
	var fd int
	err := retryEINTR(func() error {
		var oerr error
		fd, oerr = unix.Open(resolved, unix.O_RDONLY|unix.O_DIRECTORY|oNofollowAny|unix.O_CLOEXEC, 0)
		return oerr
	})
	if err != nil {
		return -1, err
	}
	return fd, nil
}

// Close closes the root descriptor and returns nil. It waits for operations already in flight to finish first.
// A second Close returns an error wrapping ErrClosed and closes nothing (D-44, Requirement 16 criteria 11, 12).
func (r *Root) Close() error {
	for {
		s := r.state.Load()
		if s&closedBit != 0 {
			return fmt.Errorf("%w: close", ErrClosed)
		}
		if r.state.CompareAndSwap(s, s|closedBit) {
			if s != 0 {
				// s in-flight operations remain; the last one to leave closes drained.
				<-r.drained
			}
			break
		}
	}
	if err := unix.Close(r.fd); err != nil {
		return fmt.Errorf("capfs: close root: %w", err)
	}
	return nil
}

// enter registers one in-flight operation and returns the root descriptor. After Close has started it returns
// ErrClosed without touching the descriptor. Every successful enter must be paired with exactly one leave, and
// the descriptor must not be used after leave.
func (r *Root) enter() (int, error) {
	for {
		s := r.state.Load()
		if s&closedBit != 0 {
			return -1, ErrClosed
		}
		if r.state.CompareAndSwap(s, s+1) {
			return r.fd, nil
		}
	}
}

// leave ends one in-flight operation. If Close is waiting and this was the last operation, it releases Close.
func (r *Root) leave() {
	if r.state.Add(^uint64(0)) == closedBit {
		close(r.drained)
	}
}

// checkPaths validates the path arguments of one Root_Operation before any system call. A leading "/" or a ".."
// component in any argument yields ErrEscapes, which takes precedence over every ErrInvalidPath defect in any
// argument: an empty component (including "//" and a trailing "/"), a "." component, a NUL byte, or an empty path
// unless allowEmpty is set (D-44: only Stat, ReadDir, Chmod and Chtimes accept "" for the root itself).
// Requirement 16 criteria 3 and 4.
func checkPaths(allowEmpty bool, paths ...string) error {
	for _, p := range paths {
		if strings.HasPrefix(p, "/") {
			return fmt.Errorf("%w: %q is absolute", ErrEscapes, p)
		}
		for _, c := range strings.Split(p, "/") {
			if c == ".." {
				return fmt.Errorf("%w: %q has a \"..\" component", ErrEscapes, p)
			}
		}
	}
	for _, p := range paths {
		if p == "" {
			if allowEmpty {
				continue
			}
			return fmt.Errorf("%w: empty path", ErrInvalidPath)
		}
		if strings.IndexByte(p, 0) >= 0 {
			return fmt.Errorf("%w: %q contains a NUL byte", ErrInvalidPath, p)
		}
		for _, c := range strings.Split(p, "/") {
			switch c {
			case "":
				return fmt.Errorf("%w: %q has an empty component", ErrInvalidPath, p)
			case ".":
				return fmt.Errorf("%w: %q has a \".\" component", ErrInvalidPath, p)
			}
		}
	}
	return nil
}

// dir is a directory descriptor returned by walkParent. owned is false when fd is the root descriptor itself,
// which only Close may close.
type dir struct {
	fd    int
	owned bool
}

// close releases the descriptor if walkParent opened it.
func (d dir) close() {
	if d.owned {
		closeFD(d.fd)
	}
}

// walkParent opens the parent directory of a validated path p, starting at rootFD and opening one component at a
// time with O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC. It returns the parent and the final component name. For a
// single-component path the parent is the root itself; for "" (allowed only where checkPaths permits it) the
// parent is the root and name is "". The caller must call close on the returned dir. A non-final component that
// is a symlink yields an error wrapping both ErrSymlink and the errno (Requirement 17 criterion 1). p must already
// have passed checkPaths.
func walkParent(rootFD int, p string) (dir, string, error) {
	cur := dir{fd: rootFD}
	if p == "" {
		return cur, "", nil
	}
	comps := strings.Split(p, "/")
	for _, c := range comps[:len(comps)-1] {
		next, err := openDirAt(cur.fd, c)
		cur.close()
		if err != nil {
			return dir{}, "", err
		}
		cur = dir{fd: next, owned: true}
	}
	return cur, comps[len(comps)-1], nil
}

// openDirAt opens the single component name in dirFD as a directory with O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC.
// A symlink at name yields an error wrapping ErrSymlink; any other failure wraps the errno.
func openDirAt(dirFD int, name string) (int, error) {
	var fd int
	err := retryEINTR(func() error {
		var oerr error
		fd, oerr = unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|oNofollowAny|unix.O_CLOEXEC, 0)
		return oerr
	})
	if err != nil {
		return -1, symlinkError(dirFD, name, "open directory", err)
	}
	return fd, nil
}

// symlinkError builds the error for a failed *at call on the single component name in dirFD. ELOOP from a
// no-follow call means name is a symlink. ENOTDIR is ambiguous (O_DIRECTORY on a symlink or on a regular file), so
// the entry is examined without following it: a symlink yields ErrSymlink, anything else the plain errno. Either
// way the errno stays wrapped so errors.Is(err, unix.ELOOP) or errors.Is(err, unix.ENOTDIR) still holds.
func symlinkError(dirFD int, name, op string, err error) error {
	if errors.Is(err, unix.ELOOP) || (errors.Is(err, unix.ENOTDIR) && isSymlinkAt(dirFD, name)) {
		return fmt.Errorf("%w: %s %q: %w", ErrSymlink, op, name, err)
	}
	return fmt.Errorf("capfs: %s %q: %w", op, name, err)
}

// isSymlinkAt reports whether the single component name in dirFD is a symlink, without following it. Like every
// fstatat in capfs it passes AT_SYMLINK_NOFOLLOW_ANY (Requirement 17 criterion 10); name has no "/", so this
// behaves as AT_SYMLINK_NOFOLLOW on the only component. A failed lstat reports false, leaving the caller's original
// errno as the result.
func isSymlinkAt(dirFD int, name string) bool {
	var st unix.Stat_t
	err := retryEINTR(func() error {
		return unix.Fstatat(dirFD, name, &st, atSymlinkNofollowAny)
	})
	return err == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK
}

// retryEINTR runs fn until it returns something other than EINTR.
func retryEINTR(fn func() error) error {
	for {
		if err := fn(); !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

// closeFD closes a descriptor capfs opened for its own use (an intermediate directory or a probe). The descriptor
// is released even when close reports an error, and no data was written through it, so the error carries nothing
// to act on.
func closeFD(fd int) {
	unix.Close(fd) //nolint:errcheck // see above
}
