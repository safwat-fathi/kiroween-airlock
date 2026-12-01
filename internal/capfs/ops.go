//go:build darwin

package capfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

// This file holds the Root_Operations. Each one follows the parent descriptor discipline of Requirement 17
// criterion 10: checkPaths validates every path argument before any system call, walkParent opens the parent
// directory one component at a time under O_NOFOLLOW_ANY, and exactly one final call runs on (parent fd,
// single-component name). The parent is closed before the operation returns. Because the parent descriptor was
// opened without following any symlink, calls that take no no-follow flag on macOS (unlinkat, renameat, mkdirat,
// symlinkat, readlinkat) cannot follow a symlink in a middle component either.
//
// No operation here creates a hard link, a device node, a FIFO or a socket (Requirement 18 criteria 1 and 2).

// utimeOmit is UTIME_OMIT from the macOS <sys/stat.h>: a Timespec with this Nsec leaves that time unchanged.
// golang.org/x/sys/unix does not export it for darwin.
const utimeOmit = -2

// OpenFile opens path with the caller's flags plus O_NOFOLLOW_ANY and O_CLOEXEC. Flags outside O_RDONLY, O_WRONLY,
// O_RDWR, O_CREAT, O_EXCL, O_TRUNC and O_APPEND, or an invalid access mode, are refused with ErrFlags before any
// system call. perm is masked to the nine permission bits. A symlink in any component, the final one included,
// yields ErrSymlink; an exclusive create over a symlink may yield EEXIST instead (D-45). The returned file has
// FD_CLOEXEC set (Requirement 17 criteria 2 and 3, Requirement 18 criteria 4 to 6).
func (r *Root) OpenFile(path string, flags int, perm os.FileMode) (*os.File, error) {
	if err := checkPaths(false, path); err != nil {
		return nil, err
	}
	oflags, err := validateFlags(flags)
	if err != nil {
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
		fd, oerr = unix.Openat(d.fd, name, oflags, createMode(perm))
		return oerr
	})
	if err != nil {
		return nil, symlinkError(d.fd, name, "open", err)
	}
	return os.NewFile(uintptr(fd), path), nil
}

// Stat reports the entry at path without following a symlink in any component: a final symlink is reported as a
// symlink (lstat semantics, Requirement 17 criterion 4). "" reports the root itself, with Name ".". The returned
// FileInfo's Sys() is the *unix.Stat_t filled by fstatat with AT_SYMLINK_NOFOLLOW_ANY, so callers can read Ino and
// Nlink (Requirement 25 criterion 9).
func (r *Root) Stat(path string) (os.FileInfo, error) {
	if err := checkPaths(true, path); err != nil {
		return nil, err
	}
	rootFD, err := r.enter()
	if err != nil {
		return nil, err
	}
	defer r.leave()
	st := new(unix.Stat_t)
	if path == "" {
		if err := retryEINTR(func() error { return unix.Fstat(rootFD, st) }); err != nil {
			return nil, fmt.Errorf("capfs: stat root: %w", err)
		}
		return newFileInfo(".", st), nil
	}
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return nil, err
	}
	defer d.close()
	if err := retryEINTR(func() error { return unix.Fstatat(d.fd, name, st, atSymlinkNofollowAny) }); err != nil {
		return nil, symlinkError(d.fd, name, "stat", err)
	}
	return newFileInfo(name, st), nil
}

// Readlink returns the target string stored in the symlink at path without resolving it. A final component that is
// not a symlink yields the wrapped EINVAL (Requirement 17 criterion 4).
func (r *Root) Readlink(path string) (string, error) {
	if err := checkPaths(false, path); err != nil {
		return "", err
	}
	rootFD, err := r.enter()
	if err != nil {
		return "", err
	}
	defer r.leave()
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return "", err
	}
	defer d.close()
	for size := 256; ; size *= 2 {
		buf := make([]byte, size)
		var n int
		err := retryEINTR(func() error {
			var rerr error
			n, rerr = unix.Readlinkat(d.fd, name, buf)
			return rerr
		})
		if err != nil {
			return "", symlinkError(d.fd, name, "readlink", err)
		}
		// A result that fills the buffer may have been truncated; retry with a larger one.
		if n < size {
			return string(buf[:n]), nil
		}
	}
}

// ReadDir lists the directory at path, sorted by name, without "." and "..". "" lists the root. A symlink in any
// component, the final one included, yields ErrSymlink (Requirement 17 criterion 2). Each entry's Info is taken
// with fstatat(AT_SYMLINK_NOFOLLOW_ANY) on the listed directory's own descriptor while it is open, so no entry is
// ever looked up by a path string; an entry removed between the listing and its fstatat is left out.
func (r *Root) ReadDir(path string) ([]os.DirEntry, error) {
	if err := checkPaths(true, path); err != nil {
		return nil, err
	}
	rootFD, err := r.enter()
	if err != nil {
		return nil, err
	}
	defer r.leave()
	// For "" a fresh descriptor for "." in the root is opened rather than a dup of the root descriptor: a dup shares
	// the directory offset, so concurrent listings of the root would interfere with each other.
	d, name := dir{fd: rootFD}, "."
	if path != "" {
		d, name, err = walkParent(rootFD, path)
		if err != nil {
			return nil, err
		}
	}
	defer d.close()
	fd, err := openDirAt(d.fd, name)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, fmt.Errorf("capfs: read directory %q: %w", path, err)
	}
	sort.Strings(names)
	entries := make([]os.DirEntry, 0, len(names))
	for _, n := range names {
		st := new(unix.Stat_t)
		err := retryEINTR(func() error { return unix.Fstatat(fd, n, st, atSymlinkNofollowAny) })
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("capfs: stat directory entry %q in %q: %w", n, path, err)
		}
		entries = append(entries, dirEntry{newFileInfo(n, st)})
	}
	return entries, nil
}

// Mkdir creates the directory path with perm masked to the nine permission bits. An existing entry at path,
// including a symlink, yields the wrapped EEXIST and nothing is created at a symlink's target (Requirement 17
// criterion 3).
func (r *Root) Mkdir(path string, perm os.FileMode) error {
	if err := checkPaths(false, path); err != nil {
		return err
	}
	rootFD, err := r.enter()
	if err != nil {
		return err
	}
	defer r.leave()
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return err
	}
	defer d.close()
	if err := retryEINTR(func() error { return unix.Mkdirat(d.fd, name, createMode(perm)) }); err != nil {
		return symlinkError(d.fd, name, "mkdir", err)
	}
	return nil
}

// Remove deletes the entry at path: a directory with unlinkat(AT_REMOVEDIR), anything else (a symlink included,
// which is removed itself, never its target) with unlinkat(0). A non-empty directory yields the wrapped ENOTEMPTY
// and nothing is removed. If the entry changes type between the fstatat and the unlinkat, the wrapped errno is
// returned (Requirement 25 criteria 6 to 8, Requirement 17 criterion 4).
func (r *Root) Remove(path string) error {
	if err := checkPaths(false, path); err != nil {
		return err
	}
	rootFD, err := r.enter()
	if err != nil {
		return err
	}
	defer r.leave()
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return err
	}
	defer d.close()
	var st unix.Stat_t
	if err := retryEINTR(func() error { return unix.Fstatat(d.fd, name, &st, atSymlinkNofollowAny) }); err != nil {
		return symlinkError(d.fd, name, "remove", err)
	}
	flags := 0
	if st.Mode&unix.S_IFMT == unix.S_IFDIR {
		flags = unix.AT_REMOVEDIR
	}
	if err := retryEINTR(func() error { return unix.Unlinkat(d.fd, name, flags) }); err != nil {
		return symlinkError(d.fd, name, "remove", err)
	}
	return nil
}

// Rename moves oldPath to newPath. Both arguments are validated and walked independently; a symlink in a middle
// component of either yields ErrSymlink. A symlink at either final name is moved or replaced itself, never followed
// (Requirement 17 criteria 1 and 4, D-45).
func (r *Root) Rename(oldPath, newPath string) error {
	if err := checkPaths(false, oldPath, newPath); err != nil {
		return err
	}
	rootFD, err := r.enter()
	if err != nil {
		return err
	}
	defer r.leave()
	od, oldName, err := walkParent(rootFD, oldPath)
	if err != nil {
		return err
	}
	defer od.close()
	nd, newName, err := walkParent(rootFD, newPath)
	if err != nil {
		return err
	}
	defer nd.close()
	if err := retryEINTR(func() error { return unix.Renameat(od.fd, oldName, nd.fd, newName) }); err != nil {
		return fmt.Errorf("capfs: rename %q to %q: %w", oldPath, newPath, err)
	}
	return nil
}

// Chmod sets the permission bits of the entry at path to mode masked to the nine permission bits. A final symlink
// has its own mode changed, never its target's. "" changes the root itself (Requirement 17 criterion 4).
func (r *Root) Chmod(path string, mode os.FileMode) error {
	if err := checkPaths(true, path); err != nil {
		return err
	}
	rootFD, err := r.enter()
	if err != nil {
		return err
	}
	defer r.leave()
	perm := createMode(mode)
	if path == "" {
		if err := retryEINTR(func() error { return unix.Fchmod(rootFD, perm) }); err != nil {
			return fmt.Errorf("capfs: chmod root: %w", err)
		}
		return nil
	}
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return err
	}
	defer d.close()
	if err := retryEINTR(func() error { return unix.Fchmodat(d.fd, name, perm, atSymlinkNofollowAny) }); err != nil {
		return symlinkError(d.fd, name, "chmod", err)
	}
	return nil
}

// Chtimes sets the access and modification times of the entry at path with nanosecond precision. As with
// os.Chtimes, a zero time.Time leaves that time unchanged. A final symlink has its own times changed, never its
// target's. "" changes the root itself (Requirement 17 criterion 4).
func (r *Root) Chtimes(path string, atime, mtime time.Time) error {
	if err := checkPaths(true, path); err != nil {
		return err
	}
	rootFD, err := r.enter()
	if err != nil {
		return err
	}
	defer r.leave()
	ts := []unix.Timespec{timespec(atime), timespec(mtime)}
	// For "" the root is addressed as "." relative to its own descriptor: that names the root directory itself and
	// keeps nanosecond precision, which futimes (microseconds) would lose.
	d, name := dir{fd: rootFD}, "."
	if path != "" {
		d, name, err = walkParent(rootFD, path)
		if err != nil {
			return err
		}
	}
	defer d.close()
	if err := retryEINTR(func() error { return unix.UtimesNanoAt(d.fd, name, ts, atSymlinkNofollowAny) }); err != nil {
		return symlinkError(d.fd, name, "chtimes", err)
	}
	return nil
}

// Symlink creates a symlink at linkPath holding target exactly as given; capfs does not interpret target (policy
// checks it before the call, in p9fs). An existing entry at linkPath, including a symlink, yields the wrapped
// EEXIST (Requirement 17 criterion 3).
func (r *Root) Symlink(target, linkPath string) error {
	if err := checkPaths(false, linkPath); err != nil {
		return err
	}
	rootFD, err := r.enter()
	if err != nil {
		return err
	}
	defer r.leave()
	d, name, err := walkParent(rootFD, linkPath)
	if err != nil {
		return err
	}
	defer d.close()
	if err := retryEINTR(func() error { return unix.Symlinkat(target, d.fd, name) }); err != nil {
		return symlinkError(d.fd, name, "symlink", err)
	}
	return nil
}

// Truncate sets the size of the regular file at path. A negative size yields the wrapped EINVAL before any open.
// The file is opened once with O_WRONLY|O_NONBLOCK|O_NOFOLLOW_ANY|O_CLOEXEC (O_NONBLOCK keeps a FIFO with no reader
// from blocking the open), checked with fstat on that descriptor, and truncated with ftruncate on the same
// descriptor, so a swap after the open cannot redirect it. A final symlink yields ErrSymlink; a directory, FIFO,
// socket or device yields ErrNotRegular or the wrapped open errno (EISDIR, ENXIO, ...) (Requirement 25 criteria 1
// to 5).
func (r *Root) Truncate(path string, size int64) error {
	if err := checkPaths(false, path); err != nil {
		return err
	}
	if size < 0 {
		return fmt.Errorf("capfs: truncate %q to size %d: %w", path, size, unix.EINVAL)
	}
	rootFD, err := r.enter()
	if err != nil {
		return err
	}
	defer r.leave()
	d, name, err := walkParent(rootFD, path)
	if err != nil {
		return err
	}
	defer d.close()
	var fd int
	err = retryEINTR(func() error {
		var oerr error
		fd, oerr = unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_NONBLOCK|oNofollowAny|unix.O_CLOEXEC, 0)
		return oerr
	})
	if err != nil {
		return symlinkError(d.fd, name, "truncate", err)
	}
	defer closeFD(fd)
	var st unix.Stat_t
	if err := retryEINTR(func() error { return unix.Fstat(fd, &st) }); err != nil {
		return fmt.Errorf("capfs: truncate %q: stat: %w", path, err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return fmt.Errorf("%w: truncate %q", ErrNotRegular, path)
	}
	if err := retryEINTR(func() error { return unix.Ftruncate(fd, size) }); err != nil {
		return fmt.Errorf("capfs: truncate %q: %w", path, err)
	}
	return nil
}

// timespec converts t for utimensat. The zero time.Time becomes UTIME_OMIT, matching os.Chtimes.
func timespec(t time.Time) unix.Timespec {
	if t.IsZero() {
		return unix.Timespec{Nsec: utimeOmit}
	}
	return unix.NsecToTimespec(t.UnixNano())
}

// fileInfo is the os.FileInfo capfs returns. Its fields come from one unix.Stat_t, which Sys returns.
type fileInfo struct {
	name string
	st   *unix.Stat_t
}

func newFileInfo(name string, st *unix.Stat_t) *fileInfo { return &fileInfo{name: name, st: st} }

func (fi *fileInfo) Name() string       { return fi.name }
func (fi *fileInfo) Size() int64        { return fi.st.Size }
func (fi *fileInfo) Mode() os.FileMode  { return fileMode(fi.st.Mode) }
func (fi *fileInfo) ModTime() time.Time { return time.Unix(fi.st.Mtim.Sec, fi.st.Mtim.Nsec) }
func (fi *fileInfo) IsDir() bool        { return fi.Mode().IsDir() }
func (fi *fileInfo) Sys() any           { return fi.st }

// fileMode converts a stat st_mode to an os.FileMode the way the os package does on darwin.
func fileMode(m uint16) os.FileMode {
	mode := os.FileMode(m & 0o777)
	switch m & unix.S_IFMT {
	case unix.S_IFBLK, unix.S_IFWHT:
		mode |= os.ModeDevice
	case unix.S_IFCHR:
		mode |= os.ModeDevice | os.ModeCharDevice
	case unix.S_IFDIR:
		mode |= os.ModeDir
	case unix.S_IFIFO:
		mode |= os.ModeNamedPipe
	case unix.S_IFLNK:
		mode |= os.ModeSymlink
	case unix.S_IFSOCK:
		mode |= os.ModeSocket
	}
	if m&unix.S_ISUID != 0 {
		mode |= os.ModeSetuid
	}
	if m&unix.S_ISGID != 0 {
		mode |= os.ModeSetgid
	}
	if m&unix.S_ISVTX != 0 {
		mode |= os.ModeSticky
	}
	return mode
}

// dirEntry is the os.DirEntry ReadDir returns. Its Info was taken while the directory was listed.
type dirEntry struct{ info *fileInfo }

func (e dirEntry) Name() string               { return e.info.name }
func (e dirEntry) IsDir() bool                { return e.info.IsDir() }
func (e dirEntry) Type() fs.FileMode          { return e.info.Mode().Type() }
func (e dirEntry) Info() (fs.FileInfo, error) { return e.info, nil }
