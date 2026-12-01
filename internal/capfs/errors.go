// Package capfs is the only place airlock touches host files under a project. Every operation is relative to one
// root directory descriptor, uses *at system calls, and opens with O_NOFOLLOW_ANY so no path component can be a
// symlink.
package capfs

import "errors"

// Sentinel errors. Callers compare with errors.Is; capfs wraps them (and any underlying unix.Errno) with %w.
var (
	// ErrEscapes reports a path argument that is absolute or contains a ".." component.
	ErrEscapes = errors.New("capfs: path escapes the root")

	// ErrInvalidPath reports a path argument that is empty where a name is required, or contains an empty
	// component, a "." component or a NUL byte.
	ErrInvalidPath = errors.New("capfs: invalid path")

	// ErrSymlink reports an operation refused because a path component is a symlink.
	ErrSymlink = errors.New("capfs: path component is a symlink")

	// ErrClosed reports an operation on, or a second Close of, a closed Root.
	ErrClosed = errors.New("capfs: root is closed")

	// ErrFlags reports open flags outside the allowed set or with an invalid access mode.
	ErrFlags = errors.New("capfs: open flags not allowed")

	// ErrNotRegular reports a BoundedRead whose final component exists but is not a regular file.
	ErrNotRegular = errors.New("capfs: not a regular file")

	// ErrTooLarge reports a BoundedRead whose file holds more bytes than the maximum.
	ErrTooLarge = errors.New("capfs: file exceeds size limit")

	// ErrSelfTest reports that SelfTest found confinement does not hold on this host.
	ErrSelfTest = errors.New("capfs: self-test failed")
)
