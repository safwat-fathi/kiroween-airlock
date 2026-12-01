//go:build darwin

package capfs

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// macOS values from <sys/fcntl.h>. Kept as untyped constants so they combine with both int open flags and the
// int flags argument of the *at calls (Requirement 16 criterion 10).
const (
	oNofollowAny         = 0x20000000 // O_NOFOLLOW_ANY: fail if any path component is a symlink
	atSymlinkNofollowAny = 0x0800     // AT_SYMLINK_NOFOLLOW_ANY: same, for fstatat, fchmodat, utimensat, ...
)

// allowedFlags is every bit a caller may pass to OpenFile. Anything else, including O_CLOEXEC and O_NOFOLLOW_ANY
// (capfs adds those itself, D-46), is refused.
const allowedFlags = unix.O_RDONLY | unix.O_WRONLY | unix.O_RDWR |
	unix.O_CREAT | unix.O_EXCL | unix.O_TRUNC | unix.O_APPEND

// validateFlags checks caller open flags before any system call and returns the flags capfs passes to openat:
// the caller's flags plus O_NOFOLLOW_ANY and O_CLOEXEC. It returns an error wrapping ErrFlags when flags carry a
// bit outside allowedFlags or the access mode is not exactly one of O_RDONLY, O_WRONLY or O_RDWR
// (Requirement 18 criteria 4 and 6).
func validateFlags(flags int) (int, error) {
	if extra := flags &^ allowedFlags; extra != 0 {
		return 0, fmt.Errorf("%w: flags %#x carry disallowed bits %#x", ErrFlags, flags, extra)
	}
	switch flags & unix.O_ACCMODE {
	case unix.O_RDONLY, unix.O_WRONLY, unix.O_RDWR:
	default:
		return 0, fmt.Errorf("%w: flags %#x have invalid access mode %#x", ErrFlags, flags, flags&unix.O_ACCMODE)
	}
	return flags | oNofollowAny | unix.O_CLOEXEC, nil
}

// createMode masks a caller-supplied create mode to the nine permission bits, dropping setuid, setgid, sticky and
// any file-type bits before the mode reaches a system call (D-46).
func createMode(perm os.FileMode) uint32 {
	return uint32(perm.Perm())
}
