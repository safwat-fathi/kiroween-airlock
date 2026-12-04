package main

import (
	"os"
	"syscall"
)

// openNoFollowTrunc opens dst for writing without following a symlink at dst.
func openNoFollowTrunc(dst string, perm os.FileMode) (*os.File, error) {
	if perm == 0 {
		perm = 0o644
	}
	return os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, perm)
}
