//go:build linux

package main

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

func openPTY(rootfs string, rows, cols int) (master *os.File, slave *os.File, err error) {
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	masterPath := rootfs + "/dev/ptmx"
	masterFD, err := unix.Open(masterPath, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open ptmx: %w", err)
	}
	master = os.NewFile(uintptr(masterFD), masterPath)

	if err := unix.IoctlSetPointerInt(masterFD, unix.TIOCSPTLCK, 0); err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("unlock pty: %w", err)
	}
	ptyNum, err := unix.IoctlGetUint32(masterFD, unix.TIOCGPTN)
	if err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("tiocgptn: %w", err)
	}
	if err := setWinsize(masterFD, rows, cols); err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("tiocswinsz: %w", err)
	}

	slavePath := fmt.Sprintf("%s/dev/pts/%d", rootfs, ptyNum)
	slaveFD, err := unix.Open(slavePath, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = master.Close()
		return nil, nil, fmt.Errorf("open slave %s: %w", slavePath, err)
	}
	return master, os.NewFile(uintptr(slaveFD), slavePath), nil
}

func setWinsize(fd, rows, cols int) error {
	if rows <= 0 {
		rows = 24
	}
	if cols <= 0 {
		cols = 80
	}
	return unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{
		Row: uint16(rows),
		Col: uint16(cols),
	})
}
