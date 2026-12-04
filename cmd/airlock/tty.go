//go:build darwin

package main

import (
	"encoding/binary"
	"io"
	"os"
	"os/signal"
	"sync"

	"golang.org/x/sys/unix"

	"airlock/internal/proto"
)

func isTerminal(f *os.File) bool {
	if f == nil {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TIOCGETA)
	return err == nil
}

func terminalSize(f *os.File) (rows, cols int) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Row == 0 || ws.Col == 0 {
		return 24, 80
	}
	return int(ws.Row), int(ws.Col)
}

func makeRawTerminal(f *os.File) (restore func(), err error) {
	fd := int(f.Fd())
	orig, err := unix.IoctlGetTermios(fd, unix.TIOCGETA)
	if err != nil {
		return nil, err
	}
	raw := *orig
	raw.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	raw.Oflag &^= unix.OPOST
	raw.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	raw.Cflag &^= unix.CSIZE | unix.PARENB
	raw.Cflag |= unix.CS8
	raw.Cc[unix.VMIN] = 1
	raw.Cc[unix.VTIME] = 0

	if err := unix.IoctlSetTermios(fd, unix.TIOCSETA, &raw); err != nil {
		return nil, err
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_, _ = os.Stdout.WriteString(proto.TermReset)
			_ = unix.IoctlSetTermios(fd, unix.TIOCSETA, orig)
			_ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, 0)
		})
	}, nil
}

func watchSIGWINCH(f *os.File, w io.Writer, writeMu *sync.Mutex) func() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, unix.SIGWINCH)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-ch:
				rows, cols := terminalSize(f)
				var buf [4]byte
				binary.BigEndian.PutUint16(buf[0:2], uint16(rows))
				binary.BigEndian.PutUint16(buf[2:4], uint16(cols))
				writeMu.Lock()
				_ = proto.WriteFrame(w, proto.FrameType('W'), buf[:])
				writeMu.Unlock()
			}
		}
	}()
	return func() {
		signal.Stop(ch)
		close(done)
	}
}
