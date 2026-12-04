//go:build linux

package main

import (
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"airlock/internal/proto"
)

var kernelModules = []string{
	"netfs",
	"9pnet",
	"9pnet_fd",
	"9p",
	"vsock",
	"vmw_vsock_virtio_transport_common",
	"vmw_vsock_virtio_transport",
	"crc16",
	"mbcache",
	"jbd2",
	"ext4",
	"virtio_blk",
}

func main() {
	err := runInit()
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "airlock-init: %v\n", err)
	}
	unix.Sync()
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	if err != nil {
		os.Exit(1)
	}
}

func runInit() error {
	for _, m := range []struct {
		src, dst, fstype string
	}{
		{"proc", "/proc", "proc"},
		{"sysfs", "/sys", "sysfs"},
		{"devtmpfs", "/dev", "devtmpfs"},
	} {
		_ = os.MkdirAll(m.dst, 0o755)
		if err := unix.Mount(m.src, m.dst, m.fstype, 0, ""); err != nil && !errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("mount %s: %w", m.dst, err)
		}
	}

	if cfd, err := unix.Open("/dev/console", unix.O_RDWR, 0); err == nil {
		_ = unix.Dup2(cfd, 0)
		_ = unix.Dup2(cfd, 1)
		_ = unix.Dup2(cfd, 2)
		if cfd > 2 {
			_ = unix.Close(cfd)
		}
	}

	cmdlineBytes, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return fmt.Errorf("read /proc/cmdline: %w", err)
	}
	cmdline := string(cmdlineBytes)

	if err := loadModules(); err != nil {
		return err
	}

	if cmdlineHas(cmdline, "airlock.s3") {
		return runS3Pong()
	}

	fsFD, err := dialVsockFD(proto.PortFS)
	if err != nil {
		return fmt.Errorf("dial 9p vsock: %w", err)
	}
	defer unix.Close(fsFD)

	if cmdlineHas(cmdline, "airlock.rootfs") {
		if err := mountRootfsAndWorkspace(cmdline, fsFD); err != nil {
			return err
		}
	}

	if cmdlineHas(cmdline, "airlock.run") {
		return runControl()
	}

	return nil
}

func loadModules() error {
	for _, name := range kernelModules {
		p := "/modules/" + name + ".ko.gz"
		f, err := os.Open(p)
		if err != nil {
			return fmt.Errorf("open module %s: %w", name, err)
		}
		gz, err := gzip.NewReader(f)
		if err != nil {
			_ = f.Close()
			return fmt.Errorf("gunzip module %s: %w", name, err)
		}
		raw, rerr := io.ReadAll(gz)
		_ = gz.Close()
		_ = f.Close()
		if rerr != nil {
			return fmt.Errorf("read module %s: %w", name, rerr)
		}
		if err := unix.InitModule(raw, ""); err != nil && !errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("init_module %s: %w", name, err)
		}
	}
	return nil
}

func dialVsockFD(port uint32) (int, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return -1, err
	}
	sa := &unix.SockaddrVM{
		CID:  unix.VMADDR_CID_HOST,
		Port: port,
	}
	for attempt := range 50 {
		if err = unix.Connect(fd, sa); err == nil {
			return fd, nil
		}
		if attempt == 49 {
			_ = unix.Close(fd)
			return -1, err
		}
		time.Sleep(10 * time.Millisecond)
	}
	return fd, nil
}

type vsockAddr uint32

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return fmt.Sprintf("vsock:2:%d", uint32(a)) }

type vsockConn struct {
	f    *os.File
	port uint32
}

func (c *vsockConn) Read(p []byte) (int, error)         { return c.f.Read(p) }
func (c *vsockConn) Write(p []byte) (int, error)        { return c.f.Write(p) }
func (c *vsockConn) Close() error                       { return c.f.Close() }
func (c *vsockConn) LocalAddr() net.Addr                { return vsockAddr(0) }
func (c *vsockConn) RemoteAddr() net.Addr               { return vsockAddr(c.port) }
func (c *vsockConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c *vsockConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *vsockConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }
func (c *vsockConn) CloseWrite() error {
	raw, err := c.f.SyscallConn()
	if err != nil {
		return err
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.Shutdown(int(fd), unix.SHUT_WR)
	}); err != nil {
		return err
	}
	return serr
}

func dialVsockConn(port uint32) (net.Conn, error) {
	fd, err := dialVsockFD(port)
	if err != nil {
		return nil, err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), fmt.Sprintf("vsock:%d", port))
	return &vsockConn{f: f, port: port}, nil
}

func mountRootfsAndWorkspace(cmdline string, fsFD int) error {
	found := false
	for range 200 {
		if _, err := os.Stat("/dev/vda"); err == nil {
			found = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !found {
		return errors.New("timed out waiting for /dev/vda")
	}

	_ = os.MkdirAll("/rootfs", 0o755)
	if err := unix.Mount("/dev/vda", "/rootfs", "ext4", 0, ""); err != nil {
		return fmt.Errorf("mount /dev/vda: %w", err)
	}
	for _, m := range []struct {
		src, dst, fstype string
	}{
		{"proc", "/rootfs/proc", "proc"},
		{"sysfs", "/rootfs/sys", "sysfs"},
		{"devtmpfs", "/rootfs/dev", "devtmpfs"},
	} {
		_ = os.MkdirAll(m.dst, 0o755)
		if err := unix.Mount(m.src, m.dst, m.fstype, 0, ""); err != nil && !errors.Is(err, unix.EBUSY) {
			return fmt.Errorf("mount %s: %w", m.dst, err)
		}
	}
	for _, dir := range []string{"/rootfs/tmp", "/rootfs/var/tmp", "/rootfs/root"} {
		_ = os.MkdirAll(dir, 0o755)
		_ = os.Chown(dir, 0, 0)
	}
	_ = os.Chmod("/rootfs/tmp", os.ModeSticky|0o777)
	_ = os.Chmod("/rootfs/var/tmp", os.ModeSticky|0o777)

	_ = os.MkdirAll("/rootfs/dev/pts", 0o755)
	if err := unix.Mount("devpts", "/rootfs/dev/pts", "devpts", unix.MS_NOSUID|unix.MS_NOEXEC, "mode=0620,ptmxmode=0666"); err != nil {
		return fmt.Errorf("mount /rootfs/dev/pts: %w", err)
	}

	msize := "262144"
	if v, ok := cmdlineValue(cmdline, "airlock.msize"); ok && v != "" {
		msize = v
	}
	cache := "loose"
	if v, ok := cmdlineValue(cmdline, "airlock.cache"); ok && v != "" {
		cache = v
	}
	_ = os.MkdirAll("/rootfs/workspace", 0o755)
	opts := fmt.Sprintf("trans=fd,rfdno=%d,wfdno=%d,version=9p2000.L,msize=%s,cache=%s", fsFD, fsFD, msize, cache)
	if err := unix.Mount("repo", "/rootfs/workspace", "9p", 0, opts); err != nil {
		return fmt.Errorf("mount 9p workspace: %w", err)
	}
	return nil
}

func runS3Pong() error {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: proto.PortS3}); err != nil {
		return err
	}
	if err := unix.Listen(fd, 8); err != nil {
		return err
	}
	fmt.Println("S3 READY")
	for {
		nfd, _, err := unix.Accept(fd)
		if err != nil {
			return err
		}
		_, _ = unix.Write(nfd, []byte("pong\n"))
		_ = unix.Close(nfd)
	}
}

func bringLoopbackUp() error {
	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return err
	}
	defer unix.Close(sock)
	ifr, err := unix.NewIfreq("lo")
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(sock, unix.SIOCGIFFLAGS, ifr); err != nil {
		return err
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP)
	return unix.IoctlIfreq(sock, unix.SIOCSIFFLAGS, ifr)
}

func startProxyBridge() error {
	if err := bringLoopbackUp(); err != nil {
		return fmt.Errorf("loopback up: %w", err)
	}
	ln, err := net.Listen("tcp", proto.ProxyListen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", proto.ProxyListen, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go bridgeProxyConn(c)
		}
	}()
	return nil
}

func bridgeProxyConn(c net.Conn) {
	defer c.Close()
	up, err := dialVsockConn(proto.PortProxy)
	if err != nil {
		return
	}
	defer up.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(up, c)
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(c, up)
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

func runControl() error {
	if err := startProxyBridge(); err != nil {
		return err
	}
	ctl, err := dialVsockConn(proto.PortCtl)
	if err != nil {
		return fmt.Errorf("dial ctl: %w", err)
	}
	defer ctl.Close()

	var writeMu sync.Mutex
	failStart := func(msg string) error {
		writeMu.Lock()
		_ = proto.WriteFrame(ctl, proto.FrameType('E'), []byte(msg+"\n"))
		writeMu.Unlock()
		_ = sendExit(ctl, &writeMu, 127)
		return errors.New(msg)
	}

	ft, payload, err := proto.ReadFrame(ctl)
	if err != nil || ft != proto.FrameType('R') {
		return failStart(fmt.Sprintf("read request frame: type=%q err=%v", ft, err))
	}
	req, err := proto.DecodeRequest(payload)
	if err != nil {
		return failStart(fmt.Sprintf("decode request: %v", err))
	}
	if len(req.Argv) == 0 {
		return failStart("empty argv")
	}

	if req.SeedLen > 0 {
		if err := receiveSeed(ctl, "/rootfs/root", req.SeedLen); err != nil {
			return failStart(fmt.Sprintf("seed: %v", err))
		}
	}

	pathEnv := req.Env["PATH"]
	exe, err := lookPathIn("/rootfs", req.Argv[0], pathEnv)
	if err != nil {
		return failStart(err.Error())
	}

	dir := req.Dir
	if dir == "" {
		dir = "/workspace"
	}

	cmd := exec.Command(exe, req.Argv[1:]...)
	cmd.Dir = dir
	cmd.Env = mapToEnviron(req.Env)

	if req.TTY {
		return runWithPTY(ctl, &writeMu, cmd, req.Rows, req.Cols, failStart)
	}
	return runWithPipes(ctl, &writeMu, cmd, failStart)
}

func runWithPTY(ctl net.Conn, writeMu *sync.Mutex, cmd *exec.Cmd, rows, cols int, failStart func(string) error) error {
	master, slave, err := openPTY("/rootfs", rows, cols)
	if err != nil {
		return failStart(err.Error())
	}
	defer master.Close()

	cmd.Stdin = slave
	cmd.Stdout = slave
	cmd.Stderr = slave
	cmd.SysProcAttr = &unix.SysProcAttr{
		Chroot:  "/rootfs",
		Setsid:  true,
		Setctty: true,
		Ctty:    0,
	}

	if err := cmd.Start(); err != nil {
		_ = slave.Close()
		return failStart(fmt.Sprintf("start: %v", err))
	}
	_ = slave.Close()

	fw := &frameWriter{mu: writeMu, w: ctl, t: proto.FrameType('O')}
	outDone := make(chan struct{})
	go func() {
		defer close(outDone)
		_, _ = io.Copy(fw, master)
	}()

	go drainInputFrames(ctl, master, int(master.Fd()))

	waitErr := cmd.Wait()
	// Give PTY output up to 500ms to drain without letting background slave holders block exit.
	select {
	case <-outDone:
	case <-time.After(500 * time.Millisecond):
		_ = master.Close()
		<-outDone
	}

	return sendExit(ctl, writeMu, exitStatus(waitErr))
}

func runWithPipes(ctl net.Conn, writeMu *sync.Mutex, cmd *exec.Cmd, failStart func(string) error) error {
	cmd.SysProcAttr = &unix.SysProcAttr{
		Chroot: "/rootfs",
	}
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return failStart(err.Error())
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return failStart(err.Error())
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return failStart(err.Error())
	}

	if err := cmd.Start(); err != nil {
		return failStart(fmt.Sprintf("start: %v", err))
	}

	var outWG sync.WaitGroup
	outWG.Add(2)
	go func() {
		defer outWG.Done()
		_, _ = io.Copy(&frameWriter{mu: writeMu, w: ctl, t: proto.FrameType('O')}, stdoutPipe)
	}()
	go func() {
		defer outWG.Done()
		_, _ = io.Copy(&frameWriter{mu: writeMu, w: ctl, t: proto.FrameType('E')}, stderrPipe)
	}()

	go drainInputFrames(ctl, stdinPipe, -1)

	waitErr := cmd.Wait()
	outWG.Wait()
	return sendExit(ctl, writeMu, exitStatus(waitErr))
}

func drainInputFrames(r io.Reader, sink io.WriteCloser, ptyFD int) {
	sinkBroken := false
	for {
		ft, payload, err := proto.ReadFrame(r)
		if err != nil {
			if !sinkBroken {
				_ = sink.Close()
			}
			return
		}
		switch ft {
		case proto.FrameType('I'):
			if !sinkBroken && len(payload) > 0 {
				if _, werr := sink.Write(payload); werr != nil {
					sinkBroken = true
					_ = sink.Close()
				}
			}
		case proto.FrameType('Z'):
			if !sinkBroken {
				sinkBroken = true
				_ = sink.Close()
			}
		case proto.FrameType('W'):
			if ptyFD >= 0 && len(payload) == 4 {
				rows := int(binary.BigEndian.Uint16(payload[0:2]))
				cols := int(binary.BigEndian.Uint16(payload[2:4]))
				_ = setWinsize(ptyFD, rows, cols)
			}
		}
	}
}

func exitStatus(err error) int32 {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return int32(exitErr.ExitCode())
	}
	return 127
}
