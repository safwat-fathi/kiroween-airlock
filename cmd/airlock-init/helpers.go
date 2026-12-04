package main

import (
	"archive/tar"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"airlock/internal/proto"
)

func cmdlineValue(cmdline, key string) (string, bool) {
	prefix := key + "="
	for _, field := range strings.Fields(cmdline) {
		if strings.HasPrefix(field, prefix) {
			return strings.TrimPrefix(field, prefix), true
		}
	}
	return "", false
}

func cmdlineHas(cmdline, flag string) bool {
	for _, field := range strings.Fields(cmdline) {
		if field == flag {
			return true
		}
	}
	return false
}

// lookPathIn resolves cmd under rootfs using Lstat so guest-rootfs symlinks work without traversing host paths.
func lookPathIn(rootfs, name, pathEnv string) (string, error) {
	if name == "" {
		return "", errors.New("empty command name")
	}
	if strings.ContainsRune(name, '/') {
		guestPath := filepath.Clean(name)
		if !strings.HasPrefix(guestPath, "/") {
			guestPath = "/" + guestPath
		}
		if _, err := os.Lstat(filepath.Join(rootfs, strings.TrimPrefix(guestPath, "/"))); err != nil {
			return "", fmt.Errorf("command %q: %w", name, err)
		}
		return guestPath, nil
	}
	if pathEnv == "" {
		pathEnv = "/usr/local/bin:/usr/bin:/bin"
	}
	for _, dir := range strings.Split(pathEnv, ":") {
		if dir == "" {
			continue
		}
		guestPath := filepath.Join(dir, name)
		hostPath := filepath.Join(rootfs, strings.TrimPrefix(guestPath, "/"))
		info, err := os.Lstat(hostPath)
		if err != nil {
			continue
		}
		if info.IsDir() {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&0o111 != 0 {
			return guestPath, nil
		}
	}
	return "", fmt.Errorf("command %q not found in PATH", name)
}

func mapToEnviron(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+m[k])
	}
	return out
}

type frameWriter struct {
	mu *sync.Mutex
	w  io.Writer
	t  proto.FrameType
}

func (fw *frameWriter) Write(p []byte) (int, error) {
	total := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > proto.MaxFrame {
			chunk = chunk[:proto.MaxFrame]
		}
		fw.mu.Lock()
		err := proto.WriteFrame(fw.w, fw.t, chunk)
		fw.mu.Unlock()
		if err != nil {
			return total, err
		}
		total += len(chunk)
		p = p[len(chunk):]
	}
	return total, nil
}

func sendExit(w io.Writer, mu *sync.Mutex, code int32) error {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], uint32(code))
	mu.Lock()
	defer mu.Unlock()
	return proto.WriteFrame(w, proto.FrameType('X'), buf[:])
}

func receiveSeed(r io.Reader, targetHome string, expectedLen int64) error {
	if expectedLen < 0 || expectedLen > proto.MaxSeedGuest {
		return fmt.Errorf("seed length %d out of range", expectedLen)
	}
	if expectedLen == 0 {
		return nil
	}
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		defer pw.Close()
		var got int64
		for got < expectedLen {
			ft, payload, err := proto.ReadFrame(r)
			if err != nil {
				_ = pw.CloseWithError(err)
				errCh <- err
				return
			}
			if ft != proto.FrameType('S') {
				perr := fmt.Errorf("unexpected frame %q during seed", ft)
				_ = pw.CloseWithError(perr)
				errCh <- perr
				return
			}
			if got+int64(len(payload)) > expectedLen {
				perr := errors.New("seed frames exceed expected length")
				_ = pw.CloseWithError(perr)
				errCh <- perr
				return
			}
			if _, werr := pw.Write(payload); werr != nil {
				errCh <- werr
				return
			}
			got += int64(len(payload))
		}
		errCh <- nil
	}()

	tr := tar.NewReader(pr)
	var untarErr error
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			untarErr = err
			break
		}
		clean := filepath.Clean(hdr.Name)
		if clean == "." || clean == "" {
			continue
		}
		if !filepath.IsLocal(clean) {
			untarErr = fmt.Errorf("seed path %q is not local", hdr.Name)
			break
		}
		dst := filepath.Join(targetHome, clean)
		switch hdr.Typeflag {
		case tar.TypeDir:
			if merr := os.MkdirAll(dst, 0o755); merr != nil {
				untarErr = merr
			}
		case tar.TypeReg:
			if perr := os.MkdirAll(filepath.Dir(dst), 0o755); perr != nil {
				untarErr = perr
				break
			}
			f, oerr := openNoFollowTrunc(dst, os.FileMode(hdr.Mode)&0o777)
			if oerr != nil {
				untarErr = oerr
				break
			}
			_, cerr := io.CopyN(f, tr, hdr.Size)
			serr := f.Close()
			if cerr != nil {
				untarErr = cerr
			} else if serr != nil {
				untarErr = serr
			}
		default:
			untarErr = fmt.Errorf("unsupported seed entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
		if untarErr != nil {
			break
		}
	}
	if untarErr != nil {
		_ = pr.CloseWithError(untarErr)
	} else {
		_ = pr.Close()
	}
	feedErr := <-errCh
	if untarErr != nil {
		return untarErr
	}
	return feedErr
}
