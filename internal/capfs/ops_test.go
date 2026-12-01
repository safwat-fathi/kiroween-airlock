//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Tests for Truncate, Remove and Stat (Requirement 25 criteria 1 to 9). Refusals assert the exact sentinel or errno
// and that the target is unchanged in existence, bytes, mode and mtime (Requirement 22 criteria 5 and 6). Each group
// checks that the process fd count is unchanged.

// opsFDCount returns the number of open descriptors in this process, as listed by /dev/fd.
func opsFDCount(t *testing.T) int {
	t.Helper()
	ents, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatalf("list /dev/fd: %v", err)
	}
	return len(ents)
}

// opsCheckFDs fails t at cleanup if the fd count differs from the count when it was called.
func opsCheckFDs(t *testing.T) {
	t.Helper()
	opsFDCount(t) // warm up anything ReadDir initializes lazily
	before := opsFDCount(t)
	t.Cleanup(func() {
		if after := opsFDCount(t); after != before {
			t.Errorf("fd count = %d after the group, want %d", after, before)
		}
	})
}

// opsSnap is what Requirement 22 criterion 6 compares: existence, content bytes, mode and modification time.
type opsSnap struct {
	exists bool
	data   []byte
	mode   os.FileMode
	mtime  time.Time
}

func opsSnapshot(t *testing.T, hostPath string) opsSnap {
	t.Helper()
	fi, err := os.Lstat(hostPath)
	if errors.Is(err, os.ErrNotExist) {
		return opsSnap{}
	}
	if err != nil {
		t.Fatalf("lstat %s: %v", hostPath, err)
	}
	s := opsSnap{exists: true, mode: fi.Mode(), mtime: fi.ModTime()}
	if fi.Mode().IsRegular() {
		if s.data, err = os.ReadFile(hostPath); err != nil {
			t.Fatalf("read %s: %v", hostPath, err)
		}
	}
	return s
}

func opsAssertUnchanged(t *testing.T, hostPath string, want opsSnap) {
	t.Helper()
	got := opsSnapshot(t, hostPath)
	if got.exists != want.exists || !bytes.Equal(got.data, want.data) || got.mode != want.mode ||
		!got.mtime.Equal(want.mtime) {
		t.Errorf("%s changed: got %+v, want %+v", hostPath, got, want)
	}
}

// opsWrite creates a regular file with the given content and mode and a fixed past mtime, so a later write would
// show as a changed mtime.
func opsWrite(t *testing.T, hostPath, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(hostPath, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(hostPath, mode); err != nil {
		t.Fatal(err)
	}
	past := time.Date(2020, 1, 2, 3, 4, 5, 6000, time.UTC)
	if err := os.Chtimes(hostPath, past, past); err != nil {
		t.Fatal(err)
	}
}

func opsOpenRoot(t *testing.T, dir string) *Root {
	t.Helper()
	r, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%q): %v", dir, err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	})
	return r
}

func TestTruncateRegular(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	r := opsOpenRoot(t, dir)
	opsCheckFDs(t)

	const orig = "0123456789"
	tests := []struct {
		name string
		size int64
		want string
	}{
		{"shrink", 4, "0123"},
		{"grow", 16, orig + "\x00\x00\x00\x00\x00\x00"},
		{"zero", 0, ""},
		{"same", 10, orig},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := filepath.Join(dir, "f-"+tc.name)
			opsWrite(t, host, orig, 0o640)
			if err := r.Truncate("f-"+tc.name, tc.size); err != nil {
				t.Fatalf("Truncate(%d) = %v, want nil", tc.size, err)
			}
			got, err := os.ReadFile(host)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("content = %q, want %q", got, tc.want)
			}
			fi, err := os.Lstat(host)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode() != 0o640 {
				t.Fatalf("mode = %v, want 0640", fi.Mode())
			}
		})
	}

	t.Run("nested", func(t *testing.T) {
		if err := os.Mkdir(filepath.Join(dir, "d"), 0o755); err != nil {
			t.Fatal(err)
		}
		host := filepath.Join(dir, "d", "f")
		opsWrite(t, host, orig, 0o600)
		if err := r.Truncate("d/f", 3); err != nil {
			t.Fatalf("Truncate = %v, want nil", err)
		}
		if got, _ := os.ReadFile(host); string(got) != "012" {
			t.Fatalf("content = %q, want %q", got, "012")
		}
	})
}

// TestTruncateNegative checks that a negative size is refused with EINVAL before any open: on a missing path or a
// symlink an open would have failed with ENOENT or ErrSymlink instead (Requirement 25 criterion 5).
func TestTruncateNegative(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	r := opsOpenRoot(t, dir)
	host := filepath.Join(dir, "f")
	opsWrite(t, host, "content", 0o644)
	if err := os.Symlink("f", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	opsCheckFDs(t)

	for _, p := range []string{"f", "missing", "link"} {
		t.Run(p, func(t *testing.T) {
			before := opsSnapshot(t, host)
			err := r.Truncate(p, -1)
			if !errors.Is(err, unix.EINVAL) {
				t.Fatalf("Truncate(%q, -1) = %v, want EINVAL", p, err)
			}
			if errors.Is(err, unix.ENOENT) || errors.Is(err, ErrSymlink) {
				t.Fatalf("Truncate(%q, -1) = %v: the file was opened", p, err)
			}
			opsAssertUnchanged(t, host, before)
		})
	}
}

// TestTruncateFinalSymlink checks that a final symlink is refused with ErrSymlink and its target, inside or
// outside the root, is unchanged (Requirement 25 criterion 3).
func TestTruncateFinalSymlink(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "sentinel")
	opsWrite(t, sentinel, "outside secret", 0o640)
	inside := filepath.Join(dir, "target")
	opsWrite(t, inside, "inside data", 0o600)
	if err := os.Symlink(sentinel, filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(dir, "in")); err != nil {
		t.Fatal(err)
	}
	r := opsOpenRoot(t, dir)
	opsCheckFDs(t)

	tests := []struct{ link, target string }{
		{"out", sentinel},
		{"in", inside},
	}
	for _, tc := range tests {
		t.Run(tc.link, func(t *testing.T) {
			before := opsSnapshot(t, tc.target)
			linkBefore := opsSnapshot(t, filepath.Join(dir, tc.link))
			for _, size := range []int64{0, 3, 100} {
				if err := r.Truncate(tc.link, size); !errors.Is(err, ErrSymlink) {
					t.Fatalf("Truncate(%q, %d) = %v, want ErrSymlink", tc.link, size, err)
				}
			}
			opsAssertUnchanged(t, tc.target, before)
			opsAssertUnchanged(t, filepath.Join(dir, tc.link), linkBefore)
		})
	}
}

// TestTruncateNotRegular checks that a directory, a FIFO with no reader and a Unix socket are refused within 1 s
// with ErrNotRegular or the open's errno, and are unchanged (Requirement 25 criteria 2 and 4).
func TestTruncateNotRegular(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "dir"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0o640); err != nil {
		t.Fatal(err)
	}
	// A sun_path is limited to 104 bytes, so the socket is bound by a relative name from inside dir.
	t.Chdir(dir)
	ln, err := net.Listen("unix", "sock")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	r := opsOpenRoot(t, dir)
	opsCheckFDs(t)

	tests := []struct {
		name  string
		errno unix.Errno // the errno the open is expected to return; ErrNotRegular is accepted instead
	}{
		{"dir", unix.EISDIR},
		{"fifo", unix.ENXIO},
		{"sock", unix.EOPNOTSUPP},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			host := filepath.Join(dir, tc.name)
			before := opsSnapshot(t, host)
			for _, size := range []int64{0, 5} {
				done := make(chan error, 1)
				go func() { done <- r.Truncate(tc.name, size) }()
				select {
				case err := <-done:
					if !errors.Is(err, ErrNotRegular) && !errors.Is(err, tc.errno) {
						t.Fatalf("Truncate(%q, %d) = %v, want ErrNotRegular or %v", tc.name, size, err, tc.errno)
					}
				case <-time.After(time.Second):
					t.Fatalf("Truncate(%q, %d) did not return within 1 s", tc.name, size)
				}
			}
			opsAssertUnchanged(t, host, before)
		})
	}
}

func TestRemove(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	outside := t.TempDir()
	sentinel := filepath.Join(outside, "sentinel")
	opsWrite(t, sentinel, "outside secret", 0o640)

	opsWrite(t, filepath.Join(dir, "file"), "data", 0o644)
	if err := os.Mkdir(filepath.Join(dir, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	opsWrite(t, filepath.Join(dir, "a", "b", "f"), "nested", 0o600)
	if err := os.Mkdir(filepath.Join(dir, "td"), 0o755); err != nil {
		t.Fatal(err)
	}
	opsWrite(t, filepath.Join(dir, "td", "keep"), "keep me", 0o600)
	if err := os.Symlink("td", filepath.Join(dir, "lin")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "lout")); err != nil {
		t.Fatal(err)
	}
	r := opsOpenRoot(t, dir)
	opsCheckFDs(t)

	gone := func(t *testing.T, host string) {
		t.Helper()
		if _, err := os.Lstat(host); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s still exists after Remove (lstat: %v)", host, err)
		}
	}

	t.Run("regular file", func(t *testing.T) {
		if err := r.Remove("file"); err != nil {
			t.Fatalf("Remove = %v, want nil", err)
		}
		gone(t, filepath.Join(dir, "file"))
	})

	t.Run("nested file", func(t *testing.T) {
		if err := r.Remove("a/b/f"); err != nil {
			t.Fatalf("Remove = %v, want nil", err)
		}
		gone(t, filepath.Join(dir, "a", "b", "f"))
	})

	t.Run("symlink to directory", func(t *testing.T) {
		tests := []struct{ link, targetDir, child string }{
			{"lin", filepath.Join(dir, "td"), filepath.Join(dir, "td", "keep")},
			{"lout", outside, sentinel},
		}
		for _, tc := range tests {
			dirBefore := opsSnapshot(t, tc.targetDir)
			childBefore := opsSnapshot(t, tc.child)
			if err := r.Remove(tc.link); err != nil {
				t.Fatalf("Remove(%q) = %v, want nil", tc.link, err)
			}
			gone(t, filepath.Join(dir, tc.link))
			opsAssertUnchanged(t, tc.targetDir, dirBefore)
			opsAssertUnchanged(t, tc.child, childBefore)
		}
	})

	t.Run("empty directory", func(t *testing.T) {
		if err := r.Remove("empty"); err != nil {
			t.Fatalf("Remove = %v, want nil", err)
		}
		gone(t, filepath.Join(dir, "empty"))
	})

	t.Run("non-empty directory", func(t *testing.T) {
		host := filepath.Join(dir, "td")
		child := filepath.Join(host, "keep")
		dirBefore := opsSnapshot(t, host)
		childBefore := opsSnapshot(t, child)
		if err := r.Remove("td"); !errors.Is(err, unix.ENOTEMPTY) {
			t.Fatalf("Remove(td) = %v, want ENOTEMPTY", err)
		}
		opsAssertUnchanged(t, host, dirBefore)
		opsAssertUnchanged(t, child, childBefore)
	})

	t.Run("emptied directory", func(t *testing.T) {
		// a/b lost its only file above, so it is now empty and removable; a still holds b.
		if err := r.Remove("a"); !errors.Is(err, unix.ENOTEMPTY) {
			t.Fatalf("Remove(a) = %v, want ENOTEMPTY", err)
		}
		if err := r.Remove("a/b"); err != nil {
			t.Fatalf("Remove(a/b) = %v, want nil", err)
		}
		gone(t, filepath.Join(dir, "a", "b"))
		if _, err := os.Lstat(filepath.Join(dir, "a")); err != nil {
			t.Fatalf("a is gone: %v", err)
		}
	})
}

// TestStat checks that Stat returns lstat information whose Sys() is the *unix.Stat_t it was built from
// (Requirement 25 criterion 9).
func TestStat(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	opsWrite(t, filepath.Join(dir, "file"), "hello, world", 0o640)
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o751); err != nil {
		t.Fatal(err)
	}
	opsWrite(t, filepath.Join(dir, "d", "nested"), "x", 0o600)
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := opsOpenRoot(t, dir)
	opsCheckFDs(t)

	tests := []struct {
		path, host, name string
		wantType         os.FileMode
		wantNlink1       bool
	}{
		{"file", "file", "file", 0, true},
		{"d/nested", "d/nested", "nested", 0, true},
		{"d", "d", "d", os.ModeDir, false},
		{"link", "link", "link", os.ModeSymlink, true},
		{"fifo", "fifo", "fifo", os.ModeNamedPipe, true},
		{"", "", ".", os.ModeDir, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fi, err := r.Stat(tc.path)
			if err != nil {
				t.Fatalf("Stat(%q) = %v", tc.path, err)
			}
			st, ok := fi.Sys().(*unix.Stat_t)
			if !ok {
				t.Fatalf("Sys() is %T, want *unix.Stat_t", fi.Sys())
			}
			host, err := os.Lstat(filepath.Join(dir, tc.host))
			if err != nil {
				t.Fatal(err)
			}
			hst := host.Sys().(*syscall.Stat_t)

			if fi.Name() != tc.name {
				t.Errorf("Name = %q, want %q", fi.Name(), tc.name)
			}
			if st.Ino != hst.Ino || st.Ino == 0 {
				t.Errorf("Ino = %d, want %d from os.Lstat", st.Ino, hst.Ino)
			}
			if st.Nlink != hst.Nlink {
				t.Errorf("Nlink = %d, want %d from os.Lstat", st.Nlink, hst.Nlink)
			}
			if tc.wantNlink1 && st.Nlink != 1 {
				t.Errorf("Nlink = %d, want 1", st.Nlink)
			}
			// Agreement with the Stat_t itself.
			if fi.Size() != st.Size {
				t.Errorf("Size = %d, Stat_t.Size = %d", fi.Size(), st.Size)
			}
			if uint16(fi.Mode().Perm()) != st.Mode&0o777 {
				t.Errorf("Mode().Perm() = %o, Stat_t.Mode&0777 = %o", fi.Mode().Perm(), st.Mode&0o777)
			}
			if want := time.Unix(st.Mtim.Sec, st.Mtim.Nsec); !fi.ModTime().Equal(want) {
				t.Errorf("ModTime = %v, Stat_t.Mtim = %v", fi.ModTime(), want)
			}
			// Agreement with an independent os.Lstat of the same entry.
			if fi.Mode() != host.Mode() {
				t.Errorf("Mode = %v, os.Lstat Mode = %v", fi.Mode(), host.Mode())
			}
			if fi.Mode().Type() != tc.wantType {
				t.Errorf("Mode().Type() = %v, want %v", fi.Mode().Type(), tc.wantType)
			}
			if fi.IsDir() != (tc.wantType == os.ModeDir) {
				t.Errorf("IsDir = %v", fi.IsDir())
			}
			if fi.Size() != host.Size() {
				t.Errorf("Size = %d, os.Lstat Size = %d", fi.Size(), host.Size())
			}
			if !fi.ModTime().Equal(host.ModTime()) {
				t.Errorf("ModTime = %v, os.Lstat ModTime = %v", fi.ModTime(), host.ModTime())
			}
		})
	}
}
