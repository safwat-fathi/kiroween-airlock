//go:build darwin

package capfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Root lifecycle tests (Requirement 16 criteria 1, 2, 5, 6, 7, 9, 11, 12 and 13, and Requirement 18 criterion 4 for
// openResolvedRoot). Descriptor counts come from listing /dev/fd. None of these tests is parallel: they count the
// process's descriptors, and some change the working directory.

// rootContent is the content of the file "f" planted in test roots.
const rootContent = "root lifecycle content\n"

// rootFDCount returns the number of open descriptors in this process, as listed by /dev/fd. The first listing
// warms up anything ReadDir initializes lazily, so two calls with nothing opened in between agree.
func rootFDCount(t *testing.T) int {
	t.Helper()
	count := func() int {
		ents, err := os.ReadDir("/dev/fd")
		if err != nil {
			t.Fatalf("list /dev/fd: %v", err)
		}
		return len(ents)
	}
	count()
	return count()
}

// rootOpen opens dir as a Root and closes it at cleanup unless the test already closed it.
func rootOpen(t *testing.T, dir string) *Root {
	t.Helper()
	r, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%q) = %v, want nil", dir, err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil && !errors.Is(err, ErrClosed) {
			t.Errorf("cleanup Close = %v", err)
		}
	})
	return r
}

// rootPlant creates dir with a regular file "f" holding rootContent, a directory "d" and a symlink "l" -> "f".
func rootPlant(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte(rootContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("f", filepath.Join(dir, "l")); err != nil {
		t.Fatal(err)
	}
}

// rootTree records every entry under dir, dir itself included as ".", without following symlinks: type and mode,
// size, modification time, and the bytes of a regular file or the target of a symlink.
func rootTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		desc := fmt.Sprintf("%v size=%d mtime=%d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		switch {
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			desc += fmt.Sprintf(" data=%q", b)
		case fi.Mode()&os.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			desc += fmt.Sprintf(" target=%q", target)
		}
		tree[rel] = desc
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %q: %v", dir, err)
	}
	return tree
}

// rootAssertTree fails t if the tree under dir differs from want, naming each differing entry.
func rootAssertTree(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	got := rootTree(t, dir)
	var keys []string
	for k := range want {
		keys = append(keys, k)
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		if got[k] != want[k] {
			t.Errorf("%s: entry %q = %q, want %q", dir, k, got[k], want[k])
		}
	}
}

// rootIno returns the inode number of the directory fd refers to.
func rootIno(t *testing.T, fd int) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		t.Fatalf("fstat fd %d: %v", fd, err)
	}
	return st.Ino
}

// rootHostIno returns the inode number of the host path p, without following a final symlink.
func rootHostIno(t *testing.T, p string) uint64 {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil {
		t.Fatalf("lstat %q: %v", p, err)
	}
	return st.Ino
}

// rootCreate creates the file name through r with O_CREAT|O_EXCL and writes rootContent into it.
func rootCreate(t *testing.T, r *Root, name string) {
	t.Helper()
	f, err := r.OpenFile(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o600)
	if err != nil {
		t.Fatalf("OpenFile(%q, create) = %v, want nil", name, err)
	}
	if _, err := f.WriteString(rootContent); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// rootAssertFile fails t unless the host path p is a regular file holding rootContent.
func rootAssertFile(t *testing.T, p string) {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("read %q: %v, want the file created through the root", p, err)
	}
	if string(b) != rootContent {
		t.Fatalf("%q holds %q, want %q", p, b, rootContent)
	}
}

// rootAssertAbsent fails t if anything exists at the host path p.
func rootAssertAbsent(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Lstat(%q) = %v, want not exist", p, err)
	}
}

// rootReuseFD makes descriptor n refer to a new directory descriptor for dir, as a later open that reuses the
// number would. The lowest free number is normally n itself; if not, dup2 moves it there. n must be free. The
// descriptor is closed at cleanup.
func rootReuseFD(t *testing.T, n int, dir string) {
	t.Helper()
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open %q: %v", dir, err)
	}
	if fd != n {
		if err := unix.Dup2(fd, n); err != nil {
			unix.Close(fd)
			t.Fatalf("dup2(%d, %d): %v", fd, n, err)
		}
		if err := unix.Close(fd); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { unix.Close(n) })
	if got, want := rootIno(t, n), rootHostIno(t, dir); got != want {
		t.Fatalf("fd %d has inode %d, want %d (%q)", n, got, want, dir)
	}
}

// rootFDOpen reports whether descriptor n is open.
func rootFDOpen(n int) bool {
	_, err := unix.FcntlInt(uintptr(n), unix.F_GETFD, 0)
	return err == nil
}

func TestRootOpenCloseFDCount(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}

	before := rootFDCount(t)
	r, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%q) = %v, want nil", dir, err)
	}
	if r == nil {
		t.Fatal("Open returned a nil Root with a nil error")
	}
	if got := rootFDCount(t); got != before+1 {
		t.Errorf("fd count after Open = %d, want %d (exactly one more)", got, before+1)
	}
	flags, err := unix.FcntlInt(uintptr(r.fd), unix.F_GETFD, 0)
	if err != nil {
		t.Fatalf("F_GETFD on the root fd: %v", err)
	}
	if flags&unix.FD_CLOEXEC == 0 {
		t.Errorf("root fd flags = %#x, want FD_CLOEXEC set", flags)
	}
	if got, want := rootIno(t, r.fd), rootHostIno(t, resolved); got != want {
		t.Errorf("root fd inode = %d, want %d (the directory %q)", got, want, resolved)
	}

	if err := r.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if got := rootFDCount(t); got != before {
		t.Errorf("fd count after Close = %d, want %d", got, before)
	}
}

func TestRootOpenFailures(t *testing.T) {
	isolateEnv(t)
	base := t.TempDir()
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, []byte(rootContent), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		path  func(t *testing.T) string
		errno unix.Errno
	}{
		{"missing", func(*testing.T) string { return filepath.Join(base, "missing") }, unix.ENOENT},
		{"missing parent", func(*testing.T) string { return filepath.Join(base, "missing", "sub") }, unix.ENOENT},
		{"regular file", func(*testing.T) string { return file }, unix.ENOTDIR},
		{"below a regular file", func(*testing.T) string { return filepath.Join(file, "sub") }, unix.ENOTDIR},
		{"unreadable directory", func(t *testing.T) string {
			if os.Geteuid() == 0 {
				t.Fatal("precondition: this case needs a non-root user, because root opens a mode-000 directory; " +
					"run the tests as an ordinary user")
			}
			locked := filepath.Join(base, "locked")
			if err := os.Mkdir(locked, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(locked, 0); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.Chmod(locked, 0o700) })
			return locked
		}, unix.EACCES},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.path(t)
			before := rootFDCount(t)
			r, err := Open(p)
			if err == nil {
				r.Close()
				t.Fatalf("Open(%q) = nil error, want %v", p, tc.errno)
			}
			if r != nil {
				t.Errorf("Open(%q) returned a non-nil Root with error %v", p, err)
			}
			if !errors.Is(err, tc.errno) {
				t.Errorf("Open(%q) = %v, want an error wrapping %v (%d)", p, err, tc.errno, int(tc.errno))
			}
			if got := rootFDCount(t); got != before {
				t.Errorf("fd count after failed Open = %d, want %d", got, before)
			}
		})
	}
}

// TestRootOpenResolvesHostSymlinks opens roots whose host paths contain symlinks: the /var -> /private/var link
// under t.TempDir(), and a symlink the test plants. Both must open the resolved directory (Requirement 16.1, D-41).
func TestRootOpenResolvesHostSymlinks(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, "/var/") || resolved == dir {
		t.Fatalf("precondition: t.TempDir() = %q (resolved %q), want a path under the /var -> /private/var "+
			"symlink; unset TMPDIR overrides that point elsewhere", dir, resolved)
	}

	t.Run("var", func(t *testing.T) {
		// The unresolved path holds a symlink, so the no-follow-any open alone refuses it: the resolution step
		// is what makes it work.
		if fd, err := openResolvedRoot(dir); err == nil {
			unix.Close(fd)
			t.Fatalf("openResolvedRoot(%q) succeeded on a path through /var, want refusal", dir)
		}
		r := rootOpen(t, dir)
		if got, want := rootIno(t, r.fd), rootHostIno(t, resolved); got != want {
			t.Errorf("root fd inode = %d, want %d (%q)", got, want, resolved)
		}
		rootCreate(t, r, "f")
		rootAssertFile(t, filepath.Join(resolved, "f"))
	})

	t.Run("planted symlink", func(t *testing.T) {
		realDir := filepath.Join(dir, "real")
		if err := os.Mkdir(realDir, 0o700); err != nil {
			t.Fatal(err)
		}
		alias := filepath.Join(dir, "alias")
		if err := os.Symlink("real", alias); err != nil {
			t.Fatal(err)
		}
		r := rootOpen(t, alias)
		rootCreate(t, r, "g")
		rootAssertFile(t, filepath.Join(realDir, "g"))
		if fi, err := os.Lstat(alias); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("Lstat(%q) = %v, %v; want the alias still a symlink", alias, fi, err)
		}
	})
}

// TestRootOpenResolvedRootRefusesSwap simulates a symlink swapped into the resolved path between
// filepath.EvalSymlinks and the open (Requirement 18.4): openResolvedRoot must refuse it and leak no descriptor.
func TestRootOpenResolvedRootRefusesSwap(t *testing.T) {
	isolateEnv(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(base, "project")
	elsewhere := filepath.Join(base, "elsewhere")
	for _, d := range []string{project, filepath.Join(elsewhere, "sub")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Control: the symlink-free path opens.
	fd, err := openResolvedRoot(project)
	if err != nil {
		t.Fatalf("openResolvedRoot(%q) = %v, want nil", project, err)
	}
	if err := unix.Close(fd); err != nil {
		t.Fatal(err)
	}

	resolved, err := filepath.EvalSymlinks(project)
	if err != nil {
		t.Fatal(err)
	}
	// The swap: the last component of the resolved path becomes a symlink to another directory.
	if err := os.Rename(project, filepath.Join(base, "moved")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("elsewhere", project); err != nil {
		t.Fatal(err)
	}
	// A symlink in a middle component: resolved/sub now walks through the swapped-in link.
	middle := filepath.Join(resolved, "sub")

	for _, p := range []string{resolved, middle} {
		before := rootFDCount(t)
		fd, err := openResolvedRoot(p)
		if err == nil {
			unix.Close(fd)
			t.Errorf("openResolvedRoot(%q) succeeded through a swapped-in symlink, want ELOOP or ENOTDIR", p)
			continue
		}
		if !errors.Is(err, unix.ELOOP) && !errors.Is(err, unix.ENOTDIR) {
			t.Errorf("openResolvedRoot(%q) = %v, want ELOOP or ENOTDIR", p, err)
		}
		if fd != -1 {
			t.Errorf("openResolvedRoot(%q) returned fd %d with an error, want -1", p, fd)
		}
		if got := rootFDCount(t); got != before {
			t.Errorf("fd count after refused openResolvedRoot(%q) = %d, want %d", p, got, before)
		}
	}
}

// TestRootRenamedRootKeepsWorking checks Requirement 16.5: after the root is moved, operations act on the moved
// directory, and nothing appears at the old path even once a new directory exists there.
func TestRootRenamedRootKeepsWorking(t *testing.T) {
	isolateEnv(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(base, "project")
	moved := filepath.Join(base, "moved")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	r := rootOpen(t, old)

	if err := os.Rename(old, moved); err != nil {
		t.Fatal(err)
	}
	rootCreate(t, r, "before-new-dir")
	rootAssertFile(t, filepath.Join(moved, "before-new-dir"))
	rootAssertAbsent(t, old)

	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	rootCreate(t, r, "after-new-dir")
	if err := r.Mkdir("sub", 0o700); err != nil {
		t.Fatalf("Mkdir(sub) = %v, want nil", err)
	}
	rootCreate(t, r, "sub/nested")
	rootAssertFile(t, filepath.Join(moved, "after-new-dir"))
	rootAssertFile(t, filepath.Join(moved, "sub", "nested"))
	if ents, err := os.ReadDir(old); err != nil || len(ents) != 0 {
		t.Errorf("ReadDir(old path %q) = %v, %v; want empty", old, ents, err)
	}
	ents, err := r.ReadDir("")
	if err != nil {
		t.Fatalf("ReadDir(\"\") = %v, want nil", err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if want := []string{"after-new-dir", "before-new-dir", "sub"}; !slices.Equal(names, want) {
		t.Errorf("ReadDir(\"\") names = %q, want %q", names, want)
	}
}

// TestRootChdirDoesNotRedirect checks Requirement 16.6, for a root opened by an absolute path and one opened by a
// path relative to the working directory at the time of Open.
func TestRootChdirDoesNotRedirect(t *testing.T) {
	isolateEnv(t)
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	project := filepath.Join(base, "project")
	other := filepath.Join(base, "other")
	for _, d := range []string{project, other, filepath.Join(other, "project")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	abs := rootOpen(t, project)
	t.Chdir(base)
	rel := rootOpen(t, "project")
	// other/project exists, so a root that re-resolved "project" against the new working directory would land there.
	t.Chdir(other)

	rootCreate(t, abs, "from-abs")
	rootCreate(t, rel, "from-rel")
	for _, name := range []string{"from-abs", "from-rel"} {
		rootAssertFile(t, filepath.Join(project, name))
		rootAssertAbsent(t, filepath.Join(other, name))
		rootAssertAbsent(t, filepath.Join(other, "project", name))
	}
}

// TestRootSyscallErrorsWrapErrno checks Requirement 16.7: a failing system call surfaces its errno through %w and
// is never reported as a path-validation error.
func TestRootSyscallErrorsWrapErrno(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	rootPlant(t, dir)
	r := rootOpen(t, dir)
	want := rootTree(t, dir)

	openErr := func(path string, flags int) func() error {
		return func() error {
			f, err := r.OpenFile(path, flags, 0o600)
			if f != nil {
				f.Close()
				t.Errorf("OpenFile(%q) returned a file with error %v", path, err)
			}
			return err
		}
	}
	tests := []struct {
		name  string
		call  func() error
		errno unix.Errno
	}{
		{"OpenFile missing", openErr("missing", unix.O_RDONLY), unix.ENOENT},
		{"OpenFile missing parent", openErr("missing/x", unix.O_RDONLY), unix.ENOENT},
		{"OpenFile missing in dir", openErr("d/missing", unix.O_RDONLY), unix.ENOENT},
		{"OpenFile exclusive existing", openErr("f", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL), unix.EEXIST},
		{"Stat missing", func() error { _, err := r.Stat("missing"); return err }, unix.ENOENT},
		{"Readlink missing", func() error { _, err := r.Readlink("missing"); return err }, unix.ENOENT},
		{"ReadDir missing", func() error { _, err := r.ReadDir("missing"); return err }, unix.ENOENT},
		{"Mkdir existing file", func() error { return r.Mkdir("f", 0o700) }, unix.EEXIST},
		{"Mkdir existing dir", func() error { return r.Mkdir("d", 0o700) }, unix.EEXIST},
		{"Remove missing", func() error { return r.Remove("missing") }, unix.ENOENT},
		{"Rename missing", func() error { return r.Rename("missing", "x") }, unix.ENOENT},
		{"Chmod missing", func() error { return r.Chmod("missing", 0o600) }, unix.ENOENT},
		{"Chtimes missing", func() error { return r.Chtimes("missing", time.Unix(1, 0), time.Unix(1, 0)) }, unix.ENOENT},
		{"Symlink existing", func() error { return r.Symlink("x", "f") }, unix.EEXIST},
		{"Truncate missing", func() error { return r.Truncate("missing", 0) }, unix.ENOENT},
		{"BoundedRead missing", func() error { _, err := r.BoundedRead("missing", 64); return err }, unix.ENOENT},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if !errors.Is(err, tc.errno) {
				t.Fatalf("err = %v, want one wrapping %v", err, tc.errno)
			}
			for _, sentinel := range []error{ErrEscapes, ErrInvalidPath, ErrSymlink, ErrClosed} {
				if errors.Is(err, sentinel) {
					t.Errorf("err = %v also matches %v, want only the errno", err, sentinel)
				}
			}
			rootAssertTree(t, dir, want)
		})
	}
}

// rootClosedOps calls every Root_Operation with arguments that would succeed, or change something, on a directory
// planted with rootPlant.
var rootClosedOps = []struct {
	name string
	call func(r *Root) (any, error)
}{
	{"OpenFile read", func(r *Root) (any, error) { return rootNilFile(r.OpenFile("f", unix.O_RDONLY, 0)) }},
	{"OpenFile create", func(r *Root) (any, error) {
		return rootNilFile(r.OpenFile("new", unix.O_WRONLY|unix.O_CREAT|unix.O_TRUNC, 0o600))
	}},
	{"Stat", func(r *Root) (any, error) { return rootNilAny(r.Stat("f")) }},
	{"Stat root", func(r *Root) (any, error) { return rootNilAny(r.Stat("")) }},
	{"Readlink", func(r *Root) (any, error) { return rootNilAny(r.Readlink("l")) }},
	{"ReadDir", func(r *Root) (any, error) { return rootNilAny(r.ReadDir("d")) }},
	{"ReadDir root", func(r *Root) (any, error) { return rootNilAny(r.ReadDir("")) }},
	{"Mkdir", func(r *Root) (any, error) { return nil, r.Mkdir("newdir", 0o700) }},
	{"Remove file", func(r *Root) (any, error) { return nil, r.Remove("f") }},
	{"Remove dir", func(r *Root) (any, error) { return nil, r.Remove("d") }},
	{"Rename", func(r *Root) (any, error) { return nil, r.Rename("f", "renamed") }},
	{"Chmod", func(r *Root) (any, error) { return nil, r.Chmod("f", 0) }},
	{"Chmod root", func(r *Root) (any, error) { return nil, r.Chmod("", 0) }},
	{"Chtimes", func(r *Root) (any, error) { return nil, r.Chtimes("f", time.Unix(1, 0), time.Unix(1, 0)) }},
	{"Chtimes root", func(r *Root) (any, error) { return nil, r.Chtimes("", time.Unix(1, 0), time.Unix(1, 0)) }},
	{"Symlink", func(r *Root) (any, error) { return nil, r.Symlink("f", "newlink") }},
	{"Truncate", func(r *Root) (any, error) { return nil, r.Truncate("f", 0) }},
	{"BoundedRead", func(r *Root) (any, error) { return rootNilAny(r.BoundedRead("f", 64)) }},
}

// rootNilFile closes a file an operation returned and reports it as a non-nil result.
func rootNilFile(f *os.File, err error) (any, error) {
	if f != nil {
		f.Close()
		return "an open file", err
	}
	return nil, err
}

// rootNilAny reports v as a result only if it is not the zero value of its type.
func rootNilAny[T any](v T, err error) (any, error) {
	switch x := any(v).(type) {
	case os.FileInfo:
		if x != nil {
			return x, err
		}
	case []os.DirEntry:
		if x != nil {
			return x, err
		}
	case []byte:
		if x != nil {
			return x, err
		}
	case string:
		if x != "" {
			return x, err
		}
	default:
		return v, err
	}
	return nil, err
}

// TestRootClosed checks Requirement 16 criteria 9, 11 and 12: after Close, every Root_Operation returns ErrClosed
// and leaves alone a new directory that now holds the former descriptor number, and a second Close returns
// ErrClosed and closes nothing.
func TestRootClosed(t *testing.T) {
	isolateEnv(t)
	base := t.TempDir()
	project := filepath.Join(base, "project")
	reused := filepath.Join(base, "reused")
	rootPlant(t, project)
	rootPlant(t, reused)
	wantProject := rootTree(t, project)
	wantReused := rootTree(t, reused)

	before := rootFDCount(t)
	r := rootOpen(t, project)
	n := r.fd
	if err := r.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if got := rootFDCount(t); got != before {
		t.Errorf("fd count after Close = %d, want %d", got, before)
	}
	if rootFDOpen(n) {
		t.Fatalf("fd %d is still open after Close", n)
	}
	rootReuseFD(t, n, reused)

	for _, op := range rootClosedOps {
		t.Run(op.name, func(t *testing.T) {
			res, err := op.call(r)
			if !errors.Is(err, ErrClosed) {
				t.Errorf("err = %v, want ErrClosed", err)
			}
			if res != nil {
				t.Errorf("result = %v, want none", res)
			}
		})
	}
	rootAssertTree(t, reused, wantReused)
	rootAssertTree(t, project, wantProject)

	countBefore := rootFDCount(t)
	if err := r.Close(); !errors.Is(err, ErrClosed) {
		t.Errorf("second Close = %v, want ErrClosed", err)
	}
	if !rootFDOpen(n) {
		t.Errorf("second Close closed fd %d, which now belongs to %q", n, reused)
	} else if got, want := rootIno(t, n), rootHostIno(t, reused); got != want {
		t.Errorf("fd %d has inode %d after second Close, want %d", n, got, want)
	}
	if got := rootFDCount(t); got != countBefore {
		t.Errorf("fd count after second Close = %d, want %d", got, countBefore)
	}
}

// TestRootOpsRacingClose checks Requirement 16.13: operations racing Close either complete on the root or return
// ErrClosed. After Close, the former descriptor number is reused by an empty directory; an operation that reached
// it would fail with ENOENT or create an entry there, and both are caught.
func TestRootOpsRacingClose(t *testing.T) {
	isolateEnv(t)
	base := t.TempDir()
	project := filepath.Join(base, "project")
	reused := filepath.Join(base, "reused")
	rootPlant(t, project)
	if err := os.Mkdir(reused, 0o700); err != nil {
		t.Fatal(err)
	}
	wantReused := rootTree(t, reused)

	r := rootOpen(t, project)
	n := r.fd

	const workers = 8
	var (
		ops    atomic.Int64
		closed atomic.Int64
		stop   = make(chan struct{})
		wg     sync.WaitGroup
	)
	check := func(op string, err error, ok func() bool) bool {
		switch {
		case err == nil:
			if !ok() {
				t.Errorf("%s succeeded with a result that is not from the root", op)
				return false
			}
		case errors.Is(err, ErrClosed):
			closed.Add(1)
		default:
			t.Errorf("%s = %v, want success on the root or ErrClosed", op, err)
			return false
		}
		ops.Add(1)
		return true
	}
	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for k := 0; ; k++ {
				select {
				case <-stop:
					return
				default:
				}
				fi, err := r.Stat("f")
				if !check("Stat(f)", err, func() bool { return fi.Size() == int64(len(rootContent)) }) {
					return
				}
				ents, err := r.ReadDir("")
				if !check("ReadDir(\"\")", err, func() bool { return len(ents) == 3 && ents[1].Name() == "f" }) {
					return
				}
				b, err := r.BoundedRead("f", 1024)
				if !check("BoundedRead(f)", err, func() bool { return string(b) == rootContent }) {
					return
				}
				target, err := r.Readlink("l")
				if !check("Readlink(l)", err, func() bool { return target == "f" }) {
					return
				}
				name := fmt.Sprintf("d/g%d-%d", g, k)
				if !check("Mkdir", r.Mkdir(name, 0o700), func() bool { return true }) {
					return
				}
				if !check("Remove", r.Remove(name), func() bool { return true }) {
					return
				}
			}
		}()
	}

	waitOps := func(target int64) {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for ops.Load() < target {
			if time.Now().After(deadline) {
				close(stop)
				wg.Wait()
				t.Fatalf("only %d operations completed, want %d", ops.Load(), target)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitOps(workers * 20)
	if err := r.Close(); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("Close = %v, want nil", err)
	}
	rootReuseFD(t, n, reused)
	waitOps(ops.Load() + workers*20)
	close(stop)
	wg.Wait()

	if closed.Load() == 0 {
		t.Errorf("no operation returned ErrClosed")
	}
	rootAssertTree(t, reused, wantReused)
	rootAssertFile(t, filepath.Join(project, "f"))
	if got, err := os.Readlink(filepath.Join(project, "l")); err != nil || got != "f" {
		t.Errorf("project l -> %q, %v; want \"f\"", got, err)
	}
}
