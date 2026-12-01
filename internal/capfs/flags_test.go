//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Tests for capfs open-flag handling: the no-follow-any constants (Requirement 16 criterion 10), the flags OpenFile
// refuses before any open (Requirement 18 criteria 6 and 7), FD_CLOEXEC on returned files (Requirement 18
// criterion 5) and create-mode masking (D-46).

// flagsContent is the existing file's content. A truncating open that reached the kernel would empty it.
const flagsContent = "existing content\n"

// flagsMtime is a fixed past mtime, so any write to the existing file would show as a changed mtime.
var flagsMtime = time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)

// flagsSnap is what each refusal compares: existence, content, size, mode and modification time.
type flagsSnap struct {
	exists bool
	data   []byte
	size   int64
	mode   os.FileMode
	mtime  time.Time
}

func flagsSnapshot(t *testing.T, hostPath string) flagsSnap {
	t.Helper()
	fi, err := os.Lstat(hostPath)
	if errors.Is(err, os.ErrNotExist) {
		return flagsSnap{}
	}
	if err != nil {
		t.Fatalf("lstat %s: %v", hostPath, err)
	}
	data, err := os.ReadFile(hostPath)
	if err != nil {
		t.Fatalf("read %s: %v", hostPath, err)
	}
	return flagsSnap{exists: true, data: data, size: fi.Size(), mode: fi.Mode(), mtime: fi.ModTime()}
}

// flagsNames lists the host directory's entry names.
func flagsNames(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("list %s: %v", dir, err)
	}
	names := make([]string, len(ents))
	for i, e := range ents {
		names[i] = e.Name()
	}
	return names
}

// flagsSetup creates a root directory holding the regular file "existing" (mode 0640, flagsContent, flagsMtime)
// and opens it as a Root that is closed at cleanup. It returns the Root and the host directory.
func flagsSetup(t *testing.T) (*Root, string) {
	t.Helper()
	isolateEnv(t)
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")
	if err := os.WriteFile(existing, []byte(flagsContent), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(existing, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(existing, flagsMtime, flagsMtime); err != nil {
		t.Fatal(err)
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%q) = %v", dir, err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close() = %v", err)
		}
	})
	return r, dir
}

func TestFlagsNofollowConstants(t *testing.T) {
	if oNofollowAny != 0x20000000 {
		t.Errorf("oNofollowAny = %#x, want 0x20000000", oNofollowAny)
	}
	if atSymlinkNofollowAny != 0x0800 {
		t.Errorf("atSymlinkNofollowAny = %#x, want 0x0800", atSymlinkNofollowAny)
	}
}

// flagsRejected is the table Requirement 18 criterion 7 names. Each entry is combined with O_CREAT|O_TRUNC.
var flagsRejected = []struct {
	name string
	flag int
}{
	{"O_NONBLOCK", unix.O_NONBLOCK},
	{"O_DIRECTORY", unix.O_DIRECTORY},
	{"O_NOFOLLOW", unix.O_NOFOLLOW},
	{"O_SYMLINK", unix.O_SYMLINK},
	{"O_SHLOCK", unix.O_SHLOCK},
	{"O_EXLOCK", unix.O_EXLOCK},
	{"O_EVTONLY", unix.O_EVTONLY},
	{"O_CLOEXEC", unix.O_CLOEXEC},
	{"O_NOFOLLOW_ANY", oNofollowAny},
	{"O_WRONLY|O_RDWR", unix.O_WRONLY | unix.O_RDWR},
}

func TestFlagsOpenFileRejects(t *testing.T) {
	for _, tc := range flagsRejected {
		flags := tc.flag | unix.O_CREAT | unix.O_TRUNC
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validateFlags(flags); !errors.Is(err, ErrFlags) {
				t.Errorf("validateFlags(%#x) error = %v, want ErrFlags", flags, err)
			}

			r, dir := flagsSetup(t)
			existing := filepath.Join(dir, "existing")
			absent := filepath.Join(dir, "absent")
			beforeExisting := flagsSnapshot(t, existing)
			beforeNames := flagsNames(t, dir)

			for _, name := range []string{"existing", "absent"} {
				f, err := r.OpenFile(name, flags, 0o644)
				if f != nil {
					f.Close()
					t.Errorf("OpenFile(%q, %#x) returned a file, want nil", name, flags)
				}
				if !errors.Is(err, ErrFlags) {
					t.Errorf("OpenFile(%q, %#x) error = %v, want ErrFlags", name, flags, err)
				}
			}

			if got := flagsSnapshot(t, existing); got.exists != beforeExisting.exists ||
				!bytes.Equal(got.data, beforeExisting.data) || got.size != beforeExisting.size ||
				got.mode != beforeExisting.mode || !got.mtime.Equal(beforeExisting.mtime) {
				t.Errorf("existing file changed: got %+v, want %+v", got, beforeExisting)
			}
			if _, err := os.Lstat(absent); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("absent file: lstat error = %v, want it still absent", err)
			}
			if got := flagsNames(t, dir); !slices.Equal(got, beforeNames) {
				t.Errorf("root entries = %q, want %q", got, beforeNames)
			}
		})
	}
}

// TestFlagsValidateAccepted checks that every allowed combination passes and gains O_NOFOLLOW_ANY and O_CLOEXEC
// with no other change (Requirement 18 criterion 4).
func TestFlagsValidateAccepted(t *testing.T) {
	modes := []int{unix.O_RDONLY, unix.O_WRONLY, unix.O_RDWR}
	extras := []int{unix.O_CREAT, unix.O_EXCL, unix.O_TRUNC, unix.O_APPEND}
	for _, mode := range modes {
		for set := 0; set < 1<<len(extras); set++ {
			flags := mode
			for i, e := range extras {
				if set&(1<<i) != 0 {
					flags |= e
				}
			}
			got, err := validateFlags(flags)
			if err != nil {
				t.Errorf("validateFlags(%#x) error = %v, want nil", flags, err)
				continue
			}
			if want := flags | oNofollowAny | unix.O_CLOEXEC; got != want {
				t.Errorf("validateFlags(%#x) = %#x, want %#x", flags, got, want)
			}
		}
	}
}

// TestFlagsReturnedFileCloexec checks that files OpenFile returns have FD_CLOEXEC set, for an existing file and for
// a newly created one (Requirement 18 criterion 5).
func TestFlagsReturnedFileCloexec(t *testing.T) {
	r, _ := flagsSetup(t)
	cases := []struct {
		name  string
		flags int
	}{
		{"existing", unix.O_RDONLY},
		{"existing", unix.O_RDWR | unix.O_APPEND},
		{"created", unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL},
	}
	for _, tc := range cases {
		f, err := r.OpenFile(tc.name, tc.flags, 0o600)
		if err != nil {
			t.Fatalf("OpenFile(%q, %#x) = %v", tc.name, tc.flags, err)
		}
		fdFlags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		f.Close()
		if err != nil {
			t.Fatalf("fcntl(F_GETFD) on %q: %v", tc.name, err)
		}
		if fdFlags&unix.FD_CLOEXEC == 0 {
			t.Errorf("OpenFile(%q, %#x): F_GETFD = %#x, want FD_CLOEXEC set", tc.name, tc.flags, fdFlags)
		}
	}
}

// TestFlagsCreateMode checks that createMode keeps only the nine permission bits (D-46).
func TestFlagsCreateMode(t *testing.T) {
	cases := []struct {
		in   os.FileMode
		want uint32
	}{
		{0o644, 0o644},
		{0o777, 0o777},
		{0, 0},
		{os.ModeSetuid | 0o755, 0o755},
		{os.ModeSetgid | 0o750, 0o750},
		{os.ModeSticky | 0o777, 0o777},
		{os.ModeSetuid | os.ModeSetgid | os.ModeSticky | 0o700, 0o700},
		{os.ModeDir | 0o755, 0o755},
		{os.ModeSymlink | 0o777, 0o777},
		{os.ModeDevice | os.ModeCharDevice | 0o600, 0o600},
		{os.ModeNamedPipe | 0o644, 0o644},
		{os.ModeSocket | 0o600, 0o600},
		{os.FileMode(0o7777), 0o777}, // raw st_mode-style setuid, setgid and sticky bits
		{os.FileMode(unix.S_IFREG | unix.S_IFIFO | 0o640), 0o640},
		{^os.FileMode(0), 0o777},
	}
	for _, tc := range cases {
		if got := createMode(tc.in); got != tc.want {
			t.Errorf("createMode(%v / %#o) = %#o, want %#o", tc.in, uint32(tc.in), got, tc.want)
		}
	}
}

// TestFlagsOpenFileCreateMasksMode checks end to end that a file created with setuid, setgid and sticky bits in
// perm, in both os.FileMode and raw st_mode form, is a regular file with none of those bits.
func TestFlagsOpenFileCreateMasksMode(t *testing.T) {
	r, dir := flagsSetup(t)
	perms := map[string]os.FileMode{
		"gomode": os.ModeSetuid | os.ModeSetgid | os.ModeSticky | os.ModeDir | 0o755,
		"raw":    os.FileMode(0o7755),
	}
	for name, perm := range perms {
		f, err := r.OpenFile(name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, perm)
		if err != nil {
			t.Fatalf("OpenFile(%q, perm %#o) = %v", name, uint32(perm), err)
		}
		f.Close()
		var st unix.Stat_t
		if err := unix.Lstat(filepath.Join(dir, name), &st); err != nil {
			t.Fatalf("lstat %s: %v", name, err)
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			t.Errorf("%s: st_mode %#o is not a regular file", name, st.Mode)
		}
		if bits := st.Mode & (unix.S_ISUID | unix.S_ISGID | unix.S_ISVTX); bits != 0 {
			t.Errorf("%s: st_mode %#o carries setuid/setgid/sticky bits %#o", name, st.Mode, bits)
		}
	}
}
