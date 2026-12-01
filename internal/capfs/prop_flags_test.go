//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pgregory.net/rapid"
)

// Feature: policy-and-capfs, Property 29: For any integer flag set, OpenFile is refused before any open syscall
// with ErrFlags exactly when the flags contain a bit outside {O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_TRUNC,
// O_APPEND} or an access mode that is not exactly one of O_RDONLY, O_WRONLY, O_RDWR, and in every refused case the
// target's existence, content, size and mode are unchanged.
//
// **Validates: Requirements 18.6**

// prop29Allowed lists the caller bits by name rather than reusing allowedFlags, so the oracle does not share the
// constant under test.
var prop29Allowed = []int{
	unix.O_RDONLY, unix.O_WRONLY, unix.O_RDWR, unix.O_CREAT, unix.O_EXCL, unix.O_TRUNC, unix.O_APPEND,
}

// prop29Modifiers are the allowed bits other than the access mode.
var prop29Modifiers = []int{unix.O_CREAT, unix.O_EXCL, unix.O_TRUNC, unix.O_APPEND}

func prop29AllowedMask() int {
	m := 0
	for _, b := range prop29Allowed {
		m |= b
	}
	return m
}

// prop29ExtraLowBits returns the bit positions 0 to 31 that are not in the allowed list.
func prop29ExtraLowBits() []int {
	var ks []int
	for k := 0; k < 32; k++ {
		if (1<<k)&prop29AllowedMask() == 0 {
			ks = append(ks, k)
		}
	}
	return ks
}

// prop29Accept is the independent rule: no bit outside the allowed list, and not both O_WRONLY and O_RDWR (with
// only allowed bits present, that is the one access-mode value that is not exactly one of the three).
func prop29Accept(flags int) bool {
	if flags&^prop29AllowedMask() != 0 {
		return false
	}
	return !(flags&unix.O_WRONLY != 0 && flags&unix.O_RDWR != 0)
}

// prop29Flags draws flag values biased toward allowed combinations plus one extra bit (usually a low bit outside
// the allowed set, sometimes any of the 64 including the sign bit), then plain allowed combinations, negative
// values and arbitrary ints.
func prop29Flags() *rapid.Generator[int] {
	return rapid.Custom(func(t *rapid.T) int {
		combo := func() int {
			// 0..3 covers O_RDONLY, O_WRONLY, O_RDWR and the invalid O_WRONLY|O_RDWR.
			f := rapid.IntRange(0, 3).Draw(t, "accmode")
			for i, b := range prop29Modifiers {
				if rapid.Bool().Draw(t, fmt.Sprintf("mod%d", i)) {
					f |= b
				}
			}
			return f
		}
		switch rapid.IntRange(0, 7).Draw(t, "kind") {
		case 0, 1:
			return combo()
		case 2, 3, 4, 5:
			// Mostly a low bit outside the allowed set, where the real darwin open flags live, so dropping any
			// one of them from the refusal is found quickly; sometimes any of the 64 bits.
			var k int
			if rapid.IntRange(0, 3).Draw(t, "wide") == 0 {
				k = rapid.IntRange(0, 63).Draw(t, "anyBit")
			} else {
				k = rapid.SampledFrom(prop29ExtraLowBits()).Draw(t, "lowBit")
			}
			return combo() | int(uint64(1)<<k)
		case 6:
			return rapid.IntRange(math.MinInt, -1).Draw(t, "negative")
		default:
			return rapid.Int().Draw(t, "any")
		}
	})
}

// prop29Check asserts validateFlags agrees with the oracle for flags and returns whether it accepted.
func prop29Check(t *rapid.T, flags int) bool {
	got, err := validateFlags(flags)
	want := prop29Accept(flags)
	if want {
		if err != nil {
			t.Fatalf("validateFlags(%#x) = %v, want accepted", flags, err)
		}
		if got&oNofollowAny == 0 || got&unix.O_CLOEXEC == 0 {
			t.Fatalf("validateFlags(%#x) = %#x, missing O_NOFOLLOW_ANY or O_CLOEXEC", flags, got)
		}
		if got&prop29AllowedMask() != flags {
			t.Fatalf("validateFlags(%#x) = %#x, caller bits not preserved", flags, got)
		}
		if extra := got &^ (prop29AllowedMask() | oNofollowAny | unix.O_CLOEXEC); extra != 0 {
			t.Fatalf("validateFlags(%#x) = %#x, added unexpected bits %#x", flags, got, extra)
		}
		return true
	}
	if err == nil {
		t.Fatalf("validateFlags(%#x) = %#x, nil; want ErrFlags", flags, got)
	}
	if !errors.Is(err, ErrFlags) {
		t.Fatalf("validateFlags(%#x) error %v does not wrap ErrFlags", flags, err)
	}
	return false
}

func TestProp29ValidateFlags(t *testing.T) {
	isolateEnv(t)
	accepted, rejected := 0, 0
	rapid.Check(t, func(t *rapid.T) {
		if prop29Check(t, prop29Flags().Draw(t, "flags")) {
			accepted++
		} else {
			rejected++
		}
	})
	if accepted == 0 || rejected == 0 {
		t.Fatalf("vacuous run: %d accepted, %d rejected; want both non-zero", accepted, rejected)
	}
}

// prop29Snap records what a refused open must not change.
type prop29Snap struct {
	content []byte
	mode    os.FileMode
	mtime   time.Time
}

func prop29Snapshot(t *rapid.T, hostPath string) prop29Snap {
	fi, err := os.Lstat(hostPath)
	if err != nil {
		t.Fatalf("lstat %s: %v", hostPath, err)
	}
	b, err := os.ReadFile(hostPath)
	if err != nil {
		t.Fatalf("read %s: %v", hostPath, err)
	}
	return prop29Snap{content: b, mode: fi.Mode(), mtime: fi.ModTime()}
}

func TestProp29OpenFile(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	r, err := Open(dir)
	if err != nil {
		t.Fatalf("Open(%s): %v", dir, err)
	}
	defer func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()
	past := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	accepted, rejected, n := 0, 0, 0
	rapid.Check(t, func(t *rapid.T) {
		flags := prop29Flags().Draw(t, "flags")
		// O_CREAT|O_TRUNC makes a leaked open visible as a created or emptied file. Adding them never changes
		// whether the flags are acceptable.
		if rapid.Bool().Draw(t, "creatTrunc") {
			flags |= unix.O_CREAT | unix.O_TRUNC
		}
		exists := rapid.Bool().Draw(t, "exists")
		n++
		name := fmt.Sprintf("f%d", n)
		hostPath := filepath.Join(dir, name)
		defer func() {
			if err := os.Remove(hostPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("cleanup %s: %v", hostPath, err)
			}
		}()
		var before prop29Snap
		if exists {
			if err := os.WriteFile(hostPath, []byte("original content\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(hostPath, 0o640); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(hostPath, past, past); err != nil {
				t.Fatal(err)
			}
			before = prop29Snapshot(t, hostPath)
		}

		f, err := r.OpenFile(name, flags, 0o600)
		if prop29Accept(flags) {
			accepted++
			if f != nil {
				if cerr := f.Close(); cerr != nil {
					t.Fatalf("close: %v", cerr)
				}
			}
			if errors.Is(err, ErrFlags) {
				t.Fatalf("OpenFile(%q, %#x) = %v, want no ErrFlags for acceptable flags", name, flags, err)
			}
			return
		}
		rejected++
		if f != nil {
			f.Close()
			t.Fatalf("OpenFile(%q, %#x) returned a file, want refusal", name, flags)
		}
		if !errors.Is(err, ErrFlags) {
			t.Fatalf("OpenFile(%q, %#x) = %v, want ErrFlags", name, flags, err)
		}
		if !exists {
			if _, err := os.Lstat(hostPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("refused OpenFile(%q, %#x) left %s present (lstat err %v)", name, flags, hostPath, err)
			}
			return
		}
		after := prop29Snapshot(t, hostPath)
		if !bytes.Equal(after.content, before.content) || after.mode != before.mode || !after.mtime.Equal(before.mtime) {
			t.Fatalf("refused OpenFile(%q, %#x) changed the file: before %q %v %v, after %q %v %v",
				name, flags, before.content, before.mode, before.mtime, after.content, after.mode, after.mtime)
		}
	})
	if accepted == 0 || rejected == 0 {
		t.Fatalf("vacuous run: %d accepted, %d rejected; want both non-zero", accepted, rejected)
	}
}
