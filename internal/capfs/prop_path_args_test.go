//go:build darwin

package capfs

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"pgregory.net/rapid"
)

// Feature: policy-and-capfs, Property 28: For any path argument of a Root_Operation, the operation is refused with
// ErrEscapes when the argument is absolute or has a ".." component, with ErrInvalidPath when (not already
// ErrEscapes) it has an empty component, a "." component, a NUL byte or is empty where a name is required, and an
// argument matching both conditions yields ErrEscapes; in every refused case no syscall is made on that path and the
// filesystem inside and outside the root is unchanged.
//
// **Validates: Requirements 16.3, 16.4**

// prop28Class is the outcome the independent classifier expects for one call.
type prop28Class int

const (
	prop28Valid prop28Class = iota
	prop28Invalid
	prop28Escapes
)

func (c prop28Class) String() string {
	switch c {
	case prop28Valid:
		return "valid"
	case prop28Invalid:
		return "ErrInvalidPath"
	case prop28Escapes:
		return "ErrEscapes"
	default:
		return fmt.Sprintf("class(%d)", int(c))
	}
}

// prop28Defects scans p byte by byte, independently of checkPaths, and reports whether it meets a Requirement 16.3
// condition (leading "/" or a ".." component) and whether it has a Requirement 16.4 defect (empty path where not
// allowed, empty component, "." component, NUL byte). The empty first component that a leading "/" produces is not
// counted as a defect, so inv reports only defects other than being absolute.
func prop28Defects(p string, allowEmpty bool) (esc, inv bool) {
	if p == "" {
		return false, !allowEmpty
	}
	start := 0
	if p[0] == '/' {
		esc = true
		start = 1
	}
	for i := start; i <= len(p); i++ {
		if i < len(p) && p[i] != '/' {
			if p[i] == 0 {
				inv = true
			}
			continue
		}
		switch p[start:i] {
		case "..":
			esc = true
		case "", ".":
			inv = true
		}
		start = i + 1
	}
	return esc, inv
}

// prop28Classify returns the expected class for a call with these path arguments: ErrEscapes if any argument
// escapes, otherwise ErrInvalidPath if any argument has a defect, otherwise valid. mixed reports that an escape and
// a defect were both present (in one argument or across the two arguments of Rename).
func prop28Classify(allowEmpty bool, paths ...string) (class prop28Class, mixed bool) {
	anyEsc, anyInv := false, false
	for _, p := range paths {
		esc, inv := prop28Defects(p, allowEmpty)
		anyEsc = anyEsc || esc
		anyInv = anyInv || inv
	}
	switch {
	case anyEsc:
		return prop28Escapes, anyInv
	case anyInv:
		return prop28Invalid, false
	default:
		return prop28Valid, false
	}
}

// prop28Op is one Root_Operation with fixed non-path arguments. call reports whether the non-error
// results were all zero (nil file, nil info, nil slice, ""), then the error.
type prop28Op struct {
	name       string
	allowEmpty bool // only Stat, ReadDir, Chmod and Chtimes accept "" (D-44)
	nargs      int
	call       func(r *Root, p []string) (zero bool, err error)
}

var prop28Past = time.Date(2001, 2, 3, 4, 5, 6, 7, time.UTC)

// prop28Ops lists every exported Root method that takes a path argument. The non-path arguments are chosen so a
// leaked system call would be visible in the snapshot: OpenFile creates and truncates, Chmod and Chtimes change
// metadata, Truncate empties.
var prop28Ops = []prop28Op{
	{"OpenFile", false, 1, func(r *Root, p []string) (bool, error) {
		f, err := r.OpenFile(p[0], unix.O_RDWR|unix.O_CREAT|unix.O_TRUNC, 0o600)
		if f != nil {
			f.Close()
		}
		return f == nil, err
	}},
	{"Stat", true, 1, func(r *Root, p []string) (bool, error) {
		fi, err := r.Stat(p[0])
		return fi == nil, err
	}},
	{"Readlink", false, 1, func(r *Root, p []string) (bool, error) {
		s, err := r.Readlink(p[0])
		return s == "", err
	}},
	{"ReadDir", true, 1, func(r *Root, p []string) (bool, error) {
		es, err := r.ReadDir(p[0])
		return es == nil, err
	}},
	{"Mkdir", false, 1, func(r *Root, p []string) (bool, error) {
		return true, r.Mkdir(p[0], 0o755)
	}},
	{"Remove", false, 1, func(r *Root, p []string) (bool, error) {
		return true, r.Remove(p[0])
	}},
	{"Rename", false, 2, func(r *Root, p []string) (bool, error) {
		return true, r.Rename(p[0], p[1])
	}},
	{"Chmod", true, 1, func(r *Root, p []string) (bool, error) {
		return true, r.Chmod(p[0], 0o700)
	}},
	{"Chtimes", true, 1, func(r *Root, p []string) (bool, error) {
		return true, r.Chtimes(p[0], prop28Past, prop28Past)
	}},
	{"Symlink", false, 1, func(r *Root, p []string) (bool, error) {
		// The target is stored, not resolved, so it is not a path argument; linkPath is.
		return true, r.Symlink("a", p[0])
	}},
	{"Truncate", false, 1, func(r *Root, p []string) (bool, error) {
		return true, r.Truncate(p[0], 0)
	}},
	{"BoundedRead", false, 1, func(r *Root, p []string) (bool, error) {
		b, err := r.BoundedRead(p[0], 1024)
		return b == nil, err
	}},
}

// prop28Names are ordinary components. Most name entries of the test tree, so valid paths reach real files, and
// ".." used as a component later can reach the outside sentinel. "...", "a..b", "..a", "a." and ".a" are valid.
var prop28Names = []string{
	"a", "b", "c", "lnk", "root", "outside", "sentinel", "it", "new",
	"...", "a..b", "..a", "a.", ".a", "é",
}

// prop28Component draws one path component. first excludes "" so a relative path never starts with "/": every
// absolute path is built from the iteration directory, so even a broken check could only touch the test tree.
func prop28Component(first bool) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		switch rapid.IntRange(0, 9).Draw(t, "kind") {
		case 5:
			if !first {
				return ""
			}
			return "a"
		case 6:
			return "."
		case 7:
			return ".."
		case 8:
			return rapid.SampledFrom([]string{"a\x00b", "\x00", "..\x00", "\x00.."}).Draw(t, "nul")
		default:
			return rapid.SampledFrom(prop28Names).Draw(t, "name")
		}
	})
}

// prop28Path draws a path argument: relative (mostly), absolute under iterAbs (the resolved iteration directory
// holding root/ and outside/), or exactly "/". At most two ".." components appear, so even a broken check could
// reach no higher than the test's own temporary directory.
func prop28Path(iterAbs string) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		anchor := rapid.IntRange(0, 7).Draw(t, "anchor")
		if anchor == 7 {
			return "/"
		}
		abs := anchor >= 5
		n := rapid.IntRange(0, 4).Draw(t, "n")
		comps := make([]string, n)
		dots := 0
		for i := range comps {
			c := prop28Component(i == 0 && !abs).Draw(t, fmt.Sprintf("c%d", i))
			if c == ".." {
				if dots == 2 {
					c = "..."
				}
				dots++
			}
			comps[i] = c
		}
		rel := strings.Join(comps, "/")
		if !abs {
			return rel
		}
		if n == 0 {
			return iterAbs
		}
		return iterAbs + "/" + rel
	})
}

// prop28Failer is the part of *testing.T and *rapid.T the helpers use.
type prop28Failer interface {
	Helper()
	Fatalf(format string, args ...any)
}

// prop28Entry is what a snapshot records for one entry, read without following symlinks.
type prop28Entry struct {
	mode  os.FileMode
	size  int64
	mtime time.Time
	data  string // file content or symlink target
}

func (e prop28Entry) String() string {
	return fmt.Sprintf("{%v size=%d mtime=%s data=%q}", e.mode, e.size, e.mtime.Format(time.RFC3339Nano), e.data)
}

// prop28Snapshot records every entry under top, top included, keyed by its path relative to top.
func prop28Snapshot(t prop28Failer, top string) map[string]prop28Entry {
	t.Helper()
	m := map[string]prop28Entry{}
	err := filepath.WalkDir(top, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		e := prop28Entry{mode: fi.Mode(), size: fi.Size(), mtime: fi.ModTime()}
		switch {
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			e.data = string(b)
		case fi.Mode()&os.ModeSymlink != 0:
			s, err := os.Readlink(p)
			if err != nil {
				return err
			}
			e.data = s
		}
		rel, err := filepath.Rel(top, p)
		if err != nil {
			return err
		}
		m[rel] = e
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", top, err)
	}
	return m
}

// prop28Diff lists the keys whose entries differ between a and b, skipping keys for which skip returns true.
func prop28Diff(a, b map[string]prop28Entry, skip func(string) bool) []string {
	keys := map[string]bool{}
	for k := range a {
		keys[k] = true
	}
	for k := range b {
		keys[k] = true
	}
	var diff []string
	for k := range keys {
		if skip != nil && skip(k) {
			continue
		}
		x, okx := a[k]
		y, oky := b[k]
		if okx != oky || x.mode != y.mode || x.size != y.size || !x.mtime.Equal(y.mtime) || x.data != y.data {
			diff = append(diff, fmt.Sprintf("%s: before %v (present %v), after %v (present %v)", k, x, okx, y, oky))
		}
	}
	sort.Strings(diff)
	return diff
}

// prop28Tree is one iteration's tree:
//
//	top/w/it/root/{a, b/, b/a, b/c/, lnk -> a}   the Root
//	top/w/it/outside/sentinel                    outside the root
//
// top is the resolved t.TempDir(). Two ".." components from the root reach top/w, and two from an absolute path
// under it reach top, so the snapshot of top covers everything a broken check could reach.
type prop28Tree struct {
	top, iter, root string
	r               *Root
}

func prop28Build(t prop28Failer, top string) *prop28Tree {
	t.Helper()
	iter := filepath.Join(top, "w", "it")
	root := filepath.Join(iter, "root")
	outside := filepath.Join(iter, "outside")
	for _, d := range []string{filepath.Join(root, "b", "c"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	files := map[string]string{
		filepath.Join(root, "a"):           "root a\n",
		filepath.Join(root, "b", "a"):      "root b/a\n",
		filepath.Join(outside, "sentinel"): "outside sentinel\n",
	}
	for p, s := range files {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		if err := os.Chtimes(p, prop28Past.Add(time.Hour), prop28Past.Add(time.Hour)); err != nil {
			t.Fatalf("chtimes %s: %v", p, err)
		}
	}
	if err := os.Symlink("a", filepath.Join(root, "lnk")); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	r, err := Open(root)
	if err != nil {
		t.Fatalf("Open(%s): %v", root, err)
	}
	return &prop28Tree{top: top, iter: iter, root: root, r: r}
}

// remove closes the Root and deletes the iteration directory. A second call is a no-op.
func (tr *prop28Tree) remove(t prop28Failer) {
	t.Helper()
	if tr.r == nil {
		return
	}
	r := tr.r
	tr.r = nil
	if err := r.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := os.RemoveAll(tr.iter); err != nil {
		t.Fatalf("remove %s: %v", tr.iter, err)
	}
}

// insideRoot reports whether the snapshot key k (relative to top) is the root or below it. A valid call may change
// those entries; it must change nothing else.
func (tr *prop28Tree) insideRoot(k string) bool {
	rel := filepath.Join("w", "it", "root")
	return k == rel || strings.HasPrefix(k, rel+string(filepath.Separator))
}

func TestProp28PathArgs(t *testing.T) {
	isolateEnv(t)
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	iterAbs := filepath.Join(top, "w", "it")
	counts := map[prop28Class]int{}
	mixed, renameCross := 0, 0
	opCalls := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		tr := prop28Build(rt, top)
		defer func() { tr.remove(rt) }()
		before := prop28Snapshot(rt, top)

		for _, op := range prop28Ops {
			args := make([]string, op.nargs)
			for i := range args {
				args[i] = prop28Path(iterAbs).Draw(rt, fmt.Sprintf("%s.arg%d", op.name, i))
			}
			want, mix := prop28Classify(op.allowEmpty, args...)
			counts[want]++
			opCalls[op.name]++
			if mix {
				mixed++
			}
			if op.nargs == 2 {
				e0, i0 := prop28Defects(args[0], op.allowEmpty)
				e1, i1 := prop28Defects(args[1], op.allowEmpty)
				if (e0 && !e1 && i1) || (e1 && !e0 && i0) {
					renameCross++
				}
			}

			zero, err := op.call(tr.r, args)
			gotEsc, gotInv := errors.Is(err, ErrEscapes), errors.Is(err, ErrInvalidPath)
			switch want {
			case prop28Escapes:
				if !gotEsc || gotInv {
					rt.Fatalf("%s(%q) = %v, want ErrEscapes only", op.name, args, err)
				}
			case prop28Invalid:
				if !gotInv || gotEsc {
					rt.Fatalf("%s(%q) = %v, want ErrInvalidPath only", op.name, args, err)
				}
			default:
				if gotEsc || gotInv {
					rt.Fatalf("%s(%q) = %v, want neither ErrEscapes nor ErrInvalidPath", op.name, args, err)
				}
			}

			after := prop28Snapshot(rt, top)
			if want != prop28Valid {
				if !zero {
					rt.Fatalf("refused %s(%q) returned a non-zero result with %v", op.name, args, err)
				}
				if d := prop28Diff(before, after, nil); len(d) > 0 {
					rt.Fatalf("refused %s(%q) changed the tree:\n%s", op.name, args, strings.Join(d, "\n"))
				}
				continue
			}
			// A valid call may change the root; nothing outside it may change. Rebuild so the next call starts
			// from the known tree and a fresh snapshot.
			if d := prop28Diff(before, after, tr.insideRoot); len(d) > 0 {
				rt.Fatalf("%s(%q) = %v changed the tree outside the root:\n%s", op.name, args, err, strings.Join(d, "\n"))
			}
			tr.remove(rt)
			tr = prop28Build(rt, top)
			before = prop28Snapshot(rt, top)
		}
	})

	for _, c := range []prop28Class{prop28Escapes, prop28Invalid, prop28Valid} {
		if counts[c] == 0 {
			t.Errorf("vacuous run: no %v call generated (counts %v)", c, counts)
		}
	}
	if mixed == 0 {
		t.Errorf("vacuous run: no call had both an escape and an invalid-path defect")
	}
	if renameCross == 0 {
		t.Errorf("vacuous run: no Rename had an escape in one argument and only a defect in the other")
	}
	for _, op := range prop28Ops {
		if opCalls[op.name] == 0 {
			t.Errorf("vacuous run: %s never called", op.name)
		}
	}
	t.Logf("classes %v, mixed %d, rename cross %d", counts, mixed, renameCross)
}

// TestProp28Classifier pins the classifier against hand-written cases, so a wrong oracle cannot make the property
// agree with a wrong implementation.
func TestProp28Classifier(t *testing.T) {
	isolateEnv(t)
	tests := []struct {
		allowEmpty bool
		paths      []string
		want       prop28Class
	}{
		{false, []string{"a"}, prop28Valid},
		{false, []string{"a/b/c"}, prop28Valid},
		{false, []string{"..."}, prop28Valid},
		{false, []string{"a..b"}, prop28Valid},
		{false, []string{"..a/a.."}, prop28Valid},
		{false, []string{".a"}, prop28Valid},
		{false, []string{"/a"}, prop28Escapes},
		{false, []string{"/"}, prop28Escapes},
		{false, []string{".."}, prop28Escapes},
		{false, []string{"a/.."}, prop28Escapes},
		{false, []string{"a/../b"}, prop28Escapes},
		{false, []string{"/a//b"}, prop28Escapes},
		{false, []string{"a/./../b"}, prop28Escapes},
		{false, []string{"..\x00/.."}, prop28Escapes},
		{false, []string{""}, prop28Invalid},
		{true, []string{""}, prop28Valid},
		{true, []string{"a//b"}, prop28Invalid},
		{false, []string{"a//b"}, prop28Invalid},
		{false, []string{"a/"}, prop28Invalid},
		{false, []string{"."}, prop28Invalid},
		{false, []string{"a/./b"}, prop28Invalid},
		{false, []string{"a\x00b"}, prop28Invalid},
		{false, []string{"..\x00"}, prop28Invalid},
		{false, []string{"a", "b"}, prop28Valid},
		{false, []string{"a", ""}, prop28Invalid},
		{false, []string{"", "../x"}, prop28Escapes},
		{false, []string{"a//b", "/x"}, prop28Escapes},
		{false, []string{"a/..", "a/."}, prop28Escapes},
	}
	for _, tc := range tests {
		if got, _ := prop28Classify(tc.allowEmpty, tc.paths...); got != tc.want {
			t.Errorf("prop28Classify(%v, %q) = %v, want %v", tc.allowEmpty, tc.paths, got, tc.want)
		}
	}
}
