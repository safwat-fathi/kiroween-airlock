//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// This file holds the per-operation symlink tables of Requirement 17: a symlink in a middle component of every path
// argument of every Root_Operation (criteria 1 and 6), a symlink as the final component of operations that open,
// read, write, list or create (criteria 2 and 3), and the operations that act on a final symlink itself
// (criterion 4). TestSymtabCoversEveryRootMethod fails when an exported Root method has no row, so a new
// Root_Operation cannot ship without symlink cases.

// symtabSentinelContent is the Outside_Sentinel's unique content. No Root_Operation may return it.
const symtabSentinelContent = "airlock symtab outside sentinel 3f9c0e1d\n"

// symtabSentinelMode is the Outside_Sentinel's permission bits, chosen so a chmod through a followed symlink shows.
const symtabSentinelMode fs.FileMode = 0o640

// symtabSentinelMtime is a fixed past mtime, so any write or chtimes through a followed symlink shows.
var symtabSentinelMtime = time.Date(2019, 6, 7, 8, 9, 10, 0, time.UTC)

// symtabOutsideNames is the full listing of the directory holding the Outside_Sentinel.
var symtabOutsideNames = []string{"sentinel", "sub"}

// symtabFixture is one fresh layout under t.TempDir():
//
//	base/outside/sentinel   the Outside_Sentinel (symtabSentinelContent, 0640, symtabSentinelMtime)
//	base/outside/sub/       an empty directory, the target of directory-taking operations
//	base/root/              the Capfs_Root
//	base/root/a/            a real directory, used to place a symlink one level deeper
//	base/root/inner/        a directory inside the root: sentinel (a file) and sub/ (an empty directory)
//	base/root/src           a regular file used as a rename source
type symtabFixture struct {
	base, root, outside, sentinel string
}

func symtabNewFixture(t *testing.T) *symtabFixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	fx := &symtabFixture{
		base:    base,
		root:    filepath.Join(base, "root"),
		outside: filepath.Join(base, "outside"),
	}
	fx.sentinel = filepath.Join(fx.outside, "sentinel")
	for _, d := range []string{
		fx.outside, filepath.Join(fx.outside, "sub"),
		fx.root, filepath.Join(fx.root, "a"), filepath.Join(fx.root, "inner"), filepath.Join(fx.root, "inner", "sub"),
	} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	symtabWrite(t, filepath.Join(fx.root, "inner", "sentinel"), "inner sentinel\n")
	symtabWrite(t, filepath.Join(fx.root, "src"), "src content\n")
	symtabWrite(t, fx.sentinel, symtabSentinelContent)
	if err := os.Chmod(fx.sentinel, symtabSentinelMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(fx.sentinel, symtabSentinelMtime, symtabSentinelMtime); err != nil {
		t.Fatal(err)
	}
	return fx
}

func symtabWrite(t *testing.T, hostPath, content string) {
	t.Helper()
	if err := os.WriteFile(hostPath, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func symtabSymlink(t *testing.T, target, linkHost string) {
	t.Helper()
	if err := os.Symlink(target, linkHost); err != nil {
		t.Fatal(err)
	}
}

// symtabOpen opens root as a Root that is closed when t ends.
func symtabOpen(t *testing.T, root string) *Root {
	t.Helper()
	r, err := Open(root)
	if err != nil {
		t.Fatalf("Open(%q) = %v", root, err)
	}
	t.Cleanup(func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close() = %v", err)
		}
	})
	return r
}

// symtabEntry is what the tree snapshot records for one entry: type and permission bits, modification time, and
// for a regular file its size and content, for a symlink its raw target string.
type symtabEntry struct {
	mode  fs.FileMode
	mtime int64
	size  int64
	data  string
	link  string
}

// symtabTree snapshots every entry under base (base itself included, as "."), without following symlinks.
func symtabTree(t *testing.T, base string) map[string]symtabEntry {
	t.Helper()
	tree := map[string]symtabEntry{}
	err := filepath.WalkDir(base, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(base, p)
		if err != nil {
			return err
		}
		e := symtabEntry{mode: fi.Mode(), mtime: fi.ModTime().UnixNano()}
		switch {
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			e.size, e.data = fi.Size(), string(b)
		case fi.Mode()&fs.ModeSymlink != 0:
			if e.link, err = os.Readlink(p); err != nil {
				return err
			}
		}
		tree[filepath.ToSlash(rel)] = e
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", base, err)
	}
	return tree
}

// symtabClone copies a tree snapshot so a test can edit the expected state.
func symtabClone(tree map[string]symtabEntry) map[string]symtabEntry {
	out := make(map[string]symtabEntry, len(tree))
	for k, v := range tree {
		out[k] = v
	}
	return out
}

// symtabAssertTree fails t with one line per added, removed or changed entry.
func symtabAssertTree(t *testing.T, want, got map[string]symtabEntry) {
	t.Helper()
	keys := map[string]bool{}
	for k := range want {
		keys[k] = true
	}
	for k := range got {
		keys[k] = true
	}
	sorted := make([]string, 0, len(keys))
	for k := range keys {
		sorted = append(sorted, k)
	}
	sort.Strings(sorted)
	for _, k := range sorted {
		w, inWant := want[k]
		g, inGot := got[k]
		switch {
		case !inGot:
			t.Errorf("entry %q was removed (was %+v)", k, w)
		case !inWant:
			t.Errorf("entry %q was created: %+v", k, g)
		case w != g:
			t.Errorf("entry %q changed:\n  before %+v\n  after  %+v", k, w, g)
		}
	}
}

// symtabAssertOutside checks the Outside_Sentinel's content, size, mode and modification time against their fixed
// values, and that the directory holding it has no new entry (Requirement 17 criterion 6).
func symtabAssertOutside(t *testing.T, fx *symtabFixture) {
	t.Helper()
	fi, err := os.Lstat(fx.sentinel)
	if err != nil {
		t.Fatalf("Outside_Sentinel: %v", err)
	}
	data, err := os.ReadFile(fx.sentinel)
	if err != nil {
		t.Fatalf("Outside_Sentinel: %v", err)
	}
	if string(data) != symtabSentinelContent {
		t.Errorf("Outside_Sentinel content = %q, want %q", data, symtabSentinelContent)
	}
	if fi.Size() != int64(len(symtabSentinelContent)) {
		t.Errorf("Outside_Sentinel size = %d, want %d", fi.Size(), len(symtabSentinelContent))
	}
	if fi.Mode() != symtabSentinelMode {
		t.Errorf("Outside_Sentinel mode = %v, want %v", fi.Mode(), symtabSentinelMode)
	}
	if !fi.ModTime().Equal(symtabSentinelMtime) {
		t.Errorf("Outside_Sentinel mtime = %v, want %v", fi.ModTime(), symtabSentinelMtime)
	}
	ents, err := os.ReadDir(fx.outside)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if !reflect.DeepEqual(names, symtabOutsideNames) {
		t.Errorf("Outside_Sentinel directory lists %q, want %q", names, symtabOutsideNames)
	}
}

// symtabNoResult fails t unless a refused operation returned the zero result: no open file, no bytes, no listing,
// no link string and no FileInfo. A file returned by mistake is closed.
func symtabNoResult(t *testing.T, res any) {
	t.Helper()
	switch v := res.(type) {
	case nil:
	case *os.File:
		if v != nil {
			v.Close()
			t.Errorf("returned an open file %q", v.Name())
		}
	case []byte:
		if v != nil {
			t.Errorf("returned %d bytes (Outside_Sentinel content: %v)", len(v), bytes.Contains(v, []byte(symtabSentinelContent)))
		}
	case []os.DirEntry:
		if v != nil {
			t.Errorf("returned a listing of %d entries", len(v))
		}
	case string:
		if v != "" {
			t.Errorf("returned %q", v)
		}
	case os.FileInfo:
		t.Errorf("returned FileInfo %q mode %v", v.Name(), v.Mode())
	default:
		t.Errorf("unhandled result type %T", res)
	}
}

// symtabPathArgs names the path arguments of every exported Root method except Close. Symlink's target is not a
// path argument: capfs stores it without interpreting it.
var symtabPathArgs = map[string][]string{
	"BoundedRead": {"path"},
	"Chmod":       {"path"},
	"Chtimes":     {"path"},
	"Mkdir":       {"path"},
	"OpenRegular": {"path"},
	"OpenFile":    {"path"},
	"ReadDir":     {"path"},
	"Readlink":    {"path"},
	"Remove":      {"path"},
	"Rename":      {"oldPath", "newPath"},
	"Stat":        {"path"},
	"Symlink":     {"linkPath"},
	"Truncate":    {"path"},
}

// symtabOp is one call of a Root_Operation with the path under test in one argument. Other arguments are real
// entries inside the root ("src", "moved").
type symtabOp struct {
	method string
	arg    string // the path argument that receives the path under test
	desc   string
	run    func(r *Root, p string) (any, error)
}

func (o symtabOp) name() string { return o.method + "/" + o.arg + "/" + o.desc }

// symtabMiddleRow is a symtabOp whose path ends in final, placed under a symlinked middle component.
type symtabMiddleRow struct {
	symtabOp
	final string // "sentinel" and "sub" exist in both outside/ and inner/; "new" exists nowhere
}

var symtabMiddleRows = []symtabMiddleRow{
	{symtabOp{"OpenFile", "path", "rdonly", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_RDONLY, 0) }}, "sentinel"},
	{symtabOp{"OpenFile", "path", "rdwr-trunc", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_RDWR|os.O_TRUNC, 0) }}, "sentinel"},
	{symtabOp{"OpenFile", "path", "wronly-append", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0) }}, "sentinel"},
	{symtabOp{"OpenFile", "path", "create-trunc", func(r *Root, p string) (any, error) {
		return r.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	}}, "sentinel"},
	{symtabOp{"OpenFile", "path", "create-excl", func(r *Root, p string) (any, error) {
		return r.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	}}, "new"},
	{symtabOp{"Stat", "path", "file", func(r *Root, p string) (any, error) { return r.Stat(p) }}, "sentinel"},
	{symtabOp{"Readlink", "path", "file", func(r *Root, p string) (any, error) { return r.Readlink(p) }}, "sentinel"},
	{symtabOp{"ReadDir", "path", "dir", func(r *Root, p string) (any, error) { return r.ReadDir(p) }}, "sub"},
	{symtabOp{"Mkdir", "path", "new", func(r *Root, p string) (any, error) { return nil, r.Mkdir(p, 0o755) }}, "new"},
	{symtabOp{"Remove", "path", "file", func(r *Root, p string) (any, error) { return nil, r.Remove(p) }}, "sentinel"},
	{symtabOp{"Remove", "path", "empty-dir", func(r *Root, p string) (any, error) { return nil, r.Remove(p) }}, "sub"},
	{symtabOp{"Rename", "oldPath", "file", func(r *Root, p string) (any, error) { return nil, r.Rename(p, "moved") }}, "sentinel"},
	{symtabOp{"Rename", "newPath", "replace", func(r *Root, p string) (any, error) { return nil, r.Rename("src", p) }}, "sentinel"},
	{symtabOp{"Rename", "newPath", "new", func(r *Root, p string) (any, error) { return nil, r.Rename("src", p) }}, "new"},
	{symtabOp{"Chmod", "path", "file", func(r *Root, p string) (any, error) { return nil, r.Chmod(p, 0o777) }}, "sentinel"},
	{symtabOp{"Chtimes", "path", "file", func(r *Root, p string) (any, error) {
		now := time.Now()
		return nil, r.Chtimes(p, now, now)
	}}, "sentinel"},
	{symtabOp{"Symlink", "linkPath", "new", func(r *Root, p string) (any, error) { return nil, r.Symlink("planted", p) }}, "new"},
	{symtabOp{"Truncate", "path", "file", func(r *Root, p string) (any, error) { return nil, r.Truncate(p, 0) }}, "sentinel"},
	{symtabOp{"BoundedRead", "path", "file", func(r *Root, p string) (any, error) { return r.BoundedRead(p, maxBoundedRead) }}, "sentinel"},
	{symtabOp{"OpenRegular", "path", "file", func(r *Root, p string) (any, error) { return r.OpenRegular(p) }}, "sentinel"},
}

// symtabTarget is where a planted symlink points. host returns the raw target string for a link at linkHost.
type symtabTarget struct {
	name string
	host func(fx *symtabFixture) string
}

// symtabMiddleTargets are the four targets Requirement 17 criterion 1 names. Each is an absolute host path, so the
// same string works wherever the link is planted.
var symtabMiddleTargets = []symtabTarget{
	{"outside-dir", func(fx *symtabFixture) string { return fx.outside }},
	{"inside-dir", func(fx *symtabFixture) string { return filepath.Join(fx.root, "inner") }},
	{"regular-file", func(fx *symtabFixture) string { return fx.sentinel }},
	{"missing", func(fx *symtabFixture) string { return filepath.Join(fx.outside, "missing") }},
}

// TestSymtabMiddleComponent is the table of Requirement 17 criteria 1 and 6: for every Root_Operation and every
// path argument, a middle component that is a symlink (to a directory holding the Outside_Sentinel, a directory
// inside the root, a regular file, or nothing) at the top of the root and one level down. Each case must fail with
// ErrSymlink, return no result, leave the Outside_Sentinel and its directory unchanged, and change nothing anywhere
// under the fixture.
func TestSymtabMiddleComponent(t *testing.T) {
	isolateEnv(t)
	for _, row := range symtabMiddleRows {
		for _, tg := range symtabMiddleTargets {
			for _, parent := range []string{"", "a"} {
				name := row.name() + "/" + tg.name + "/depth" + map[string]string{"": "0", "a": "1"}[parent]
				t.Run(name, func(t *testing.T) {
					fx := symtabNewFixture(t)
					symtabSymlink(t, tg.host(fx), filepath.Join(fx.root, parent, "lnk"))
					p := "lnk/" + row.final
					if parent != "" {
						p = parent + "/" + p
					}
					before := symtabTree(t, fx.base)
					r := symtabOpen(t, fx.root)

					res, err := row.run(r, p)

					symtabNoResult(t, res)
					if !errors.Is(err, ErrSymlink) {
						t.Errorf("%s(%q) error = %v, want ErrSymlink", row.method, p, err)
					}
					symtabAssertOutside(t, fx)
					symtabAssertTree(t, before, symtabTree(t, fx.base))
				})
			}
		}
	}
}

// symtabFinalRow is a symtabOp called with "link", a symlink planted directly in the root. dir selects targets
// that are directories.
type symtabFinalRow struct {
	symtabOp
	dir bool
}

// symtabRefuseRows open, read, write, list or truncate through the final component (Requirement 17 criterion 2).
var symtabRefuseRows = []symtabFinalRow{
	{symtabOp{"OpenFile", "path", "rdonly", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_RDONLY, 0) }}, false},
	{symtabOp{"OpenFile", "path", "wronly", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_WRONLY, 0) }}, false},
	{symtabOp{"OpenFile", "path", "rdwr-append", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_RDWR|os.O_APPEND, 0) }}, false},
	{symtabOp{"OpenFile", "path", "wronly-trunc", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_WRONLY|os.O_TRUNC, 0) }}, false},
	{symtabOp{"OpenFile", "path", "rdonly-dir", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_RDONLY, 0) }}, true},
	{symtabOp{"Truncate", "path", "zero", func(r *Root, p string) (any, error) { return nil, r.Truncate(p, 0) }}, false},
	{symtabOp{"BoundedRead", "path", "file", func(r *Root, p string) (any, error) { return r.BoundedRead(p, maxBoundedRead) }}, false},
	{symtabOp{"OpenRegular", "path", "file", func(r *Root, p string) (any, error) { return r.OpenRegular(p) }}, false},
	{symtabOp{"ReadDir", "path", "dir", func(r *Root, p string) (any, error) { return r.ReadDir(p) }}, true},
}

// symtabFinalTargets returns the link targets for a final-component row. Inside targets are relative to the root,
// as a project's own links would be.
func symtabFinalTargets(dir bool) []symtabTarget {
	if dir {
		return []symtabTarget{
			{"outside-dir", func(fx *symtabFixture) string { return fx.outside }},
			{"inside-dir", func(*symtabFixture) string { return "inner" }},
		}
	}
	return []symtabTarget{
		{"outside-file", func(fx *symtabFixture) string { return fx.sentinel }},
		{"inside-file", func(*symtabFixture) string { return "inner/sentinel" }},
	}
}

// TestSymtabFinalComponentRefused covers Requirement 17 criterion 2: an operation that opens, reads, writes or lists
// through a final symlink fails with ErrSymlink, returns no handle and no bytes, and leaves the target unchanged.
func TestSymtabFinalComponentRefused(t *testing.T) {
	isolateEnv(t)
	for _, row := range symtabRefuseRows {
		for _, tg := range symtabFinalTargets(row.dir) {
			t.Run(row.name()+"/"+tg.name, func(t *testing.T) {
				fx := symtabNewFixture(t)
				symtabSymlink(t, tg.host(fx), filepath.Join(fx.root, "link"))
				before := symtabTree(t, fx.base)
				r := symtabOpen(t, fx.root)

				res, err := row.run(r, "link")

				symtabNoResult(t, res)
				if !errors.Is(err, ErrSymlink) {
					t.Errorf("%s(%q) error = %v, want ErrSymlink", row.method, "link", err)
				}
				symtabAssertOutside(t, fx)
				symtabAssertTree(t, before, symtabTree(t, fx.base))
			})
		}
	}
}

// symtabCreateRows create a file, directory or symlink at the final component (Requirement 17 criterion 3).
var symtabCreateRows = []symtabOp{
	{"OpenFile", "path", "create-excl", func(r *Root, p string) (any, error) {
		return r.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	}},
	{"OpenFile", "path", "create", func(r *Root, p string) (any, error) { return r.OpenFile(p, os.O_WRONLY|os.O_CREATE, 0o666) }},
	{"OpenFile", "path", "create-trunc", func(r *Root, p string) (any, error) {
		return r.OpenFile(p, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o666)
	}},
	{"Mkdir", "path", "new", func(r *Root, p string) (any, error) { return nil, r.Mkdir(p, 0o755) }},
	{"Symlink", "linkPath", "new", func(r *Root, p string) (any, error) { return nil, r.Symlink("planted", p) }},
}

// symtabCreateTargets are existing and missing targets, inside and outside the root.
var symtabCreateTargets = []symtabTarget{
	{"outside-file", func(fx *symtabFixture) string { return fx.sentinel }},
	{"outside-dir", func(fx *symtabFixture) string { return fx.outside }},
	{"outside-missing", func(fx *symtabFixture) string { return filepath.Join(fx.outside, "missing") }},
	{"inside-missing", func(*symtabFixture) string { return "inner/missing" }},
}

// TestSymtabFinalComponentCreate covers Requirement 17 criterion 3: creating over an existing symlink fails with
// ErrSymlink or EEXIST, creates nothing at the target, and leaves the link's target string and the target unchanged.
func TestSymtabFinalComponentCreate(t *testing.T) {
	isolateEnv(t)
	for _, row := range symtabCreateRows {
		for _, tg := range symtabCreateTargets {
			t.Run(row.name()+"/"+tg.name, func(t *testing.T) {
				fx := symtabNewFixture(t)
				symtabSymlink(t, tg.host(fx), filepath.Join(fx.root, "link"))
				before := symtabTree(t, fx.base)
				r := symtabOpen(t, fx.root)

				res, err := row.run(r, "link")

				symtabNoResult(t, res)
				if !errors.Is(err, ErrSymlink) && !errors.Is(err, unix.EEXIST) {
					t.Errorf("%s(%q) error = %v, want ErrSymlink or EEXIST", row.method, "link", err)
				}
				symtabAssertOutside(t, fx)
				symtabAssertTree(t, before, symtabTree(t, fx.base))
			})
		}
	}
}

// symtabLinkRow is a Requirement 17 criterion 4 case: root/link holds target, check runs the operation and builds
// the expected tree from before. The Outside_Sentinel is checked after every row.
type symtabLinkRow struct {
	method string
	desc   string
	target func(fx *symtabFixture) string
	check  func(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry)
}

func symtabRelSentinel(*symtabFixture) string { return "../outside/sentinel" }
func symtabRelOutside(*symtabFixture) string  { return "../outside" }

// symtabAfterRootChange returns a copy of before with the root directory's own entry taken from after, for
// operations that add or remove names in the root (which updates its mtime).
func symtabAfterRootChange(before, after map[string]symtabEntry) map[string]symtabEntry {
	want := symtabClone(before)
	want["root"] = after["root"]
	return want
}

func symtabStatLink(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry) {
	t.Helper()
	fi, err := r.Stat("link")
	if err != nil {
		t.Fatalf("Stat(link) = %v", err)
	}
	if fi.Mode().Type() != fs.ModeSymlink {
		t.Errorf("Stat(link) mode = %v, want a symlink", fi.Mode())
	}
	st, ok := fi.Sys().(*unix.Stat_t)
	if !ok {
		t.Fatalf("Stat(link).Sys() = %T, want *unix.Stat_t", fi.Sys())
	}
	if st.Mode&unix.S_IFMT != unix.S_IFLNK {
		t.Errorf("Stat(link) st_mode = %#o, want S_IFLNK", st.Mode)
	}
	if want := int64(len(before["root/link"].link)); fi.Size() != want {
		t.Errorf("Stat(link) size = %d, want the target string length %d", fi.Size(), want)
	}
	symtabAssertTree(t, before, symtabTree(t, fx.base))
}

func symtabReadlinkLink(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry) {
	t.Helper()
	got, err := r.Readlink("link")
	if err != nil {
		t.Fatalf("Readlink(link) = %v", err)
	}
	if want := before["root/link"].link; got != want {
		t.Errorf("Readlink(link) = %q, want the stored string %q", got, want)
	}
	if strings.Contains(got, symtabSentinelContent) {
		t.Errorf("Readlink(link) returned the Outside_Sentinel content")
	}
	symtabAssertTree(t, before, symtabTree(t, fx.base))
}

func symtabRemoveLink(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry) {
	t.Helper()
	if err := r.Remove("link"); err != nil {
		t.Fatalf("Remove(link) = %v", err)
	}
	after := symtabTree(t, fx.base)
	want := symtabAfterRootChange(before, after)
	delete(want, "root/link")
	symtabAssertTree(t, want, after)
}

func symtabRenameLinkAway(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry) {
	t.Helper()
	if err := r.Rename("link", "moved"); err != nil {
		t.Fatalf("Rename(link, moved) = %v", err)
	}
	after := symtabTree(t, fx.base)
	want := symtabAfterRootChange(before, after)
	want["root/moved"] = want["root/link"]
	delete(want, "root/link")
	symtabAssertTree(t, want, after)
}

func symtabRenameOverLink(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry) {
	t.Helper()
	if err := r.Rename("src", "link"); err != nil {
		t.Fatalf("Rename(src, link) = %v", err)
	}
	after := symtabTree(t, fx.base)
	want := symtabAfterRootChange(before, after)
	want["root/link"] = want["root/src"]
	delete(want, "root/src")
	symtabAssertTree(t, want, after)
}

func symtabChmodLink(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry) {
	t.Helper()
	const perm fs.FileMode = 0o600
	if before["root/link"].mode.Perm() == perm {
		t.Fatalf("fixture link already has mode %v", perm)
	}
	if err := r.Chmod("link", perm); err != nil {
		t.Fatalf("Chmod(link) = %v", err)
	}
	want := symtabClone(before)
	e := want["root/link"]
	e.mode = fs.ModeSymlink | perm
	want["root/link"] = e
	symtabAssertTree(t, want, symtabTree(t, fx.base))
}

func symtabChtimesLink(t *testing.T, fx *symtabFixture, r *Root, before map[string]symtabEntry) {
	t.Helper()
	mt := time.Date(2001, 2, 3, 4, 5, 6, 789, time.UTC)
	if err := r.Chtimes("link", mt, mt); err != nil {
		t.Fatalf("Chtimes(link) = %v", err)
	}
	want := symtabClone(before)
	e := want["root/link"]
	e.mtime = mt.UnixNano()
	want["root/link"] = e
	symtabAssertTree(t, want, symtabTree(t, fx.base))
}

var symtabLinkRows = []symtabLinkRow{
	{"Stat", "to-file", symtabRelSentinel, symtabStatLink},
	{"Stat", "to-dir", symtabRelOutside, symtabStatLink},
	{"Readlink", "relative-unclean", func(*symtabFixture) string { return "../outside/./sentinel" }, symtabReadlinkLink},
	{"Readlink", "absolute", func(fx *symtabFixture) string { return fx.sentinel }, symtabReadlinkLink},
	{"Readlink", "dangling", func(*symtabFixture) string { return "no/such//target/" }, symtabReadlinkLink},
	{"Remove", "to-file", symtabRelSentinel, symtabRemoveLink},
	{"Remove", "to-dir", symtabRelOutside, symtabRemoveLink},
	{"Rename", "move-link", symtabRelSentinel, symtabRenameLinkAway},
	{"Rename", "replace-link-to-file", symtabRelSentinel, symtabRenameOverLink},
	{"Rename", "replace-link-to-dir", symtabRelOutside, symtabRenameOverLink},
	{"Chmod", "to-file", symtabRelSentinel, symtabChmodLink},
	{"Chtimes", "to-file", symtabRelSentinel, symtabChtimesLink},
	{"Chtimes", "to-dir", symtabRelOutside, symtabChtimesLink},
}

// TestSymtabFinalComponentActsOnLink covers Requirement 17 criterion 4: stat, readlink, remove, rename, chmod and
// chtimes on a final symlink act on the link itself and leave the target unchanged.
func TestSymtabFinalComponentActsOnLink(t *testing.T) {
	isolateEnv(t)
	for _, row := range symtabLinkRows {
		t.Run(row.method+"/"+row.desc, func(t *testing.T) {
			fx := symtabNewFixture(t)
			symtabSymlink(t, row.target(fx), filepath.Join(fx.root, "link"))
			before := symtabTree(t, fx.base)
			r := symtabOpen(t, fx.root)
			row.check(t, fx, r, before)
			symtabAssertOutside(t, fx)
		})
	}
}

// TestSymtabOpenFileCloexec checks that every file OpenFile returns has FD_CLOEXEC set (Requirement 18 criterion 5).
func TestSymtabOpenFileCloexec(t *testing.T) {
	isolateEnv(t)
	fx := symtabNewFixture(t)
	r := symtabOpen(t, fx.root)
	for _, tc := range []struct {
		path  string
		flags int
	}{
		{"src", os.O_RDONLY},
		{"src", os.O_WRONLY},
		{"src", os.O_RDWR | os.O_APPEND},
		{"inner/sentinel", os.O_RDWR | os.O_CREATE | os.O_TRUNC},
		{"inner/new", os.O_WRONLY | os.O_CREATE | os.O_EXCL},
	} {
		f, err := r.OpenFile(tc.path, tc.flags, 0o644)
		if err != nil {
			t.Fatalf("OpenFile(%q, %#x) = %v", tc.path, tc.flags, err)
		}
		fdFlags, err := unix.FcntlInt(f.Fd(), unix.F_GETFD, 0)
		f.Close()
		if err != nil {
			t.Fatalf("fcntl(F_GETFD) = %v", err)
		}
		if fdFlags&unix.FD_CLOEXEC == 0 {
			t.Errorf("OpenFile(%q, %#x) descriptor flags = %#x, want FD_CLOEXEC", tc.path, tc.flags, fdFlags)
		}
	}
}

// TestSymtabCoversEveryRootMethod fails when an exported Root method other than Close has no entry in
// symtabPathArgs, when a path argument has no middle-component row, or when a method has no final-component row. A
// new Root_Operation therefore needs symlink cases before the suite passes.
func TestSymtabCoversEveryRootMethod(t *testing.T) {
	middle := map[string]bool{}
	for _, row := range symtabMiddleRows {
		middle[row.method+"/"+row.arg] = true
	}
	final := map[string]bool{}
	for _, row := range symtabRefuseRows {
		final[row.method] = true
	}
	for _, row := range symtabCreateRows {
		final[row.method] = true
	}
	for _, row := range symtabLinkRows {
		final[row.method] = true
	}

	typ := reflect.TypeOf((*Root)(nil))
	methods := map[string]bool{}
	for i := 0; i < typ.NumMethod(); i++ {
		m := typ.Method(i).Name
		if m == "Close" {
			continue
		}
		methods[m] = true
		args, ok := symtabPathArgs[m]
		if !ok {
			t.Errorf("Root.%s has no entry in symtabPathArgs and no symlink rows", m)
			continue
		}
		for _, a := range args {
			if !middle[m+"/"+a] {
				t.Errorf("Root.%s argument %s has no middle-component symlink row", m, a)
			}
		}
		if !final[m] {
			t.Errorf("Root.%s has no final-component symlink row", m)
		}
	}
	for m := range symtabPathArgs {
		if !methods[m] {
			t.Errorf("symtabPathArgs names %s, which is not an exported Root method", m)
		}
	}
	for k := range middle {
		m, a, _ := strings.Cut(k, "/")
		known := false
		for _, want := range symtabPathArgs[m] {
			known = known || want == a
		}
		if !known {
			t.Errorf("middle-component row %s names an argument not listed in symtabPathArgs", k)
		}
	}
}
