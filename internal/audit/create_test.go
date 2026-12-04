package audit

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Tests of Create (Requirement 4). The tests that the Security_Rule_Register names:
//
//	Requirement 4 criterion 1, mode 0600:    TestCreateNewFileModeUnderUmask
//	Requirement 4 criterion 3, O_EXCL:       TestCreateRefusesExistingEntry
//
// No test here calls t.Parallel: some change the process umask, and isolateEnv uses t.Setenv.

// crLogName is the name the Create tests give the log inside a fixture directory.
const crLogName = "audit.jsonl"

// crCurrentUmask returns the process umask without changing it.
func crCurrentUmask() int {
	mask := syscall.Umask(0)
	syscall.Umask(mask)
	return mask
}

// crWithUmask sets the process umask to mask, runs fn, and restores the previous umask on every way out of fn: a normal
// return, a t.Fatalf (which calls runtime.Goexit) and a panic.
func crWithUmask(mask int, fn func()) {
	old := syscall.Umask(mask)
	defer syscall.Umask(old)
	fn()
}

// crClose closes l and fails the test if the close fails.
func crClose(t *testing.T, l *Log) {
	t.Helper()
	if err := l.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
}

// crWrite writes a regular file with exactly the given permission bits, whatever the umask is.
func crWrite(t *testing.T, path, data string, perm fs.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, perm); err != nil {
		t.Fatal(err)
	}
}

// crEntry is what crSnapshot records about one entry of a tree: its type and permission bits, the size and bytes of a
// regular file, and the target of a symlink.
type crEntry struct {
	mode fs.FileMode
	size int64
	data string
	link string
}

// crSnapshot records every entry under root, root itself included (as "."). It never follows a symlink.
func crSnapshot(t *testing.T, root string) map[string]crEntry {
	t.Helper()
	snap := map[string]crEntry{}
	var visit func(rel string)
	visit = func(rel string) {
		full := filepath.Join(root, rel)
		info, err := os.Lstat(full)
		if err != nil {
			t.Fatalf("snapshot: %v", err)
		}
		e := crEntry{mode: info.Mode()}
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(full)
			if err != nil {
				t.Fatalf("snapshot: %v", err)
			}
			e.size, e.data = info.Size(), string(data)
		case info.Mode()&fs.ModeSymlink != 0:
			if e.link, err = os.Readlink(full); err != nil {
				t.Fatalf("snapshot: %v", err)
			}
		case info.IsDir():
			kids, err := os.ReadDir(full)
			if err != nil {
				t.Fatalf("snapshot: %v", err)
			}
			for _, k := range kids {
				visit(filepath.Join(rel, k.Name()))
			}
		}
		snap[rel] = e
	}
	visit(".")
	return snap
}

// crAssertSame fails for every entry that was created, removed or changed between two snapshots.
func crAssertSame(t *testing.T, before, after map[string]crEntry) {
	t.Helper()
	for _, p := range slices.Sorted(maps.Keys(before)) {
		a, ok := after[p]
		switch {
		case !ok:
			t.Errorf("%s was removed", p)
		case a != before[p]:
			t.Errorf("%s changed: before %+v, after %+v", p, before[p], a)
		}
	}
	for _, p := range slices.Sorted(maps.Keys(after)) {
		if _, ok := before[p]; !ok {
			t.Errorf("%s was created", p)
		}
	}
}

// crOpenFDs returns the number of entries in /dev/fd, which lists the open descriptors of this process. The descriptor
// that ReadDir itself opens is in every count, so two counts compare.
func crOpenFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatalf("list /dev/fd: %v", err)
	}
	return len(entries)
}

// Requirement 4 criteria 1 and 2.
func TestCreateNewFileModeUnderUmask(t *testing.T) {
	isolateEnv(t)
	orig := crCurrentUmask()
	t.Cleanup(func() {
		if got := crCurrentUmask(); got != orig {
			syscall.Umask(orig)
			t.Errorf("the umask is %#o after the test, want the original %#o", got, orig)
		}
	})

	for _, tc := range []struct {
		name  string
		umask int
	}{
		{"umask 022", 0o022},
		{"umask 077", 0o077},
		{"umask 000", 0o000}, // 0600 is requested "before the umask applies", so an empty umask shows it whole
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), crLogName)
			var l *Log
			var err error
			crWithUmask(tc.umask, func() { l, err = Create(path) })
			if err != nil {
				t.Fatalf("Create(%q) = %v, want nil", path, err)
			}
			if l == nil {
				t.Fatal("Create returned a nil Log and a nil error")
			}

			info, lerr := os.Lstat(path)
			if lerr != nil {
				t.Fatal(lerr)
			}
			if !info.Mode().IsRegular() {
				t.Errorf("mode = %v, want a regular file", info.Mode())
			}
			if info.Size() != 0 {
				t.Errorf("size = %d, want 0 until the first Append", info.Size())
			}
			if got := info.Mode(); got != 0o600 {
				t.Errorf("mode = %v (%#o), want exactly 0600", got, uint32(got))
			}

			crClose(t, l)
			if info, err := os.Lstat(path); err != nil || info.Size() != 0 {
				t.Errorf("after Close with no Append: info=%v err=%v, want an empty file", info, err)
			}
		})
	}
}

// Requirement 4 criterion 1: O_WRONLY and O_APPEND. The descriptor cannot be read, and a record lands after bytes that
// another writer put at offset 0 and does not overwrite them.
func TestCreateOpensWriteOnlyAndAppend(t *testing.T) {
	isolateEnv(t)
	path := filepath.Join(t.TempDir(), crLogName)
	l, err := Create(path)
	if err != nil {
		t.Fatalf("Create = %v", err)
	}
	defer crClose(t, l)

	f, ok := l.f.(*os.File)
	if !ok {
		t.Fatalf("Create's file is a %T, want *os.File", l.f)
	}
	if _, err := f.Read(make([]byte, 1)); !errors.Is(err, syscall.EBADF) {
		t.Errorf("Read on the log's descriptor = %v, want EBADF (O_WRONLY)", err)
	}

	const other = "written by another writer\n"
	crWrite(t, path, other, 0o600)
	if err := l.Append(Record{Time: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), Decision: DecisionAllow}); err != nil {
		t.Fatalf("Append = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte(other)) || len(data) <= len(other) {
		t.Errorf("file = %q, want %q kept and a record after it (O_APPEND)", data, other)
	}
}

// Requirement 4 criteria 3, 5 and 7, and Requirement 23 criterion 5: an entry of any type at the path gives a nil Log
// and fs.ErrExist, the entry is unchanged, and nothing is created, at a dangling symlink's target or anywhere else.
func TestCreateRefusesExistingEntry(t *testing.T) {
	isolateEnv(t)
	tests := []struct {
		name   string
		setup  func(t *testing.T, dir, path string)
		absent []string // names in dir that must not exist after the call
	}{
		{"regular file", func(t *testing.T, dir, path string) {
			crWrite(t, path, "existing log bytes\n", 0o640)
		}, nil},
		{"directory", func(t *testing.T, dir, path string) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			crWrite(t, filepath.Join(path, "child.txt"), "child bytes\n", 0o640)
			if err := os.Chmod(path, 0o750); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"symlink to an existing file", func(t *testing.T, dir, path string) {
			real := filepath.Join(dir, "real.txt")
			crWrite(t, real, "real file bytes\n", 0o640)
			if err := os.Symlink(real, path); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"symlink to a missing target", func(t *testing.T, dir, path string) {
			if err := os.Symlink(filepath.Join(dir, "missing-target"), path); err != nil {
				t.Fatal(err)
			}
		}, []string{"missing-target"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, crLogName)
			tc.setup(t, dir, path)
			before := crSnapshot(t, dir)

			l, err := Create(path)

			if l != nil {
				t.Errorf("Create returned a non-nil Log for an existing entry")
				crClose(t, l)
			}
			if !errors.Is(err, fs.ErrExist) {
				t.Errorf("Create error = %v, want errors.Is(err, fs.ErrExist)", err)
			}
			crAssertSame(t, before, crSnapshot(t, dir))
			for _, name := range tc.absent {
				if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("Lstat(%s) = %v, want fs.ErrNotExist: Create made a file at the symlink's target", name, err)
				}
			}
		})
	}
}

// Requirement 4 criterion 4, and Requirement 23 criterion 5: an open that fails for a reason other than an existing
// entry gives a nil Log, an error that wraps the operating-system error, nothing created, and no descriptor held.
func TestCreateOpenFailureWrapsCauseAndLeaksNoDescriptor(t *testing.T) {
	isolateEnv(t)
	tests := []struct {
		name  string
		setup func(t *testing.T, dir string) (path string)
		want  error
	}{
		{"missing parent directory", func(t *testing.T, dir string) string {
			return filepath.Join(dir, "no-such-dir", crLogName)
		}, fs.ErrNotExist},
		{"parent is a regular file", func(t *testing.T, dir string) string {
			crWrite(t, filepath.Join(dir, "plain"), "not a directory\n", 0o600)
			return filepath.Join(dir, "plain", crLogName)
		}, syscall.ENOTDIR},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := tc.setup(t, dir)
			before := crSnapshot(t, dir)

			check := func() {
				t.Helper()
				l, err := Create(path)
				if l != nil {
					t.Errorf("Create returned a non-nil Log for a failed open")
					crClose(t, l)
				}
				if !errors.Is(err, tc.want) {
					t.Errorf("Create error = %v, want errors.Is(err, %v)", err, tc.want)
				}
				if errors.Is(err, fs.ErrExist) {
					t.Errorf("Create error = %v, which reports an existing entry; none exists", err)
				}
				var pe *fs.PathError
				if !errors.As(err, &pe) || pe.Path != path {
					t.Errorf("Create error = %v, want it to wrap the *fs.PathError for %q", err, path)
				}
			}

			check()          // warm up anything the first call initialises
			_ = crOpenFDs(t) // and the first directory listing
			fdsBefore := crOpenFDs(t)
			const calls = 25
			for i := 0; i < calls; i++ {
				check()
			}
			if fdsAfter := crOpenFDs(t); fdsAfter != fdsBefore {
				t.Errorf("/dev/fd holds %d entries before %d failed Create calls and %d after, want the same", fdsBefore, calls, fdsAfter)
			}
			crAssertSame(t, before, crSnapshot(t, dir))
		})
	}
}

// The descriptor count above is only evidence if the count can change: one open descriptor must show.
func TestCreateDescriptorCountSeesAnOpenDescriptor(t *testing.T) {
	isolateEnv(t)
	_ = crOpenFDs(t)
	before := crOpenFDs(t)
	l, err := Create(filepath.Join(t.TempDir(), crLogName))
	if err != nil {
		t.Fatal(err)
	}
	if got := crOpenFDs(t); got != before+1 {
		t.Errorf("/dev/fd holds %d entries with the log open, want %d", got, before+1)
	}
	crClose(t, l)
	if got := crOpenFDs(t); got != before {
		t.Errorf("/dev/fd holds %d entries after Close, want %d", got, before)
	}
}

// crCreateBannedCalls are the functions of package os that look at a path. Create must not call or name any of them:
// the single OpenFile call decides (Requirement 4 criterion 5).
var crCreateBannedCalls = setOf("Stat", "Lstat", "Readlink")

// crCreateViolations parses the given source files (name to text) and reports, for the function Create declared in
// them, every use of a banned os function, any count of os.OpenFile other than exactly one, a dot import of os (which
// would hide the calls), and a count of Create declarations other than one. A reference counts as well as a call, so
// "check := os.Stat" does not get past it. Calls inside a closure in Create count too.
func crCreateViolations(files map[string]string) []string {
	var out []string
	fset := token.NewFileSet()
	declared := 0
	for _, name := range slices.Sorted(maps.Keys(files)) {
		f, err := parser.ParseFile(fset, name, files[name], 0)
		if err != nil {
			out = append(out, fmt.Sprintf("%s: parse: %v", name, err))
			continue
		}
		osNames := map[string]bool{}
		dotOS := false
		for _, imp := range f.Imports {
			if p, err := strconv.Unquote(imp.Path.Value); err != nil || p != "os" {
				continue
			}
			switch {
			case imp.Name == nil:
				osNames["os"] = true
			case imp.Name.Name == ".":
				dotOS = true
			default:
				osNames[imp.Name.Name] = true
			}
		}
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Name.Name != "Create" {
				continue
			}
			declared++
			if dotOS {
				out = append(out, fmt.Sprintf("%s: the file dot-imports os, which hides the calls of Create from this check", name))
			}
			openFile := 0
			ast.Inspect(fd, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if id, ok := sel.X.(*ast.Ident); ok && osNames[id.Name] {
					switch {
					case sel.Sel.Name == "OpenFile":
						openFile++
					case crCreateBannedCalls[sel.Sel.Name]:
						out = append(out, fmt.Sprintf("%s: Create uses os.%s, a check before the open", name, sel.Sel.Name))
					}
				}
				return true
			})
			if openFile != 1 {
				out = append(out, fmt.Sprintf("%s: Create uses os.OpenFile %d times, want exactly 1", name, openFile))
			}
		}
	}
	if declared != 1 {
		out = append(out, fmt.Sprintf("Create is declared %d times, want once", declared))
	}
	return out
}

// Requirement 4 criterion 5: the real package.
func TestCreateIsDecidedInOneOpenCall(t *testing.T) {
	isolateEnv(t)
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(src)
	}
	if len(files) == 0 {
		t.Fatal("no non-test .go files found in the package directory")
	}
	for _, v := range crCreateViolations(files) {
		t.Error(v)
	}
}

// The source check must be able to fail: each fixture below is one way to break criterion 5.
func TestCreateSourceCheckDetects(t *testing.T) {
	const create = `
func Create(path string) (*Log, error) {
	%s
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: create: %%w", err)
	}
	return newLog(f, 0), nil
}
`
	withExtra := func(extra string) string {
		return "package p\n\nimport (\n\t\"fmt\"\n\t\"os\"\n)\n" + fmt.Sprintf(create, extra)
	}
	tests := []struct {
		name string
		src  string
		want []string // substrings that must each appear in some violation; nil means no violation
	}{
		{"one OpenFile and nothing else", withExtra(""), nil},
		{"os.Stat before the open", withExtra(`if _, err := os.Stat(path); err == nil { return nil, fs.ErrExist }`), []string{"Create uses os.Stat"}},
		{"os.Lstat before the open", withExtra(`if _, err := os.Lstat(path); err == nil { return nil, fs.ErrExist }`), []string{"Create uses os.Lstat"}},
		{"os.Readlink before the open", withExtra(`_, _ = os.Readlink(path)`), []string{"Create uses os.Readlink"}},
		{"os.Stat named and not called", withExtra(`check := os.Stat; _ = check`), []string{"Create uses os.Stat"}},
		{"os.Stat inside a closure", withExtra(`func() { _, _ = os.Stat(path) }()`), []string{"Create uses os.Stat"}},
		{"a second OpenFile", withExtra(`_, _ = os.OpenFile(path, os.O_RDONLY, 0)`), []string{"os.OpenFile 2 times"}},
		{"a second OpenFile in a closure", withExtra(`probe := func() { _, _ = os.OpenFile(path, os.O_RDONLY, 0) }; probe()`), []string{"os.OpenFile 2 times"}},
		{"no OpenFile", "package p\n\nimport \"os\"\n\nfunc Create(path string) (*Log, error) {\n\tf, err := os.Create(path)\n\t_, _ = f, err\n\treturn nil, nil\n}\n",
			[]string{"os.OpenFile 0 times"}},
		{"renamed os import", "package p\n\nimport o \"os\"\n\nfunc Create(path string) (*Log, error) {\n\t_, _ = o.Lstat(path)\n\tf, err := o.OpenFile(path, 0, 0)\n\t_, _ = f, err\n\treturn nil, nil\n}\n",
			[]string{"Create uses os.Lstat"}},
		{"dot import of os", "package p\n\nimport . \"os\"\n\nfunc Create(path string) (*Log, error) {\n\t_, _ = Stat(path)\n\treturn nil, nil\n}\n",
			[]string{"dot-imports os"}},
		{"os.Stat in another function is not Create's", withExtra("") + "\nfunc other(p string) { _, _ = os.Stat(p) }\n", nil},
		{"a method named Create is not the function", withExtra("") + "\nfunc (t T) Create() { _, _ = os.Stat(\"x\"); _, _ = os.OpenFile(\"x\", 0, 0); _, _ = os.OpenFile(\"y\", 0, 0) }\n", nil},
		{"no Create function", "package p\n\nfunc New() {}\n", []string{"Create is declared 0 times"}},
		{"Create declared twice", withExtra("") + "\nfunc Create(path string) {}\n", []string{"Create is declared 2 times"}},
		{"unparsable fails closed", "package p\n\nfunc Create( {\n", []string{"parse"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := crCreateViolations(map[string]string{"a.go": tc.src})
			if tc.want == nil {
				if len(got) != 0 {
					t.Fatalf("violations = %q, want none", got)
				}
				return
			}
			joined := strings.Join(got, "\n")
			for _, w := range tc.want {
				if !strings.Contains(joined, w) {
					t.Errorf("violations = %q, want one containing %q", got, w)
				}
			}
		})
	}
}
