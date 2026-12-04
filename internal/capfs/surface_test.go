package capfs

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// reviewedSurface is the reviewed exported surface of capfs (Requirement 18 criterion 3). Keys name the entry,
// values hold its full declaration. It is the design's "internal/capfs exported surface" list, plus two groups the
// design does not spell out but which a caller can still reach:
//   - the exported sentinel variables, so a new exported var or const (a func-typed var in particular) cannot slip
//     in unreviewed;
//   - exported methods of unexported types. They are reachable by a type assertion on a returned interface value
//     (os.FileInfo, os.DirEntry, error, io.Reader), so a Link method there would be as callable as one on Root.
//
// A struct type lists only its exported and embedded fields, since an embedded field promotes its methods.
// Changing this list means reviewing the change against Requirement 18 criteria 1 and 2.
var reviewedSurface = map[string]string{
	// Sentinel errors (errors.go).
	"ErrEscapes":     "var ErrEscapes = errors.New(...)",
	"ErrInvalidPath": "var ErrInvalidPath = errors.New(...)",
	"ErrSymlink":     "var ErrSymlink = errors.New(...)",
	"ErrClosed":      "var ErrClosed = errors.New(...)",
	"ErrFlags":       "var ErrFlags = errors.New(...)",
	"ErrNotRegular":  "var ErrNotRegular = errors.New(...)",
	"ErrTooLarge":    "var ErrTooLarge = errors.New(...)",
	"ErrSelfTest":    "var ErrSelfTest = errors.New(...)",

	// Root and its operations.
	"Root":             "type Root struct{}",
	"Open":             "func Open(hostPath string) (*Root, error)",
	"Root.Close":       "func (*Root) Close() error",
	"Root.OpenFile":    "func (*Root) OpenFile(path string, flags int, perm os.FileMode) (*os.File, error)",
	"Root.BoundedRead": "func (*Root) BoundedRead(path string, max int64) ([]byte, error)",
	"Root.OpenRegular": "func (*Root) OpenRegular(path string) (*os.File, error)",
	"Root.Stat":        "func (*Root) Stat(path string) (os.FileInfo, error)",
	"Root.Readlink":    "func (*Root) Readlink(path string) (string, error)",
	"Root.ReadDir":     "func (*Root) ReadDir(path string) ([]os.DirEntry, error)",
	"Root.Mkdir":       "func (*Root) Mkdir(path string, perm os.FileMode) error",
	"Root.Remove":      "func (*Root) Remove(path string) error",
	"Root.Rename":      "func (*Root) Rename(oldPath, newPath string) error",
	"Root.Chmod":       "func (*Root) Chmod(path string, mode os.FileMode) error",
	"Root.Chtimes":     "func (*Root) Chtimes(path string, atime, mtime time.Time) error",
	"Root.Symlink":     "func (*Root) Symlink(target, linkPath string) error",
	"Root.Truncate":    "func (*Root) Truncate(path string, size int64) error",
	"SelfTest":         "func SelfTest() error",

	// Exported methods of unexported types, reachable through the interfaces the operations return.
	"fileInfo.Name":        "func (*fileInfo) Name() string",
	"fileInfo.Size":        "func (*fileInfo) Size() int64",
	"fileInfo.Mode":        "func (*fileInfo) Mode() os.FileMode",
	"fileInfo.ModTime":     "func (*fileInfo) ModTime() time.Time",
	"fileInfo.IsDir":       "func (*fileInfo) IsDir() bool",
	"fileInfo.Sys":         "func (*fileInfo) Sys() any",
	"dirEntry.Name":        "func (dirEntry) Name() string",
	"dirEntry.IsDir":       "func (dirEntry) IsDir() bool",
	"dirEntry.Type":        "func (dirEntry) Type() fs.FileMode",
	"dirEntry.Info":        "func (dirEntry) Info() (fs.FileInfo, error)",
	"fdReader.Read":        "func (fdReader) Read(p []byte) (int, error)",
	"selfTestError.Error":  "func (*selfTestError) Error() string",
	"selfTestError.Unwrap": "func (*selfTestError) Unwrap() []error",
}

// nonTestGoFiles returns the non-test .go files directly in dir, sorted. Build constraints are not evaluated, so
// files for every GOOS are included. A .go entry that is not a regular file fails closed, as does a directory with
// no non-test .go file (errNoNonTestFiles).
func nonTestGoFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("%s: not a regular file", name)
		}
		files = append(files, filepath.Join(dir, name))
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("%s: %w", dir, errNoNonTestFiles)
	}
	sort.Strings(files)
	return files, nil
}

// renderNode prints an AST node on one line, with runs of white space collapsed to one space.
func renderNode(fset *token.FileSet, n any) (string, error) {
	var b bytes.Buffer
	if err := printer.Fprint(&b, fset, n); err != nil {
		return "", err
	}
	return strings.Join(strings.Fields(b.String()), " "), nil
}

// receiverBase returns the type name of a method receiver: Root for *Root, T for T[K] or (*T).
func receiverBase(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		case *ast.Ident:
			return x.Name
		default:
			return ""
		}
	}
}

// renderValue prints a var or const initializer. A call keeps only its callee, so a sentinel's message text is not
// part of the surface; a function literal keeps only its signature.
func renderValue(fset *token.FileSet, e ast.Expr) (string, error) {
	switch x := e.(type) {
	case *ast.CallExpr:
		fn, err := renderNode(fset, x.Fun)
		return fn + "(...)", err
	case *ast.FuncLit:
		sig, err := renderNode(fset, x.Type)
		return sig + " {...}", err
	default:
		return renderNode(fset, e)
	}
}

// renderTypeParams prints a type parameter list as "[K comparable, V any]", or "" when there is none. go/printer
// does not print the type parameters of a bare *ast.FuncType, so they are rendered here.
func renderTypeParams(fset *token.FileSet, fl *ast.FieldList) (string, error) {
	if fl == nil || len(fl.List) == 0 {
		return "", nil
	}
	parts := make([]string, 0, len(fl.List))
	for _, f := range fl.List {
		typ, err := renderNode(fset, f.Type)
		if err != nil {
			return "", err
		}
		names := make([]string, 0, len(f.Names))
		for _, n := range f.Names {
			names = append(names, n.Name)
		}
		parts = append(parts, strings.Join(names, ", ")+" "+typ)
	}
	return "[" + strings.Join(parts, ", ") + "]", nil
}

// renderTypeSpec prints an exported type declaration. A struct shows only exported and embedded fields.
func renderTypeSpec(fset *token.FileSet, ts *ast.TypeSpec) (string, error) {
	tp, err := renderTypeParams(fset, ts.TypeParams)
	if err != nil {
		return "", err
	}
	head := "type " + ts.Name.Name + tp
	if ts.Assign.IsValid() {
		head += " ="
	}
	st, ok := ts.Type.(*ast.StructType)
	if !ok {
		body, err := renderNode(fset, ts.Type)
		return head + " " + body, err
	}
	var fields []string
	for _, f := range st.Fields.List {
		typ, err := renderNode(fset, f.Type)
		if err != nil {
			return "", err
		}
		if len(f.Names) == 0 {
			fields = append(fields, typ)
			continue
		}
		for _, n := range f.Names {
			if n.IsExported() {
				fields = append(fields, n.Name+" "+typ)
			}
		}
	}
	return head + " struct{" + strings.Join(fields, "; ") + "}", nil
}

// exportedSurface parses every non-test .go file in dir, whatever its build constraints, and returns the package's
// exported surface keyed as in reviewedSurface: exported functions, exported methods (on any receiver type),
// exported types, and exported vars and consts. When files for different build targets declare the same key, the
// distinct declarations are joined with " | ". A read or parse failure is an error (fail closed).
func exportedSurface(dir string) (map[string]string, error) {
	files, err := nonTestGoFiles(dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	decls := map[string]map[string]bool{}
	add := func(key, sig string) {
		if decls[key] == nil {
			decls[key] = map[string]bool{}
		}
		decls[key][sig] = true
	}
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse: %w", err)
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				if !d.Name.IsExported() {
					continue
				}
				ft, err := renderNode(fset, d.Type)
				if err != nil {
					return nil, err
				}
				tp, err := renderTypeParams(fset, d.Type.TypeParams)
				if err != nil {
					return nil, err
				}
				rest := tp + strings.TrimPrefix(strings.TrimPrefix(ft, "func"+tp), "func")
				if d.Recv == nil {
					add(d.Name.Name, "func "+d.Name.Name+rest)
					continue
				}
				if len(d.Recv.List) != 1 {
					return nil, fmt.Errorf("%s: method %s has %d receivers", filepath.Base(file), d.Name.Name, len(d.Recv.List))
				}
				base := receiverBase(d.Recv.List[0].Type)
				if base == "" {
					return nil, fmt.Errorf("%s: method %s: unrecognised receiver", filepath.Base(file), d.Name.Name)
				}
				recv, err := renderNode(fset, d.Recv.List[0].Type)
				if err != nil {
					return nil, err
				}
				add(base+"."+d.Name.Name, "func ("+recv+") "+d.Name.Name+rest)
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						sig, err := renderTypeSpec(fset, s)
						if err != nil {
							return nil, err
						}
						add(s.Name.Name, sig)
					case *ast.ValueSpec:
						for i, n := range s.Names {
							if !n.IsExported() {
								continue
							}
							sig := d.Tok.String() + " " + n.Name
							if s.Type != nil {
								typ, err := renderNode(fset, s.Type)
								if err != nil {
									return nil, err
								}
								sig += " " + typ
							}
							var v ast.Expr
							switch {
							case len(s.Values) == len(s.Names):
								v = s.Values[i]
							case len(s.Values) == 1:
								v = s.Values[0]
							}
							if v != nil {
								val, err := renderValue(fset, v)
								if err != nil {
									return nil, err
								}
								sig += " = " + val
							}
							add(n.Name, sig)
						}
					}
				}
			}
		}
	}
	out := make(map[string]string, len(decls))
	for key, sigs := range decls {
		list := make([]string, 0, len(sigs))
		for s := range sigs {
			list = append(list, s)
		}
		sort.Strings(list)
		out[key] = strings.Join(list, " | ")
	}
	return out, nil
}

// diffSurface returns one line per differing entry, sorted: added, removed, or changed (with both declarations).
func diffSurface(got, want map[string]string) []string {
	var diffs []string
	for k, g := range got {
		w, ok := want[k]
		switch {
		case !ok:
			diffs = append(diffs, fmt.Sprintf("added %s: %s", k, g))
		case g != w:
			diffs = append(diffs, fmt.Sprintf("changed %s: got %q, reviewed %q", k, g, w))
		}
	}
	for k, w := range want {
		if _, ok := got[k]; !ok {
			diffs = append(diffs, fmt.Sprintf("removed %s: %s", k, w))
		}
	}
	sort.Strings(diffs)
	return diffs
}

// TestSurface holds the capfs exported surface to the reviewed list (Requirements 18.1, 18.3).
func TestSurface(t *testing.T) {
	got, err := exportedSurface(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range diffSurface(got, reviewedSurface) {
		t.Errorf("capfs surface differs from the reviewed list: %s", d)
	}
}

// writeFixture writes files into a fresh temporary directory and returns it.
func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// realSources returns the non-test sources of this package by file name, so subtests can plant a violation in a
// copy of the real package and check it against the real reviewed list.
func realSources(t *testing.T) map[string]string {
	t.Helper()
	files, err := nonTestGoFiles(".")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(f)] = string(b)
	}
	return out
}

// TestSurfaceDetects shows the surface test fails, naming the entry, for each kind of drift ("a passing test must
// be able to fail").
func TestSurfaceDetects(t *testing.T) {
	srcs := realSources(t)

	t.Run("unchanged copy passes", func(t *testing.T) {
		got, err := exportedSurface(writeFixture(t, srcs))
		if err != nil {
			t.Fatal(err)
		}
		if d := diffSurface(got, reviewedSurface); len(d) != 0 {
			t.Fatalf("diffs = %q, want none", d)
		}
	})

	const header = "package capfs\n\nimport \"golang.org/x/sys/unix\"\n\n"
	edit := func(t *testing.T, file, old, repl string) map[string]string {
		t.Helper()
		src, ok := srcs[file]
		if !ok || !strings.Contains(src, old) {
			t.Fatalf("%s does not contain %q", file, old)
		}
		files := map[string]string{}
		for k, v := range srcs {
			files[k] = v
		}
		files[file] = strings.Replace(src, old, repl, 1)
		return files
	}
	plant := func(name, src string) map[string]string {
		files := map[string]string{}
		for k, v := range srcs {
			files[k] = v
		}
		files[name] = src
		return files
	}
	without := func(name string) map[string]string {
		files := map[string]string{}
		for k, v := range srcs {
			if k != name {
				files[k] = v
			}
		}
		return files
	}

	tests := []struct {
		name  string
		files func(t *testing.T) map[string]string
		want  []string // each must prefix some diff line
	}{
		{"added method on Root", func(*testing.T) map[string]string {
			return plant("z.go", header+"func (r *Root) Link(oldPath, newPath string) error { return unix.EPERM }\n")
		}, []string{"added Root.Link: func (*Root) Link(oldPath, newPath string) error"}},
		{"added function", func(*testing.T) map[string]string {
			return plant("z.go", header+"func Mkfifo(path string) error { return unix.EPERM }\n")
		}, []string{"added Mkfifo: func Mkfifo(path string) error"}},
		{"added func-typed var", func(*testing.T) map[string]string {
			return plant("z.go", header+"var Linker = unix.Linkat\n")
		}, []string{"added Linker: var Linker = unix.Linkat"}},
		{"added func literal var", func(*testing.T) map[string]string {
			return plant("z.go", "package capfs\n\nvar Hook func(string) error = func(string) error { return nil }\n")
		}, []string{"added Hook: var Hook func(string) error = func(string) error {...}"}},
		{"added generic function", func(*testing.T) map[string]string {
			return plant("z.go", "package capfs\n\nfunc Each[T any, K comparable](m map[K]T) {}\n")
		}, []string{"added Each: func Each[T any, K comparable](m map[K]T)"}},
		{"added const", func(*testing.T) map[string]string {
			return plant("z.go", "package capfs\n\nconst MaxRead = 1 << 20\n")
		}, []string{"added MaxRead: const MaxRead = 1 << 20"}},
		{"added exported type and its method", func(*testing.T) map[string]string {
			return plant("z.go", "package capfs\n\ntype Node struct{ Path string }\n\nfunc (n Node) Mknod(mode uint32) error { return nil }\n")
		}, []string{"added Node: type Node struct{Path string}", "added Node.Mknod: func (Node) Mknod(mode uint32) error"}},
		{"added method on unexported type", func(*testing.T) map[string]string {
			return plant("z.go", "package capfs\n\nfunc (fi *fileInfo) Bind(addr string) error { return nil }\n")
		}, []string{"added fileInfo.Bind: func (*fileInfo) Bind(addr string) error"}},
		{"exported field on Root", func(t *testing.T) map[string]string {
			return edit(t, "capfs.go", "type Root struct {\n", "type Root struct {\n\tLink func(oldPath, newPath string) error\n")
		}, []string{`changed Root: got "type Root struct{Link func(oldPath, newPath string) error}"`}},
		{"embedded field on Root", func(t *testing.T) map[string]string {
			return edit(t, "capfs.go", "type Root struct {\n", "type Root struct {\n\tlinker\n")
		}, []string{`changed Root: got "type Root struct{linker}"`}},
		{"changed parameter type", func(t *testing.T) map[string]string {
			return edit(t, "ops.go", "Truncate(path string, size int64) error", "Truncate(path string, size int) error")
		}, []string{`changed Root.Truncate: got "func (*Root) Truncate(path string, size int) error"`}},
		{"changed result", func(t *testing.T) map[string]string {
			return edit(t, "capfs.go", "func Open(hostPath string) (*Root, error)", "func Open(hostPath string) (Root, error)")
		}, []string{"changed Open:"}},
		{"changed receiver", func(t *testing.T) map[string]string {
			return edit(t, "ops.go", "func (r *Root) Chmod(", "func (r Root) Chmod(")
		}, []string{`changed Root.Chmod: got "func (Root) Chmod(`}},
		{"changed sentinel initializer", func(t *testing.T) map[string]string {
			return edit(t, "errors.go", "ErrClosed = errors.New(", "ErrClosed = fmt.Errorf(")
		}, []string{`changed ErrClosed: got "var ErrClosed = fmt.Errorf(...)"`}},
		{"removed method", func(*testing.T) map[string]string {
			return without("read.go")
		}, []string{"removed Root.BoundedRead: func (*Root) BoundedRead(path string, max int64) ([]byte, error)", "removed fdReader.Read:"}},
		{"build-tagged file is still parsed", func(*testing.T) map[string]string {
			return plant("z_linux.go", "//go:build linux && never\n\npackage capfs\n\nfunc (r *Root) Link(oldPath, newPath string) error { return nil }\n")
		}, []string{"added Root.Link:"}},
		{"second build target with another signature", func(*testing.T) map[string]string {
			return plant("z_linux.go", "//go:build linux\n\npackage capfs\n\nfunc SelfTest(strict bool) error { return nil }\n")
		}, []string{`changed SelfTest: got "func SelfTest() error | func SelfTest(strict bool) error"`}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := exportedSurface(writeFixture(t, tc.files(t)))
			if err != nil {
				t.Fatal(err)
			}
			diffs := diffSurface(got, reviewedSurface)
			for _, w := range tc.want {
				found := false
				for _, d := range diffs {
					if strings.HasPrefix(d, w) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("diffs = %q, want one starting with %q", diffs, w)
				}
			}
		})
	}

	t.Run("test files are not surface", func(t *testing.T) {
		got, err := exportedSurface(writeFixture(t, plant("z_test.go", "package capfs\n\nfunc Link() {}\n")))
		if err != nil {
			t.Fatal(err)
		}
		if d := diffSurface(got, reviewedSurface); len(d) != 0 {
			t.Fatalf("diffs = %q, want none", d)
		}
	})

	t.Run("unparsable file fails closed", func(t *testing.T) {
		if _, err := exportedSurface(writeFixture(t, plant("z.go", "package capfs\n\nfunc (\n"))); err == nil {
			t.Fatal("exportedSurface = nil error, want parse error")
		}
	})

	t.Run("no non-test files fails closed", func(t *testing.T) {
		if _, err := exportedSurface(writeFixture(t, map[string]string{"a_test.go": "package capfs\n"})); err == nil {
			t.Fatal("exportedSurface = nil error, want error")
		}
	})
}

// syscallPackages are the import paths whose link, mknod, mkfifo and bind wrappers are banned.
var syscallPackages = map[string]bool{"syscall": true, "golang.org/x/sys/unix": true}

// bannedWrappers are the syscall and x/sys/unix wrappers that create a hard link, a device node, a FIFO or a bound
// socket (Requirement 18 criterion 2).
var bannedWrappers = map[string]bool{
	"Link": true, "Linkat": true, "Mknod": true, "Mknodat": true, "Mkfifo": true, "Mkfifoat": true, "Bind": true,
}

// bannedSysPrefixes match the syscall numbers of the same calls (SYS_LINK, SYS_LINKAT, SYS_MKNODAT, ...).
var bannedSysPrefixes = []string{"SYS_LINK", "SYS_MKNOD", "SYS_MKFIFO", "SYS_BIND"}

// rawSyscalls take a syscall number as their first argument.
var rawSyscalls = map[string]bool{
	"Syscall": true, "Syscall6": true, "Syscall9": true, "RawSyscall": true, "RawSyscall6": true,
	"SyscallNoError": true, "RawSyscallNoError": true,
}

// bannedCallViolations scans every non-test .go file in dir, whatever its build constraints, and returns one
// "file:line: what" message per way of reaching link, linkat, mknod, mknodat, mkfifo, mkfifoat or bind:
//   - any reference (call or value) to a banned syscall or x/sys/unix wrapper, or to os.Link, through any import
//     name;
//   - any reference to a banned SYS_ number;
//   - a raw Syscall-family call whose number is not a named SYS_ constant, or a Syscall-family function used as a
//     value, since then the number cannot be checked;
//   - what the scan cannot see through: a dot import of syscall, x/sys/unix or os, cgo (import "C"), a
//     //go:linkname directive, or an import of net or a net/ package (which bind sockets);
//   - a file that cannot be parsed (fail closed).
func bannedCallViolations(dir string) ([]string, error) {
	files, err := nonTestGoFiles(dir)
	if err != nil {
		return nil, err
	}
	var violations []string
	fset := token.NewFileSet()
	report := func(pos token.Pos, format string, args ...any) {
		p := fset.Position(pos)
		violations = append(violations, fmt.Sprintf("%s:%d: %s", filepath.Base(p.Filename), p.Line, fmt.Sprintf(format, args...)))
	}
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: parse: %v", filepath.Base(file), err))
			continue
		}
		imports := map[string]string{} // local name -> import path
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				report(imp.Pos(), "bad import literal %s", imp.Path.Value)
				continue
			}
			local := path.Base(p)
			if imp.Name != nil {
				local = imp.Name.Name
			}
			switch {
			case p == "C":
				report(imp.Pos(), "cgo import")
			case p == "net" || strings.HasPrefix(p, "net/"):
				report(imp.Pos(), "imports %s, which can bind sockets", p)
			case local == "." && (syscallPackages[p] || p == "os"):
				report(imp.Pos(), "dot import of %s hides its calls from this scan", p)
			}
			if local != "." && local != "_" {
				imports[local] = p
			}
		}
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if strings.Contains(c.Text, "go:linkname") {
					report(c.Pos(), "go:linkname directive")
				}
			}
		}
		pkgSel := func(e ast.Expr) (*ast.SelectorExpr, string) {
			sel, ok := e.(*ast.SelectorExpr)
			if !ok {
				return nil, ""
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return nil, ""
			}
			return sel, imports[id.Name]
		}
		checked := map[*ast.SelectorExpr]bool{} // Syscall-family callees whose number was checked
		ast.Inspect(f, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.CallExpr:
				sel, p := pkgSel(x.Fun)
				if sel == nil || !syscallPackages[p] || !rawSyscalls[sel.Sel.Name] {
					return true
				}
				checked[sel] = true
				if len(x.Args) == 0 {
					report(x.Pos(), "%s with no syscall number", sel.Sel.Name)
					return true
				}
				if num, np := pkgSel(x.Args[0]); num == nil || !syscallPackages[np] || !strings.HasPrefix(num.Sel.Name, "SYS_") {
					report(x.Pos(), "%s with a syscall number that is not a named SYS_ constant", sel.Sel.Name)
				}
			case *ast.SelectorExpr:
				sel, p := pkgSel(x)
				if sel == nil {
					return true
				}
				what := sel.X.(*ast.Ident).Name + "." + sel.Sel.Name
				switch {
				case p == "os" && sel.Sel.Name == "Link":
					report(x.Pos(), "%s creates a hard link", what)
				case syscallPackages[p] && bannedWrappers[sel.Sel.Name]:
					report(x.Pos(), "%s is a banned wrapper", what)
				case syscallPackages[p] && rawSyscalls[sel.Sel.Name] && !checked[sel]:
					report(x.Pos(), "%s used as a value; its syscall number cannot be checked", what)
				case syscallPackages[p]:
					for _, prefix := range bannedSysPrefixes {
						if strings.HasPrefix(sel.Sel.Name, prefix) {
							report(x.Pos(), "%s is a banned syscall number", what)
						}
					}
				}
			}
			return true
		})
	}
	return violations, nil
}

// TestNoLinkMknodBind holds Requirement 18 criterion 2 on the real package.
func TestNoLinkMknodBind(t *testing.T) {
	violations, err := bannedCallViolations(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestNoLinkMknodBindDetects shows the source scan fails on each planted violation.
func TestNoLinkMknodBindDetects(t *testing.T) {
	const unixHdr = "//go:build darwin\n\npackage p\n\nimport \"golang.org/x/sys/unix\"\n\n"
	const sysHdr = "package p\n\nimport \"syscall\"\n\n"
	clean := unixHdr + "func f(fd int) error {\n\t_, err := unix.Openat(fd, \"a\", unix.O_RDONLY, 0)\n" +
		"\t_, _, _ = unix.Syscall(unix.SYS_GETPID, 0, 0, 0)\n\t_ = unix.Symlinkat(\"t\", fd, \"l\")\n\treturn err\n}\n"

	tests := []struct {
		name string
		src  string
		want string // substring of some violation
	}{
		{"unix.Link", unixHdr + "var _ = unix.Link(\"a\", \"b\")\n", "a.go:7: unix.Link is a banned wrapper"},
		{"unix.Linkat", unixHdr + "var _ = unix.Linkat(0, \"a\", 0, \"b\", 0)\n", "unix.Linkat is a banned wrapper"},
		{"unix.Mknod", unixHdr + "var _ = unix.Mknod(\"a\", 0, 0)\n", "unix.Mknod is a banned wrapper"},
		{"unix.Mknodat", unixHdr + "var _ = unix.Mknodat(0, \"a\", 0, 0)\n", "unix.Mknodat is a banned wrapper"},
		{"unix.Mkfifo", unixHdr + "var _ = unix.Mkfifo(\"a\", 0)\n", "unix.Mkfifo is a banned wrapper"},
		{"unix.Mkfifoat", unixHdr + "var _ = unix.Mkfifoat(0, \"a\", 0)\n", "unix.Mkfifoat is a banned wrapper"},
		{"unix.Bind", unixHdr + "var _ = unix.Bind(0, nil)\n", "unix.Bind is a banned wrapper"},
		{"syscall.Link", sysHdr + "var _ = syscall.Link(\"a\", \"b\")\n", "syscall.Link is a banned wrapper"},
		{"syscall.Mknod", sysHdr + "var _ = syscall.Mknod(\"a\", 0, 0)\n", "syscall.Mknod is a banned wrapper"},
		{"syscall.Mkfifo", sysHdr + "var _ = syscall.Mkfifo(\"a\", 0)\n", "syscall.Mkfifo is a banned wrapper"},
		{"syscall.Bind", sysHdr + "var _ = syscall.Bind(0, nil)\n", "syscall.Bind is a banned wrapper"},
		{"renamed import", "package p\n\nimport u \"golang.org/x/sys/unix\"\n\nvar _ = u.Linkat(0, \"a\", 0, \"b\", 0)\n", "u.Linkat is a banned wrapper"},
		{"wrapper as a value", unixHdr + "var link = unix.Linkat\n", "unix.Linkat is a banned wrapper"},
		{"os.Link", "package p\n\nimport \"os\"\n\nvar _ = os.Link(\"a\", \"b\")\n", "os.Link creates a hard link"},
		{"Syscall SYS_LINK", sysHdr + "var _, _, _ = syscall.Syscall(syscall.SYS_LINK, 0, 0, 0)\n", "syscall.SYS_LINK is a banned syscall number"},
		{"Syscall6 SYS_LINKAT", unixHdr + "var _, _, _ = unix.Syscall6(unix.SYS_LINKAT, 0, 0, 0, 0, 0, 0)\n", "unix.SYS_LINKAT is a banned syscall number"},
		{"Syscall SYS_MKNOD", unixHdr + "var _, _, _ = unix.Syscall(unix.SYS_MKNOD, 0, 0, 0)\n", "unix.SYS_MKNOD is a banned syscall number"},
		{"Syscall6 SYS_MKNODAT", unixHdr + "var _, _, _ = unix.Syscall6(unix.SYS_MKNODAT, 0, 0, 0, 0, 0, 0)\n", "unix.SYS_MKNODAT is a banned syscall number"},
		{"RawSyscall SYS_MKFIFO", unixHdr + "var _, _, _ = unix.RawSyscall(unix.SYS_MKFIFO, 0, 0, 0)\n", "unix.SYS_MKFIFO is a banned syscall number"},
		{"Syscall SYS_MKFIFOAT", unixHdr + "var _, _, _ = unix.Syscall(unix.SYS_MKFIFOAT, 0, 0, 0)\n", "unix.SYS_MKFIFOAT is a banned syscall number"},
		{"Syscall SYS_BIND", unixHdr + "var _, _, _ = unix.Syscall(unix.SYS_BIND, 0, 0, 0)\n", "unix.SYS_BIND is a banned syscall number"},
		{"syscall number as a value", unixHdr + "const n = unix.SYS_LINKAT\n", "unix.SYS_LINKAT is a banned syscall number"},
		{"raw syscall number literal", unixHdr + "var _, _, _ = unix.Syscall(9, 0, 0, 0)\n", "Syscall with a syscall number that is not a named SYS_ constant"},
		{"raw syscall number variable", unixHdr + "var nr uintptr = 9\n\nvar _, _, _ = unix.Syscall(nr, 0, 0, 0)\n", "not a named SYS_ constant"},
		{"raw syscall as a value", unixHdr + "var raw = unix.Syscall\n", "unix.Syscall used as a value"},
		{"dot import", "package p\n\nimport . \"golang.org/x/sys/unix\"\n\nvar _ = Linkat(0, \"a\", 0, \"b\", 0)\n", "dot import of golang.org/x/sys/unix"},
		{"cgo", "package p\n\n// #include <unistd.h>\nimport \"C\"\n\nvar _ = C.link\n", "cgo import"},
		{"net import", "package p\n\nimport \"net\"\n\nvar _, _ = net.Listen(\"unix\", \"/tmp/s\")\n", "imports net, which can bind sockets"},
		{"linkname", "package p\n\nimport _ \"unsafe\"\n\n//go:linkname linkat golang.org/x/sys/unix.linkat\nfunc linkat(int, string, int, string, int) error\n", "go:linkname directive"},
		{"build constraint ignored", "//go:build linux && never\n\n" + sysHdr + "var _ = syscall.Mknod(\"a\", 0, 0)\n", "syscall.Mknod is a banned wrapper"},
		{"unparsable fails closed", "package p\n\nfunc (\n", "a.go: parse"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bannedCallViolations(writeFixture(t, map[string]string{"a.go": tc.src, "clean.go": clean}))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Fatalf("violations = %q, want one containing %q", got, tc.want)
			}
		})
	}

	t.Run("clean source passes", func(t *testing.T) {
		got, err := bannedCallViolations(writeFixture(t, map[string]string{"clean.go": clean}))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("violations = %q, want none", got)
		}
	})

	t.Run("test files are not scanned", func(t *testing.T) {
		got, err := bannedCallViolations(writeFixture(t, map[string]string{
			"clean.go":  clean,
			"a_test.go": unixHdr + "var _ = unix.Mkfifo(\"a\", 0)\n",
		}))
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("violations = %q, want none", got)
		}
	})

	t.Run("planted in a copy of the real package", func(t *testing.T) {
		files := realSources(t)
		src := files["ops.go"]
		const anchor = "func (r *Root) Truncate("
		if !strings.Contains(src, anchor) {
			t.Fatalf("ops.go does not contain %q", anchor)
		}
		files["ops.go"] = strings.Replace(src, anchor,
			"func plantedLink(fd int) error { return unix.Linkat(fd, \"a\", fd, \"b\", 0) }\n\n"+anchor, 1)
		got, err := bannedCallViolations(writeFixture(t, files))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(got, "\n"), "ops.go:") || !strings.Contains(strings.Join(got, "\n"), "unix.Linkat is a banned wrapper") {
			t.Fatalf("violations = %q, want ops.go unix.Linkat reported", got)
		}
	})

	t.Run("no non-test files fails closed", func(t *testing.T) {
		if _, err := bannedCallViolations(writeFixture(t, map[string]string{"a_test.go": "package p\n"})); err == nil {
			t.Fatal("bannedCallViolations = nil error, want error")
		}
	})
}
