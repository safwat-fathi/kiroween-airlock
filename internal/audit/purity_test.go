package audit

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var errNoNonTestFiles = errors.New("no non-test .go files found")

// hostFSMarker is the comment that marks an os file call on a path outside the project (the audit log path, the
// Session_Dir and paths inside it). It must be followed by a reason (Requirement 22 criterion 2).
const hostFSMarker = "airlock:allow-host-fs"

// osFileFuncs are the functions of package os that open, create, change, remove, list or inspect a file or directory,
// or hand out a handle to the file system. A non-test file that calls or names one needs the marker on that line or the
// line above. The list is wider than the Confinement_Check pattern, which misses os.CreateTemp and os.Truncate
// (Requirement 22 criterion 2).
var osFileFuncs = setOf(
	"Chdir", "Chmod", "Chown", "Chtimes", "CopyFS", "Create", "CreateTemp", "DirFS", "Lchown", "Link", "Lstat",
	"Mkdir", "MkdirAll", "MkdirTemp", "NewFile", "Open", "OpenFile", "OpenInRoot", "OpenRoot", "Pipe", "ReadDir",
	"ReadFile", "Readlink", "Remove", "RemoveAll", "Rename", "SameFile", "Stat", "Symlink", "Truncate", "WriteFile",
)

// osHarmlessFuncs are the functions of package os that a non-test file may call with no marker, because they take no
// path and touch no file: they only classify an error. Any other call of a function of os that is not in osFileFuncs
// fails the test as unclassified, so a new os call is a decision and not an accident (the steering rule "fail
// closed"). The audit package reads no environment variable, so os.Getenv is not here.
var osHarmlessFuncs = setOf("IsExist", "IsNotExist", "IsPermission", "IsTimeout", "NewSyscallError")

// filepathBanned are the functions of package path/filepath that a non-test file may never use (Requirement 22
// criterion 3): they follow symlinks, or walk a tree without a descriptor to anchor it.
var filepathBanned = setOf("EvalSymlinks", "Walk", "WalkDir")

// bareNoFollow is the identifier that guards only the last path component. O_NOFOLLOW_ANY is a different identifier and
// is not matched (Requirement 22 criterion 3).
const bareNoFollow = "O_NOFOLLOW"

// knownGOOS and knownGOARCH are the names that Go reads as an implicit build constraint when a file name ends in
// _name.go (go help buildconstraint). A non-test file named like that carries a constraint with no //go:build line.
var (
	knownGOOS = setOf(
		"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js", "linux", "nacl", "netbsd",
		"openbsd", "plan9", "solaris", "wasip1", "windows", "zos",
	)
	knownGOARCH = setOf(
		"386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips", "mipsle", "mips64",
		"mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64", "ppc64le", "riscv", "riscv64", "s390", "s390x",
		"sparc", "sparc64", "wasm",
	)
)

func setOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// isStdlibPath reports whether an import path looks like a standard-library
// package: its first element has no dot and is not "C". Every non-standard
// path that can compile either has a dotted first element or belongs to the
// main module, and purityViolations rejects the main module's paths
// separately, so this test is enough for the audit package.
func isStdlibPath(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return first != "" && first != "C" && !strings.Contains(first, ".")
}

// isModuleImport reports whether the import path p is the module or a package inside it. A module path without a dot,
// such as "airlock", must not match an unrelated path that merely starts with the same letters.
func isModuleImport(p, modulePath string) bool {
	return p == modulePath || strings.HasPrefix(p, modulePath+"/")
}

// nameConstraint reports whether the file name carries an implicit build constraint: the part before ".go" ends in
// _GOOS, _GOARCH or _GOOS_GOARCH. The first element of the name is not a constraint, as in the go command.
func nameConstraint(name string) (string, bool) {
	stem := strings.TrimSuffix(name, ".go")
	parts := strings.Split(stem, "_")
	if len(parts) < 2 {
		return "", false
	}
	last := parts[len(parts)-1]
	if knownGOOS[last] || knownGOARCH[last] {
		return last, true
	}
	return "", false
}

// purityViolations scans every .go file directly in dir, tests included, and
// returns one message per violation, each naming the file:
//   - any file imports a path in the module (modulePath or below it); blank,
//     dot and renamed imports count, since only the path is inspected
//     (Requirement 1 criterion 2);
//   - a non-test file imports a path outside the standard library
//     (Requirement 1 criterion 4);
//   - a non-test file carries a //go:build line, a legacy // +build line
//     before the package clause, or a file name that ends in a GOOS or GOARCH
//     (Requirement 1 criterion 6);
//   - a non-test file calls or names filepath.EvalSymlinks, filepath.Walk or
//     filepath.WalkDir, or uses the identifier O_NOFOLLOW, also through a
//     renamed import (Requirement 22 criterion 3);
//   - a non-test file calls or names a function of os that works on a file
//     without an "airlock:allow-host-fs <reason>" comment on that line or the
//     line above, calls a function of os that is neither a file function nor
//     known to be harmless, or dot-imports os (Requirement 22 criterion 2);
//   - a file cannot be read or parsed, or is not a regular file (fail
//     closed).
//
// Test files may import any package outside the module, and may call os with
// no marker: the Test_Suite builds fixtures under t.TempDir().
//
// go/parser does not evaluate build constraints, so files that the current
// GOOS/GOARCH would exclude are checked too. It returns errNoNonTestFiles
// when the directory holds no non-test .go file, so an empty or misplaced
// directory cannot pass vacuously.
func purityViolations(dir, modulePath string) ([]string, error) {
	if modulePath == "" {
		return nil, errors.New("empty module path")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var violations []string
	nonTest := 0
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		if !e.Type().IsRegular() {
			violations = append(violations, fmt.Sprintf("%s: not a regular file", name))
			continue
		}
		isTest := strings.HasSuffix(name, "_test.go")
		if !isTest {
			nonTest++
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: read: %v", name, err))
			continue
		}
		f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: parse: %v", name, err))
			continue
		}
		violations = append(violations, fileViolations(fset, f, name, isTest, modulePath)...)
	}
	if nonTest == 0 {
		return violations, fmt.Errorf("%s: %w", dir, errNoNonTestFiles)
	}
	return violations, nil
}

// fileViolations applies the purityViolations rules to one parsed file.
func fileViolations(fset *token.FileSet, f *ast.File, name string, isTest bool, modulePath string) []string {
	var out []string
	add := func(pos token.Pos, format string, args ...any) {
		out = append(out, fmt.Sprintf("%s: %s (line %d)", name, fmt.Sprintf(format, args...), fset.Position(pos).Line))
	}

	// localNames maps the path of an import that a rule watches to the names the file calls it by.
	localNames := map[string][]string{}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			add(imp.Pos(), "bad import literal %s", imp.Path.Value)
			continue
		}
		switch {
		case isModuleImport(p, modulePath):
			add(imp.Pos(), "imports module package %q", p)
		case isTest:
			// Test files may import any package outside the module.
		case !isStdlibPath(p):
			add(imp.Pos(), "imports %q, which is outside the standard library", p)
		}
		if isTest || (p != "os" && p != "path/filepath") {
			continue
		}
		local := path.Base(p)
		if imp.Name != nil {
			local = imp.Name.Name
		}
		if local == "." {
			add(imp.Pos(), "dot-imports %q, which hides its calls from this check", p)
			continue
		}
		localNames[p] = append(localNames[p], local)
	}
	if isTest {
		return out
	}

	// Build constraints: a //go:build line anywhere, a legacy // +build line before the package clause, and a file name
	// that ends in a GOOS or GOARCH.
	if suffix, ok := nameConstraint(name); ok {
		add(f.Package, "file name ends in %q, which is an implicit build constraint", suffix)
	}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			switch {
			case strings.HasPrefix(c.Text, "//go:build"):
				add(c.Slash, "carries a build constraint %q", c.Text)
			case c.Slash < f.Package && strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(c.Text, "//")), "+build"):
				add(c.Slash, "carries a build constraint %q", c.Text)
			}
		}
	}

	markers := markerLines(fset, f)
	isPkg := func(x ast.Expr, importPath string) bool {
		id, ok := x.(*ast.Ident)
		if !ok {
			return false
		}
		for _, n := range localNames[importPath] {
			if id.Name == n {
				return true
			}
		}
		return false
	}
	// calls holds the selectors that are the function of a call, so a call of an unclassified os function is told apart
	// from a mere mention of an os constant or type.
	calls := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				calls[sel] = true
			}
		}
		return true
	})

	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if n.Name == bareNoFollow {
				add(n.Pos(), "uses %s, which guards only the last path component", bareNoFollow)
			}
		case *ast.SelectorExpr:
			fn := n.Sel.Name
			verb := "names"
			if calls[n] {
				verb = "calls"
			}
			switch {
			case isPkg(n.X, "path/filepath") && filepathBanned[fn]:
				add(n.Pos(), "%s filepath.%s", verb, fn)
			case isPkg(n.X, "os") && osFileFuncs[fn]:
				line := fset.Position(n.Pos()).Line
				if !markers[line] && !markers[line-1] {
					add(n.Pos(), "%s os.%s without a %q comment with a reason on its line or the line above", verb, fn, hostFSMarker)
				}
			case isPkg(n.X, "os") && calls[n] && !osHarmlessFuncs[fn]:
				add(n.Pos(), "calls os.%s, which this check does not classify as harmless or as a file function", fn)
			}
		}
		return true
	})
	return out
}

// markerLines returns the lines on which a comment of f carries the marker with a reason: the comment, with its
// comment delimiters and surrounding white space removed, starts with the marker as a whole word and has at least one
// further word. A marker inside a string literal is not a comment and does not count. A block comment marks every line
// it spans.
func markerLines(fset *token.FileSet, f *ast.File) map[int]bool {
	lines := map[int]bool{}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			body := c.Text
			switch {
			case strings.HasPrefix(body, "//"):
				body = body[2:]
			case strings.HasPrefix(body, "/*"):
				body = strings.TrimSuffix(body[2:], "*/")
			}
			words := strings.Fields(body)
			if len(words) < 2 || words[0] != hostFSMarker {
				continue
			}
			for l := fset.Position(c.Pos()).Line; l <= fset.Position(c.End()).Line; l++ {
				lines[l] = true
			}
		}
	}
	return lines
}

// readModulePath finds the nearest go.mod at or above the working directory
// and returns its module path, so no test hard-codes it.
func readModulePath(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			sc := bufio.NewScanner(bytes.NewReader(data))
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				if len(fields) >= 2 && fields[0] == "module" {
					mod := fields[1]
					if u, err := strconv.Unquote(mod); err == nil {
						mod = u
					}
					return mod
				}
			}
			t.Fatalf("%s/go.mod has no module line", dir)
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read go.mod: %v", err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod found above the audit package")
		}
		dir = parent
	}
}

// TestImportPurity runs the audit purity scan against the real package
// directory (Requirements 1.2, 1.4, 1.6, 22.2, 22.3).
func TestImportPurity(t *testing.T) {
	isolateEnv(t)
	violations, err := purityViolations(".", readModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

func TestIsStdlibPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"errors", true},
		{"os", true},
		{"path/filepath", true},
		{"go/parser", true},
		{"golang.org/x/sys/unix", false},
		{"pgregory.net/rapid", false},
		{"example.com/x", false},
		{"C", false},
		{"", false},
		{"./x", false},
		{"../x", false},
	}
	for _, tc := range tests {
		if got := isStdlibPath(tc.path); got != tc.want {
			t.Errorf("isStdlibPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestIsModuleImport(t *testing.T) {
	tests := []struct {
		path, mod string
		want      bool
	}{
		{"airlock", "airlock", true},
		{"airlock/internal/policy", "airlock", true},
		{"airlock/internal/audit", "airlock", true},
		{"airlockx/internal", "airlock", false},
		{"airloc", "airlock", false},
		{"errors", "airlock", false},
		{"example.com/m/internal/x", "example.com/m", true},
		{"example.com/mx", "example.com/m", false},
	}
	for _, tc := range tests {
		if got := isModuleImport(tc.path, tc.mod); got != tc.want {
			t.Errorf("isModuleImport(%q, %q) = %v, want %v", tc.path, tc.mod, got, tc.want)
		}
	}
}

func TestNameConstraint(t *testing.T) {
	tests := []struct {
		name string
		want bool
	}{
		{"audit.go", false},
		{"encode.go", false},
		{"darwin.go", false},  // the first element is never a constraint
		{"my_file.go", false}, // "file" is not a GOOS or GOARCH
		{"x_linux.go", true},  // GOOS
		{"x_darwin.go", true}, // GOOS
		{"x_arm64.go", true},  // GOARCH
		{"x_linux_arm64.go", true},
		{"x_windows.go", true},
		{"x_wasm.go", true},
		{"x_linux_extra.go", false}, // GOOS in the middle is not a constraint
	}
	for _, tc := range tests {
		if _, got := nameConstraint(tc.name); got != tc.want {
			t.Errorf("nameConstraint(%q) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// fixtureSource builds a source file that imports the given packages, each given as an import spec, and holds body.
func fixtureSource(imports []string, body string) string {
	var b strings.Builder
	b.WriteString("package p\n\n")
	if len(imports) > 0 {
		b.WriteString("import (\n")
		for _, imp := range imports {
			b.WriteString("\t" + imp + "\n")
		}
		b.WriteString(")\n\n")
	}
	b.WriteString(body)
	b.WriteString("\n")
	return b.String()
}

// TestImportPurityDetects shows each check can fail ("a passing test must be
// able to fail"). Fixtures live under t.TempDir().
func TestImportPurityDetects(t *testing.T) {
	isolateEnv(t)
	const mod = "example.com/fixture/mod"
	clean := fixtureSource([]string{`"errors"`, `"os"`}, `var _ = errors.New

func create(path string) (*os.File, error) {
	// airlock:allow-host-fs fixture path under the session state directory
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
}`)
	withBody := fixtureSource
	osCall := func(call string) string { // a function whose body is the given statements
		return withBody([]string{`"os"`}, "func f(p string) {\n\t"+call+"\n}")
	}

	tests := []struct {
		name  string
		files map[string]string
		want  []string // substrings, each must appear in some violation; nil means no violations
	}{
		{"clean: os.OpenFile with the marker on the line above", map[string]string{"a.go": clean}, nil},

		// Requirement 1 criterion 2: module imports, any file, any form.
		{"module import in non-test", map[string]string{"a.go": withBody([]string{`_ "` + mod + `/internal/policy"`}, "")},
			[]string{`a.go: imports module package "` + mod + `/internal/policy"`}},
		{"renamed module import", map[string]string{"a.go": withBody([]string{`q "` + mod + `/internal/quota"`}, "var _ = q.X")},
			[]string{"a.go: imports module package"}},
		{"dot module import", map[string]string{"a.go": withBody([]string{`. "` + mod + `/internal/audit"`}, "")},
			[]string{"a.go: imports module package"}},
		{"module import in test", map[string]string{
			"a.go":      clean,
			"a_test.go": withBody([]string{`_ "` + mod + `/internal/journal"`}, ""),
		}, []string{"a_test.go: imports module package"}},
		{"module root import", map[string]string{"a.go": withBody([]string{`_ "` + mod + `"`}, "")},
			[]string{"a.go: imports module package"}},
		{"build constraint ignored when scanning", map[string]string{
			"a.go":       clean,
			"b_linux.go": "//go:build linux && never\n\npackage p\n\nimport _ \"" + mod + "/internal/proto\"\n",
		}, []string{"b_linux.go: imports module package"}},

		// Requirement 1 criterion 4: standard library only in non-test files.
		{"non-stdlib import in non-test", map[string]string{"a.go": withBody([]string{`"golang.org/x/sys/unix"`}, "var _ = unix.O_CLOEXEC")},
			[]string{`a.go: imports "golang.org/x/sys/unix", which is outside the standard library`}},
		{"cgo import in non-test", map[string]string{"a.go": withBody([]string{`"C"`}, "")},
			[]string{`a.go: imports "C", which is outside the standard library`}},
		{"test files may import rapid and sync", map[string]string{
			"a.go":      clean,
			"a_test.go": withBody([]string{`"sync"`, `"pgregory.net/rapid"`}, "var mu sync.Mutex\n\nvar _ = rapid.Check"),
		}, nil},

		// Requirement 1 criterion 6: no build constraint in non-test files.
		{"go:build before package", map[string]string{"a.go": "//go:build darwin\n\npackage p\n"},
			[]string{`a.go: carries a build constraint "//go:build darwin"`}},
		{"go:build after package", map[string]string{"a.go": "package p\n\n//go:build linux\n\nvar x int\n"},
			[]string{"a.go: carries a build constraint"}},
		{"legacy +build before package", map[string]string{"a.go": "// +build linux\n\npackage p\n"},
			[]string{"a.go: carries a build constraint"}},
		{"+build after package is only a comment", map[string]string{"a.go": "package p\n\n// +build is not a constraint here\nvar _ int\n"}, nil},
		{"go:build in test file allowed", map[string]string{
			"a.go":      clean,
			"a_test.go": "//go:build darwin\n\npackage p\n",
		}, nil},
		{"file name ends in a GOOS", map[string]string{"a_darwin.go": "package p\n"},
			[]string{`a_darwin.go: file name ends in "darwin"`}},
		{"file name ends in a GOARCH", map[string]string{"a.go": clean, "b_arm64.go": "package p\n"},
			[]string{`b_arm64.go: file name ends in "arm64"`}},
		{"file name GOOS in a test file allowed", map[string]string{"a.go": clean, "a_darwin_test.go": "package p\n"}, nil},

		// Requirement 22 criterion 3: no filepath.EvalSymlinks, Walk or WalkDir, no bare O_NOFOLLOW.
		{"filepath.EvalSymlinks", map[string]string{"a.go": withBody([]string{`"path/filepath"`}, "var _, _ = filepath.EvalSymlinks(\"x\")")},
			[]string{"a.go: calls filepath.EvalSymlinks"}},
		{"filepath.Walk", map[string]string{"a.go": withBody([]string{`"path/filepath"`}, "var _ = filepath.Walk(\"x\", nil)")},
			[]string{"a.go: calls filepath.Walk"}},
		{"filepath.WalkDir", map[string]string{"a.go": withBody([]string{`"path/filepath"`}, "var _ = filepath.WalkDir(\"x\", nil)")},
			[]string{"a.go: calls filepath.WalkDir"}},
		{"renamed filepath import", map[string]string{"a.go": withBody([]string{`fp "path/filepath"`}, "var _ = fp.Walk(\"x\", nil)")},
			[]string{"a.go: calls filepath.Walk"}},
		{"filepath.Walk named and not called", map[string]string{"a.go": withBody([]string{`"path/filepath"`}, "var w = filepath.Walk")},
			[]string{"a.go: names filepath.Walk"}},
		{"filepath dot import", map[string]string{"a.go": withBody([]string{`. "path/filepath"`}, "var _ = Walk")},
			[]string{`a.go: dot-imports "path/filepath"`}},
		{"filepath.Join and filepath.Dir are fine", map[string]string{"a.go": withBody([]string{`"path/filepath"`}, "var _ = filepath.Join(\"a\", \"b\")\n\nvar _ = filepath.Dir(\"a\")")}, nil},
		{"filepath.Walk in a test file allowed", map[string]string{"a.go": clean, "a_test.go": withBody([]string{`"path/filepath"`}, "var _ = filepath.Walk(\"x\", nil)")}, nil},
		{"syscall.O_NOFOLLOW", map[string]string{"a.go": withBody([]string{`"syscall"`}, "var _ = syscall.O_NOFOLLOW")},
			[]string{"a.go: uses O_NOFOLLOW"}},
		{"local O_NOFOLLOW constant", map[string]string{"a.go": "package p\n\nconst O_NOFOLLOW = 0x100\n"},
			[]string{"a.go: uses O_NOFOLLOW"}},
		{"O_NOFOLLOW_ANY is a different name", map[string]string{"a.go": "package p\n\nconst O_NOFOLLOW_ANY = 0x20000000\n"}, nil},
		{"O_NOFOLLOW in a comment or a string is only text", map[string]string{"a.go": "package p\n\n// O_NOFOLLOW guards only the last component.\nvar _ = \"O_NOFOLLOW\"\n"}, nil},
		{"O_NOFOLLOW in a test file allowed", map[string]string{"a.go": clean, "a_test.go": withBody([]string{`"syscall"`}, "var _ = syscall.O_NOFOLLOW")}, nil},

		// Requirement 22 criterion 2: every os file call carries the marker on its line or the line above.
		{"os.OpenFile with no marker", map[string]string{"a.go": osCall(`_, _ = os.OpenFile(p, os.O_RDONLY, 0)`)},
			[]string{"a.go: calls os.OpenFile without"}},
		{"marker on the same line", map[string]string{"a.go": osCall(`_, _ = os.OpenFile(p, os.O_RDONLY, 0) // airlock:allow-host-fs fixture`)}, nil},
		{"marker on the line above", map[string]string{"a.go": osCall("// airlock:allow-host-fs fixture\n\t_, _ = os.Open(p)")}, nil},
		{"marker two lines above", map[string]string{"a.go": osCall("// airlock:allow-host-fs fixture\n\n\t_, _ = os.Open(p)")},
			[]string{"a.go: calls os.Open without"}},
		{"marker one line below", map[string]string{"a.go": osCall("_, _ = os.Open(p)\n\t// airlock:allow-host-fs fixture")},
			[]string{"a.go: calls os.Open without"}},
		{"marker with no reason", map[string]string{"a.go": osCall("// airlock:allow-host-fs\n\t_, _ = os.Open(p)")},
			[]string{"a.go: calls os.Open without"}},
		{"marker run into another word", map[string]string{"a.go": osCall("// airlock:allow-host-fsx fixture\n\t_, _ = os.Open(p)")},
			[]string{"a.go: calls os.Open without"}},
		{"marker in the middle of a comment", map[string]string{"a.go": osCall("// see airlock:allow-host-fs fixture\n\t_, _ = os.Open(p)")},
			[]string{"a.go: calls os.Open without"}},
		{"marker in a string literal is not a comment", map[string]string{"a.go": osCall("s := \"airlock:allow-host-fs fixture\"\n\t_ = s\n\t_, _ = os.Open(p)")},
			[]string{"a.go: calls os.Open without"}},
		{"marker in a block comment", map[string]string{"a.go": osCall("/* airlock:allow-host-fs fixture */\n\t_, _ = os.Open(p)")}, nil},
		{"os.CreateTemp, which the Confinement_Check misses", map[string]string{"a.go": osCall(`_, _ = os.CreateTemp(p, "x")`)},
			[]string{"a.go: calls os.CreateTemp without"}},
		{"os.Truncate, which the Confinement_Check misses", map[string]string{"a.go": osCall(`_ = os.Truncate(p, 0)`)},
			[]string{"a.go: calls os.Truncate without"}},
		{"os file function named and not called", map[string]string{"a.go": withBody([]string{`"os"`}, "var open = os.Open")},
			[]string{"a.go: names os.Open without"}},
		{"renamed os import", map[string]string{"a.go": withBody([]string{`o "os"`}, "func f(p string) { _ = o.Remove(p) }")},
			[]string{"a.go: calls os.Remove without"}},
		{"os dot import", map[string]string{"a.go": withBody([]string{`. "os"`}, "func f(p string) { _ = Remove(p) }")},
			[]string{`a.go: dot-imports "os"`}},
		{"unclassified os call", map[string]string{"a.go": osCall(`_ = os.Getenv("X")`)},
			[]string{"a.go: calls os.Getenv, which this check does not classify"}},
		{"harmless os calls need no marker", map[string]string{"a.go": osCall("_ = os.IsNotExist(nil)\n\t_ = os.IsExist(nil)")}, nil},
		{"os constants, types and variables need no marker", map[string]string{"a.go": withBody([]string{`"os"`},
			"var _ = os.O_WRONLY | os.O_APPEND\n\nvar _ os.FileMode\n\nvar _ = os.ErrNotExist\n\nvar _ *os.File")}, nil},
		{"a method named Open on another value is not os", map[string]string{"a.go": withBody(nil, "type t struct{}\n\nfunc (t) Open() {}\n\nfunc f(x t) { x.Open() }")}, nil},
		{"os call with no marker in a test file allowed", map[string]string{"a.go": clean, "a_test.go": osCall(`_, _ = os.Open(p)`)}, nil},

		{"unparsable fails closed", map[string]string{"a.go": "package p\n\nimport \"os\n"},
			[]string{"a.go: parse"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, src := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			got, err := purityViolations(dir, mod)
			if err != nil {
				t.Fatalf("purityViolations error = %v", err)
			}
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

	t.Run("every os file function is flagged without a marker", func(t *testing.T) {
		for fn := range osFileFuncs {
			dir := t.TempDir()
			src := withBody([]string{`"os"`}, "var _ = os."+fn)
			if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := purityViolations(dir, mod)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(got, "\n"), "names os."+fn+" without") {
				t.Errorf("os.%s was not flagged: violations = %q", fn, got)
			}
		}
	})

	t.Run("the Confinement_Check pattern is a subset of osFileFuncs", func(t *testing.T) {
		// The calls scripts/kiro-confinement-check.py flags. A call the script flags must need the marker here too.
		for _, fn := range strings.Split("Open|OpenFile|Stat|Lstat|ReadFile|ReadDir|WriteFile|Create|Mkdir|MkdirAll|Remove|RemoveAll|Rename|Symlink|Readlink|Chmod|Chtimes", "|") {
			if !osFileFuncs[fn] {
				t.Errorf("os.%s is flagged by the Confinement_Check but not by osFileFuncs", fn)
			}
		}
	})

	t.Run("non-regular go file fails closed", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(clean), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "b.go"), 0o700); err != nil {
			t.Fatal(err)
		}
		got, err := purityViolations(dir, mod)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(got, "\n"), "b.go: not a regular file") {
			t.Fatalf("violations = %q, want b.go reported as not a regular file", got)
		}
	})

	t.Run("mutation reverted passes again", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "a.go")
		// The mutation removes the marker line above the os.OpenFile call.
		mutated := strings.Replace(clean, "\t// airlock:allow-host-fs fixture path under the session state directory\n", "", 1)
		if mutated == clean {
			t.Fatal("the mutation did not change the fixture")
		}
		for i, src := range []string{clean, mutated, clean} {
			if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := purityViolations(dir, mod)
			if err != nil {
				t.Fatal(err)
			}
			if wantFail := i == 1; (len(got) != 0) != wantFail {
				t.Fatalf("step %d: violations = %q, want failure=%v", i, got, wantFail)
			}
		}
	})

	t.Run("empty module path", func(t *testing.T) {
		if _, err := purityViolations(t.TempDir(), ""); err == nil {
			t.Fatal("purityViolations with empty module path = nil error, want error")
		}
	})

	t.Run("unreadable directory", func(t *testing.T) {
		if _, err := purityViolations(filepath.Join(t.TempDir(), "missing"), mod); err == nil {
			t.Fatal("purityViolations on a missing directory = nil error, want error")
		}
	})

	for _, tc := range []struct {
		name  string
		files []string
	}{
		{"empty dir", nil},
		{"only tests", []string{"a_test.go"}},
		{"only non-go files", []string{"notes.txt"}},
	} {
		t.Run("zero non-test files: "+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("package p\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := purityViolations(dir, mod); !errors.Is(err, errNoNonTestFiles) {
				t.Fatalf("purityViolations error = %v, want %v", err, errNoNonTestFiles)
			}
		})
	}
}
