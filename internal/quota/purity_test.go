package quota

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

var errNoNonTestFiles = errors.New("no non-test .go files found")

// bannedSyncNames are the sync types a non-test file may not use
// (Requirement 3.1: Take is an atomic compare-and-swap loop and takes no
// mutex).
var bannedSyncNames = map[string]bool{"Mutex": true, "RWMutex": true, "Once": true}

// isStdlibPath reports whether an import path looks like a standard-library
// package: its first element has no dot and is not "C". Every non-standard
// path that can compile either has a dotted first element or belongs to the
// main module, and purityViolations rejects the main module's paths
// separately, so this test is enough for the quota package.
func isStdlibPath(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return first != "" && first != "C" && !strings.Contains(first, ".")
}

// purityViolations scans every .go file directly in dir, tests included, and
// returns one message per violation, each naming the file:
//   - any file imports a path beginning with modulePath (blank, dot and
//     renamed imports count, since only the path is inspected)
//     (Requirement 1.1);
//   - a non-test file imports a path outside the standard library
//     (Requirement 1.4);
//   - a non-test file carries a //go:build line, or a legacy // +build line
//     before the package clause (Requirement 1.6);
//   - a non-test file imports "sync" in any form (plain, blank, dot or
//     renamed), or selects sync.Mutex, sync.RWMutex or sync.Once, also
//     through a renamed import (Requirement 3.1). sync/atomic is a different
//     package and is allowed;
//   - a file cannot be read or parsed, or is not a regular file (fail
//     closed).
//
// Test files may import any package outside the module, sync included: the
// concurrency tests need it.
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

	// syncNames holds every local name the sync package is known by.
	syncNames := map[string]bool{"sync": true}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			add(imp.Pos(), "bad import literal %s", imp.Path.Value)
			continue
		}
		switch {
		case strings.HasPrefix(p, modulePath):
			add(imp.Pos(), "imports module package %q", p)
		case isTest:
			// Test files may import any package outside the module.
		case p == "sync":
			if imp.Name != nil {
				syncNames[imp.Name.Name] = true
				add(imp.Pos(), "imports %q as %s", p, imp.Name.Name)
			} else {
				add(imp.Pos(), "imports %q", p)
			}
		case !isStdlibPath(p):
			add(imp.Pos(), "imports %q, which is outside the standard library", p)
		}
	}
	if isTest {
		return out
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

	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if id, ok := sel.X.(*ast.Ident); ok && syncNames[id.Name] && bannedSyncNames[sel.Sel.Name] {
			add(sel.Pos(), "uses sync.%s", sel.Sel.Name)
		}
		return true
	})
	return out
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
			t.Fatal("no go.mod found above the quota package")
		}
		dir = parent
	}
}

// TestImportPurity runs the quota purity scan against the real package
// directory (Requirements 1.1, 1.4, 1.6, 3.1).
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
		{"sync", true},
		{"sync/atomic", true},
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

// TestImportPurityDetects shows each check can fail ("a passing test must be
// able to fail"). Fixtures live under t.TempDir().
func TestImportPurityDetects(t *testing.T) {
	isolateEnv(t)
	const mod = "example.com/fixture/mod"
	clean := "package p\n\nimport (\n\t\"errors\"\n\t\"sync/atomic\"\n)\n\nvar _ = errors.New\n\nvar _ atomic.Int64\n"
	withImport := func(imp, body string) string {
		return "package p\n\nimport " + imp + "\n\n" + body + "\n"
	}

	tests := []struct {
		name  string
		files map[string]string
		want  []string // substrings, each must appear in some violation; nil means no violations
	}{
		{"clean, sync/atomic allowed", map[string]string{"a.go": clean}, nil},

		// Requirement 1.1: module imports, any file, any form.
		{"module import in non-test", map[string]string{"a.go": withImport(`_ "`+mod+`/internal/policy"`, "")},
			[]string{`a.go: imports module package "` + mod + `/internal/policy"`}},
		{"renamed module import", map[string]string{"a.go": withImport(`q "`+mod+`/internal/quota"`, "var _ = q.X")},
			[]string{"a.go: imports module package"}},
		{"dot module import", map[string]string{"a.go": withImport(`. "`+mod+`/internal/audit"`, "")},
			[]string{"a.go: imports module package"}},
		{"module import in test", map[string]string{
			"a.go":      clean,
			"a_test.go": withImport(`_ "`+mod+`/internal/journal"`, ""),
		}, []string{"a_test.go: imports module package"}},
		{"module root import", map[string]string{"a.go": withImport(`_ "`+mod+`"`, "")},
			[]string{"a.go: imports module package"}},
		{"build constraint ignored when scanning", map[string]string{
			"a.go":       clean,
			"b_linux.go": "//go:build linux && never\n\npackage p\n\nimport _ \"" + mod + "/internal/proto\"\n",
		}, []string{"b_linux.go: imports module package"}},

		// Requirement 1.4: standard library only in non-test files.
		{"non-stdlib import in non-test", map[string]string{"a.go": withImport(`"golang.org/x/sys/unix"`, "var _ = unix.O_CLOEXEC")},
			[]string{`a.go: imports "golang.org/x/sys/unix", which is outside the standard library`}},
		{"cgo import in non-test", map[string]string{"a.go": withImport(`"C"`, "")},
			[]string{`a.go: imports "C", which is outside the standard library`}},
		{"test files may import rapid and sync", map[string]string{
			"a.go":      clean,
			"a_test.go": "package p\n\nimport (\n\t\"sync\"\n\n\t\"pgregory.net/rapid\"\n)\n\nvar mu sync.Mutex\n\nvar _ = rapid.Check\n",
		}, nil},

		// Requirement 1.6: no build constraint in non-test files.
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

		// Requirement 3.1: no sync import, no sync.Mutex, RWMutex or Once.
		{"plain sync import", map[string]string{"a.go": withImport(`"sync"`, "")},
			[]string{`a.go: imports "sync"`}},
		{"blank sync import next to sync/atomic", map[string]string{
			"a.go": "package p\n\nimport (\n\t\"errors\"\n\t_ \"sync\"\n\t\"sync/atomic\"\n)\n\nvar _ = errors.New\n\nvar _ atomic.Int64\n",
		}, []string{`a.go: imports "sync" as _`}},
		{"renamed sync import", map[string]string{"a.go": withImport(`s "sync"`, "")},
			[]string{`a.go: imports "sync" as s`}},
		{"dot sync import", map[string]string{"a.go": withImport(`. "sync"`, "")},
			[]string{`a.go: imports "sync" as .`}},
		{"sync.Mutex", map[string]string{"a.go": withImport(`"sync"`, "var mu sync.Mutex")},
			[]string{"a.go: uses sync.Mutex"}},
		{"sync.RWMutex", map[string]string{"a.go": withImport(`"sync"`, "var mu sync.RWMutex")},
			[]string{"a.go: uses sync.RWMutex"}},
		{"sync.Once", map[string]string{"a.go": withImport(`"sync"`, "var once sync.Once")},
			[]string{"a.go: uses sync.Once"}},
		{"embedded sync.Mutex", map[string]string{"a.go": withImport(`"sync"`, "type T struct{ sync.Mutex }")},
			[]string{"a.go: uses sync.Mutex"}},
		{"renamed sync.RWMutex", map[string]string{"a.go": withImport(`s "sync"`, "var mu s.RWMutex")},
			[]string{`a.go: imports "sync" as s`, "a.go: uses sync.RWMutex"}},
		{"sync.Mutex without an import", map[string]string{"a.go": "package p\n\nvar mu sync.Mutex\n"},
			[]string{"a.go: uses sync.Mutex"}},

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
		mutated := "package p\n\nimport (\n\t\"errors\"\n\t_ \"sync\"\n\t\"sync/atomic\"\n)\n\nvar _ = errors.New\n\nvar _ atomic.Int64\n"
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
