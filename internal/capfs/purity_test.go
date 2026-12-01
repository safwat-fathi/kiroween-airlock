package capfs

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// keychainBinary is assembled from pieces so that this file, which is itself
// scanned for it, never contains the literal.
var keychainBinary = "/usr/bin/" + "security"

var errNoNonTestFiles = errors.New("no non-test .go files found")

// purityViolations scans every .go file directly in dir and returns one
// message per violation, each naming the file:
//   - any file, tests included, imports a path beginning with modulePath
//     (renamed, dot and blank imports count, since only the path is
//     inspected) (Requirement 2.2);
//   - any file contains keychainBinary anywhere (Requirement 23.8);
//   - a file cannot be read or parsed, or is not a regular file (fail closed).
//
// Unlike the policy package, capfs may import os, syscall and
// golang.org/x/sys, so no standard-library import is banned here.
//
// go/parser does not evaluate build constraints, so the //go:build darwin
// files are checked on every GOOS, and files excluded for the current
// GOOS/GOARCH are checked too. It returns errNoNonTestFiles when the
// directory holds no non-test .go file.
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
		if !strings.HasSuffix(name, "_test.go") {
			nonTest++
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: read: %v", name, err))
			continue
		}
		if bytes.Contains(src, []byte(keychainBinary)) {
			violations = append(violations, fmt.Sprintf("%s: names %s", name, keychainBinary))
		}
		f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: parse: %v", name, err))
			continue
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				violations = append(violations, fmt.Sprintf("%s: bad import literal %s", name, imp.Path.Value))
				continue
			}
			if strings.HasPrefix(p, modulePath) {
				violations = append(violations, fmt.Sprintf("%s: imports module package %q", name, p))
			}
		}
	}
	if nonTest == 0 {
		return violations, fmt.Errorf("%s: %w", dir, errNoNonTestFiles)
	}
	return violations, nil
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
			t.Fatal("no go.mod found above the capfs package")
		}
		dir = parent
	}
}

// TestImportPurity runs the capfs purity scan against the real package
// directory (Requirements 2.2, 23.8).
func TestImportPurity(t *testing.T) {
	violations, err := purityViolations(".", readModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestImportPurityDetects shows each check can fail ("a passing test must be
// able to fail"). Fixtures live under t.TempDir().
func TestImportPurityDetects(t *testing.T) {
	const mod = "example.com/fixture/mod"
	clean := "//go:build darwin\n\npackage p\n\nimport (\n\t\"os\"\n\t\"syscall\"\n\n\t\"golang.org/x/sys/unix\"\n)\n\nvar _ = os.Open\nvar _ = syscall.EINVAL\nvar _ = unix.O_CLOEXEC\n"

	tests := []struct {
		name  string
		files map[string]string
		want  []string // substrings, each must appear in some violation; nil means no violations
	}{
		{"clean, host syscalls allowed", map[string]string{"a.go": clean}, nil},
		{"module import in non-test", map[string]string{"a.go": "package p\n\nimport _ \"" + mod + "/internal/policy\"\n"}, []string{`a.go: imports module package "` + mod + `/internal/policy"`}},
		{"renamed module import", map[string]string{"a.go": "package p\n\nimport q \"" + mod + "/internal/quota\"\n\nvar _ = q.X\n"}, []string{"a.go: imports module package"}},
		{"dot module import", map[string]string{"a.go": "package p\n\nimport . \"" + mod + "/internal/audit\"\n"}, []string{"a.go: imports module package"}},
		{"module import in test", map[string]string{
			"a.go":      clean,
			"a_test.go": "package p\n\nimport _ \"" + mod + "/internal/journal\"\n",
		}, []string{"a_test.go: imports module package"}},
		{"build constraint ignored", map[string]string{
			"a.go":       clean,
			"b_linux.go": "//go:build linux && never\n\npackage p\n\nimport _ \"" + mod + "/internal/proto\"\n",
		}, []string{"b_linux.go: imports module package"}},
		{"security binary in non-test", map[string]string{"a.go": clean + "const s = \"" + keychainBinary + "\"\n"}, []string{"a.go: names " + keychainBinary}},
		{"security binary in test comment", map[string]string{
			"a.go":      clean,
			"a_test.go": "package p\n\n// runs " + keychainBinary + " find-generic-password\n",
		}, []string{"a_test.go: names " + keychainBinary}},
		{"unparsable fails closed", map[string]string{"a.go": "package p\n\nimport \"os\n"}, []string{"a.go: parse"}},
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
		for i, src := range []string{clean, "package p\n\nimport _ \"" + mod + "/internal/policy\"\n", clean} {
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
