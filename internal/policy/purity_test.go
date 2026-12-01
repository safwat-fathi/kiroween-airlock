package policy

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

// bannedImports are the exact import paths that no non-test policy source may
// declare (Requirement 2.4).
var bannedImports = map[string]bool{
	"os":            true,
	"os/exec":       true,
	"net":           true,
	"net/http":      true,
	"syscall":       true,
	"unsafe":        true,
	"io/ioutil":     true,
	"path/filepath": true,
}

// bannedImportPrefix bans every package under golang.org/x/sys (Requirement 2.4).
const bannedImportPrefix = "golang.org/x/sys"

// Both strings are assembled from pieces so that this file, which is itself
// scanned for the second one, never contains either literal.
var (
	hostFSMarker   = "airlock:" + "allow-host-fs"
	keychainBinary = "/usr/bin/" + "security"
)

var errNoNonTestFiles = errors.New("no non-test .go files found")

// purityViolations scans every .go file directly in dir and returns one
// message per violation, each naming the file:
//   - a non-test file imports a banned package (renamed, dot and blank imports
//     count, since only the path is inspected);
//   - any file, tests included, imports a path beginning with modulePath;
//   - a non-test file contains hostFSMarker anywhere;
//   - any file contains keychainBinary anywhere;
//   - a file cannot be read or parsed (fail closed).
//
// go/parser does not evaluate build constraints, so files excluded for the
// current GOOS/GOARCH are checked too. It returns errNoNonTestFiles when the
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
		isTest := strings.HasSuffix(name, "_test.go")
		if !isTest {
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
		if !isTest && bytes.Contains(src, []byte(hostFSMarker)) {
			violations = append(violations, fmt.Sprintf("%s: contains %s", name, hostFSMarker))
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
			if !isTest && (bannedImports[p] || strings.HasPrefix(p, bannedImportPrefix)) {
				violations = append(violations, fmt.Sprintf("%s: imports banned package %q", name, p))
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
			t.Fatal("no go.mod found above the policy package")
		}
		dir = parent
	}
}

// TestImportPurity is the Import_Purity_Test (Requirements 2.1, 2.4, 2.7, 2.8,
// 23.8) run against the real policy package directory.
func TestImportPurity(t *testing.T) {
	violations, err := purityViolations(".", readModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

// TestImportPurityDetects shows each check can fail (Requirement 2.10, and
// "a passing test must be able to fail"). Fixtures live under t.TempDir().
func TestImportPurityDetects(t *testing.T) {
	const mod = "example.com/fixture/mod"
	clean := "package p\n\nimport (\n\t\"errors\"\n\t\"io/fs\"\n)\n\nvar _ = errors.New\nvar _ fs.FileMode\n"

	tests := []struct {
		name  string
		files map[string]string
		want  []string // substrings, each must appear in some violation; nil means no violations
	}{
		{"clean", map[string]string{"a.go": clean}, nil},
		{"test files may import os", map[string]string{
			"a.go":      clean,
			"a_test.go": "package p\n\nimport (\n\t\"os\"\n\t\"path/filepath\"\n)\n",
		}, nil},
		{"blank os (mutation 2.10)", map[string]string{"a.go": "package p\n\nimport _ \"os\"\n"}, []string{`a.go: imports banned package "os"`}},
		{"renamed os/exec", map[string]string{"a.go": "package p\n\nimport x \"os/exec\"\n\nvar _ = x.Command\n"}, []string{`a.go: imports banned package "os/exec"`}},
		{"dot net/http", map[string]string{"a.go": "package p\n\nimport . \"net/http\"\n"}, []string{`"net/http"`}},
		{"each exact ban", map[string]string{
			"a.go": "package p\n\nimport (\n\t_ \"net\"\n\t_ \"syscall\"\n\t_ \"unsafe\"\n\t_ \"io/ioutil\"\n\t_ \"path/filepath\"\n)\n",
		}, []string{`"net"`, `"syscall"`, `"unsafe"`, `"io/ioutil"`, `"path/filepath"`}},
		{"x/sys prefix", map[string]string{"a.go": "package p\n\nimport _ \"golang.org/x/sys/unix\"\n"}, []string{`"golang.org/x/sys/unix"`}},
		{"build constraint ignored", map[string]string{
			"a.go":       clean,
			"b_linux.go": "//go:build linux && never\n\npackage p\n\nimport _ \"syscall\"\n",
		}, []string{`b_linux.go: imports banned package "syscall"`}},
		{"module import in non-test", map[string]string{"a.go": "package p\n\nimport _ \"" + mod + "/internal/capfs\"\n"}, []string{"a.go: imports module package"}},
		{"module import in test", map[string]string{
			"a.go":      clean,
			"a_test.go": "package p\n\nimport _ \"" + mod + "/internal/audit\"\n",
		}, []string{"a_test.go: imports module package"}},
		{"marker in non-test comment", map[string]string{"a.go": clean + "// " + hostFSMarker + " reason\n"}, []string{"a.go: contains " + hostFSMarker}},
		{"marker allowed in test", map[string]string{
			"a.go":      clean,
			"a_test.go": "package p\n\n// " + hostFSMarker + "\n",
		}, nil},
		{"security binary in test", map[string]string{
			"a.go":      clean,
			"a_test.go": "package p\n\nconst s = \"" + keychainBinary + "\"\n",
		}, []string{"a_test.go: names " + keychainBinary}},
		{"security binary in non-test", map[string]string{"a.go": clean + "const s = \"" + keychainBinary + "\"\n"}, []string{"a.go: names " + keychainBinary}},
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

	t.Run("mutation reverted passes again", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "a.go")
		for i, src := range []string{clean, "package p\n\nimport _ \"os\"\n", clean} {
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
