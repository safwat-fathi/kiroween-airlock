package proto

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This file is the Import_Purity_Test (Requirement 1 criteria 1 to 4 and 11).
//
// It reads the package's own source with os.ReadDir and os.ReadFile and the module's go.mod with os.ReadFile. The
// confinement hook (scripts/kiro-confinement-check.py) does not scan _test.go files, and capfs's purity test needs no
// marker either, so no host-file-access marker is used here. Such a marker must never be put on a path under the
// project directory in any case.
//
// Every package-level name below starts with "purity" so that it cannot collide with a helper in another test file of
// this package.

// purityBannedImports are the exact import paths that no non-test source of the package may declare (Requirement 1
// criterion 2). Anything outside the standard library is refused separately, so golang.org/x/sys and the like need no
// entry here.
var purityBannedImports = map[string]bool{
	"os":            true,
	"os/exec":       true,
	"net":           true,
	"net/http":      true,
	"syscall":       true,
	"unsafe":        true,
	"io/ioutil":     true,
	"path/filepath": true,
}

// purityRapidPath is the one import outside the standard library that a _test.go file may use (Requirement 1
// criterion 3).
const purityRapidPath = "pgregory.net/rapid"

// purityFixtureMod is the module path of the fixtures. It has no dot on purpose: the module of this repository is
// "airlock", and a dotless module path is the case in which a "first path element has no dot" test alone would take a
// module package for a standard-library package.
const purityFixtureMod = "airlock"

var purityErrNoNonTestFiles = errors.New("no non-test .go files found")

// purityTarget is a GOOS/GOARCH pair that every non-test file name must match.
type purityTarget struct{ goos, goarch string }

// purityTargets are the builds the package must compile unchanged: darwin/arm64 (host) and linux/arm64 (guest). A
// suffix such as _arm64 matches both, so linux/amd64 is added to expose a GOARCH-only suffix. A GOOS suffix cannot
// match both darwin and linux, so those two expose every GOOS suffix.
var purityTargets = [...]purityTarget{
	{"darwin", "arm64"},
	{"linux", "arm64"},
	{"linux", "amd64"},
}

// purityNameExcludedBy returns the first of purityTargets whose build would leave out a file called name because of
// its name alone, or "" when every target accepts the name. The go/build rules decide, so no list of GOOS and GOARCH
// values is kept here. OpenFile hands back a bare package clause, so a build constraint inside the real file cannot
// influence the answer: that is a separate check.
func purityNameExcludedBy(name string) (string, error) {
	for _, tg := range purityTargets {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH = tg.goos, tg.goarch
		ctx.CgoEnabled = false
		ctx.UseAllFiles = false
		ctx.OpenFile = func(string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("package p\n")), nil
		}
		ok, err := ctx.MatchFile(".", name)
		if err != nil {
			return "", err
		}
		if !ok {
			return tg.goos + "/" + tg.goarch, nil
		}
	}
	return "", nil
}

// purityHasBuildConstraint reports whether a comment before the package clause is a //go:build or a // +build line.
// It does not evaluate the constraint: a constraint that can never hold (//go:build ignore) is as much a violation as
// one that can.
func purityHasBuildConstraint(f *ast.File) bool {
	for _, cg := range f.Comments {
		if cg.Pos() >= f.Package {
			break
		}
		for _, c := range cg.List {
			if constraint.IsGoBuild(c.Text) || constraint.IsPlusBuild(c.Text) {
				return true
			}
		}
	}
	return false
}

// purityIsStdlib reports whether p looks like a standard-library import path: its first element has no dot. The go
// command reserves dotless first elements for the standard library, and a dotless path that is neither in the standard
// library nor in the module does not build, so after the module-path check this is enough. "C" is the cgo
// pseudo-package and is never standard library.
func purityIsStdlib(p string) bool {
	if p == "" || p == "C" {
		return false
	}
	first, _, _ := strings.Cut(p, "/")
	return first != "" && !strings.Contains(first, ".")
}

// purityImportKind names a renamed, dot or blank import so that the message says how the path was imported. The path
// alone decides whether an import is a violation, so these three forms are counted exactly like a plain import.
func purityImportKind(imp *ast.ImportSpec) string {
	if imp.Name == nil {
		return ""
	}
	switch imp.Name.Name {
	case "_":
		return " (blank import)"
	case ".":
		return " (dot import)"
	default:
		return " (renamed to " + imp.Name.Name + ")"
	}
}

// purityImportProblem returns the violation for one import, or "" when the import is allowed. Non-test files may use
// the standard library except purityBannedImports. Test files may use the standard library, banned packages included,
// and purityRapidPath. Both kinds may not use the module's own packages (Requirement 1 criterion 1) or cgo.
func purityImportProblem(isTest bool, modulePath string, imp *ast.ImportSpec) string {
	p, err := strconv.Unquote(imp.Path.Value)
	if err != nil {
		return fmt.Sprintf("bad import literal %s", imp.Path.Value)
	}
	kind := purityImportKind(imp)
	switch {
	case strings.HasPrefix(p, modulePath):
		return fmt.Sprintf("imports module package %q%s", p, kind)
	case p == "C":
		return fmt.Sprintf("imports \"C\" (cgo)%s", kind)
	case !isTest && purityBannedImports[p]:
		return fmt.Sprintf("imports banned package %q%s", p, kind)
	case !isTest && !purityIsStdlib(p):
		return fmt.Sprintf("imports %q, which is outside the standard library%s", p, kind)
	case isTest && !purityIsStdlib(p) && p != purityRapidPath:
		return fmt.Sprintf("imports %q, which is neither the standard library nor %s%s", p, purityRapidPath, kind)
	}
	return ""
}

// purityScan scans every .go file directly in dir and returns one message per violation, each naming the file:
//   - any file imports a path that begins with modulePath, or "C" (renamed, dot and blank imports count, since only
//     the path is inspected) (Requirement 1 criteria 1 and 4);
//   - a non-test file imports a package in purityBannedImports, or any path outside the standard library
//     (Requirement 1 criterion 2);
//   - a _test.go file imports anything but the standard library and purityRapidPath (Requirement 1 criterion 3);
//   - a non-test file has a build constraint, or a name that a GOOS or GOARCH suffix keeps out of one of
//     purityTargets (Requirement 1 criterion 4);
//   - a file cannot be read or parsed, or is not a regular file (fail closed).
//
// go/parser does not evaluate build constraints, so files that a build for the current GOOS and GOARCH would leave out
// are checked too. Files whose names start with "_" or "." are never built by the go command, so their names are not
// held against the suffix rule, but their imports are still checked. purityScan returns purityErrNoNonTestFiles when
// the directory holds no non-test .go file (Requirement 1 criterion 11).
func purityScan(dir, modulePath string) ([]string, error) {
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
		f, err := parser.ParseFile(fset, name, src, parser.ImportsOnly|parser.ParseComments)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: parse: %v", name, err))
			continue
		}
		if !isTest {
			if purityHasBuildConstraint(f) {
				violations = append(violations, fmt.Sprintf("%s: has a build constraint", name))
			}
			if !strings.HasPrefix(name, "_") && !strings.HasPrefix(name, ".") {
				target, err := purityNameExcludedBy(name)
				switch {
				case err != nil:
					violations = append(violations, fmt.Sprintf("%s: file name check: %v", name, err))
				case target != "":
					violations = append(violations, fmt.Sprintf("%s: file name carries a GOOS or GOARCH suffix (not built for %s)", name, target))
				}
			}
		}
		for _, imp := range f.Imports {
			if problem := purityImportProblem(isTest, modulePath, imp); problem != "" {
				violations = append(violations, name+": "+problem)
			}
		}
	}
	if nonTest == 0 {
		return violations, fmt.Errorf("%s: %w", dir, purityErrNoNonTestFiles)
	}
	return violations, nil
}

// purityModulePath finds the nearest go.mod at or above the working directory and returns its module path, so no test
// hard-codes it.
func purityModulePath(t *testing.T) string {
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
			t.Fatal("no go.mod found above the proto package")
		}
		dir = parent
	}
}

// purityPkg builds a fixture source file that imports the given specs, each written as it appears in an import
// declaration (`"os"`, `_ "os"`, `o "os"`, `. "os"`). It has no body: only the imports are parsed.
func purityPkg(specs ...string) string {
	var b strings.Builder
	b.WriteString("package p\n")
	if len(specs) > 0 {
		b.WriteString("\nimport (\n")
		for _, s := range specs {
			b.WriteString("\t" + s + "\n")
		}
		b.WriteString(")\n")
	}
	return b.String()
}

func purityWriteFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// purityCheckViolations fails unless got holds exactly one violation for each entry of want, where an entry matches a
// violation that contains it. Counting both ways shows that a defect is reported once and that nothing else is.
func purityCheckViolations(t *testing.T, got, want []string) {
	t.Helper()
	used := make([]bool, len(got))
	for _, w := range want {
		found := false
		for i, g := range got {
			if !used[i] && strings.Contains(g, w) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			t.Errorf("violations = %q, want one containing %q", got, w)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d violations %q, want %d matching %q", len(got), got, len(want), want)
	}
}

// TestImportPurity runs the purity scan against the real package directory (Requirement 1 criteria 1 to 4 and 11).
func TestImportPurity(t *testing.T) {
	isolateEnv(t)
	violations, err := purityScan(".", purityModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

type purityCase struct {
	name  string
	mod   string // module path of the fixture; empty means purityFixtureMod
	files map[string]string
	want  []string // one entry per expected violation; nil means none
}

// purityCases lists a fixture for every kind of violation, and the clean fixtures that must stay clean.
func purityCases() []purityCase {
	const dotted = "example.com/fixture/mod"
	clean := map[string]string{
		"a.go":      purityPkg(`"encoding/json"`, `"errors"`, `"io"`, `"unicode/utf8"`),
		"a_test.go": purityPkg(`"os"`, `"os/exec"`, `"testing"`, `"go/parser"`, `"unsafe"`, `"pgregory.net/rapid"`),
		// Names that only look like a suffix: a bare GOOS or GOARCH name, a word that is not a GOOS or GOARCH, and a
		// "unix" tag that is not a file-name suffix.
		"linux.go":      purityPkg(`"fmt"`),
		"arm64.go":      purityPkg(`"fmt"`),
		"b_unix.go":     purityPkg(`"fmt"`),
		"c_linuxish.go": purityPkg(`"fmt"`),
	}

	tests := []purityCase{
		{name: "clean", files: clean},
	}

	// Requirement 1 criterion 2: every banned package, plain.
	for _, p := range []string{"os", "os/exec", "net", "net/http", "syscall", "unsafe", "io/ioutil", "path/filepath"} {
		tests = append(tests, purityCase{
			name:  "banned import " + p,
			files: map[string]string{"a.go": purityPkg(strconv.Quote(p))},
			want:  []string{"a.go: imports banned package " + strconv.Quote(p)},
		})
	}
	tests = append(tests,
		purityCase{
			name:  "banned blank import",
			files: map[string]string{"a.go": purityPkg(`_ "os"`)},
			want:  []string{`a.go: imports banned package "os" (blank import)`},
		},
		purityCase{
			name:  "banned renamed import",
			files: map[string]string{"a.go": purityPkg(`o "os"`)},
			want:  []string{`a.go: imports banned package "os" (renamed to o)`},
		},
		purityCase{
			name:  "banned dot import",
			files: map[string]string{"a.go": purityPkg(`. "os"`)},
			want:  []string{`a.go: imports banned package "os" (dot import)`},
		},
		purityCase{
			name:  "banned import in a second file",
			files: map[string]string{"a.go": purityPkg(`"io"`), "b.go": purityPkg(`"io"`, `"net/http"`)},
			want:  []string{`b.go: imports banned package "net/http"`},
		},
		purityCase{
			name:  "banned imports allowed in test files",
			files: map[string]string{"a.go": purityPkg(`"io"`), "a_test.go": purityPkg(`"os"`, `"syscall"`, `"path/filepath"`)},
		},
	)

	// Requirement 1 criterion 2: non-test files use the standard library only.
	for _, p := range []string{
		"golang.org/x/sys/unix", "golang.org/x/text/unicode/norm", "github.com/pelletier/go-toml/v2",
		purityRapidPath, "./local", "../up",
	} {
		tests = append(tests, purityCase{
			name:  "non-test outside standard library " + p,
			files: map[string]string{"a.go": purityPkg(strconv.Quote(p))},
			want:  []string{"a.go: imports " + strconv.Quote(p) + ", which is outside the standard library"},
		})
	}
	tests = append(tests, purityCase{
		name:  "non-test renamed outside standard library",
		files: map[string]string{"a.go": purityPkg(`u "golang.org/x/sys/unix"`)},
		want:  []string{`a.go: imports "golang.org/x/sys/unix", which is outside the standard library (renamed to u)`},
	})

	// Requirement 1 criterion 3: test files use the standard library and rapid only.
	for _, p := range []string{
		"golang.org/x/sys/unix", "github.com/pelletier/go-toml/v2", "pgregory.net/rapid/internal/x", "./local",
	} {
		tests = append(tests, purityCase{
			name:  "test outside standard library and rapid " + p,
			files: map[string]string{"a.go": purityPkg(`"io"`), "a_test.go": purityPkg(strconv.Quote(p))},
			want:  []string{"a_test.go: imports " + strconv.Quote(p) + ", which is neither the standard library nor " + purityRapidPath},
		})
	}

	// Requirement 1 criterion 1: module packages, in every import form, in non-test and test files, for a dotless and
	// for a dotted module path.
	tests = append(tests,
		purityCase{
			name:  "module import in non-test",
			files: map[string]string{"a.go": purityPkg(`"airlock/internal/policy"`)},
			want:  []string{`a.go: imports module package "airlock/internal/policy"`},
		},
		purityCase{
			name:  "module root import in non-test",
			files: map[string]string{"a.go": purityPkg(`"airlock"`)},
			want:  []string{`a.go: imports module package "airlock"`},
		},
		purityCase{
			name:  "renamed module import",
			files: map[string]string{"a.go": purityPkg(`q "airlock/internal/quota"`)},
			want:  []string{`a.go: imports module package "airlock/internal/quota" (renamed to q)`},
		},
		purityCase{
			name:  "dot module import",
			files: map[string]string{"a.go": purityPkg(`. "airlock/internal/audit"`)},
			want:  []string{`a.go: imports module package "airlock/internal/audit" (dot import)`},
		},
		purityCase{
			name:  "blank module import",
			files: map[string]string{"a.go": purityPkg(`_ "airlock/internal/capfs"`)},
			want:  []string{`a.go: imports module package "airlock/internal/capfs" (blank import)`},
		},
		purityCase{
			name:  "module import in test",
			files: map[string]string{"a.go": purityPkg(`"io"`), "a_test.go": purityPkg(`"airlock/internal/journal"`)},
			want:  []string{`a_test.go: imports module package "airlock/internal/journal"`},
		},
		purityCase{
			name:  "dotted module import in non-test",
			mod:   dotted,
			files: map[string]string{"a.go": purityPkg(`"example.com/fixture/mod/internal/policy"`)},
			want:  []string{`a.go: imports module package "example.com/fixture/mod/internal/policy"`},
		},
		purityCase{
			name:  "dotted module import in test",
			mod:   dotted,
			files: map[string]string{"a.go": purityPkg(`"io"`), "a_test.go": purityPkg(`_ "example.com/fixture/mod/internal/proto"`)},
			want:  []string{`a_test.go: imports module package "example.com/fixture/mod/internal/proto" (blank import)`},
		},
		purityCase{
			name:  "violations in two files each name their file",
			files: map[string]string{"a.go": purityPkg(`_ "os"`), "b.go": purityPkg(`"airlock/internal/capfs"`)},
			want:  []string{`a.go: imports banned package "os"`, `b.go: imports module package "airlock/internal/capfs"`},
		},
	)

	// Requirement 1 criterion 4: cgo.
	tests = append(tests,
		purityCase{
			name:  "import C in non-test",
			files: map[string]string{"a.go": "package p\n\nimport \"C\"\n"},
			want:  []string{`a.go: imports "C" (cgo)`},
		},
		purityCase{
			name:  "import C with a cgo preamble",
			files: map[string]string{"a.go": "package p\n\n/*\n#include <stdio.h>\n*/\nimport \"C\"\n"},
			want:  []string{`a.go: imports "C" (cgo)`},
		},
		purityCase{
			name:  "import C in test",
			files: map[string]string{"a.go": purityPkg(`"io"`), "a_test.go": "package p\n\nimport \"C\"\n"},
			want:  []string{`a_test.go: imports "C" (cgo)`},
		},
	)

	// Requirement 1 criterion 4: build constraints in a non-test file. The files are parsed whatever the constraint
	// says, so a constraint that never holds hides nothing.
	tests = append(tests,
		purityCase{
			name:  "go:build constraint",
			files: map[string]string{"a.go": "//go:build linux\n\npackage p\n"},
			want:  []string{"a.go: has a build constraint"},
		},
		purityCase{
			name:  "plus-build constraint",
			files: map[string]string{"a.go": "// +build linux\n\npackage p\n"},
			want:  []string{"a.go: has a build constraint"},
		},
		purityCase{
			name:  "constraint below a licence comment",
			files: map[string]string{"a.go": "// Copyright notice.\n\n//go:build darwin && arm64\n\npackage p\n"},
			want:  []string{"a.go: has a build constraint"},
		},
		purityCase{
			name:  "constraint that never holds still counts",
			files: map[string]string{"a.go": "//go:build ignore\n\npackage p\n"},
			want:  []string{"a.go: has a build constraint"},
		},
		purityCase{
			name:  "imports are checked under a constraint that never holds",
			files: map[string]string{"a.go": "//go:build ignore\n\npackage p\n\nimport _ \"os\"\n"},
			want:  []string{"a.go: has a build constraint", `a.go: imports banned package "os" (blank import)`},
		},
		purityCase{
			name:  "doc comment that mentions a constraint is not one",
			files: map[string]string{"a.go": "// Package p has no go:build line and no +build line.\npackage p\n"},
		},
	)

	// Files that the go command never builds are still read for their imports.
	tests = append(tests,
		purityCase{
			name:  "underscore file is checked for imports, not for a suffix",
			files: map[string]string{"a.go": purityPkg(`"io"`), "_a_linux.go": purityPkg(`"os"`)},
			want:  []string{`_a_linux.go: imports banned package "os"`},
		},
		purityCase{
			name:  "dot file is checked for imports, not for a suffix",
			files: map[string]string{"a.go": purityPkg(`"io"`), ".a_arm64.go": purityPkg(`"net"`)},
			want:  []string{`.a_arm64.go: imports banned package "net"`},
		},
	)
	return tests
}

// TestImportPurityDetects shows that each check can fail ("a passing test must be able to fail"). Fixtures live under
// t.TempDir().
func TestImportPurityDetects(t *testing.T) {
	isolateEnv(t)
	for _, tc := range purityCases() {
		t.Run(tc.name, func(t *testing.T) {
			mod := tc.mod
			if mod == "" {
				mod = purityFixtureMod
			}
			dir := t.TempDir()
			purityWriteFiles(t, dir, tc.files)
			got, err := purityScan(dir, mod)
			if err != nil {
				t.Fatalf("purityScan error = %v", err)
			}
			purityCheckViolations(t, got, tc.want)
		})
	}
}

// TestImportPurityNameSuffix covers the GOOS and GOARCH file-name rule (Requirement 1 criterion 4). Each fixture holds
// one clean file under the name in question, so the name is the only possible cause.
func TestImportPurityNameSuffix(t *testing.T) {
	isolateEnv(t)
	flagged := []string{
		"a_linux.go", "a_darwin.go", "a_windows.go", "a_freebsd.go", "a_ios.go", "a_android.go", "a_js.go", "a_wasip1.go",
		"a_arm64.go", "a_amd64.go", "a_386.go", "a_wasm.go",
		"a_linux_arm64.go", "a_darwin_arm64.go", "a_linux_amd64.go", "a_freebsd_amd64.go", "a_windows_386.go",
	}
	for _, name := range flagged {
		t.Run("suffix "+name, func(t *testing.T) {
			dir := t.TempDir()
			purityWriteFiles(t, dir, map[string]string{name: "package p\n"})
			got, err := purityScan(dir, purityFixtureMod)
			if err != nil {
				t.Fatalf("purityScan error = %v", err)
			}
			purityCheckViolations(t, got, []string{name + ": file name carries a GOOS or GOARCH suffix"})
		})
	}
	for _, name := range []string{"a.go", "linux.go", "arm64.go", "a_unix.go", "a_linuxish.go", "a_amd.go", "a_x86.go"} {
		t.Run("no suffix "+name, func(t *testing.T) {
			dir := t.TempDir()
			purityWriteFiles(t, dir, map[string]string{name: "package p\n"})
			got, err := purityScan(dir, purityFixtureMod)
			if err != nil {
				t.Fatalf("purityScan error = %v", err)
			}
			purityCheckViolations(t, got, nil)
		})
	}
}

// TestImportPurityFailsClosed covers the cases in which the scan cannot look at a file or at the package.
func TestImportPurityFailsClosed(t *testing.T) {
	isolateEnv(t)

	t.Run("unparsable file", func(t *testing.T) {
		dir := t.TempDir()
		purityWriteFiles(t, dir, map[string]string{"a.go": "package p\n\nimport \"os\n"})
		got, err := purityScan(dir, purityFixtureMod)
		if err != nil {
			t.Fatalf("purityScan error = %v", err)
		}
		purityCheckViolations(t, got, []string{"a.go: parse"})
	})

	t.Run("non-regular go file", func(t *testing.T) {
		dir := t.TempDir()
		purityWriteFiles(t, dir, map[string]string{"a.go": purityPkg(`"io"`)})
		if err := os.Mkdir(filepath.Join(dir, "b.go"), 0o700); err != nil {
			t.Fatal(err)
		}
		got, err := purityScan(dir, purityFixtureMod)
		if err != nil {
			t.Fatal(err)
		}
		purityCheckViolations(t, got, []string{"b.go: not a regular file"})
	})

	t.Run("symlinked go file", func(t *testing.T) {
		dir := t.TempDir()
		purityWriteFiles(t, dir, map[string]string{"a.go": purityPkg(`"io"`)})
		if err := os.Symlink(filepath.Join(dir, "a.go"), filepath.Join(dir, "b.go")); err != nil {
			t.Fatal(err)
		}
		got, err := purityScan(dir, purityFixtureMod)
		if err != nil {
			t.Fatal(err)
		}
		purityCheckViolations(t, got, []string{"b.go: not a regular file"})
	})

	t.Run("empty module path", func(t *testing.T) {
		if _, err := purityScan(t.TempDir(), ""); err == nil {
			t.Fatal("purityScan with an empty module path = nil error, want error")
		}
	})

	t.Run("missing directory", func(t *testing.T) {
		if _, err := purityScan(filepath.Join(t.TempDir(), "absent"), purityFixtureMod); err == nil {
			t.Fatal("purityScan of a missing directory = nil error, want error")
		}
	})

	// Requirement 1 criterion 11: the scan fails when it finds no non-test .go file.
	for _, tc := range []struct {
		name  string
		files map[string]string
	}{
		{"empty dir", nil},
		{"only tests", map[string]string{"a_test.go": "package p\n"}},
		{"only other files", map[string]string{"notes.txt": "x", "a.go.bak": "package p\n"}},
	} {
		t.Run("zero non-test files: "+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			purityWriteFiles(t, dir, tc.files)
			if _, err := purityScan(dir, purityFixtureMod); !errors.Is(err, purityErrNoNonTestFiles) {
				t.Fatalf("purityScan error = %v, want %v", err, purityErrNoNonTestFiles)
			}
		})
	}
}

// TestImportPurityMutation follows Requirement 1 criterion 12: adding the import `_ "os"` to a non-test file fails
// the scan, and removing it makes the scan pass again.
func TestImportPurityMutation(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "a.go")
	steps := []struct {
		src      string
		wantFail bool
	}{
		{purityPkg(`"io"`), false},
		{purityPkg(`"io"`, `_ "os"`), true},
		{purityPkg(`"io"`), false},
	}
	for i, st := range steps {
		if err := os.WriteFile(file, []byte(st.src), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := purityScan(dir, purityFixtureMod)
		if err != nil {
			t.Fatal(err)
		}
		if (len(got) != 0) != st.wantFail {
			t.Fatalf("step %d: violations = %q, want failure=%v", i, got, st.wantFail)
		}
	}
}
