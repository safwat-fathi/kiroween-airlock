package egress

import (
	"errors"
	"fmt"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This file holds the package's source scans (Requirements 1.1 to 1.4, 1.6, 29.2, 29.3). Each scan is a function of a
// directory, so the production tests point it at the package and the fixture tests point it at synthetic directories.
// A scan that no fixture can make fail proves nothing, so every rule has a fixture row that violates it and a control
// row that does not.

const (
	// rapidImport is the one third-party import that a test file may add (Requirement 1.4).
	rapidImport = "pgregory.net/rapid"

	// policyPackage is the one package of the Module that this package may import (Requirements 1.1, 1.2).
	policyPackage = "internal/policy"
)

// keychainTool is spelled in two pieces so that this file does not name the path it polices.
const keychainTool = "/usr/bin/" + "security"

// keychainFiles are the only files that may name keychainTool (Requirement 29.3).
var keychainFiles = map[string]bool{"secret.go": true, "secret_test.go": true}

// listGoFiles returns the sorted names of the regular .go files directly inside dir, with a finding for every .go
// entry that is not a regular file. A symlink or directory named *.go would otherwise be skipped by the scans while
// the Go tool still reads it.
func listGoFiles(dir string) (names, findings []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("read package directory: %w", err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		if !e.Type().IsRegular() {
			findings = append(findings, fmt.Sprintf("%s: not a regular file; the scans cannot vouch for it", e.Name()))
			continue
		}
		names = append(names, e.Name())
	}
	return names, findings, nil
}

// parseModulePath returns the module path that a go.mod file declares. It fails on a missing or empty path: an empty
// module path would make every module import look like the standard library.
func parseModulePath(goMod []byte) (string, error) {
	for _, line := range strings.Split(string(goMod), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "module" {
			continue
		}
		path := fields[1]
		if path[0] == '"' || path[0] == '`' {
			unquoted, err := strconv.Unquote(path)
			if err != nil {
				return "", fmt.Errorf("go.mod module path %s: %w", path, err)
			}
			path = unquoted
		}
		if path == "" {
			break
		}
		return path, nil
	}
	return "", errors.New("go.mod declares no module path")
}

// classifyImport returns why the import path p is not allowed in a file of this package, or "" when it is allowed.
// A non-test file may import the standard library and <module>/internal/policy. A test file may also import rapid.
//
// The module path is tested first. The Module's own path (airlock) has no dot, so the "first element has no dot"
// rule for the standard library would otherwise accept every package of the Module.
func classifyImport(p, modulePath string, testFile bool) string {
	if p == "C" {
		return `the pseudo-package "C" (cgo) is not allowed`
	}
	if p == modulePath || strings.HasPrefix(p, modulePath+"/") {
		switch {
		case p == modulePath+"/"+policyPackage:
			return ""
		case isModulePackage(p, modulePath, "internal/audit"):
			return "internal/audit is forbidden: audit facts leave only through Config.Emit (Requirement 1.3)"
		case isModulePackage(p, modulePath, "internal/capfs"):
			return "internal/capfs is forbidden (Requirement 29.2)"
		default:
			return "the only package of the Module that may be imported is " + policyPackage + " (Requirements 1.1, 1.2)"
		}
	}
	first, _, _ := strings.Cut(p, "/")
	if !strings.Contains(first, ".") {
		return "" // standard library
	}
	if testFile && p == rapidImport {
		return ""
	}
	if testFile {
		return "only the standard library, " + policyPackage + " and " + rapidImport + " are allowed (Requirements 1.2, 1.4)"
	}
	return "only the standard library and " + policyPackage + " are allowed (Requirements 1.1, 1.4)"
}

// isModulePackage reports whether p is the package <module>/<rel> or one of its subpackages.
func isModulePackage(p, modulePath, rel string) bool {
	full := modulePath + "/" + rel
	return p == full || strings.HasPrefix(p, full+"/")
}

// scanImports parses the imports of every .go file in dir, test files included, with parser.ImportsOnly. That mode
// reads no build constraint, so a file that carries one is checked like any other. It returns one finding per
// disallowed import, naming the file and the import, and a finding when dir holds no non-test file at all.
func scanImports(dir, modulePath string) ([]string, error) {
	if modulePath == "" {
		return nil, errors.New("empty module path")
	}
	names, findings, err := listGoFiles(dir)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	nonTest := 0
	for _, name := range names {
		testFile := strings.HasSuffix(name, "_test.go")
		if !testFile {
			nonTest++
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.ImportsOnly)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return nil, fmt.Errorf("%s: import path %s: %w", name, imp.Path.Value, err)
			}
			if reason := classifyImport(p, modulePath, testFile); reason != "" {
				findings = append(findings, fmt.Sprintf("%s: import %q: %s", name, p, reason))
			}
		}
	}
	if nonTest == 0 {
		findings = append(findings, "no non-test .go file found in "+dir+"; the import scan would pass without checking anything")
	}
	return findings, nil
}

// scanBuildConstraints returns a finding for every //go:build or // +build line in a non-test .go file of dir
// (Requirement 1.6). Every line counts, not only those before the package clause, and leading blanks are ignored, as
// the go tool ignores them.
func scanBuildConstraints(dir string) ([]string, error) {
	names, findings, err := listGoFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if constraint.IsGoBuild(line) || constraint.IsPlusBuild(line) {
				findings = append(findings, fmt.Sprintf("%s:%d: build constraint %q (Requirement 1.6)", name, i+1, line))
			}
		}
	}
	return findings, nil
}

// scanKeychainPath returns a finding for every line, comments included, of a .go file of dir other than the files in
// keychainFiles that names keychainTool (Requirement 29.3).
func scanKeychainPath(dir string) ([]string, error) {
	names, findings, err := listGoFiles(dir)
	if err != nil {
		return nil, err
	}
	for _, name := range names {
		if keychainFiles[name] {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			if strings.Contains(line, keychainTool) {
				findings = append(findings, fmt.Sprintf("%s:%d: names the Keychain tool; only secret.go may (Requirement 29.3)", name, i+1))
			}
		}
	}
	return findings, nil
}

// reportFindings fails t once per finding.
func reportFindings(t *testing.T, findings []string) {
	t.Helper()
	for _, f := range findings {
		t.Error(f)
	}
}

// writeFixture writes files into a fresh t.TempDir() and returns it.
func writeFixture(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// importSrc returns the source of a file in package egress that imports the given paths.
func importSrc(imports ...string) string {
	var b strings.Builder
	b.WriteString("package egress\n")
	if len(imports) > 0 {
		b.WriteString("\nimport (\n")
		for _, p := range imports {
			b.WriteString("\t" + strconv.Quote(p) + "\n")
		}
		b.WriteString(")\n")
	}
	return b.String()
}

// ---- Production tests: the real package ----

// productionModulePath reads the module path from the go.mod above the package directory at test time. It also checks
// that internal/policy exists below that go.mod, so that a wrong go.mod cannot silently change what the scans accept.
func productionModulePath(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		goMod := filepath.Join(dir, "go.mod")
		if fi, err := os.Lstat(goMod); err == nil && fi.Mode().IsRegular() {
			data, err := os.ReadFile(goMod)
			if err != nil {
				t.Fatal(err)
			}
			modulePath, err := parseModulePath(data)
			if err != nil {
				t.Fatalf("%s: %v", goMod, err)
			}
			if fi, err := os.Stat(filepath.Join(dir, filepath.FromSlash(policyPackage))); err != nil || !fi.IsDir() {
				t.Fatalf("%s: module %q has no %s directory beside go.mod; the module path is not the one this package belongs to", goMod, modulePath, policyPackage)
			}
			return modulePath
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found in any parent of the package directory")
		}
		dir = parent
	}
}

// TestImportPurity is the Import_Purity_Test (Requirements 1.1 to 1.4, 29.2). Non-test files import only the
// standard library and internal/policy. Test files may also import rapid. Nothing imports internal/audit or
// internal/capfs.
func TestImportPurity(t *testing.T) {
	findings, err := scanImports(".", productionModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	reportFindings(t, findings)
}

// TestNoBuildConstraints fails when a non-test file carries a //go:build or // +build line (Requirement 1.6).
func TestNoBuildConstraints(t *testing.T) {
	findings, err := scanBuildConstraints(".")
	if err != nil {
		t.Fatal(err)
	}
	reportFindings(t, findings)
}

// TestKeychainPathConfined fails when a file other than secret.go and secret_test.go names the Keychain tool
// (Requirement 29.3).
func TestKeychainPathConfined(t *testing.T) {
	findings, err := scanKeychainPath(".")
	if err != nil {
		t.Fatal(err)
	}
	reportFindings(t, findings)
}

// ---- Fixture tests: each scan must be able to fail ----

func TestParseModulePath(t *testing.T) {
	tests := []struct {
		name    string
		goMod   string
		want    string
		wantErr bool
	}{
		{"plain", "module airlock\n\ngo 1.27.4\n", "airlock", false},
		{"leading comment and trailing comment", "// header\nmodule airlock // trailing\n", "airlock", false},
		{"quoted", "module \"airlock\"\n", "airlock", false},
		{"dotted", "module example.com/x/airlock\n", "example.com/x/airlock", false},
		{"no module line", "go 1.27.4\n", "", true},
		{"empty file", "", "", true},
		{"module without path", "module\n", "", true},
		{"empty quoted path", "module \"\"\n", "", true},
		{"bad quote", "module \"airlock\n", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseModulePath([]byte(tc.goMod))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("parseModulePath = %q, nil; want an error", got)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("parseModulePath = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestClassifyImport(t *testing.T) {
	const mod = "airlock"
	tests := []struct {
		name     string
		path     string
		testFile bool
		want     string // "" means allowed; otherwise a substring of the reason
	}{
		// Allowed, and so the controls for every row below.
		{"stdlib fmt", "fmt", false, ""},
		{"stdlib nested", "net/http/httputil", false, ""},
		{"stdlib crypto", "crypto/tls", true, ""},
		{"policy in non-test file", "airlock/internal/policy", false, ""},
		{"policy in test file", "airlock/internal/policy", true, ""},
		{"rapid in test file", "pgregory.net/rapid", true, ""},

		// The Module's own path has no dot, so these would pass as standard library without the module check.
		{"audit", "airlock/internal/audit", false, "audit"},
		{"audit in test file", "airlock/internal/audit", true, "audit"},
		{"audit subpackage", "airlock/internal/audit/sub", false, "audit"},
		{"capfs", "airlock/internal/capfs", false, "capfs"},
		{"capfs in test file", "airlock/internal/capfs", true, "capfs"},
		{"journal", "airlock/internal/journal", false, "internal/policy"},
		{"proto", "airlock/internal/proto", true, "internal/policy"},
		{"module root", "airlock", false, "internal/policy"},
		{"policy subpackage", "airlock/internal/policy/sub", false, "internal/policy"},
		{"policy name prefix", "airlock/internal/policyx", false, "internal/policy"},

		{"rapid in non-test file", "pgregory.net/rapid", false, "standard library"},
		{"rapid subpackage in test file", "pgregory.net/rapid/sub", true, "rapid"},
		{"x/sys in non-test file", "golang.org/x/sys/unix", false, "standard library"},
		{"x/sys in test file", "golang.org/x/sys/unix", true, "rapid"},
		{"toml", "github.com/pelletier/go-toml/v2", false, "standard library"},
		{"relative import", "./local", false, "standard library"},
		{"cgo", "C", false, "cgo"},
		{"cgo in test file", "C", true, "cgo"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyImport(tc.path, mod, tc.testFile)
			if tc.want == "" {
				if got != "" {
					t.Fatalf("classifyImport(%q) = %q, want allowed", tc.path, got)
				}
				return
			}
			if !strings.Contains(got, tc.want) {
				t.Fatalf("classifyImport(%q) = %q, want a reason containing %q", tc.path, got, tc.want)
			}
		})
	}

	// A dotted module path takes the same route: its own packages are module imports whatever the dots say.
	if got := classifyImport("example.com/x/airlock/internal/capfs", "example.com/x/airlock", false); !strings.Contains(got, "capfs") {
		t.Fatalf("dotted module: capfs reason = %q", got)
	}
	if got := classifyImport("example.com/x/airlock/internal/policy", "example.com/x/airlock", false); got != "" {
		t.Fatalf("dotted module: policy reason = %q, want allowed", got)
	}
}

func TestScanImportsFixtures(t *testing.T) {
	const mod = "airlock"
	tests := []struct {
		name    string
		files   map[string]string
		want    []string // one substring per expected finding, in order
		wantErr bool
	}{
		{
			name: "control: clean package",
			files: map[string]string{
				"limits.go":      importSrc("net/http", "airlock/internal/policy"),
				"limits_test.go": importSrc("testing", "pgregory.net/rapid", "airlock/internal/policy"),
			},
		},
		{
			name:  "rapid in a non-test file",
			files: map[string]string{"a.go": importSrc(rapidImport)},
			want:  []string{`a.go: import "pgregory.net/rapid"`},
		},
		{
			name:  "capfs in a non-test file",
			files: map[string]string{"a.go": importSrc("airlock/internal/capfs")},
			want:  []string{`a.go: import "airlock/internal/capfs"`},
		},
		{
			name: "audit in a test file",
			files: map[string]string{
				"a.go":      importSrc("fmt"),
				"a_test.go": importSrc("airlock/internal/audit"),
			},
			want: []string{`a_test.go: import "airlock/internal/audit"`},
		},
		{
			name: "third-party module in a test file",
			files: map[string]string{
				"a.go":      importSrc("fmt"),
				"a_test.go": importSrc("golang.org/x/sys/unix"),
			},
			want: []string{`a_test.go: import "golang.org/x/sys/unix"`},
		},
		{
			name:  "build constraints do not hide an import",
			files: map[string]string{"a.go": "//go:build ignore\n\n" + importSrc("airlock/internal/capfs")},
			want:  []string{`a.go: import "airlock/internal/capfs"`},
		},
		{
			name: "findings name each file and import",
			files: map[string]string{
				"a.go": importSrc("airlock/internal/audit", "os"),
				"b.go": importSrc("airlock/internal/capfs"),
			},
			want: []string{`a.go: import "airlock/internal/audit"`, `b.go: import "airlock/internal/capfs"`},
		},
		{
			name:  "no files at all",
			files: map[string]string{},
			want:  []string{"no non-test .go file"},
		},
		{
			name:  "only a test file",
			files: map[string]string{"a_test.go": importSrc("testing")},
			want:  []string{"no non-test .go file"},
		},
		{
			name:    "unparsable file",
			files:   map[string]string{"a.go": "this is not Go\n"},
			wantErr: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := scanImports(writeFixture(t, tc.files), mod)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("scanImports = %q, nil; want an error", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			assertFindings(t, got, tc.want)
		})
	}

	t.Run("empty module path is an error, not a pass", func(t *testing.T) {
		dir := writeFixture(t, map[string]string{"a.go": importSrc("airlock/internal/capfs")})
		if got, err := scanImports(dir, ""); err == nil {
			t.Fatalf("scanImports with an empty module path = %q, nil; want an error", got)
		}
	})
}

func TestScanBuildConstraintsFixtures(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"control: no constraint", map[string]string{"a.go": "package egress\n"}, nil},
		{"go:build line", map[string]string{"a.go": "//go:build linux\n\npackage egress\n"}, []string{"a.go:1:"}},
		{"plus build line", map[string]string{"a.go": "// +build linux\n\npackage egress\n"}, []string{"a.go:1:"}},
		{"plus build without space", map[string]string{"a.go": "//+build linux\n\npackage egress\n"}, []string{"a.go:1:"}},
		{"indented", map[string]string{"a.go": "package egress\n\n\t//go:build darwin\n"}, []string{"a.go:3:"}},
		{"after the package clause", map[string]string{"a.go": "package egress\n\n//go:build darwin\n"}, []string{"a.go:3:"}},
		{"CRLF line ending", map[string]string{"a.go": "//go:build linux\r\n\r\npackage egress\r\n"}, []string{"a.go:1:"}},
		{
			"both forms in two files",
			map[string]string{"a.go": "//go:build linux\n\npackage egress\n", "b.go": "package egress\n// +build darwin\n"},
			[]string{"a.go:1:", "b.go:2:"},
		},
		{"test files are not scanned", map[string]string{"a.go": "package egress\n", "a_test.go": "//go:build linux\n\npackage egress\n"}, nil},
		{"comment that only mentions the directive", map[string]string{"a.go": "// the go:build line is absent\npackage egress\n"}, nil},
		{"directive-like prefix", map[string]string{"a.go": "//go:buildfoo\npackage egress\n"}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := scanBuildConstraints(writeFixture(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			assertFindings(t, got, tc.want)
		})
	}
}

func TestScanKeychainPathFixtures(t *testing.T) {
	use := "package egress\n\nconst tool = \"" + keychainTool + "\"\n"
	clean := "package egress\n"
	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"control: clean package", map[string]string{"a.go": clean, "a_test.go": clean}, nil},
		{"secret.go may name it", map[string]string{"secret.go": use}, nil},
		{"secret_test.go may name it", map[string]string{"secret_test.go": use}, nil},
		{"another non-test file", map[string]string{"factotum.go": clean + "\nvar x = \"" + keychainTool + "\"\n"}, []string{"factotum.go:3:"}},
		{"another test file", map[string]string{"factotum_test.go": use}, []string{"factotum_test.go:3:"}},
		{"a comment names it too", map[string]string{"egress.go": "// runs " + keychainTool + " on demand\npackage egress\n"}, []string{"egress.go:1:"}},
		{"a name that only starts like secret.go", map[string]string{"secret_helper.go": use}, []string{"secret_helper.go:3:"}},
		{"allowed and forbidden together", map[string]string{"secret.go": use, "b.go": use}, []string{"b.go:3:"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := scanKeychainPath(writeFixture(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			assertFindings(t, got, tc.want)
		})
	}
}

// TestScansRejectNonRegularGoFiles shows that a symlink or directory named *.go is reported by every scan and not
// skipped, because the go tool would still compile a symlinked file.
func TestScansRejectNonRegularGoFiles(t *testing.T) {
	dir := writeFixture(t, map[string]string{"real.go": importSrc("fmt")})
	if err := os.Symlink(filepath.Join(dir, "real.go"), filepath.Join(dir, "link.go")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "dir.go"), 0o700); err != nil {
		t.Fatal(err)
	}

	scans := map[string]func() ([]string, error){
		"imports":      func() ([]string, error) { return scanImports(dir, "airlock") },
		"constraints":  func() ([]string, error) { return scanBuildConstraints(dir) },
		"keychainPath": func() ([]string, error) { return scanKeychainPath(dir) },
	}
	for name, scan := range scans {
		t.Run(name, func(t *testing.T) {
			got, err := scan()
			if err != nil {
				t.Fatal(err)
			}
			assertFindings(t, got, []string{"dir.go: not a regular file", "link.go: not a regular file"})
		})
	}
}

// assertFindings fails unless got holds exactly one finding per entry of want, in order, each containing its entry.
func assertFindings(t *testing.T, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("findings = %q, want %d finding(s) containing %q", got, len(want), want)
	}
	for i := range want {
		if !strings.Contains(got[i], want[i]) {
			t.Errorf("finding %d = %q, want it to contain %q", i, got[i], want[i])
		}
	}
}
