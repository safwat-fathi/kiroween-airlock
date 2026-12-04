package egress

import (
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// This file holds the exported-surface test (Requirement 1.9). The package exports exactly Config, Event, New,
// SafeDial and ErrNonPublicIP. The scan is a function of a directory, so the production test points it at the package
// and the fixture tests point it at synthetic directories that add and remove identifiers. A scan that no fixture can
// make fail proves nothing (security-invariants, rule 8), so every kind of declaration has a fixture row that adds it
// and a control row that does not.

// surfaceWant is the exported surface that Requirement 1.9 fixes. Change it only together with the requirement.
var surfaceWant = []string{"Config", "Event", "New", "SafeDial", "ErrNonPublicIP"}

// Errors that exportedIdentifiers returns when it cannot vouch for its answer. An empty answer for a directory with
// no non-test file would otherwise read as "the package exports nothing".
var (
	errSurfaceNoFiles    = errors.New("no non-test .go file found")
	errSurfaceNotRegular = errors.New("a .go entry is not a regular file")
)

// surfaceIdent describes one exported package-level declaration.
type surfaceIdent struct {
	Kind string // "func", "type", "var" or "const"
	File string // base name of the declaring file
}

// exportedIdentifiers returns the exported package-level identifiers that the non-test .go files directly inside dir
// declare, keyed by name. It lists top-level functions without a receiver, types (aliases included), and every name of
// every var and const spec, grouped or not. It does not list methods, struct fields, interface methods, names
// declared inside a function body, or the blank identifier. It applies no build-constraint filtering, so a file with a
// //go:build line is read like any other. Test files are skipped. If two files declare the same name, the file that
// sorts first is reported.
func exportedIdentifiers(dir string) (map[string]surfaceIdent, error) {
	names, findings, err := listGoFiles(dir)
	if err != nil {
		return nil, err
	}
	if len(findings) > 0 {
		return nil, fmt.Errorf("%w: %s", errSurfaceNotRegular, strings.Join(findings, "; "))
	}

	out := make(map[string]surfaceIdent)
	add := func(id *ast.Ident, kind, file string) {
		if !ast.IsExported(id.Name) {
			return // also drops the blank identifier
		}
		if _, dup := out[id.Name]; !dup {
			out[id.Name] = surfaceIdent{Kind: kind, File: file}
		}
	}

	fset := token.NewFileSet()
	nonTest := 0
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		nonTest++
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", name, err)
		}
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil { // a method is not a package-level identifier
					add(d.Name, "func", name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						add(s.Name, "type", name)
					case *ast.ValueSpec:
						for _, id := range s.Names {
							add(id, d.Tok.String(), name)
						}
					default: // *ast.ImportSpec declares no package-level identifier
					}
				}
			default: // *ast.BadDecl cannot occur: a parse error returned above
			}
		}
	}
	if nonTest == 0 {
		return nil, fmt.Errorf("%w in %s; the scan would pass without checking anything", errSurfaceNoFiles, dir)
	}
	return out, nil
}

// surfaceFindings compares the exported identifiers of dir with want and returns one finding per difference: first
// every identifier that is not wanted, then every wanted identifier that is missing, each group sorted by name.
func surfaceFindings(dir string, want []string) ([]string, error) {
	got, err := exportedIdentifiers(dir)
	if err != nil {
		return nil, err
	}
	wantSet := make(map[string]bool, len(want))
	for _, w := range want {
		wantSet[w] = true
	}

	var findings []string
	for _, name := range slices.Sorted(maps.Keys(got)) {
		if !wantSet[name] {
			id := got[name]
			findings = append(findings, fmt.Sprintf(
				"unexpected exported identifier %q (%s in %s): the exported surface is fixed by Requirement 1.9", name, id.Kind, id.File))
		}
	}
	for _, name := range slices.Sorted(maps.Keys(wantSet)) {
		if _, ok := got[name]; !ok {
			findings = append(findings, fmt.Sprintf("missing exported identifier %q: Requirement 1.9 requires it", name))
		}
	}
	return findings, nil
}

// ---- Production test: the real package ----

// TestExportedSurface fails once for every exported package-level identifier that is not in surfaceWant and once for
// every identifier in surfaceWant that the package no longer declares (Requirement 1.9).
func TestExportedSurface(t *testing.T) {
	findings, err := surfaceFindings(".", surfaceWant)
	if err != nil {
		t.Fatal(err)
	}
	reportFindings(t, findings)
}

// TestSurfaceDetectsChangesToRealSources runs the scan over a copy of the package's own non-test files, so the
// assertion above is shown to fail on the real code and not only on hand-written fixtures.
func TestSurfaceDetectsChangesToRealSources(t *testing.T) {
	names, findings, err := listGoFiles(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) > 0 {
		t.Fatalf("package directory holds a .go entry that is not a regular file: %q", findings)
	}
	files := map[string]string{}
	for _, name := range names {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(data)
	}
	if len(files) == 0 {
		t.Fatal("no non-test .go file in the package directory")
	}

	t.Run("control: copy of the real sources", func(t *testing.T) {
		got, err := surfaceFindings(writeFixture(t, files), surfaceWant)
		if err != nil {
			t.Fatal(err)
		}
		assertFindings(t, got, nil)
	})

	t.Run("an added exported function is reported by name", func(t *testing.T) {
		mutated := maps.Clone(files)
		mutated["surface_probe.go"] = "package egress\n\nfunc SurfaceProbe() {}\n"
		got, err := surfaceFindings(writeFixture(t, mutated), surfaceWant)
		if err != nil {
			t.Fatal(err)
		}
		assertFindings(t, got, []string{`unexpected exported identifier "SurfaceProbe" (func in surface_probe.go)`})
	})

	t.Run("an unexported New is reported as missing", func(t *testing.T) {
		const anchor = "\nfunc New("
		var holders []string
		for name, src := range files {
			if strings.Count(src, anchor) == 1 {
				holders = append(holders, name)
			}
		}
		if len(holders) != 1 {
			t.Fatalf("%q is declared in %d files %q, want exactly 1", anchor, len(holders), holders)
		}
		mutated := maps.Clone(files)
		mutated[holders[0]] = strings.Replace(mutated[holders[0]], anchor, "\nfunc newHandlerForSurfaceTest(", 1)
		got, err := surfaceFindings(writeFixture(t, mutated), surfaceWant)
		if err != nil {
			t.Fatal(err)
		}
		assertFindings(t, got, []string{`missing exported identifier "New"`})
	})
}

// ---- Fixture tests: the scan must be able to fail ----

// surfaceSrc returns the source of a file in package egress with the given declarations.
func surfaceSrc(body string) string { return "package egress\n\n" + body }

// surfaceFive declares each of the five wanted identifiers, one per entry, in a different form where Go allows it.
var surfaceFive = map[string]string{
	"Config":         "type Config struct{ Permit int }\n",
	"Event":          "type (\n\tEvent struct{}\n)\n",
	"New":            "func New() {}\n",
	"SafeDial":       "var SafeDial = 1\n",
	"ErrNonPublicIP": "var (\n\tErrNonPublicIP = 2\n)\n",
}

// surfaceBase returns the files of a package that exports exactly the five wanted identifiers, minus the omitted
// names, with one declaration per file, and adds extra on top.
func surfaceBase(omit string, extra map[string]string) map[string]string {
	files := map[string]string{}
	for name, decl := range surfaceFive {
		if name != omit {
			files[strings.ToLower(name)+".go"] = surfaceSrc(decl)
		}
	}
	for name, src := range extra {
		files[name] = src
	}
	return files
}

func TestExportedIdentifiersFixtures(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  map[string]string // name to kind
	}{
		{"func", map[string]string{"a.go": surfaceSrc("func Fn() {}\n")}, map[string]string{"Fn": "func"}},
		{"generic func", map[string]string{"a.go": surfaceSrc("func Gen[T any](v T) T { return v }\n")}, map[string]string{"Gen": "func"}},
		{"type", map[string]string{"a.go": surfaceSrc("type T struct{}\n")}, map[string]string{"T": "type"}},
		{"generic type", map[string]string{"a.go": surfaceSrc("type G[T any] struct{ v T }\n")}, map[string]string{"G": "type"}},
		{"type alias", map[string]string{"a.go": surfaceSrc("type Alias = int\n")}, map[string]string{"Alias": "type"}},
		{"interface type", map[string]string{"a.go": surfaceSrc("type I interface{ M() }\n")}, map[string]string{"I": "type"}},
		{"var", map[string]string{"a.go": surfaceSrc("var V = 1\n")}, map[string]string{"V": "var"}},
		{"const", map[string]string{"a.go": surfaceSrc("const C = 1\n")}, map[string]string{"C": "const"}},
		{
			"grouped declarations",
			map[string]string{"a.go": surfaceSrc("type (\n\tT1 int\n\tt2 int\n\tT3 int\n)\nvar (\n\tV1 = 1\n\tv2 = 2\n)\nconst (\n\tC1 = 1\n\tc2 = 2\n)\n")},
			map[string]string{"T1": "type", "T3": "type", "V1": "var", "C1": "const"},
		},
		{
			"iota group lists every name, not only the spec that has a value",
			map[string]string{"a.go": surfaceSrc("const (\n\tFirst = iota\n\tSecond\n\tthird\n\tFourth\n)\n")},
			map[string]string{"First": "const", "Second": "const", "Fourth": "const"},
		},
		{
			"several names in one spec",
			map[string]string{"a.go": surfaceSrc("var A, b, C = 1, 2, 3\nconst D, E = 1, 2\n")},
			map[string]string{"A": "var", "C": "var", "D": "const", "E": "const"},
		},
		{
			"blank identifier is ignored, its neighbours are not",
			map[string]string{"a.go": surfaceSrc("var _ = 1\nvar _, Named = 1, 2\nconst _ = 3\nfunc _() {}\ntype _ int\n")},
			map[string]string{"Named": "var"},
		},
		{
			"methods and fields are not package-level identifiers",
			map[string]string{"a.go": surfaceSrc(
				"type t struct{ Field int }\nfunc (t) Value() {}\nfunc (*t) Pointer() {}\nfunc (g[T]) Generic() {}\n" +
					"type g[T any] struct{}\ntype i interface{ Method() }\n")},
			map[string]string{},
		},
		{
			"unexported identifiers are ignored",
			map[string]string{"a.go": surfaceSrc("func f() {}\nfunc init() {}\nvar v = 1\nconst c = 1\ntype t int\n")},
			map[string]string{},
		},
		{
			"declarations inside a function body are not package-level",
			map[string]string{"a.go": surfaceSrc("func f() {\n\ttype Local int\n\tvar Inner = 1\n\tconst Const = 2\n\t_, _, _ = Local(0), Inner, Const\n}\n")},
			map[string]string{},
		},
		{
			"imports declare nothing",
			map[string]string{"a.go": "package egress\n\nimport (\n\t. \"strings\"\n\tAliased \"fmt\"\n)\n\nvar _ = Aliased.Sprint\nvar _ = ToUpper\n"},
			map[string]string{},
		},
		{
			"test files are skipped, external test packages too",
			map[string]string{
				"a.go":          surfaceSrc("func Real() {}\n"),
				"a_test.go":     surfaceSrc("func InTest() {}\ntype TestOnly int\n"),
				"b_test.go":     "package egress_test\n\nfunc External() {}\n",
				"_test.go":      surfaceSrc("var Odd = 1\n"),
				"c_test.go.bak": surfaceSrc("var NotGo = 1\n"),
			},
			map[string]string{"Real": "func"},
		},
		{
			"build constraints are not applied",
			map[string]string{
				"a.go": "//go:build ignore\n\npackage egress\n\nfunc Ignored() {}\n",
				"b.go": "//go:build linux && !linux\n\npackage egress\n\nfunc Never() {}\n",
			},
			map[string]string{"Ignored": "func", "Never": "func"},
		},
		{
			"several files add up",
			map[string]string{"a.go": surfaceSrc("func A() {}\n"), "b.go": surfaceSrc("func B() {}\n"), "c.go": surfaceSrc("var C = 1\n")},
			map[string]string{"A": "func", "B": "func", "C": "var"},
		},
		{"empty package clause only", map[string]string{"a.go": "package egress\n"}, map[string]string{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := exportedIdentifiers(writeFixture(t, tc.files))
			if err != nil {
				t.Fatal(err)
			}
			kinds := map[string]string{}
			for name, id := range got {
				kinds[name] = id.Kind
			}
			if !maps.Equal(kinds, tc.want) {
				t.Fatalf("exportedIdentifiers = %v, want %v", kinds, tc.want)
			}
		})
	}

	t.Run("the declaring file is reported", func(t *testing.T) {
		got, err := exportedIdentifiers(writeFixture(t, map[string]string{
			"a.go": surfaceSrc("func InA() {}\n"),
			"b.go": surfaceSrc("var InB = 1\n"),
		}))
		if err != nil {
			t.Fatal(err)
		}
		if got["InA"] != (surfaceIdent{Kind: "func", File: "a.go"}) || got["InB"] != (surfaceIdent{Kind: "var", File: "b.go"}) {
			t.Fatalf("exportedIdentifiers = %v", got)
		}
	})
}

func TestExportedIdentifiersErrors(t *testing.T) {
	linkDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(linkDir, "real.go"), []byte(surfaceSrc("func Real() {}\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(linkDir, "real.go"), filepath.Join(linkDir, "link.go")); err != nil {
		t.Fatal(err)
	}
	dirNamedGo := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirNamedGo, "real.go"), []byte(surfaceSrc("func Real() {}\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dirNamedGo, "dir.go"), 0o700); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		dir     string
		wantErr error // nil means any error
	}{
		{"no files at all", writeFixture(t, nil), errSurfaceNoFiles},
		{"only a test file", writeFixture(t, map[string]string{"a_test.go": surfaceSrc("func InTest() {}\n")}), errSurfaceNoFiles},
		{"only files that are not Go", writeFixture(t, map[string]string{"a.txt": "x", "go.mod": "module x\n"}), errSurfaceNoFiles},
		{"unparsable file", writeFixture(t, map[string]string{"a.go": "this is not Go\n"}), nil},
		{"unparsable file beside a good one", writeFixture(t, map[string]string{"a.go": surfaceSrc("func Real() {}\n"), "b.go": "package egress\nfunc {\n"}), nil},
		{"a symlink named *.go", linkDir, errSurfaceNotRegular},
		{"a directory named *.go", dirNamedGo, errSurfaceNotRegular},
		{"missing directory", filepath.Join(t.TempDir(), "missing"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := exportedIdentifiers(tc.dir)
			if err == nil {
				t.Fatalf("exportedIdentifiers = %v, nil; want an error", got)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("exportedIdentifiers error = %v, want it to wrap %v", err, tc.wantErr)
			}
			if _, ferr := surfaceFindings(tc.dir, surfaceWant); ferr == nil {
				t.Fatal("surfaceFindings returned no error for a directory that exportedIdentifiers rejects")
			}
		})
	}

	t.Run("control: a regular file and a test file", func(t *testing.T) {
		dir := writeFixture(t, map[string]string{"a.go": surfaceSrc("func Real() {}\n"), "a_test.go": surfaceSrc("func InTest() {}\n")})
		if _, err := exportedIdentifiers(dir); err != nil {
			t.Fatal(err)
		}
	})
}

func TestSurfaceFindingsFixtures(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
		want  []string // one substring per expected finding, in order
	}{
		{"control: exactly the five", surfaceBase("", nil), nil},
		{
			"control: the five in one file",
			map[string]string{"all.go": surfaceSrc(strings.Join([]string{
				surfaceFive["Config"], surfaceFive["Event"], surfaceFive["New"], surfaceFive["SafeDial"], surfaceFive["ErrNonPublicIP"],
			}, "\n"))},
			nil,
		},
		{
			"control: methods, fields, unexported names, blank names and test files change nothing",
			surfaceBase("", map[string]string{
				"extra.go":      surfaceSrc("func (Config) Method() {}\nfunc (*Event) Ptr() {}\ntype hidden struct{ Exported int }\nfunc (hidden) Shown() {}\nvar _ = 1\nvar helper = 2\nconst limit = 3\nfunc init() {}\n"),
				"extra_test.go": surfaceSrc("func ExtraInTest() {}\nvar ExtraVarInTest = 1\n"),
			}),
			nil,
		},
		{
			"an added func",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("func Extra() {}\n")}),
			[]string{`unexpected exported identifier "Extra" (func in extra.go)`},
		},
		{
			"an added generic func",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("func Map[T any](v T) T { return v }\n")}),
			[]string{`unexpected exported identifier "Map" (func in extra.go)`},
		},
		{
			"an added type",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("type Extra struct{}\n")}),
			[]string{`unexpected exported identifier "Extra" (type in extra.go)`},
		},
		{
			"an added type alias",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("type Handler = Config\n")}),
			[]string{`unexpected exported identifier "Handler" (type in extra.go)`},
		},
		{
			"an added var",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("var Extra = 1\n")}),
			[]string{`unexpected exported identifier "Extra" (var in extra.go)`},
		},
		{
			"an added var in a group",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("var (\n\tlocal = 1\n\tExtra = 2\n)\n")}),
			[]string{`unexpected exported identifier "Extra" (var in extra.go)`},
		},
		{
			"an added const",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("const Extra = 1\n")}),
			[]string{`unexpected exported identifier "Extra" (const in extra.go)`},
		},
		{
			"an added const that only repeats an iota",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("const (\n\tfirst = iota\n\tSecond\n)\n")}),
			[]string{`unexpected exported identifier "Second" (const in extra.go)`},
		},
		{
			"an added name after a blank name in one spec",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("var _, Extra = 1, 2\n")}),
			[]string{`unexpected exported identifier "Extra" (var in extra.go)`},
		},
		{
			"two names in one spec are reported separately, sorted by name",
			surfaceBase("", map[string]string{"extra.go": surfaceSrc("var Zeta, Alpha = 1, 2\n")}),
			[]string{`"Alpha"`, `"Zeta"`},
		},
		{
			"an exported name in a file with a build constraint",
			surfaceBase("", map[string]string{"extra.go": "//go:build ignore\n\npackage egress\n\nfunc Hidden() {}\n"}),
			[]string{`unexpected exported identifier "Hidden"`},
		},
		{
			"a renamed identifier is one addition and one removal",
			surfaceBase("New", map[string]string{"handler.go": surfaceSrc("func NewHandler() {}\n")}),
			[]string{`unexpected exported identifier "NewHandler" (func in handler.go)`, `missing exported identifier "New"`},
		},
		{
			"an exported identifier turned unexported",
			surfaceBase("SafeDial", map[string]string{"dial.go": surfaceSrc("var safeDial = 1\n")}),
			[]string{`missing exported identifier "SafeDial"`},
		},
		{
			"a function turned into a method is no longer a package-level identifier",
			surfaceBase("New", map[string]string{"method.go": surfaceSrc("func (Config) New() {}\n")}),
			[]string{`missing exported identifier "New"`},
		},
		{
			"several additions across files and one removal, additions first",
			surfaceBase("Event", map[string]string{
				"x.go": surfaceSrc("func Zed() {}\nvar Ant = 1\n"),
				"y.go": surfaceSrc("const Ant2 = 1\n"),
			}),
			[]string{`"Ant"`, `"Ant2"`, `"Zed"`, `missing exported identifier "Event"`},
		},
		{
			"an empty package is every removal",
			map[string]string{"a.go": "package egress\n"},
			[]string{`missing exported identifier "Config"`, `missing exported identifier "ErrNonPublicIP"`, `missing exported identifier "Event"`, `missing exported identifier "New"`, `missing exported identifier "SafeDial"`},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := surfaceFindings(writeFixture(t, tc.files), surfaceWant)
			if err != nil {
				t.Fatal(err)
			}
			assertFindings(t, got, tc.want)
		})
	}

	t.Run("a different wanted set is honoured", func(t *testing.T) {
		dir := writeFixture(t, map[string]string{"a.go": surfaceSrc("func One() {}\nfunc Two() {}\n")})
		got, err := surfaceFindings(dir, []string{"One", "Three", "Three"})
		if err != nil {
			t.Fatal(err)
		}
		assertFindings(t, got, []string{`unexpected exported identifier "Two"`, `missing exported identifier "Three"`})
	})
}

// TestSurfaceReportsEachRemoval drops each wanted identifier in turn and requires exactly one finding that names it.
func TestSurfaceReportsEachRemoval(t *testing.T) {
	for _, name := range surfaceWant {
		t.Run(name, func(t *testing.T) {
			if _, ok := surfaceFive[name]; !ok {
				t.Fatalf("surfaceFive has no declaration for %q; keep it in step with surfaceWant", name)
			}
			got, err := surfaceFindings(writeFixture(t, surfaceBase(name, nil)), surfaceWant)
			if err != nil {
				t.Fatal(err)
			}
			assertFindings(t, got, []string{fmt.Sprintf("missing exported identifier %q", name)})
		})
	}
	if len(surfaceFive) != len(surfaceWant) {
		t.Fatalf("surfaceFive holds %d declarations, surfaceWant %d; keep them in step", len(surfaceFive), len(surfaceWant))
	}
}
