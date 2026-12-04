package proto

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The Security_Rule_Register of the Proto_Package (Requirement 17 criteria 3 to 7). Each entry names one security rule, the
// criteria it covers, the tests that catch the rule's removal and one mutation: a non-test source file of this package, the exact
// text it replaces (which occurs exactly once in that file) and the replacement. scripts/kiro-mutation-check.py reads the table
// through TestSecurityRuleRegisterExport and, for each entry, applies the mutation, runs only the named tests with -race and
// -rapid.checks=1000, and expects a failure.
//
// The entries are in three files, one per area, and each file adds its entries to regEntries from an init function:
// mutation_entries_wire_test.go (constants, imports, frames, streams, Request), mutation_entries_text_test.go (the sanitizers)
// and mutation_entries_term_test.go (TermFilter and TermReset). A recorded mutation must still build, and the named tests must
// fail on it and not hang: they use bounded loops and capped readers.

// registerOut is the path TestSecurityRuleRegisterExport writes the register to. It stays empty in a normal run.
var registerOut = flag.String("register.out", "", "write the Security_Rule_Register as JSON to this path")

// regPackage is the value of the "package" field in the exported JSON.
const regPackage = "internal/proto"

// regPackageDir is the repository-root-relative directory that every entry's file path starts with.
const regPackageDir = regPackage + "/"

// regEntry is one register entry. Field order is the JSON key order of the export format.
type regEntry struct {
	ID       string   `json:"id"`
	Criteria []string `json:"criteria"`
	Tests    []string `json:"tests"`
	File     string   `json:"file"`
	Old      string   `json:"old"`
	New      string   `json:"new"`
}

// regExclusion accounts for a criterion that states no security rule a source mutation could remove.
type regExclusion struct {
	Criterion string `json:"criterion"`
	Reason    string `json:"reason"`
}

// regDoc is the exported register.
type regDoc struct {
	Package    string         `json:"package"`
	Entries    []regEntry     `json:"entries"`
	Exclusions []regExclusion `json:"exclusions"`
}

// regRequired lists the criteria that the register must account for, each by an entry or an exclusion with a reason
// (Requirement 17 criterion 6). The list is copied from requirements.md; the register tests never read the spec.
var regRequired = []string{
	"1.2",
	"2.4",
	"3.2", "3.4", "3.5", "3.6",
	"4.1", "4.2", "4.3", "4.4", "4.5", "4.6",
	"5.5", "5.9", "5.10", "5.11",
	"6.3", "6.4", "6.5", "6.7",
	"7.3", "7.4", "7.5", "7.6", "7.7", "7.8",
	"8.2", "8.3", "8.4", "8.5",
	"9.2", "9.3", "9.4",
	"10.2", "10.3", "10.4",
	"11.3", "11.6",
	"12.2", "12.4", "12.6", "12.7", "12.8",
	"13.1", "13.3", "13.4", "13.5", "13.8", "13.9", "13.10",
	"14.2", "14.3", "14.5", "14.6", "14.7", "14.8", "14.9", "14.10", "14.11", "14.12",
	"15.2", "15.3",
}

// regEntries and regExclusions are the register. The entry files append to them from init functions.
var (
	regEntries    []regEntry
	regExclusions = []regExclusion{} // not nil, so the export writes [] and not null when no criterion is excluded
)

// securityRegister returns the proto Security_Rule_Register.
func securityRegister() regDoc {
	return regDoc{Package: regPackage, Entries: regEntries, Exclusions: regExclusions}
}

// regTestFuncs returns the names of the top-level Test and Fuzz functions declared in the _test.go files directly in
// dir. go/parser does not evaluate build constraints, so a darwin-only test file counts on every GOOS.
func regTestFuncs(dir string) (map[string]bool, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		return nil, err
	}
	names := map[string]bool{}
	fset := token.NewFileSet()
	for _, file := range files {
		f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parse %s: %w", filepath.Base(file), err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			if n := fn.Name.Name; strings.HasPrefix(n, "Test") || strings.HasPrefix(n, "Fuzz") {
				names[n] = true
			}
		}
	}
	return names, nil
}

var (
	regIDPattern   = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	regTestPattern = regexp.MustCompile(`^(Test|Fuzz)[A-Za-z0-9_]*$`)
)

// registerProblems returns one message per defect of reg, reading the source and test files in dir. required lists
// the criteria the register must account for. An empty result means every check of Requirement 17 criterion 5 that a
// test can make holds: unique ids, named tests that exist, an old text that occurs exactly once in a non-test file of
// this package, a mutation that changes something, and every required criterion covered by an entry or excluded.
func registerProblems(reg regDoc, dir string, required []string) []string {
	var problems []string
	add := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if reg.Package != regPackage {
		add("package = %q, want %q", reg.Package, regPackage)
	}
	if len(reg.Entries) == 0 {
		add("the register has no entries")
	}
	requiredSet := map[string]bool{}
	for _, c := range required {
		requiredSet[c] = true
	}
	tests, err := regTestFuncs(dir)
	if err != nil {
		add("list test functions: %v", err)
	}

	ids := map[string]bool{}
	covered := map[string]bool{}
	for _, e := range reg.Entries {
		switch {
		case !regIDPattern.MatchString(e.ID):
			add("entry id %q is not lower-case words joined by '-'", e.ID)
		case ids[e.ID]:
			add("entry id %q is used more than once", e.ID)
		}
		ids[e.ID] = true

		if len(e.Criteria) == 0 {
			add("%s: no criteria", e.ID)
		}
		seen := map[string]bool{}
		for _, c := range e.Criteria {
			switch {
			case !requiredSet[c]:
				add("%s: criterion %q is not one of the required criteria", e.ID, c)
			case seen[c]:
				add("%s: criterion %q listed twice", e.ID, c)
			}
			seen[c] = true
			covered[c] = true
		}

		if len(e.Tests) == 0 {
			add("%s: no tests", e.ID)
		}
		seen = map[string]bool{}
		for _, name := range e.Tests {
			switch {
			case !regTestPattern.MatchString(name):
				add("%s: %q is not a Test or Fuzz function name", e.ID, name)
			case seen[name]:
				add("%s: test %q listed twice", e.ID, name)
			case tests != nil && !tests[name]:
				add("%s: no top-level test function %s in the package's _test.go files", e.ID, name)
			}
			seen[name] = true
		}

		base, ok := strings.CutPrefix(e.File, regPackageDir)
		switch {
		case !ok || base == "" || strings.Contains(base, "/") || strings.Contains(base, `\`):
			add("%s: file %q is not a file directly in %s", e.ID, e.File, regPackageDir)
		case !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go"):
			add("%s: file %q is not a non-test .go file", e.ID, e.File)
		default:
			src, err := os.ReadFile(filepath.Join(dir, base))
			switch {
			case err != nil:
				add("%s: read %s: %v", e.ID, e.File, err)
			case e.Old == "":
				add("%s: empty old text", e.ID)
			default:
				if n := strings.Count(string(src), e.Old); n != 1 {
					add("%s: old text occurs %d times in %s, want exactly once", e.ID, n, e.File)
				}
			}
		}
		if e.Old == e.New {
			add("%s: the mutation replaces the old text with itself", e.ID)
		}
	}

	excluded := map[string]bool{}
	for _, x := range reg.Exclusions {
		switch {
		case !requiredSet[x.Criterion]:
			add("exclusion %q is not one of the required criteria", x.Criterion)
		case excluded[x.Criterion]:
			add("exclusion %q is listed twice", x.Criterion)
		case covered[x.Criterion]:
			add("criterion %s has an entry and an exclusion", x.Criterion)
		}
		excluded[x.Criterion] = true
		if strings.TrimSpace(x.Reason) != x.Reason || x.Reason == "" || strings.ContainsAny(x.Reason, "\r\n") ||
			!strings.HasSuffix(x.Reason, ".") || strings.Contains(strings.TrimSuffix(x.Reason, "."), ". ") {
			add("exclusion %s: the reason must be one sentence on one line ending in a full stop", x.Criterion)
		}
	}
	for _, c := range required {
		if !covered[c] && !excluded[c] {
			add("criterion %s is neither covered by an entry nor excluded", c)
		}
	}
	return problems
}

// TestSecurityRuleRegister checks the register against the package: ids are unique, every named test exists, each
// old text occurs exactly once in its non-test file, and the entries and exclusions account for every required
// criterion (Requirement 17 criterion 5). The subtests plant one defect each in a fixture package under
// t.TempDir() to show that every check can fail.
func TestSecurityRuleRegister(t *testing.T) {
	required := regRequired
	if len(required) != 62 {
		t.Fatalf("%d required criteria, want 62 (Requirement 17 criterion 6)", len(required))
	}
	for _, p := range registerProblems(securityRegister(), ".", required) {
		t.Error(p)
	}

	const src = "package p\n\nfunc a() { b() }\n\nfunc c() { b() }\n"
	dir := t.TempDir()
	for name, text := range map[string]string{
		"a.go":      src,
		"a_test.go": "package p\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n\nfunc FuzzA(f *testing.F) {}\n\nfunc (x T) TestM() {}\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fixReq := []string{"1.1", "1.2"}
	good := func() regDoc {
		return regDoc{
			Package: regPackage,
			Entries: []regEntry{{
				ID: "fix-a", Criteria: []string{"1.1"}, Tests: []string{"TestA", "FuzzA"},
				File: regPackageDir + "a.go", Old: "func a() { b() }", New: "func a() {}",
			}},
			Exclusions: []regExclusion{{"1.2", "States no rule."}},
		}
	}
	if got := registerProblems(good(), dir, fixReq); len(got) != 0 {
		t.Fatalf("fixture register has problems %q, want none", got)
	}

	tests := []struct {
		name string
		edit func(r *regDoc)
		want string // substring of some problem
	}{
		{"wrong package", func(r *regDoc) { r.Package = "internal/capfs" }, `package = "internal/capfs"`},
		{"no entries", func(r *regDoc) { r.Entries = nil }, "no entries"},
		{"bad id", func(r *regDoc) { r.Entries[0].ID = "Fix_A" }, `entry id "Fix_A"`},
		{"duplicate id", func(r *regDoc) {
			r.Entries = append(r.Entries, r.Entries[0])
		}, `entry id "fix-a" is used more than once`},
		{"unknown criterion", func(r *regDoc) { r.Entries[0].Criteria = []string{"1.1", "9.9"} }, `criterion "9.9"`},
		{"no criteria", func(r *regDoc) { r.Entries[0].Criteria = nil }, "no criteria"},
		{"missing test function", func(r *regDoc) { r.Entries[0].Tests = []string{"TestMissing"} }, "no top-level test function TestMissing"},
		{"method is not a test function", func(r *regDoc) { r.Entries[0].Tests = []string{"TestM"} }, "no top-level test function TestM"},
		{"not a test name", func(r *regDoc) { r.Entries[0].Tests = []string{"a|b"} }, `"a|b" is not a Test or Fuzz`},
		{"no tests", func(r *regDoc) { r.Entries[0].Tests = nil }, "no tests"},
		{"old text absent", func(r *regDoc) { r.Entries[0].Old = "func z() {}" }, "occurs 0 times"},
		{"old text twice", func(r *regDoc) { r.Entries[0].Old = "b()" }, "occurs 2 times"},
		{"empty old text", func(r *regDoc) { r.Entries[0].Old = "" }, "empty old text"},
		{"mutation changes nothing", func(r *regDoc) { r.Entries[0].New = r.Entries[0].Old }, "replaces the old text with itself"},
		{"file in another package", func(r *regDoc) { r.Entries[0].File = "internal/capfs/a.go" }, "not a file directly in internal/proto/"},
		{"file in a subdirectory", func(r *regDoc) { r.Entries[0].File = regPackageDir + "sub/a.go" }, "not a file directly in"},
		{"test file as target", func(r *regDoc) { r.Entries[0].File = regPackageDir + "a_test.go" }, "not a non-test .go file"},
		{"target file missing", func(r *regDoc) { r.Entries[0].File = regPackageDir + "gone.go" }, "gone.go"},
		{"criterion uncovered", func(r *regDoc) { r.Exclusions = nil }, "criterion 1.2 is neither covered"},
		{"exclusion of a covered criterion", func(r *regDoc) {
			r.Exclusions = append(r.Exclusions, regExclusion{"1.1", "Covered too."})
		}, "criterion 1.1 has an entry and an exclusion"},
		{"exclusion of an unknown criterion", func(r *regDoc) {
			r.Exclusions = append(r.Exclusions, regExclusion{"7.7", "Unknown."})
		}, `exclusion "7.7"`},
		{"exclusion listed twice", func(r *regDoc) {
			r.Exclusions = append(r.Exclusions, r.Exclusions[0])
		}, `exclusion "1.2" is listed twice`},
		{"exclusion without a reason", func(r *regDoc) { r.Exclusions[0].Reason = "" }, "one sentence"},
		{"exclusion with two sentences", func(r *regDoc) { r.Exclusions[0].Reason = "One. Two." }, "one sentence"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := good()
			tc.edit(&r)
			got := registerProblems(r, dir, fixReq)
			if !strings.Contains(strings.Join(got, "\n"), tc.want) {
				t.Fatalf("problems = %q, want one containing %q", got, tc.want)
			}
		})
	}

	t.Run("test names come from every _test.go file", func(t *testing.T) {
		names, err := regTestFuncs(".")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"TestSecurityRuleRegister", "TestPropTermChunking", "FuzzTermFilter", "TestFuzzSanitizersCorpusHoldsSeeds"} {
			if !names[want] {
				t.Errorf("regTestFuncs missed %s", want)
			}
		}
	})
}

// marshalRegister encodes reg in the export format read by scripts/kiro-mutation-check.py: indented by two
// spaces, keys in struct order, text unescaped, with a trailing newline.
func marshalRegister(reg regDoc) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(reg); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// TestSecurityRuleRegisterExport writes the register as JSON to the path in -register.out and does nothing when the
// flag is empty. scripts/kiro-mutation-check.py runs it as
//
//	go test ./internal/proto -run '^TestSecurityRuleRegisterExport$' -register.out=<file>
func TestSecurityRuleRegisterExport(t *testing.T) {
	if *registerOut == "" {
		return
	}
	data, err := marshalRegister(securityRegister())
	if err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if err := os.WriteFile(*registerOut, data, 0o644); err != nil {
		t.Fatalf("write register: %v", err)
	}
}
