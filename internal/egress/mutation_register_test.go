package egress

// The egress Security_Rule_Register (Requirement 32 criterion 1, the same shape as internal/policy's register).
//
// Each entry names one security rule of this package, the Test_Suite tests that must fail when the rule is removed or
// weakened, and one mutation that removes or weakens it: a non-test source file, the exact text to replace (it must
// occur exactly once in the file) and the replacement. secregRequired lists the criteria that Requirement 32 criterion 2
// names; every one of them is covered by at least one entry. The register is a Go table, so it compiles, and
// TestSecurityRuleRegister checks its references against the source tree.
//
// The entries are in the files mutation_entries_core_test.go, mutation_entries_factotum_test.go,
// mutation_entries_mcp_test.go and mutation_entries_pkg_test.go. Each adds its group to secregEntries in an init
// function, so the groups can be written apart.
//
// scripts/kiro-mutation-check.py runs the register: it exports the table with
//
//	go test ./internal/egress -run '^TestSecurityRuleRegisterExport$' -register.out=<file>
//
// applies each entry's mutation to the file in place, runs only the entry's tests with
// -run '^(TestA|TestB)$' -race -rapid.checks=1000 (fuzz targets run on their seed corpora), and requires at least
// one failure. The exported JSON has this shape; the key order is fixed, and tests are top-level Test and Fuzz
// function names:
//
//	{
//	  "package": "internal/egress",
//	  "entries": [
//	    {"id": "egress-halt-gate", "criteria": ["3.1"], "tests": ["TestHandlerCoreHaltedRequestsGet503AndNothingElse"],
//	     "file": "internal/egress/egress.go", "old": "<text that occurs once>", "new": "<replacement>"}
//	  ],
//	  "exclusions": []
//	}
//
// To add an entry: pick the rule, copy its exact source text into Old, write the weakened text in New, name the tests
// that fail on the mutant, and confirm that with the Mutation_Command. Keep a mutation compilable and vet-clean, make it
// use only the imports that its file has already (the Import_Purity_Test reads every file), and name tests that finish
// quickly on the mutant: each entry gets 300 seconds in all, with -race and 1000 checks for a property.

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// secregOut is the path that TestSecurityRuleRegisterExport writes the register to. Empty means do nothing.
var secregOut = flag.String("register.out", "", "write the egress Security_Rule_Register as JSON to this path")

// secregPackage is the "package" value of the exported JSON and the directory every mutated file lives in.
const secregPackage = "internal/egress"

// secregEntry is one security rule with the tests that catch its removal and the mutation that removes it.
type secregEntry struct {
	ID       string   `json:"id"`       // unique, lower-case words joined by "-"
	Criteria []string `json:"criteria"` // requirement criteria the rule belongs to, such as "8.1"
	Tests    []string `json:"tests"`    // top-level Test and Fuzz functions, at least one fails on the mutant
	File     string   `json:"file"`     // repository-relative path of a non-test .go file, with "/" separators
	Old      string   `json:"old"`      // exact text that occurs once in File
	New      string   `json:"new"`      // replacement that removes or weakens the rule
}

// secregExclusion accounts for a criterion that states no security rule of its own.
type secregExclusion struct {
	Criterion string `json:"criterion"`
	Reason    string `json:"reason"` // one sentence
}

// secregDocument is the exported register.
type secregDocument struct {
	Package    string            `json:"package"`
	Entries    []secregEntry     `json:"entries"`
	Exclusions []secregExclusion `json:"exclusions"`
}

// secregRequired lists exactly the criteria of Requirement 32 criterion 2. The list is kept here, not read from the
// requirements document, because the spec files are not shipped code.
var secregRequired = []string{
	// Requirement 2
	"2.9", "2.10", "2.11", "2.12",
	// Requirement 3
	"3.1",
	// Requirement 4
	"4.7",
	// Requirement 5
	"5.2", "5.3",
	// Requirement 6
	"6.1", "6.2", "6.5",
	// Requirement 7
	"7.1", "7.4", "7.5",
	// Requirement 8
	"8.3", "8.4", "8.5", "8.6", "8.7",
	// Requirement 9
	"9.1",
	// Requirement 10
	"10.1", "10.2", "10.3", "10.5",
	// Requirement 11
	"11.3", "11.4",
	// Requirement 12
	"12.1", "12.2", "12.3", "12.4",
	// Requirement 13
	"13.1",
	// Requirement 14
	"14.2", "14.4", "14.5", "14.8",
	// Requirement 15
	"15.1", "15.2", "15.3", "15.5",
	// Requirement 16
	"16.1", "16.2",
	// Requirement 17
	"17.1", "17.3",
	// Requirement 19
	"19.2",
	// Requirement 20
	"20.2", "20.3", "20.4",
	// Requirement 21
	"21.1", "21.2", "21.5", "21.7", "21.8", "21.9",
	// Requirement 22
	"22.1", "22.2",
	// Requirement 23
	"23.1", "23.2", "23.3", "23.4", "23.5", "23.7",
	// Requirement 24
	"24.3", "24.4",
	// Requirement 25
	"25.1",
	// Requirement 26
	"26.2", "26.3",
	// Requirement 27
	"27.2", "27.3",
	// Requirement 28
	"28.4", "28.5",
}

// secregEntries is the register. The init function of each mutation_entries_*_test.go file appends its group.
var secregEntries []secregEntry

var (
	secregIDRE        = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	secregCriterionRE = regexp.MustCompile(`^[0-9]+\.[0-9]+$`)
	secregTestFuncRE  = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(`)
	// secregImportRE finds a quoted path that names a package outside the standard library: its first element starts with a
	// letter and holds a dot. (A CIDR prefix such as "10.0.0.0/8" starts with a digit and is not a package.)
	secregImportRE = regexp.MustCompile(`"[A-Za-z][A-Za-z0-9-]*\.[A-Za-z0-9.-]+/[^"\s]*"`)
)

func secregDocumentValue() secregDocument {
	return secregDocument{Package: secregPackage, Entries: secregEntries, Exclusions: []secregExclusion{}}
}

// secregSource is what secregProblems reads: the names of the package's top-level Test and Fuzz functions, and a way to
// read a source file by its repository-relative path.
type secregSource struct {
	tests    map[string]bool
	readFile func(rel string) (string, error)
}

// secregProblems checks doc against src and returns one message per problem.
func secregProblems(doc secregDocument, src secregSource) []string {
	var problems []string
	report := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	if doc.Package != secregPackage {
		report("the package is %q, want %q", doc.Package, secregPackage)
	}
	required := make(map[string]bool, len(secregRequired))
	for _, c := range secregRequired {
		required[c] = true
	}
	covered := map[string]bool{}
	ids := map[string]bool{}
	for i, e := range doc.Entries {
		where := fmt.Sprintf("entry %d (%s)", i+1, e.ID)
		if !secregIDRE.MatchString(e.ID) {
			report("%s: the id must be lower-case words joined by \"-\"", where)
		}
		if ids[e.ID] {
			report("%s: duplicate id", where)
		}
		ids[e.ID] = true

		if len(e.Criteria) == 0 {
			report("%s: no criteria", where)
		}
		seenCriterion := map[string]bool{}
		for _, c := range e.Criteria {
			switch {
			case !secregCriterionRE.MatchString(c):
				report("%s: criterion %q is not a number like 8.1", where, c)
			case !required[c]:
				report("%s: criterion %s is not in the required set of this register", where, c)
			case seenCriterion[c]:
				report("%s: criterion %s is listed twice", where, c)
			}
			seenCriterion[c] = true
			covered[c] = true
		}

		if len(e.Tests) == 0 {
			report("%s: no tests", where)
		}
		seenTest := map[string]bool{}
		for _, name := range e.Tests {
			switch {
			case !src.tests[name]:
				report("%s: %q is not a top-level Test or Fuzz function in the package's _test.go files", where, name)
			case seenTest[name]:
				report("%s: test %q is listed twice", where, name)
			}
			seenTest[name] = true
		}

		base, inPackage := strings.CutPrefix(e.File, secregPackage+"/")
		switch {
		case !inPackage || base == "" || strings.ContainsAny(base, `/\`) || strings.Contains(base, ".."):
			report("%s: file %q must be a file directly in %s, written with \"/\"", where, e.File, secregPackage)
			continue
		case !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go"):
			report("%s: file %q must be a non-test .go file", where, e.File)
			continue
		}
		text, err := src.readFile(e.File)
		if err != nil {
			report("%s: cannot read %s: %v", where, e.File, err)
			continue
		}
		switch n := strings.Count(text, e.Old); {
		case e.Old == "":
			report("%s: the old text is empty", where)
		case n != 1:
			report("%s: the old text occurs %d times in %s, want exactly 1 (it starts %q)", where, n, e.File, secregHead(e.Old))
		}
		if e.Old == e.New {
			report("%s: the new text equals the old text, so the mutation changes nothing", where)
		}
		for _, text := range []string{e.Old, e.New} {
			if m := secregImportRE.FindString(text); m != "" || strings.Contains(text, "internal/capfs") {
				report("%s: the old or new text names the package %s, which the Import_Purity_Test forbids", where, m)
			}
		}
	}

	excluded := map[string]bool{}
	for _, x := range doc.Exclusions {
		where := fmt.Sprintf("exclusion %q", x.Criterion)
		switch {
		case !required[x.Criterion]:
			report("%s: not a required criterion", where)
		case excluded[x.Criterion]:
			report("%s: listed twice", where)
		case covered[x.Criterion]:
			report("%s: the criterion is also covered by an entry, so the exclusion is redundant", where)
		}
		excluded[x.Criterion] = true
		if r := x.Reason; r == "" || !strings.HasSuffix(r, ".") || strings.ContainsAny(r, "\n\r") || strings.Contains(r, ". ") {
			report("%s: the reason must be one sentence ending in a full stop", where)
		}
	}

	for _, c := range secregRequired {
		if !covered[c] && !excluded[c] {
			report("criterion %s is neither covered by an entry nor excluded", c)
		}
	}
	return problems
}

// secregHead returns the first 60 bytes of s, cut at a rune boundary, for messages.
func secregHead(s string) string {
	if len(s) <= 60 {
		return s
	}
	cut := 60
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}

// secregRepoRoot returns the directory that holds go.mod, found by walking up from the package directory.
func secregRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the package directory")
		}
		dir = parent
	}
}

// secregRealSource reads the package's test function names and source files from the working tree.
func secregRealSource(t *testing.T) secregSource {
	t.Helper()
	root := secregRepoRoot(t)
	dir := filepath.Join(root, filepath.FromSlash(secregPackage))
	infos, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	tests := map[string]bool{}
	for _, info := range infos {
		name := info.Name()
		if info.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, m := range secregTestFuncRE.FindAllSubmatch(data, -1) {
			tests[string(m[1])] = true
		}
	}
	return secregSource{
		tests: tests,
		readFile: func(rel string) (string, error) {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			return string(data), err
		},
	}
}

// TestSecurityRuleRegister checks the register against the source tree: ids are unique, every listed test exists, every
// Old text occurs exactly once in its file, and the entries together account for every required criterion. It reads a few
// source files and takes milliseconds.
//
// **Validates: Requirements 32.1, 32.2**
func TestSecurityRuleRegister(t *testing.T) {
	for _, problem := range secregProblems(secregDocumentValue(), secregRealSource(t)) {
		t.Error(problem)
	}
}

// TestSecurityRuleRegisterDetects shows that each check of TestSecurityRuleRegister can fail.
//
// **Validates: Requirements 32.1, 32.2**
func TestSecurityRuleRegisterDetects(t *testing.T) {
	const file = secregPackage + "/x.go"
	src := secregSource{
		tests: map[string]bool{"TestA": true, "FuzzB": true},
		readFile: func(rel string) (string, error) {
			if rel == file {
				return "alpha beta alpha\n", nil
			}
			return "", os.ErrNotExist
		},
	}
	good := func() secregDocument {
		doc := secregDocument{Package: secregPackage, Entries: []secregEntry{{
			ID: "x-rule", Criteria: []string{secregRequired[0]}, Tests: []string{"TestA", "FuzzB"},
			File: file, Old: "beta", New: "gamma",
		}}}
		for _, c := range secregRequired[1:] {
			doc.Exclusions = append(doc.Exclusions, secregExclusion{Criterion: c, Reason: "Restates a default."})
		}
		return doc
	}
	if got := secregProblems(good(), src); len(got) != 0 {
		t.Fatalf("secregProblems(good) = %q, want none", got)
	}

	tests := []struct {
		name string
		edit func(*secregDocument)
		want string
	}{
		{"duplicate id", func(d *secregDocument) { d.Entries = append(d.Entries, d.Entries[0]) }, "duplicate id"},
		{"malformed id", func(d *secregDocument) { d.Entries[0].ID = "X Rule" }, "the id must be"},
		{"unknown test", func(d *secregDocument) { d.Entries[0].Tests = []string{"TestMissing"} }, "is not a top-level Test or Fuzz function"},
		{"no tests", func(d *secregDocument) { d.Entries[0].Tests = nil }, "no tests"},
		{"old text absent", func(d *secregDocument) { d.Entries[0].Old = "delta" }, "occurs 0 times"},
		{"old text twice", func(d *secregDocument) { d.Entries[0].Old = "alpha" }, "occurs 2 times"},
		{"empty old text", func(d *secregDocument) { d.Entries[0].Old = "" }, "the old text is empty"},
		{"mutation changes nothing", func(d *secregDocument) { d.Entries[0].New = "beta" }, "changes nothing"},
		{"test file as target", func(d *secregDocument) { d.Entries[0].File = secregPackage + "/x_test.go" }, "non-test .go file"},
		{"file outside the package", func(d *secregDocument) { d.Entries[0].File = "internal/policy/x.go" }, "directly in"},
		{"unreadable file", func(d *secregDocument) { d.Entries[0].File = secregPackage + "/missing.go" }, "cannot read"},
		{"criterion outside the set", func(d *secregDocument) { d.Entries[0].Criteria = []string{"99.1"} }, "not in the required set"},
		{"uncovered criterion", func(d *secregDocument) { d.Exclusions = d.Exclusions[1:] }, secregRequired[1] + " is neither covered"},
		{"redundant exclusion", func(d *secregDocument) {
			d.Exclusions = append(d.Exclusions, secregExclusion{Criterion: secregRequired[0], Reason: "Restates a default."})
		}, "exclusion is redundant"},
		{"two-sentence reason", func(d *secregDocument) { d.Exclusions[0].Reason = "One. Two." }, "one sentence"},
		{"forbidden import in the new text", func(d *secregDocument) { d.Entries[0].New = `"github.com/x/y"` }, "Import_Purity_Test forbids"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := good()
			tc.edit(&doc)
			got := secregProblems(doc, src)
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.want) }) {
				t.Fatalf("secregProblems = %q, want a problem containing %q", got, tc.want)
			}
		})
	}
}

// TestSecurityRuleRegisterExport writes the register as JSON to the path given by -register.out, for
// scripts/kiro-mutation-check.py. It does nothing when the flag is empty. It refuses to export a register that
// TestSecurityRuleRegister would reject.
//
// **Validates: Requirements 32.1**
func TestSecurityRuleRegisterExport(t *testing.T) {
	if *secregOut == "" {
		return
	}
	doc := secregDocumentValue()
	if problems := secregProblems(doc, secregRealSource(t)); len(problems) != 0 {
		t.Fatalf("the register has %d problem(s), first: %s", len(problems), problems[0])
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if err := os.WriteFile(*secregOut, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write %s: %v", *secregOut, err)
	}
}
