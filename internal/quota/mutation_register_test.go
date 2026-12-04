package quota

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

// The Security_Rule_Register of the Quota_Package (Requirements 23.6 and 23.7), in the shape of
// internal/capfs/mutation_register_test.go. Each entry names one security rule, the criteria it covers, the tests that
// catch the rule's removal and one mutation: a non-test source file of this package, the exact text it replaces (which
// occurs exactly once in that file) and the replacement. scripts/kiro-mutation-check.py reads the table through
// TestSecurityRuleRegisterExport and, for each entry, applies the mutation, runs only the named tests with -race and
// -rapid.checks=1000, and expects a failure. Requirement 23.6 says every named test fails on the mutation, so a test
// that stays green under it is not named, even when it exercises the same rule.
//
// A recorded mutation must still build. None of the named tests writes outside its own t.TempDir() or reads outside
// this package's directory and go.mod, so a mutated run leaves nothing behind.

// registerOut is the path TestSecurityRuleRegisterExport writes the register to. It stays empty in a normal run.
var registerOut = flag.String("register.out", "", "write the Security_Rule_Register as JSON to this path")

// regPackage is the value of the "package" field in the exported JSON.
const regPackage = "internal/quota"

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

// regRequiredCriteria is the set Requirement 23.7 fixes for the Quota_Package: criteria 5 and 6 of Requirement 2 and
// criteria 1 and 2 of Requirement 3. The list is copied from requirements.md; the register tests never read the spec.
var regRequiredCriteria = []string{"2.5", "2.6", "3.1", "3.2"}

// quota.go texts that the mutations replace. Each occurs exactly once in quota.go.
const (
	regQuotaFile = regPackageDir + "quota.go"

	// regOverBudgetCheck is the refusal of a take larger than the bytes left.
	regOverBudgetCheck = `if n > cur {`

	// regNegativeCheck is the refusal of a negative size.
	regNegativeCheck = `if n < 0 {`

	// regNegativeThenNil is the negative check followed by the nil check, in the order Take runs them.
	regNegativeThenNil = "if n < 0 {\n" +
		"\t\treturn errNegative\n" +
		"\t}\n" +
		"\tif b == nil {\n" +
		"\t\treturn nil\n" +
		"\t}"

	// regNilThenNegative is the same two checks with the negative check moved below the nil check.
	regNilThenNegative = "if b == nil {\n" +
		"\t\treturn nil\n" +
		"\t}\n" +
		"\tif n < 0 {\n" +
		"\t\treturn errNegative\n" +
		"\t}"

	// regAtomicImport is the import of sync/atomic, the only synchronization package quota.go may use.
	regAtomicImport = `"sync/atomic"`

	// regCompareAndSwap is the compare-and-swap that publishes a take.
	regCompareAndSwap = `if b.remaining.CompareAndSwap(cur, cur-n) {`
)

// securityRegister returns the quota Security_Rule_Register.
func securityRegister() regDoc {
	return regDoc{Package: regPackage, Entries: regEntries(), Exclusions: regExclusions()}
}

func regEntries() []regEntry {
	return []regEntry{
		// Requirement 2: an over-budget take fails without spending, and a negative take is an error on every receiver.
		{
			// The over-budget check lets a take of one byte more than Remaining through, so Take(Remaining+1)
			// succeeds and drives Remaining to -1. The focused test and the sequential model both refuse that.
			ID:       "quota-over-budget-check-loosened",
			Criteria: []string{"2.5"},
			Tests:    []string{"TestTakeOverBudgetFailsWithoutSpending", "TestProp1BudgetSequentialModel"},
			File:     regQuotaFile,
			Old:      regOverBudgetCheck,
			New:      `if n > cur+1 {`,
		},
		{
			// The negative check applies to a nil receiver only, so a negative take on a limited Budget falls
			// through to the compare-and-swap and adds bytes to Remaining instead of failing.
			ID:       "quota-negative-check-nil-receiver-only",
			Criteria: []string{"2.6"},
			Tests:    []string{"TestTakeNegativeFails", "TestPropNegativeTakeFailsWithoutSpending"},
			File:     regQuotaFile,
			Old:      regNegativeCheck,
			New:      `if n < 0 && b == nil {`,
		},
		{
			// The negative check moves below the nil check, so a nil or unlimited Budget returns nil for a negative
			// size instead of an error. Limited receivers still fail, so only the nil and unlimited rows catch it.
			ID:       "quota-negative-check-below-nil-check",
			Criteria: []string{"2.6"},
			Tests:    []string{"TestTakeNegativeFails", "TestPropNegativeTakeFailsWithoutSpending"},
			File:     regQuotaFile,
			Old:      regNegativeThenNil,
			New:      regNilThenNegative,
		},

		// Requirement 3: Take is a lock-free compare-and-swap loop.
		{
			// A blank import of sync next to sync/atomic. It builds and changes no behavior, so only the purity
			// test that reads the real package directory can see it.
			ID:       "quota-blank-sync-import",
			Criteria: []string{"3.1"},
			Tests:    []string{"TestImportPurity"},
			File:     regQuotaFile,
			Old:      regAtomicImport,
			New:      "_ \"sync\"\n\t" + regAtomicImport,
		},
		{
			// The compare-and-swap becomes a load (the one at the top of the loop), the ErrFull check and a store of
			// Remaining minus n. Two takes can both load the same Remaining and both store it minus their size, so
			// more calls succeed than the limit allows and Remaining ends higher than the limit minus the calls
			// granted. The race detector does not report this: atomic loads and stores are not data races. Property 4
			// catches it by the number of successful calls, by the final Remaining and by the observer seeing
			// Remaining rise.
			ID:       "quota-take-load-then-store",
			Criteria: []string{"3.2"},
			Tests:    []string{"TestProp4ConcurrentTakesNeverExceedLimit"},
			File:     regQuotaFile,
			Old:      regCompareAndSwap,
			New:      "b.remaining.Store(cur - n)\n\t\tif true {",
		},
	}
}

// regExclusions is empty: each of the four required criteria states a rule that a source mutation removes.
func regExclusions() []regExclusion {
	return []regExclusion{}
}

// regTestFuncs returns the names of the top-level Test and Fuzz functions declared in the _test.go files directly in
// dir. go/parser does not evaluate build constraints, so a test file with a build tag counts on every GOOS.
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
// the criteria the register must account for. An empty result means every check of Requirement 23 criteria 6 and 7
// that a test can make holds: unique ids, named tests that exist, an old text that occurs exactly once in a non-test
// file of this package, a mutation that changes something, and every required criterion covered by an entry or
// excluded.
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
// old text occurs exactly once in its non-test file, and the entries account for every required criterion
// (Requirements 23.6 and 23.7). The subtests plant one defect each in a fixture package under t.TempDir() to show
// that every check can fail.
func TestSecurityRuleRegister(t *testing.T) {
	isolateEnv(t)

	required := regRequiredCriteria
	if len(required) != 4 {
		t.Fatalf("%d required criteria, want 4 (2.5, 2.6, 3.1, 3.2)", len(required))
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
		{"wrong package", func(r *regDoc) { r.Package = "internal/policy" }, `package = "internal/policy"`},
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
		{"file in another package", func(r *regDoc) { r.Entries[0].File = "internal/policy/a.go" }, "not a file directly in internal/quota/"},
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
		// One name from each test file that a register entry points at.
		for _, want := range []string{
			"TestSecurityRuleRegister", "TestTakeOverBudgetFailsWithoutSpending", "TestTakeNegativeFails",
			"TestProp1BudgetSequentialModel", "TestPropNegativeTakeFailsWithoutSpending",
			"TestImportPurity", "TestProp4ConcurrentTakesNeverExceedLimit",
		} {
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
//	go test -count=1 -run '^TestSecurityRuleRegisterExport$' ./internal/quota -register.out=<file>
func TestSecurityRuleRegisterExport(t *testing.T) {
	if *registerOut == "" {
		return
	}
	isolateEnv(t)
	data, err := marshalRegister(securityRegister())
	if err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if err := os.WriteFile(*registerOut, data, 0o600); err != nil {
		t.Fatalf("write register: %v", err)
	}
}
