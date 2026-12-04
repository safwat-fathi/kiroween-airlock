package audit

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

// The Security_Rule_Register of the Audit_Package (Requirements 23.6 and 23.7), in the shape of
// internal/capfs/mutation_register_test.go and internal/quota/mutation_register_test.go. Each entry names one
// security rule, the criteria it covers, the tests that catch the rule's removal and one mutation: a non-test source
// file of this package, the exact text it replaces (which occurs exactly once in that file) and the replacement.
// scripts/kiro-mutation-check.py reads the table through TestSecurityRuleRegisterExport and, for each entry, applies
// the mutation, runs only the named tests with -race and -rapid.checks=1000, and expects a failure. Requirement 23.6
// says every named test fails on the mutation, so a test that stays green under it is not named, even when it
// exercises the same rule. The mutation script gives each entry 300 seconds in all, so the focused unit test comes
// first in every list and a property follows only where it adds a case the unit test lacks and finishes in time.
// TestProp15* (the 1,000,000-record memory test) is never named: it takes about 190 s under -race.
//
// A recorded mutation must still build. None of the named tests writes outside its own t.TempDir() or reads outside
// this package's directory and go.mod, so a mutated run leaves nothing behind. No mutation touches a FIFO, so no
// named test can block on one.

// registerOut is the path TestSecurityRuleRegisterExport writes the register to. It stays empty in a normal run.
var registerOut = flag.String("register.out", "", "write the Security_Rule_Register as JSON to this path")

// regPackage is the value of the "package" field in the exported JSON.
const regPackage = "internal/audit"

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

// regRequiredCriteria is the set Requirement 23.7 fixes for the Audit_Package: criteria 1 and 3 of Requirement 4,
// 2, 3, 4 and 8 of Requirement 5, 2 of Requirement 6, 1, 2 and 3 of Requirement 7, 4 of Requirement 8, 5 to 11 of
// Requirement 9, and 1 and 8 of Requirement 10. The list is copied from requirements.md; the register tests never
// read the spec.
var regRequiredCriteria = []string{
	"4.1", "4.3",
	"5.2", "5.3", "5.4", "5.8",
	"6.2",
	"7.1", "7.2", "7.3",
	"8.4",
	"9.5", "9.6", "9.7", "9.8", "9.9", "9.10", "9.11",
	"10.1", "10.8",
}

// Source texts that the mutations replace. Each occurs exactly once in the file named beside it.
const (
	regAuditFile  = regPackageDir + "audit.go"
	regEncodeFile = regPackageDir + "encode.go"
	regVerifyFile = regPackageDir + "verify.go"

	// audit.go: Create.

	// regCreateMode is the permission argument of the one OpenFile call in Create.
	regCreateMode = `os.O_APPEND, 0o600)`

	// regCreateFlags is the flag set of that call. O_EXCL makes the operating system refuse any existing entry.
	regCreateFlags = `os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND`

	// audit.go: the state of a new Log and Append.

	// regNewLogGenesis is the first Prev of a chain.
	regNewLogGenesis = `return &Log{f: f, prev: Genesis, size: size}`

	// regAdvancePrev is the step that makes the next record's Prev the Hash of the record just written.
	regAdvancePrev = `l.prev = r.Hash`

	// regLineCapCheck is the refusal of a line over LineCap.
	regLineCapCheck = `if len(line) > LineCap {`

	// regFailedCheck is the refusal of every Append after a write or sync failure.
	regFailedCheck = `if l.failed != nil {`

	// regSyncCondition is the rule that only an exact "allow" skips the fsync.
	regSyncCondition = `if r.Decision != DecisionAllow {`

	// regLimitCheck is the refusal of an Append once the size has reached the limit.
	regLimitCheck = `if l.limit > 0 && l.size >= l.limit {`

	// encode.go: chainHash.

	// regHashPrevBytes is the step that puts Prev in front of the body in the bytes that chainHash covers.
	regHashPrevBytes = `buf = append(buf, prev...)`

	// verify.go: verifyReader and readLine.

	// regDecodeCheck is the refusal of a complete line that does not decode into a Record.
	regDecodeCheck = `&rec); jerr != nil {`

	// regCanonicalCheck is the byte-for-byte comparison of a line with the canonical encoding of its Record.
	regCanonicalCheck = `if encErr != nil || !bytes.Equal(canon, line) {`

	// regSeqCheck is the refusal of a Seq that is not the next one.
	regSeqCheck = `if kind := seqDefect(lastSeq, rec.Seq); kind != "" {`

	// regSeqNext is the comparison inside seqDefect that decides whether got is the Seq that follows last.
	regSeqNext = `if got != last+1 {`

	// regPrevCheck is the refusal of a Prev that is not the previous Hash (Genesis for the first record).
	regPrevCheck = `if rec.Prev != prev {`

	// regHashCheck is the refusal of a Hash that is not the SHA-256 value of Prev and the body.
	regHashCheck = `if encErr != nil || rec.Hash != chainHash(rec.Prev, body) {`

	// regVerifyLineCapCheck is the refusal of a line longer than LineCap, which stops reading that line.
	regVerifyLineCapCheck = `if total > LineCap {`

	// regVerifyReaderStart is where verifyReader wraps its input, before it reads the first line.
	regVerifyReaderStart = `br := bufio.NewReaderSize(r, verifyBufSize)`

	// regTornTailResult is the result at the end of input: the complete lines, and whether a Torn_Tail is left.
	regTornTailResult = `return records, len(line) > 0, nil`
)

// securityRegister returns the audit Security_Rule_Register.
func securityRegister() regDoc {
	return regDoc{Package: regPackage, Entries: regEntries(), Exclusions: regExclusions()}
}

func regEntries() []regEntry {
	return []regEntry{
		// Requirement 4: Create makes a new file that only the host user can read, and refuses every existing entry.
		{
			// The file is created with mode 0644 and a umask of 022 or 000 leaves it readable by the group and
			// others. The focused test runs Create under umask 022, 000 and 077 and reads the mode back.
			ID:       "audit-create-mode-widened",
			Criteria: []string{"4.1"},
			Tests:    []string{"TestCreateNewFileModeUnderUmask"},
			File:     regAuditFile,
			Old:      regCreateMode,
			New:      `os.O_APPEND, 0o644)`,
		},
		{
			// Without O_EXCL the open succeeds on an existing regular file and appends to it, and on a symlink it
			// follows the link and creates the target. The focused test checks the error, the entry and the target
			// of a dangling link; the property repeats that for every entry kind and for racing creators.
			ID:       "audit-create-drops-o-excl",
			Criteria: []string{"4.3"},
			Tests:    []string{"TestCreateRefusesExistingEntry", "TestProp5CreateIsExclusive"},
			File:     regAuditFile,
			Old:      regCreateFlags,
			New:      `os.O_WRONLY|os.O_CREATE|os.O_APPEND`,
		},

		// Requirement 5: the chain, the hash and the line cap.
		{
			// The first record chains from the empty string and not from Genesis.
			ID:       "audit-first-prev-not-genesis",
			Criteria: []string{"5.2"},
			Tests:    []string{"TestAppendFirstPrevIsGenesis", "TestAppendIgnoresCallerSeqPrevAndHash"},
			File:     regAuditFile,
			Old:      regNewLogGenesis,
			New:      `return &Log{f: f, prev: "", size: size}`,
		},
		{
			// Every later record chains from Genesis and not from the Hash of the record before it. The first record
			// is right, so only a test that appends at least two records sees it.
			ID:       "audit-later-prev-not-previous-hash",
			Criteria: []string{"5.3"},
			Tests:    []string{"TestAppendLaterPrevIsPreviousHash", "TestProp6AppendBuildsACorrectHashChain"},
			File:     regAuditFile,
			Old:      regAdvancePrev,
			New:      `l.prev = Genesis`,
		},
		{
			// chainHash covers the body alone and leaves Prev out. Append and Verify both call chainHash, so Verify
			// still accepts the log; only a test that computes the hash itself sees it.
			ID:       "audit-hash-without-prev",
			Criteria: []string{"5.4"},
			Tests: []string{
				"TestEncodeHashIsSHA256OfPrevThenBody", "TestEncodeGoldenLines", "TestProp6AppendBuildsACorrectHashChain",
			},
			File: regEncodeFile,
			Old:  regHashPrevBytes,
			New:  `buf = append(buf, ""...)`,
		},
		{
			// The cap moves up by one byte: a line of LineCap+1 bytes is written, and Verify then refuses the log.
			ID:       "audit-line-cap-allows-one-byte-over",
			Criteria: []string{"5.8"},
			Tests:    []string{"TestAppendLineCapBoundary", "TestAppendLineCapOnARealFile"},
			File:     regAuditFile,
			Old:      regLineCapCheck,
			New:      `if len(line) > LineCap+1 {`,
		},
		{
			// The cap moves down by one byte: a line of exactly LineCap bytes, which Verify accepts, is refused.
			ID:       "audit-line-cap-refuses-exact-cap",
			Criteria: []string{"5.8"},
			Tests:    []string{"TestAppendLineCapBoundary", "TestAppendLineCapOnARealFile"},
			File:     regAuditFile,
			Old:      regLineCapCheck,
			New:      `if len(line) >= LineCap {`,
		},

		// Requirement 6: a failed write or sync stops the log.
		{
			// The latch is never consulted, so the log appends after a failed write and leaves a gap or a torn line
			// in the middle of the file.
			ID:       "audit-failed-check-removed",
			Criteria: []string{"6.2"},
			Tests:    []string{"TestAppendFailureLatchesTheLog"},
			File:     regAuditFile,
			Old:      regFailedCheck,
			New:      `if false && l.failed != nil {`,
		},

		// Requirement 7: only an exact "allow" skips the fsync.
		{
			// Every decision is synced, so an allow waits for the disk (and 1,000 allows make 1,000 sync calls).
			ID:       "audit-always-sync",
			Criteria: []string{"7.1"},
			Tests:    []string{"TestAppendMakesNoSyncForAThousandAllows", "TestAppendFsyncTable", "TestProp9FsyncHappensExactlyForANonAllowDecision"},
			File:     regAuditFile,
			Old:      regSyncCondition,
			New:      `if true {`,
		},
		{
			// Only a deny is synced, so a canary, hidden or journal-error decision can be lost in a crash.
			ID:       "audit-sync-only-for-deny",
			Criteria: []string{"7.2"},
			Tests:    []string{"TestAppendFsyncTable", "TestProp9FsyncHappensExactlyForANonAllowDecision"},
			File:     regAuditFile,
			Old:      regSyncCondition,
			New:      `if r.Decision == DecisionDeny {`,
		},
		{
			// The four named decisions are synced and every other string is not, so the empty string, "Allow" and
			// an unknown decision skip the fsync. Criterion 7.2 still holds, so only the 7.3 rows see it.
			ID:       "audit-sync-only-for-named-decisions",
			Criteria: []string{"7.3"},
			Tests:    []string{"TestAppendFsyncTable", "TestProp9FsyncHappensExactlyForANonAllowDecision"},
			File:     regAuditFile,
			Old:      regSyncCondition,
			New: `if r.Decision == DecisionDeny || r.Decision == DecisionCanary || r.Decision == DecisionHidden ||
		r.Decision == DecisionJournalError {`,
		},

		// Requirement 8: the size limit is reached at size equal to the limit.
		{
			// The limit is reached one byte late, so a log whose size equals the limit takes one more record.
			ID:       "audit-limit-reached-one-byte-late",
			Criteria: []string{"8.4"},
			Tests:    []string{"TestAppendLimitIsReachedAtSizeEqualToLimit", "TestProp10SizeLimitIsEnforcedExactlyAtTheBoundary"},
			File:     regAuditFile,
			Old:      regLimitCheck,
			New:      `if l.limit > 0 && l.size > l.limit {`,
		},

		// Requirement 9: Verify finds every defect of a complete line.
		{
			// A line that does not decode is no longer reported as malformed. The decoded Record is empty, so the
			// canonical comparison still refuses the line, under the other kind; the tests assert the kind.
			ID:       "audit-verify-decode-error-ignored",
			Criteria: []string{"9.5"},
			Tests:    []string{"TestVerifyRejectsALineThatDoesNotDecode", "TestVerifyChecksEveryLineBeforeATornTail"},
			File:     regVerifyFile,
			Old:      regDecodeCheck,
			New:      `&rec); jerr != nil && false {`,
		},
		{
			// The comparison of a line with its canonical encoding compares the encoding with itself, so white
			// space, a different key order, an unknown field or a duplicate key passes when the Record chains.
			ID:       "audit-verify-canonical-comparison-removed",
			Criteria: []string{"9.6"},
			Tests:    []string{"TestVerifyRejectsANonCanonicalLine", "TestProp12VerifyDetectsEveryTamper"},
			File:     regVerifyFile,
			Old:      regCanonicalCheck,
			New:      `if encErr != nil || !bytes.Equal(canon, canon) {`,
		},
		{
			// The first record's Seq is not checked, so a log that starts at any Seq passes.
			ID:       "audit-verify-first-seq-check-removed",
			Criteria: []string{"9.7"},
			Tests:    []string{"TestVerifyRejectsAFirstRecordThatDoesNotStartTheChain"},
			File:     regVerifyFile,
			Old:      regSeqCheck,
			New:      `if kind := seqDefect(lastSeq, rec.Seq); kind != "" && records > 0 {`,
		},
		{
			// The first record's Prev is not checked, so a log that does not start from Genesis passes.
			ID:       "audit-verify-first-prev-check-removed",
			Criteria: []string{"9.7"},
			Tests:    []string{"TestVerifyRejectsAFirstRecordThatDoesNotStartTheChain"},
			File:     regVerifyFile,
			Old:      regPrevCheck,
			New:      `if rec.Prev != prev && records > 0 {`,
		},
		{
			// The Seq of a later record is not checked, so a gap, a repeat or a restart passes when the record is
			// hashed for what it says. TestVerifySeqDefect calls seqDefect alone, so it is named on the entry that
			// mutates seqDefect.
			ID:       "audit-verify-later-seq-check-removed",
			Criteria: []string{"9.8"},
			Tests:    []string{"TestVerifyRejectsASeqThatIsNotTheNext", "TestProp12VerifyDetectsEveryTamper"},
			File:     regVerifyFile,
			Old:      regSeqCheck,
			New:      `if kind := seqDefect(lastSeq, rec.Seq); kind != "" && records == 0 {`,
		},
		{
			// seqDefect lets a Seq that jumps ahead pass, so a gap in the numbering (a deleted or hidden record that
			// was re-hashed) is accepted. A repeat or a restart is still refused.
			ID:       "audit-verify-seq-gap-accepted",
			Criteria: []string{"9.8"},
			Tests:    []string{"TestVerifySeqDefect", "TestVerifyRejectsASeqThatIsNotTheNext"},
			File:     regVerifyFile,
			Old:      regSeqNext,
			New:      `if got < last+1 {`,
		},
		{
			// The Prev of a later record is not checked. Prev is inside the hashed body, so only a record forged
			// with a fresh Hash shows the gap, and the property that flips bytes cannot see it.
			ID:       "audit-verify-later-prev-check-removed",
			Criteria: []string{"9.9"},
			Tests:    []string{"TestVerifyRejectsAPrevThatDoesNotChain"},
			File:     regVerifyFile,
			Old:      regPrevCheck,
			New:      `if rec.Prev != prev && records == 0 {`,
		},
		{
			// The Hash is not compared with the SHA-256 value, so any edit to a field passes while the line is
			// still the canonical encoding of what it says.
			ID:       "audit-verify-hash-check-removed",
			Criteria: []string{"9.10"},
			Tests:    []string{"TestVerifyRejectsAWrongHash", "TestProp12VerifyDetectsEveryTamper"},
			File:     regVerifyFile,
			Old:      regHashCheck,
			New:      `if encErr != nil || len(body) == 0 {`,
		},
		{
			// A line longer than LineCap is no longer a defect at once, so it is read to its end and, when it is a
			// canonical, correctly chained record, accepted.
			ID:       "audit-verify-line-cap-check-removed",
			Criteria: []string{"9.11"},
			Tests:    []string{"TestVerifyLineCap", "TestVerifyStopsReadingAtTheLineCap"},
			File:     regVerifyFile,
			Old:      regVerifyLineCapCheck,
			New:      `if total > LineCap && false {`,
		},

		// Requirement 10: a Torn_Tail does not excuse the lines before it, and is not counted.
		{
			// A file that does not end in a newline is read whole and answered with its count of newlines, so no
			// complete line before the Torn_Tail is checked.
			ID:       "audit-verify-skips-lines-before-torn-tail",
			Criteria: []string{"10.1"},
			Tests: []string{
				"TestVerifyChecksEveryLineBeforeATornTail", "TestVerifyDefectBeforeTornTailIsAnError",
				"TestProp14VerifyHandlesEveryTruncationExactly",
			},
			File: regVerifyFile,
			Old:  regVerifyReaderStart,
			New: "all, _ := io.ReadAll(r)\n" +
				"\tif len(all) > 0 && all[len(all)-1] != '\\n' {\n" +
				"\t\treturn bytes.Count(all, []byte{'\\n'}), true, nil\n" +
				"\t}\n" +
				"\tbr := bufio.NewReaderSize(bytes.NewReader(all), verifyBufSize)",
		},
		{
			// The Torn_Tail is counted as a record, so a caller that holds an expected count is told the log is
			// one record longer than it is.
			ID:       "audit-verify-counts-torn-tail",
			Criteria: []string{"10.8"},
			Tests:    []string{"TestVerifyTornTail", "TestProp14VerifyHandlesEveryTruncationExactly"},
			File:     regVerifyFile,
			Old:      regTornTailResult,
			New: "if len(line) > 0 {\n" +
				"\t\t\t\trecords++\n" +
				"\t\t\t}\n" +
				"\t\t\t" + regTornTailResult,
		},
	}
}

// regExclusions is empty: each of the twenty required criteria states a rule that a source mutation removes.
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
			case strings.HasPrefix(name, "TestProp15"):
				add("%s: %s is too slow for the mutation script's 300 s limit", e.ID, name)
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
	if len(required) != 20 {
		t.Fatalf("%d required criteria, want 20 (4.1, 4.3, 5.2, 5.3, 5.4, 5.8, 6.2, 7.1, 7.2, 7.3, 8.4, 9.5 to 9.11, 10.1, 10.8)", len(required))
	}
	for _, p := range registerProblems(securityRegister(), ".", required) {
		t.Error(p)
	}

	const src = "package p\n\nfunc a() { b() }\n\nfunc c() { b() }\n"
	dir := t.TempDir()
	for name, text := range map[string]string{
		"a.go":      src,
		"a_test.go": "package p\n\nimport \"testing\"\n\nfunc TestA(t *testing.T) {}\n\nfunc FuzzA(f *testing.F) {}\n\nfunc TestProp15Slow(t *testing.T) {}\n\nfunc (x T) TestM() {}\n",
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
		{"test named twice", func(r *regDoc) { r.Entries[0].Tests = []string{"TestA", "TestA"} }, `test "TestA" listed twice`},
		{"slow memory test named", func(r *regDoc) { r.Entries[0].Tests = []string{"TestProp15Slow"} }, "TestProp15Slow is too slow"},
		{"no tests", func(r *regDoc) { r.Entries[0].Tests = nil }, "no tests"},
		{"old text absent", func(r *regDoc) { r.Entries[0].Old = "func z() {}" }, "occurs 0 times"},
		{"old text twice", func(r *regDoc) { r.Entries[0].Old = "b()" }, "occurs 2 times"},
		{"empty old text", func(r *regDoc) { r.Entries[0].Old = "" }, "empty old text"},
		{"mutation changes nothing", func(r *regDoc) { r.Entries[0].New = r.Entries[0].Old }, "replaces the old text with itself"},
		{"file in another package", func(r *regDoc) { r.Entries[0].File = "internal/policy/a.go" }, "not a file directly in internal/audit/"},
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
			"TestSecurityRuleRegister", "TestCreateNewFileModeUnderUmask", "TestProp5CreateIsExclusive",
			"TestAppendFirstPrevIsGenesis", "TestEncodeGoldenLines", "TestProp6AppendBuildsACorrectHashChain",
			"TestProp9FsyncHappensExactlyForANonAllowDecision", "TestProp10SizeLimitIsEnforcedExactlyAtTheBoundary",
			"TestVerifyRejectsAWrongHash", "TestProp12VerifyDetectsEveryTamper",
			"TestProp14VerifyHandlesEveryTruncationExactly",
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
//	go test -count=1 -run '^TestSecurityRuleRegisterExport$' ./internal/audit -register.out=<file>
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
