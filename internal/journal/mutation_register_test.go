package journal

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

// The Security_Rule_Register of the Journal_Package (Requirements 23.6 and 23.7), in the shape of
// internal/capfs/mutation_register_test.go. Each entry names one security rule, the criteria it covers, the tests that
// catch the rule's removal and one mutation: a non-test source file of this package, the exact text it replaces (which
// occurs exactly once in that file) and the replacement. scripts/kiro-mutation-check.py reads the table through
// TestSecurityRuleRegisterExport and, for each entry, applies the mutation, runs only the named tests with -race and
// -rapid.checks=1000, and expects a failure. Requirement 23.6 says every named test fails on the mutation, so a test
// that stays green under it is not named, even when it exercises the same rule.
//
// This file carries no build constraint, so the register is readable on every GOOS. Most entries mutate files with a
// darwin constraint and name tests of such files; the register only reads their text.
//
// A recorded mutation must still build. A mutation that makes a named test open a FIFO is caught by the 2 second guard
// of that test, which fails the test and does not wait for the open. None of the named tests writes outside its own
// t.TempDir(), so a mutated run leaves nothing behind.

// registerOut is the path TestSecurityRuleRegisterExport writes the register to. It stays empty in a normal run.
var registerOut = flag.String("register.out", "", "write the Security_Rule_Register as JSON to this path")

// regPackage is the value of the "package" field in the exported JSON.
const regPackage = "internal/journal"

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

// regRequiredCriteria is the set Requirement 23.7 fixes for the Journal_Package: criteria 3, 5 and 7 of Requirement 11,
// 1, 2, 6 and 7 of Requirement 13, 2 of Requirement 14, 4 of Requirement 15, 8 of Requirement 16, 3, 6, 9, 10 and 11 of
// Requirement 17, 2 and 3 of Requirement 18, 10 of Requirement 19 and 1, 2 and 10 of Requirement 20. The list is copied
// from requirements.md; the register tests never read the spec.
var regRequiredCriteria = []string{
	"11.3", "11.5", "11.7",
	"13.1", "13.2", "13.6", "13.7",
	"14.2", "15.4", "16.8",
	"17.3", "17.6", "17.9", "17.10", "17.11",
	"18.2", "18.3",
	"19.10",
	"20.1", "20.2", "20.10",
}

// Source files that the mutations edit.
const (
	regJournalFile  = regPackageDir + "journal.go"
	regHooksFile    = regPackageDir + "hooks.go"
	regStateFile    = regPackageDir + "state.go"
	regRollbackFile = regPackageDir + "rollback.go"
	regDiffFile     = regPackageDir + "diff.go"
	regDiffToolFile = regPackageDir + "difftool.go"
)

// Texts shared by several mutations or too long to sit inside an entry. Each occurs exactly once in its file.
const (
	// regTakeThroughOpen is savePreImage from the budget take to the deferred close of the opened file.
	regTakeThroughOpen = "size := fi.Size()\n" +
		"\tif err := j.budget.Take(size); err != nil {\n" +
		"\t\treturn fail(fmt.Sprintf(\"take %d bytes from the pre-image budget\", size), err)\n" +
		"\t}\n" +
		"\n" +
		"\tif testAfterStat != nil {\n" +
		"\t\ttestAfterStat(path)\n" +
		"\t}\n" +
		"\tif err := hookFault(stepOpen); err != nil {\n" +
		"\t\treturn fail(\"open\", err)\n" +
		"\t}\n" +
		"\t// OpenRegular opens without blocking, so a FIFO swapped in after the Stat is refused instead of waiting for a\n" +
		"\t// writer; it is reported like any other swap.\n" +
		"\tsrc, err := j.root.OpenRegular(path)\n" +
		"\tif errors.Is(err, capfs.ErrNotRegular) {\n" +
		"\t\treturn fail(\"open\", errSwapped)\n" +
		"\t}\n" +
		"\tif err != nil {\n" +
		"\t\treturn fail(\"open\", err)\n" +
		"\t}\n" +
		"\tdefer src.Close() //nolint:errcheck // a read-only descriptor holds nothing that needs a flush"

	// regOpenThenTake is the same code with the take moved after the open, so the file is opened before the budget is asked.
	regOpenThenTake = "size := fi.Size()\n" +
		"\tif testAfterStat != nil {\n" +
		"\t\ttestAfterStat(path)\n" +
		"\t}\n" +
		"\tif err := hookFault(stepOpen); err != nil {\n" +
		"\t\treturn fail(\"open\", err)\n" +
		"\t}\n" +
		"\t// OpenRegular opens without blocking, so a FIFO swapped in after the Stat is refused instead of waiting for a\n" +
		"\t// writer; it is reported like any other swap.\n" +
		"\tsrc, err := j.root.OpenRegular(path)\n" +
		"\tif errors.Is(err, capfs.ErrNotRegular) {\n" +
		"\t\treturn fail(\"open\", errSwapped)\n" +
		"\t}\n" +
		"\tif err != nil {\n" +
		"\t\treturn fail(\"open\", err)\n" +
		"\t}\n" +
		"\tdefer src.Close() //nolint:errcheck // a read-only descriptor holds nothing that needs a flush\n" +
		"\tif err := j.budget.Take(size); err != nil {\n" +
		"\t\treturn fail(fmt.Sprintf(\"take %d bytes from the pre-image budget\", size), err)\n" +
		"\t}"

	// regSaveTypeCheck is the type check of save, which refuses a FIFO, socket or device before anything is opened.
	regSaveTypeCheck = "typ, ok := entryType(fi.Mode())\n" +
		"\tif !ok {\n" +
		"\t\treturn fmt.Errorf(\"journal: %s %q: %w\", op, path, ErrUnsupportedType)\n" +
		"\t}\n" +
		"\tswitch typ {"

	// regSaveTypeCheckFifoAsFile lets a FIFO through the check as a regular file, so save opens it.
	regSaveTypeCheckFifoAsFile = "typ, _ := entryType(fi.Mode())\n" +
		"\tif fi.Mode()&os.ModeNamedPipe != 0 {\n" +
		"\t\ttyp = undoTypeFile\n" +
		"\t}\n" +
		"\tswitch typ {"

	// regDirChmodTail is the end of restoreDir: Mkdir of an absent directory, then the Chmod to the recorded bits.
	regDirChmodTail = "return fmt.Errorf(\"mkdir: %w\", err)\n" +
		"\t\t}\n" +
		"\t}\n" +
		"\treturn r.chmod(path, bits)"

	// regDirNoChmodAfterMkdir returns after the Mkdir, so the process umask narrows the restored directory.
	regDirNoChmodAfterMkdir = "return fmt.Errorf(\"mkdir: %w\", err)\n" +
		"\t\t}\n" +
		"\t\treturn nil\n" +
		"\t}\n" +
		"\treturn r.chmod(path, bits)"

	// regRemoveCall is the one non-recursive Remove of the rollback helper.
	regRemoveCall = "if err := r.root.Remove(path); err != nil && !rollbackAbsent(err) {"

	// regRemoveChildrenFirst removes the children of the entry one by one before it removes the entry.
	regRemoveChildrenFirst = "if kids, lerr := r.root.ReadDir(path); lerr == nil {\n" +
		"\t\tfor _, k := range kids {\n" +
		"\t\t\t_ = r.root.Remove(path + \"/\" + k.Name())\n" +
		"\t\t}\n" +
		"\t}\n" +
		"\t" + regRemoveCall

	// regAbsentGuard is rollbackAbsent: the capfs sentinels are never absence, whatever their errno.
	regAbsentGuard = "if errors.Is(err, capfs.ErrSymlink) || errors.Is(err, capfs.ErrEscapes) || errors.Is(err, capfs.ErrInvalidPath) {\n" +
		"\t\treturn false\n" +
		"\t}\n" +
		"\treturn errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR)"

	// regAbsentUnguarded treats the escape and the invalid-path sentinels as absence.
	regAbsentUnguarded = "return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR) ||\n" +
		"\t\terrors.Is(err, capfs.ErrEscapes) || errors.Is(err, capfs.ErrInvalidPath)"
)

// securityRegister returns the journal Security_Rule_Register.
func securityRegister() regDoc {
	return regDoc{Package: regPackage, Entries: regEntries(), Exclusions: regExclusions()}
}

func regEntries() []regEntry {
	return []regEntry{
		// Requirement 11: Open.
		{
			// The check of the Session_Dir and Pre_Image_Dir mode looks at the other bits only, so a directory that
			// the group can read and write is accepted.
			ID:       "journal-open-group-permission-allowed",
			Criteria: []string{"11.3"},
			Tests:    []string{"TestOpenRefusesUnsafeSessionDirAndPreDir"},
			File:     regJournalFile,
			Old:      `if fi.Mode().Perm()&0o077 != 0 {`,
			New:      `if fi.Mode().Perm()&0o007 != 0 {`,
		},
		{
			// A complete line that does not decode is skipped instead of returned, so Open and Rollback accept a log
			// with a corrupt record.
			ID:       "journal-undecodable-line-ignored",
			Criteria: []string{"11.5"},
			Tests:    []string{"TestOpenRejectsUndecodableLineWithErrUndoLog", "TestRollbackUndecodableLine"},
			File:     regJournalFile,
			Old:      `if derr != nil {`,
			New:      `if derr != nil && n < 0 {`,
		},
		{
			// The Pre_Image is created with O_TRUNC in place of O_EXCL, so a file that holds the next number is
			// overwritten.
			ID:       "journal-preimage-create-without-excl",
			Criteria: []string{"11.7"},
			Tests:    []string{"TestOpenPreImageNumberCollisionFailsAndLeavesFileUnchanged"},
			File:     regHooksFile,
			Old:      `os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)`,
			New:      `os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)`,
		},

		// Requirement 13: BeforeModify of a regular file.
		{
			// The Pre_Image is not fsynced before its record is appended.
			ID:       "journal-fsync-preimage-removed",
			Criteria: []string{"13.1"},
			Tests:    []string{"TestHookModifyFileOrder"},
			File:     regHooksFile,
			Old:      `if err = syncFile(pre); err != nil {`,
			New:      `if err = error(nil); err != nil {`,
		},
		{
			// The undo log is not fsynced after the record, so BeforeModify returns before the record is durable.
			ID:       "journal-fsync-undo-log-removed",
			Criteria: []string{"13.1"},
			Tests:    []string{"TestHookModifyFileOrder"},
			File:     regHooksFile,
			Old:      `if err := j.undo.Sync(); err != nil {`,
			New:      `if err := error(nil); err != nil {`,
		},
		{
			// The save opens with a plain O_RDONLY OpenFile, so a FIFO swapped in after the Stat blocks the open
			// waiting for a writer. The named test has the 2 second guard, so the open that never returns fails it.
			ID:       "journal-save-open-blocks-on-fifo",
			Criteria: []string{"13.2"},
			Tests:    []string{"TestHookEntrySwappedAfterStat"},
			File:     regHooksFile,
			Old:      `src, err := j.root.OpenRegular(path)`,
			New:      `src, err := j.root.OpenFile(path, os.O_RDONLY, 0)`,
		},
		{
			// The type check of save lets a FIFO through as a regular file, so the hook opens it. The named tests have
			// the 2 second guard, so the open that never returns fails them.
			ID:       "journal-stat-type-check-removed",
			Criteria: []string{"13.2"},
			Tests:    []string{"TestHookRefusesFifoAndSocket", "TestProp21SpecialFilesRefused"},
			File:     regHooksFile,
			Old:      regSaveTypeCheck,
			New:      regSaveTypeCheckFifoAsFile,
		},
		{
			// The budget is asked after the file is open, so a file that cannot be opened (mode 000) fails with a
			// permission error before the budget answers, and a refusal comes after a descriptor was opened.
			ID:       "journal-budget-take-after-open",
			Criteria: []string{"13.6"},
			Tests:    []string{"TestHookBudgetRefusalReadsNoByte", "TestProp20BudgetConservation"},
			File:     regHooksFile,
			Old:      regTakeThroughOpen,
			New:      regOpenThenTake,
		},
		{
			// The copy is limited to the size that Stat reported, not to one byte more, so a file that grew after
			// Stat is cut and saved with no error.
			ID:       "journal-copy-limit-plus-one-removed",
			Criteria: []string{"13.7"},
			Tests:    []string{"TestHookFileGrowsAfterStat", "TestHookCopyIsBoundedByStatSize"},
			File:     regHooksFile,
			Old:      `io.LimitReader(src, size+1)`,
			New:      `io.LimitReader(src, size)`,
		},

		// Requirement 14 and 15: Entry_State.
		{
			// BeforeRemove saves an entry that the session created, as it saves any other.
			ID:       "journal-remove-of-created-saves",
			Criteria: []string{"14.2"},
			Tests:    []string{"TestHookRemoveOfCreatedAndAbsent", "TestProp19SavedAtMostOnce"},
			File:     regHooksFile,
			Old:      `if j.state.get(path) != stateCreated {`,
			New:      `if j.state.get(path) != stateCreated || true {`,
		},
		{
			// move keeps the state that the target held, so a renamed-over entry that was saved keeps its stale
			// state and is not saved again.
			ID:       "journal-rename-keeps-target-state",
			Criteria: []string{"15.4"},
			Tests: []string{
				"TestStateMoveMissingSourceDropsDestination", "TestHookRenamedRecordsAndMovesState",
				"TestProp24RenamingOverSavedEntryResetsStaleStateCost",
			},
			File: regStateFile,
			Old:  "sub := t.detach(src)\n\tt.drop(dst)",
			New:  "sub := t.detach(src)",
		},

		// Requirement 16: the failure latch.
		{
			// The latch is never consulted, so a Journal whose undo log failed accepts the next hook.
			ID:       "journal-failure-latch-ignored",
			Criteria: []string{"16.8"},
			Tests:    []string{"TestHookUndoWriteFailure", "TestProp26AFailedUndoWriteLatchesEveryLaterMutation"},
			File:     regJournalFile,
			Old:      `if j.failed != nil {`,
			New:      `if j.failed != nil && false {`,
		},

		// Requirement 17: Rollback.
		{
			// A directory that Rollback makes is not given its recorded bits, so the process umask narrows it.
			ID:       "journal-rollback-mkdir-without-chmod",
			Criteria: []string{"17.3"},
			Tests:    []string{"TestRollbackDirectoryModeExactUnderUmask", "TestProp29RollbackRestoresPermissionBitsExactly"},
			File:     regRollbackFile,
			Old:      regDirChmodTail,
			New:      regDirNoChmodAfterMkdir,
		},
		{
			// The rename is undone whatever is at either path: it replaces an entry that is at the source and fails
			// when the target is gone.
			ID:       "journal-rollback-rename-guard-removed",
			Criteria: []string{"17.6"},
			Tests:    []string{"TestRollbackRenameGuard", "TestProp28RollbackRestoresExactOriginalTree"},
			File:     regRollbackFile,
			Old:      `if src != nil || dst == nil {`,
			New:      `if (src != nil || dst == nil) && false {`,
		},
		{
			// Remove first removes the children of the entry, so a directory that the session filled with a file the
			// journal knows nothing about loses that file.
			ID:       "journal-rollback-removes-children",
			Criteria: []string{"17.9"},
			Tests:    []string{"TestRollbackCreateOfDirectoryWithUnknownChildFailsAndKeepsChild"},
			File:     regRollbackFile,
			Old:      regRemoveCall,
			New:      regRemoveChildrenFirst,
		},
		{
			// The escape and invalid-path sentinels count as absence, so a step whose path capfs rejects succeeds.
			ID:       "journal-rollback-capfs-rejection-is-absence",
			Criteria: []string{"17.10"},
			Tests:    []string{"TestRollbackRefusesPathsThatCapfsRejects"},
			File:     regRollbackFile,
			Old:      regAbsentGuard,
			New:      regAbsentUnguarded,
		},
		{
			// The size of the Pre_Image is not compared with the size in the record.
			ID:       "journal-rollback-preimage-size-unchecked",
			Criteria: []string{"17.11"},
			Tests:    []string{"TestRollbackPreImageMissingOrWrongSize"},
			File:     regRollbackFile,
			Old:      `case fi.Size() < 0 || uint64(fi.Size()) != size:`,
			New:      `case fi.Size() < 0:`,
		},

		// Requirement 18: Retire.
		{
			// The Retire removes the undo log in place of renaming it to the Rolled_Back_Log.
			ID:       "journal-retire-removes-the-log",
			Criteria: []string{"18.2"},
			Tests:    []string{"TestRollbackRetire", "TestProp32RetireHappensExactlyWhenEveryStepSucceeds"},
			File:     regRollbackFile,
			Old:      `if err := os.Rename(undoPath, filepath.Join(j.dir, rolledBackLogName)); err != nil {`,
			New:      `if err := os.Remove(undoPath); err != nil {`,
		},
		{
			// A Rollback in which a step failed retires the log all the same and returns nil.
			ID:       "journal-retire-after-a-failed-step",
			Criteria: []string{"18.3"},
			Tests:    []string{"TestRollbackFailureKeepsLogAndRolledBackLog", "TestProp32RetireHappensExactlyWhenEveryStepSucceeds"},
			File:     regRollbackFile,
			Old:      `if len(errs) > 0 {`,
			New:      `if len(errs) < 0 {`,
		},

		// Requirement 19: the Current_State of a symlink and of a FIFO.
		{
			// A symlink is not read as a symlink, so its target is not reported and the entry is a device.
			ID:       "journal-diff-symlink-target-not-reported",
			Criteria: []string{"19.10"},
			Tests:    []string{"TestDiffSymlinkIsNeverFollowed", "TestProp34DiffClassifiesEachDifferenceByItsStatePair"},
			File:     regDiffFile,
			Old:      `case mode&os.ModeSymlink != 0:`,
			New:      `case mode&os.ModeSymlink != 0 && false:`,
		},
		{
			// A FIFO is read as a regular file, so Diff opens it. The named test has the 2 second guard. No property is
			// named: rapid reruns a failing property for every shrink step, and each rerun here waits out the guard.
			ID:       "journal-diff-fifo-opened",
			Criteria: []string{"19.10"},
			Tests:    []string{"TestDiffFifoIsNeverOpened"},
			File:     regDiffFile,
			Old:      `case mode.IsRegular():`,
			New:      `case mode.IsRegular() || mode&os.ModeNamedPipe != 0:`,
		},

		// Requirement 20: the Diff_Tool.
		{
			// The tool is found by name through PATH.
			ID:       "journal-diff-tool-searched-in-path",
			Criteria: []string{"20.1"},
			Tests:    []string{"TestDiffToolPathDefault", "TestImportPurity"},
			File:     regDiffToolFile,
			Old:      `var diffToolPath = "/usr/bin/diff"`,
			New:      `var diffToolPath = "diff"`,
		},
		{
			// The labels are the two temporary file paths, which the tool then prints in its header.
			ID:       "journal-diff-labels-are-temp-paths",
			Criteria: []string{"20.2"},
			Tests:    []string{"TestRunnerInvocation", "TestProp38DiffToolIsInvokedWithNoGuestDataAndAlwaysCleanedUp"},
			File:     regDiffToolFile,
			Old:      `"-u", "-L", "old", "-L", "new", fileA, fileB)`,
			New:      `"-u", "-L", fileA, "-L", fileB, fileA, fileB)`,
		},
		{
			// An ErrSymlink from reading the Current_State is dropped, so the entry is classified from a state that
			// was never read and no error is returned.
			ID:       "journal-diff-symlink-error-swallowed",
			Criteria: []string{"20.10"},
			Tests:    []string{"TestDiffSymlinkSwappedIntoAMiddleComponent", "TestProp33DiffReportsAChangeExactlyWhenTheTreeDiffers"},
			File:     regDiffFile,
			Old:      `if s.kind == stUnreadable {`,
			New:      `if s.kind == stUnreadable && !errors.Is(s.err, capfs.ErrSymlink) {`,
		},
	}
}

// regExclusions is empty: each of the 21 required criteria states a rule that a source mutation removes.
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
	if len(required) != 21 {
		t.Fatalf("%d required criteria, want 21 (Requirement 23 criterion 7)", len(required))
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
		{"file in another package", func(r *regDoc) { r.Entries[0].File = "internal/policy/a.go" }, "not a file directly in internal/journal/"},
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
		// One name from files with and without a build constraint, and from a property test file.
		for _, want := range []string{
			"TestSecurityRuleRegister", "TestOpenRefusesUnsafeSessionDirAndPreDir", "TestHookModifyFileOrder",
			"TestStateMoveOntoExistingTarget", "TestRollbackRetire", "TestRunnerInvocation",
			"TestProp26AFailedUndoWriteLatchesEveryLaterMutation", "TestProp32RetireHappensExactlyWhenEveryStepSucceeds",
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
//	go test -count=1 -run '^TestSecurityRuleRegisterExport$' ./internal/journal -register.out=<file>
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
