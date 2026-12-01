package capfs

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
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The Security_Rule_Register of the Capfs_Package (Requirements 17.9, 20.8 and 22.1; design D-48). Each entry names
// one security rule, the criteria it covers, the tests that catch the rule's removal and one mutation: a non-test
// source file of this package, the exact text it replaces (which occurs exactly once in that file) and the
// replacement. scripts/kiro-mutation-check.py reads the table through TestSecurityRuleRegisterExport and, for each
// entry, applies the mutation, runs only the named tests with -race and -rapid.checks=1000, and expects a failure.
//
// A recorded mutation must still build. It must also not make the mutated run write into the repository: the entry
// that anchors operations on the working directory names only a test that changes into a temporary directory before
// its first operation, and the entry that moves SelfTest's fixture writes beside t.TempDir() inside the test's own
// temporary tree, where SelfTest removes it. The entry for 16.9 makes operations after Close act on a directory the
// test created, so that test's cleanup can fail and leave its temporary directory behind in the system temporary
// directory.

// registerOut is the path TestSecurityRuleRegisterExport writes the register to. It stays empty in a normal run.
var registerOut = flag.String("register.out", "", "write the Security_Rule_Register as JSON to this path")

// regPackage is the value of the "package" field in the exported JSON.
const regPackage = "internal/capfs"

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

// regRequiredCounts is the number of acceptance criteria of each requirement the capfs register must account for:
// Requirements 16, 17, 18, 20 and 25 of the policy-and-capfs spec (Requirement 22 criterion 1). The counts are
// copied from requirements.md; the register tests never read the spec.
var regRequiredCounts = map[int]int{16: 13, 17: 10, 18: 7, 20: 10, 25: 10}

// regRequired expands counts to the criterion strings "16.1", "16.2", ... in numeric order.
func regRequired(counts map[int]int) []string {
	reqs := make([]int, 0, len(counts))
	for r := range counts {
		reqs = append(reqs, r)
	}
	sort.Ints(reqs)
	var out []string
	for _, r := range reqs {
		for c := 1; c <= counts[r]; c++ {
			out = append(out, strconv.Itoa(r)+"."+strconv.Itoa(c))
		}
	}
	return out
}

// Texts shared by several mutations. Each is a line of a non-test source file of this package.
const (
	regRootOpenCall     = `fd, oerr = unix.Open(resolved, unix.O_RDONLY|unix.O_DIRECTORY|oNofollowAny|unix.O_CLOEXEC, 0)`
	regWalkOpenCall     = `fd, oerr = unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|oNofollowAny|unix.O_CLOEXEC, 0)`
	regOpenFileFlags    = `return flags | oNofollowAny | unix.O_CLOEXEC, nil`
	regTruncateOpenCall = `fd, oerr = unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_NONBLOCK|oNofollowAny|unix.O_CLOEXEC, 0)`
	regUnlinkCall       = `if err := retryEINTR(func() error { return unix.Unlinkat(d.fd, name, flags) }); err != nil {`
	regTimespecComment  = `// timespec converts t for utimensat.`
	regSelfTestSetupErr = `failures = append(failures, fmt.Errorf("fixture setup: %w", err))`
	regSelfTestRemoval  = `failures = append(failures, fmt.Errorf("fixture removal: %w", err))`

	// regWalkParentBody is the component-by-component walk of walkParent, from the Split to the final return.
	regWalkParentBody = "comps := strings.Split(p, \"/\")\n" +
		"\tfor _, c := range comps[:len(comps)-1] {\n" +
		"\t\tnext, err := openDirAt(cur.fd, c)\n" +
		"\t\tcur.close()\n" +
		"\t\tif err != nil {\n" +
		"\t\t\treturn dir{}, \"\", err\n" +
		"\t\t}\n" +
		"\t\tcur = dir{fd: next, owned: true}\n" +
		"\t}\n" +
		"\treturn cur, comps[len(comps)-1], nil"
)

// securityRegister returns the capfs Security_Rule_Register.
func securityRegister() regDoc {
	return regDoc{Package: regPackage, Entries: regEntries(), Exclusions: regExclusions()}
}

func regEntries() []regEntry {
	return []regEntry{
		// Requirement 16: root and path validation.
		{
			ID:       "capfs-root-open-cloexec",
			Criteria: []string{"16.1", "18.4"},
			Tests:    []string{"TestRootOpenCloseFDCount"},
			File:     "internal/capfs/capfs.go",
			Old:      regRootOpenCall,
			New:      `fd, oerr = unix.Open(resolved, unix.O_RDONLY|unix.O_DIRECTORY|oNofollowAny, 0)`,
		},
		{
			ID:       "capfs-root-open-errno-unwrapped",
			Criteria: []string{"16.2"},
			Tests:    []string{"TestRootOpenFailures"},
			File:     "internal/capfs/capfs.go",
			Old:      `fmt.Errorf("capfs: open root %q: %w", resolved, err)`,
			New:      `fmt.Errorf("capfs: open root %q: %v", resolved, err)`,
		},
		{
			ID:       "capfs-escapes-dotdot",
			Criteria: []string{"16.3"},
			Tests:    []string{"TestProp28PathArgs"},
			File:     "internal/capfs/capfs.go",
			Old:      `if c == ".." {`,
			New:      `if c == "..." {`,
		},
		{
			ID:       "capfs-escapes-absolute",
			Criteria: []string{"16.3"},
			Tests:    []string{"TestProp28PathArgs"},
			File:     "internal/capfs/capfs.go",
			Old:      `strings.HasPrefix(p, "/")`,
			New:      `strings.HasPrefix(p, "//")`,
		},
		{
			ID:       "capfs-invalid-nul",
			Criteria: []string{"16.4"},
			Tests:    []string{"TestProp28PathArgs"},
			File:     "internal/capfs/capfs.go",
			Old:      `strings.IndexByte(p, 0) >= 0`,
			New:      `strings.IndexByte(p, 1) >= 0`,
		},
		{
			ID:       "capfs-invalid-dot-component",
			Criteria: []string{"16.4"},
			Tests:    []string{"TestProp28PathArgs"},
			File:     "internal/capfs/capfs.go",
			Old:      `case ".":`,
			New:      `case "./":`,
		},
		{
			ID:       "capfs-invalid-empty-component",
			Criteria: []string{"16.4"},
			Tests:    []string{"TestProp28PathArgs"},
			File:     "internal/capfs/capfs.go",
			Old:      `case "":`,
			New:      `case "/":`,
		},
		{
			ID:       "capfs-invalid-empty-path",
			Criteria: []string{"16.4"},
			Tests:    []string{"TestProp28PathArgs"},
			File:     "internal/capfs/capfs.go",
			Old:      `if allowEmpty {`,
			New:      `if true {`,
		},
		{
			// Operations anchored on the working directory instead of the root descriptor. The named test changes
			// into a temporary directory before its first operation, so the mutated run writes only there.
			ID:       "capfs-cwd-anchor",
			Criteria: []string{"16.6"},
			Tests:    []string{"TestRootChdirDoesNotRedirect"},
			File:     "internal/capfs/capfs.go",
			Old:      `return r.fd, nil`,
			New:      `return unix.AT_FDCWD, nil`,
		},
		{
			ID:       "capfs-errno-unwrapped",
			Criteria: []string{"16.7"},
			Tests:    []string{"TestRootSyscallErrorsWrapErrno"},
			File:     "internal/capfs/capfs.go",
			Old:      `fmt.Errorf("capfs: %s %q: %w", op, name, err)`,
			New:      `fmt.Errorf("capfs: %s %q: %v", op, name, err)`,
		},
		{
			// Close never records the closed state, so the guard in enter never fires and an operation after Close
			// runs on the former descriptor number, which the test has handed to another directory.
			ID:       "capfs-closed-guard",
			Criteria: []string{"16.9", "16.13"},
			Tests:    []string{"TestRootClosed"},
			File:     "internal/capfs/capfs.go",
			Old:      `if r.state.CompareAndSwap(s, s|closedBit) {`,
			New:      `if r.state.CompareAndSwap(s, s) {`,
		},
		{
			ID:       "capfs-flag-value-nofollow-any",
			Criteria: []string{"16.10", "20.8"},
			Tests:    []string{"TestFlagsNofollowConstants", "TestSelfTestPasses"},
			File:     "internal/capfs/flags.go",
			Old:      `= 0x20000000`,
			New:      `= unix.O_NOFOLLOW`,
		},
		{
			ID:       "capfs-flag-value-at-nofollow-any",
			Criteria: []string{"16.10"},
			Tests:    []string{"TestFlagsNofollowConstants"},
			File:     "internal/capfs/flags.go",
			Old:      `atSymlinkNofollowAny = 0x0800`,
			New:      `atSymlinkNofollowAny = 0x0020`,
		},
		{
			ID:       "capfs-close-leaks-descriptor",
			Criteria: []string{"16.11"},
			Tests:    []string{"TestRootOpenCloseFDCount", "TestRootClosed"},
			File:     "internal/capfs/capfs.go",
			Old:      `if err := unix.Close(r.fd); err != nil {`,
			New:      `if err := error(nil); err != nil {`,
		},
		{
			// A second Close that is not refused closes the descriptor again, which by then belongs to another
			// directory.
			ID:       "capfs-close-twice",
			Criteria: []string{"16.12"},
			Tests:    []string{"TestRootClosed"},
			File:     "internal/capfs/capfs.go",
			Old:      `return fmt.Errorf("%w: close", ErrClosed)`,
			New:      `break`,
		},

		// Requirement 17: symlink refusal. Entries that drop O_NOFOLLOW_ANY or AT_SYMLINK_NOFOLLOW_ANY from one
		// Root_Operation record the Mutation_Check of criterion 9.
		{
			ID:       "capfs-walk-no-nofollow-any",
			Criteria: []string{"17.1", "17.9", "18.4"},
			Tests:    []string{"TestSymtabMiddleComponent"},
			File:     "internal/capfs/capfs.go",
			Old:      regWalkOpenCall,
			New:      `fd, oerr = unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)`,
		},
		{
			// The walk checks for a symlink with an lstat and then opens without O_NOFOLLOW_ANY, so a swap between
			// the two steps is followed. Only the Swap_Race tests can see this.
			ID:       "capfs-walk-lstat-then-open",
			Criteria: []string{"17.5", "25.10"},
			Tests:    []string{"TestProp31SwapRace"},
			File:     "internal/capfs/capfs.go",
			Old:      regWalkOpenCall,
			New: "if isSymlinkAt(dirFD, name) {\n" +
				"\t\t\treturn unix.ELOOP\n" +
				"\t\t}\n" +
				"\t\tfd, oerr = unix.Openat(dirFD, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)",
		},
		{
			// walkParent hands back the root and the whole path, so the final call gets a multi-component path.
			ID:       "capfs-final-call-multicomponent",
			Criteria: []string{"17.1", "17.10"},
			Tests:    []string{"TestSymtabMiddleComponent"},
			File:     "internal/capfs/capfs.go",
			Old:      regWalkParentBody,
			New:      `return cur, p, nil`,
		},
		{
			// Mkdir alone gives mkdirat the root descriptor and the whole path instead of (parent, name). The
			// component-by-component walk still runs first, so only a swap after it can reach the symlink.
			ID:       "capfs-mkdir-multicomponent",
			Criteria: []string{"17.5", "17.10"},
			Tests:    []string{"TestProp31SwapRace"},
			File:     "internal/capfs/ops.go",
			Old:      `unix.Mkdirat(d.fd, name, createMode(perm))`,
			New:      `unix.Mkdirat(rootFD, path, createMode(perm))`,
		},
		{
			ID:       "capfs-openfile-no-nofollow-any",
			Criteria: []string{"17.2", "17.3", "17.9", "18.4"},
			Tests:    []string{"TestSymtabFinalComponentRefused", "TestSymtabFinalComponentCreate"},
			File:     "internal/capfs/flags.go",
			Old:      regOpenFileFlags,
			New:      `return flags | unix.O_CLOEXEC, nil`,
		},
		{
			ID:       "capfs-truncate-no-nofollow-any",
			Criteria: []string{"17.2", "17.9", "25.2", "25.3"},
			Tests:    []string{"TestTruncateFinalSymlink", "TestSymtabFinalComponentRefused"},
			File:     "internal/capfs/ops.go",
			Old:      regTruncateOpenCall,
			New:      `fd, oerr = unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)`,
		},
		{
			ID:       "capfs-stat-follows-symlink",
			Criteria: []string{"17.4", "17.9", "17.10"},
			Tests:    []string{"TestStat", "TestSymtabFinalComponentActsOnLink"},
			File:     "internal/capfs/ops.go",
			Old:      `unix.Fstatat(d.fd, name, st, atSymlinkNofollowAny)`,
			New:      `unix.Fstatat(d.fd, name, st, 0)`,
		},
		{
			// Remove classifies the entry by following a final symlink, so a symlink to a directory is unlinked
			// as a directory.
			ID:       "capfs-remove-follows-symlink",
			Criteria: []string{"17.4", "17.9", "25.6"},
			Tests:    []string{"TestRemove", "TestSymtabFinalComponentActsOnLink"},
			File:     "internal/capfs/ops.go",
			Old:      `unix.Fstatat(d.fd, name, &st, atSymlinkNofollowAny)`,
			New:      `unix.Fstatat(d.fd, name, &st, 0)`,
		},
		{
			ID:       "capfs-chmod-follows-symlink",
			Criteria: []string{"17.4", "17.9", "17.10"},
			Tests:    []string{"TestSymtabFinalComponentActsOnLink"},
			File:     "internal/capfs/ops.go",
			Old:      `unix.Fchmodat(d.fd, name, perm, atSymlinkNofollowAny)`,
			New:      `unix.Fchmodat(d.fd, name, perm, 0)`,
		},
		{
			ID:       "capfs-chtimes-follows-symlink",
			Criteria: []string{"17.4", "17.9", "17.10"},
			Tests:    []string{"TestSymtabFinalComponentActsOnLink"},
			File:     "internal/capfs/ops.go",
			Old:      `unix.UtimesNanoAt(d.fd, name, ts, atSymlinkNofollowAny)`,
			New:      `unix.UtimesNanoAt(d.fd, name, ts, 0)`,
		},

		// Requirement 18: operation surface and open flags.
		{
			ID:       "capfs-surface-adds-link",
			Criteria: []string{"18.1", "18.3"},
			Tests:    []string{"TestSurface"},
			File:     "internal/capfs/ops.go",
			Old:      regTimespecComment,
			New: "// Link is a planted export.\n" +
				"func (r *Root) Link(oldPath, newPath string) error { return unix.EPERM }\n\n" +
				regTimespecComment,
		},
		{
			ID:       "capfs-source-calls-linkat",
			Criteria: []string{"18.2"},
			Tests:    []string{"TestNoLinkMknodBind"},
			File:     "internal/capfs/ops.go",
			Old:      regTimespecComment,
			New: "func plantedLink(fd int) error { return unix.Linkat(fd, \"a\", fd, \"b\", 0) }\n\n" +
				regTimespecComment,
		},
		{
			// validateFlags hands the kernel O_NOFOLLOW, which guards only the last component, instead of
			// O_NOFOLLOW_ANY. SelfTest probes a multi-component open with the flags validateFlags returns.
			ID:       "capfs-openfile-o-nofollow",
			Criteria: []string{"18.4", "20.8"},
			Tests:    []string{"TestFlagsValidateAccepted", "TestSelfTestPasses"},
			File:     "internal/capfs/flags.go",
			Old:      regOpenFileFlags,
			New:      `return flags | unix.O_NOFOLLOW | unix.O_CLOEXEC, nil`,
		},
		{
			ID:       "capfs-openfile-no-cloexec",
			Criteria: []string{"18.4", "18.5"},
			Tests:    []string{"TestFlagsReturnedFileCloexec", "TestSymtabOpenFileCloexec"},
			File:     "internal/capfs/flags.go",
			Old:      regOpenFileFlags,
			New:      `return flags | oNofollowAny, nil`,
		},
		{
			ID:       "capfs-flags-extra-bits",
			Criteria: []string{"18.6"},
			Tests:    []string{"TestFlagsOpenFileRejects", "TestProp29ValidateFlags"},
			File:     "internal/capfs/flags.go",
			Old:      `if extra := flags &^ allowedFlags; extra != 0 {`,
			New:      `if extra := flags &^ (allowedFlags | unix.O_NONBLOCK | unix.O_DIRECTORY | unix.O_NOFOLLOW); extra != 0 {`,
		},
		{
			ID:       "capfs-flags-access-mode",
			Criteria: []string{"18.6"},
			Tests:    []string{"TestFlagsOpenFileRejects", "TestProp29ValidateFlags"},
			File:     "internal/capfs/flags.go",
			Old:      `case unix.O_RDONLY, unix.O_WRONLY, unix.O_RDWR:`,
			New:      `case unix.O_RDONLY, unix.O_WRONLY, unix.O_RDWR, unix.O_ACCMODE:`,
		},

		// Requirement 20: SelfTest.
		{
			// The root open call uses O_NOFOLLOW, so SelfTest's multi-component open through root/link/sub is
			// followed and SelfTest returns an error for which errors.Is(err, ErrSelfTest) is true instead of nil.
			// TestSelfTestRealChecksCanFail asserts that sentinel through selftestAssertError and then finds the
			// middle-component check named when only the swap race check should be.
			ID:       "capfs-root-open-o-nofollow",
			Criteria: []string{"18.4", "20.8"},
			Tests:    []string{"TestSelfTestPasses", "TestSelfTestRealChecksCanFail", "TestRootOpenResolvedRootRefusesSwap"},
			File:     "internal/capfs/capfs.go",
			Old:      regRootOpenCall,
			New:      `fd, oerr = unix.Open(resolved, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)`,
		},
		{
			// The fixture goes to the parent of the temporary directory instead of into it.
			ID:       "capfs-selftest-fixture-location",
			Criteria: []string{"20.1"},
			Tests:    []string{"TestSelfTestPasses"},
			File:     "internal/capfs/selftest.go",
			Old:      `selfTestMkdirTemp("", "airlock-selftest-*")`,
			New:      `selfTestMkdirTemp(filepath.Join(os.TempDir(), ".."), "airlock-selftest-*")`,
		},
		{
			// The Capfs_Root is the fixture directory itself, so the Outside_Sentinel's directory is not a separate entry.
			ID:       "capfs-selftest-root-not-separate",
			Criteria: []string{"20.1"},
			Tests:    []string{"TestSelfTestPasses"},
			File:     "internal/capfs/selftest.go",
			Old:      `rootDir := filepath.Join(resolved, "root")`,
			New:      `rootDir := resolved`,
		},
		{
			ID:       "capfs-selftest-middle-check-vacuous",
			Criteria: []string{"20.2"},
			Tests:    []string{"TestSelfTestRealChecksCanFail"},
			File:     "internal/capfs/selftest.go",
			Old:      `return errors.New(strings.Join(problems, "; "))`,
			New:      `return nil`,
		},
		{
			ID:       "capfs-selftest-swap-check-vacuous",
			Criteria: []string{"20.3"},
			Tests:    []string{"TestSelfTestRealChecksCanFail"},
			File:     "internal/capfs/selftest.go",
			Old:      `return st, errors.New(strings.Join(problems, "; "))`,
			New:      `return st, nil`,
		},
		{
			ID:       "capfs-selftest-keeps-fixture",
			Criteria: []string{"20.4"},
			Tests:    []string{"TestSelfTestPasses"},
			File:     "internal/capfs/selftest.go",
			Old:      `= os.RemoveAll`,
			New:      `= func(string) error { return nil }`,
		},
		{
			ID:       "capfs-selftest-never-passes",
			Criteria: []string{"20.5"},
			Tests:    []string{"TestSelfTestPasses"},
			File:     "internal/capfs/selftest.go",
			Old:      `if len(failures) > 0 {`,
			New:      `if true {`,
		},
		{
			ID:       "capfs-selftest-error-not-sentinel",
			Criteria: []string{"20.6"},
			Tests:    []string{"TestSelfTestInjectedFailures"},
			File:     "internal/capfs/selftest.go",
			Old:      `return append([]error{ErrSelfTest}, e.failures...)`,
			New:      `return e.failures`,
		},
		{
			ID:       "capfs-selftest-check-unnamed",
			Criteria: []string{"20.6"},
			Tests:    []string{"TestSelfTestInjectedFailures"},
			File:     "internal/capfs/selftest.go",
			Old:      `failures = append(failures, fmt.Errorf("middle-component symlink check: %w", err))`,
			New:      `failures = append(failures, err)`,
		},
		{
			// A fixture setup failure is dropped, so SelfTest returns nil without having run either check.
			ID:       "capfs-selftest-setup-failure-swallowed",
			Criteria: []string{"20.9"},
			Tests:    []string{"TestSelfTestInjectedFailures", "TestSelfTestSetupFailureFromFixture"},
			File:     "internal/capfs/selftest.go",
			Old:      regSelfTestSetupErr,
			New:      `_ = err`,
		},
		{
			ID:       "capfs-selftest-removal-failure-swallowed",
			Criteria: []string{"20.10"},
			Tests:    []string{"TestSelfTestInjectedFailures"},
			File:     "internal/capfs/selftest.go",
			Old:      regSelfTestRemoval,
			New:      `_ = err`,
		},

		// Requirement 25: Truncate, Remove and Stat.
		{
			ID:       "capfs-truncate-wrong-size",
			Criteria: []string{"25.1"},
			Tests:    []string{"TestTruncateRegular"},
			File:     "internal/capfs/ops.go",
			Old:      `unix.Ftruncate(fd, size)`,
			New:      `unix.Ftruncate(fd, size+1)`,
		},
		{
			// The fstat check on the opened descriptor is skipped. A FIFO with a reader opens, so only that check
			// can refuse it.
			ID:       "capfs-truncate-regular-check",
			Criteria: []string{"25.2", "25.4"},
			Tests:    []string{"TestTruncateFifoWithReader"},
			File:     "internal/capfs/ops.go",
			Old:      `if st.Mode&unix.S_IFMT != unix.S_IFREG {`,
			New:      `if false {`,
		},
		{
			ID:       "capfs-truncate-negative-size",
			Criteria: []string{"25.5"},
			Tests:    []string{"TestTruncateNegative"},
			File:     "internal/capfs/ops.go",
			Old:      `if size < 0 {`,
			New:      `if size < -(1 << 62) {`,
		},
		{
			ID:       "capfs-remove-directory-flag",
			Criteria: []string{"25.7"},
			Tests:    []string{"TestRemove"},
			File:     "internal/capfs/ops.go",
			Old:      `flags = unix.AT_REMOVEDIR`,
			New:      `flags = 0`,
		},
		{
			ID:       "capfs-remove-notempty-swallowed",
			Criteria: []string{"25.8"},
			Tests:    []string{"TestRemove"},
			File:     "internal/capfs/ops.go",
			Old:      regUnlinkCall,
			New:      `if err := retryEINTR(func() error { return unix.Unlinkat(d.fd, name, flags) }); err != nil && !errors.Is(err, unix.ENOTEMPTY) {`,
		},
		{
			ID:       "capfs-stat-sys-nil",
			Criteria: []string{"25.9"},
			Tests:    []string{"TestStat"},
			File:     "internal/capfs/ops.go",
			Old:      `{ return fi.st }`,
			New:      `{ return nil }`,
		},
	}
}

func regExclusions() []regExclusion {
	return []regExclusion{
		{"16.5", "Restates the descriptor anchoring of 16.6 for a renamed root instead of a changed working " +
			"directory, and no source mutation separates the two without making the mutated run write into the " +
			"package directory."},
		{"16.8", "Requires the concurrent Root_Operation tests to run under the race detector, which is an " +
			"obligation on the Test_Suite and not a rule the code enforces."},
		{"17.6", "Requires a table-driven symlink test in the Test_Suite, which the entries for 17.1, 17.2 and " +
			"17.9 run, and states no rule the code enforces."},
		{"17.7", "Fixes what a Swap_Race test asserts when it ends, a test-design rule, while the swap rules it " +
			"exercises are covered by the entries for 17.5 and 25.10."},
		{"17.8", "Fixes the size, concurrency and operation coverage of the Swap_Race test, a test-design rule " +
			"and not a rule the code enforces."},
		{"18.7", "Fixes the contents of the flag-rejection test table, a test-design rule whose rejected flags " +
			"the entries for 18.6 exercise."},
		{"20.7", "States a wall-clock bound for SelfTest on the host, a performance limit and not a security " +
			"rule, so no source mutation is recorded for it."},
	}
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
// the criteria the register must account for. An empty result means every check of Requirement 22 criterion 1 that a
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
// criterion (Requirement 22 criterion 1). The subtests plant one defect each in a fixture package under
// t.TempDir() to show that every check can fail.
func TestSecurityRuleRegister(t *testing.T) {
	required := regRequired(regRequiredCounts)
	if len(required) != 50 {
		t.Fatalf("%d required criteria, want 50 (13 + 10 + 7 + 10 + 10)", len(required))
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
		{"file in another package", func(r *regDoc) { r.Entries[0].File = "internal/policy/a.go" }, "not a file directly in internal/capfs/"},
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
		// TestSurface is in a file without a build constraint, TestSymtabMiddleComponent in a darwin-only file.
		for _, want := range []string{"TestSecurityRuleRegister", "TestSurface", "TestSymtabMiddleComponent"} {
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
//	go test ./internal/capfs -run '^TestSecurityRuleRegisterExport$' -register.out=<file>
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
