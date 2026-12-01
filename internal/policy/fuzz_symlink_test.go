package policy

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// fuzzSymPackageOutputs are the package-output names of the Permit FuzzSymlinkTargetOK checks against. They are
// lowercase ASCII, so each is its own Canonical_Form and compares exactly with canonical link components.
var fuzzSymPackageOutputs = []string{"node_modules", "vendor"}

// FuzzSymlinkTargetOK checks Requirement 21.6 on every input: CheckSymlink does not panic, and every link path and
// target it accepts satisfies the containment property of Requirement 11.7, checked by fuzzSymContainmentProblem's
// own lexical resolution rather than by symlink.go's helpers.
//
// The seed corpus lives in testdata/fuzz/FuzzSymlinkTargetOK/ (21.3, 21.7). Without -fuzz, go test runs every
// corpus file as a subtest (21.9), including any failing input a fuzz run added (21.11).
func FuzzSymlinkTargetOK(f *testing.F) {
	p := fuzzSymPermit(f)
	f.Fuzz(func(t *testing.T, linkPath, target string) {
		if err := p.CheckSymlink(linkPath, target); err != nil {
			return
		}
		if problem := fuzzSymContainmentProblem(linkPath, target); problem != "" {
			t.Fatalf("CheckSymlink(%q, %q) accepted, but %s", linkPath, target, problem)
		}
	})
}

// fuzzSymPermit builds, through Parse, a Permit whose package_outputs are fuzzSymPackageOutputs.
func fuzzSymPermit(tb testing.TB) Permit {
	tb.Helper()
	doc := "package_outputs = [" + strconv.Quote(fuzzSymPackageOutputs[0]) + ", " + strconv.Quote(fuzzSymPackageOutputs[1]) + "]\n"
	p, err := Parse([]byte(doc))
	if err != nil {
		tb.Fatalf("Parse(%q): %v", doc, err)
	}
	return p
}

// fuzzSymContainmentProblem describes the first way an accepted (linkPath, target) breaks Requirement 11.7, or
// returns "" if it breaks none. It resolves the target lexically against the link's parent directory with every "."
// collapsed, comparing Canonical_Form components: the resolution must never climb above the project root, and when
// the target has a ".." component it must equal the link's Outermost_Package_Output_Tree or lie below it.
func fuzzSymContainmentProblem(linkPath, target string) string {
	link, err := Canonical(linkPath)
	if err != nil {
		return "Canonical rejects the link path: " + err.Error()
	}
	if link == "" {
		return "the link path is the project root"
	}
	if strings.HasPrefix(target, "/") {
		return "the target is absolute, so it does not resolve inside the project root"
	}
	linkComps := strings.Split(link, "/")
	parent := linkComps[:len(linkComps)-1]

	resolved := slices.Clone(parent)
	hasDotDot := false
	for i, c := range strings.Split(target, "/") {
		switch c {
		case ".":
			continue
		case "..":
			hasDotDot = true
			if len(resolved) == 0 {
				return fmt.Sprintf("target component %d climbs above the project root", i)
			}
			resolved = resolved[:len(resolved)-1]
		case "":
			return fmt.Sprintf("target component %d is empty, so the resolution is undefined", i)
		default:
			canon, err := Canonical(c)
			if err != nil {
				return fmt.Sprintf("Canonical rejects target component %d: %v", i, err)
			}
			resolved = append(resolved, canon)
		}
	}
	if !hasDotDot {
		return ""
	}

	tree := -1
	for i, c := range parent {
		if slices.Contains(fuzzSymPackageOutputs, c) {
			tree = i + 1
			break
		}
	}
	if tree < 0 {
		return "the target has a \"..\" component and the link path has no Outermost_Package_Output_Tree"
	}
	if len(resolved) < tree || !slices.Equal(resolved[:tree], parent[:tree]) {
		return fmt.Sprintf("the resolution %q leaves the Outermost_Package_Output_Tree %q",
			strings.Join(resolved, "/"), strings.Join(parent[:tree], "/"))
	}
	return ""
}

// TestFuzzSymContainmentOracle shows the fuzz target's check can fail: fuzzSymContainmentProblem flags each pair
// that breaks Requirement 11.7 and passes each pair that keeps it, independent of what CheckSymlink decides.
func TestFuzzSymContainmentOracle(t *testing.T) {
	tests := []struct {
		link, target string
		bad          bool
	}{
		{"node_modules/a/l", "../b", false},
		{"node_modules/a/l", "./../b", false},
		{"node_modules/a/l", "..", false},
		{"Node_Modules/a/l", "../b", false},
		{"src/l", "./bin/cli.js", false},
		{"node_modules/a/l", "../../src/x", true},
		{"node_modules/a/l", "../../../x", true},
		{"node_modules/@scope/pkg", "../../packages/pkg", true},
		{"node_modules2/a/l", "../b", true},
		{"my_node_modules/node_modules/a/l", "../../b", true},
		{"src/l", "../x", true},
		{"src/l", "/etc", true},
		{"src/l", "a//b", true},
		{"src/l", "a/\x00", true},
		{"a/../l", "x", true},
		{"", "x", true},
	}
	for _, tt := range tests {
		problem := fuzzSymContainmentProblem(tt.link, tt.target)
		if got := problem != ""; got != tt.bad {
			t.Errorf("fuzzSymContainmentProblem(%q, %q) = %q, want bad=%v", tt.link, tt.target, problem, tt.bad)
		}
	}
}

// fuzzSymLink is the link path paired with the Requirement 21.7 target values: a plausible link inside a package
// output, so a target with a ".." component has a tree to stay in.
const fuzzSymLink = "node_modules/pkg/link"

// fuzzSymRequiredSeeds maps each required seed file name to its {link path, target} value: every value of
// Requirement 21.7 as a target, ".." targets that stay in, reach, and leave the outermost tree, and the near-match,
// pnpm workspace and mixed-case cases of Requirement 11.
func fuzzSymRequiredSeeds() map[string][2]string {
	a := strings.Repeat("a", 255)
	return map[string][2]string{
		"target-dotgit-uppercase-config":            {fuzzSymLink, ".GIT/config"},
		"target-dotgit-zero-width-space":            {fuzzSymLink, ".git\u200b"},
		"target-dotgit-variation-selector-16":       {fuzzSymLink, ".git\ufe0f"},
		"target-dotgit-mixed-case-hooks-pre-commit": {fuzzSymLink, ".Git/hooks/pre-commit"},
		"target-dotgit-cafe-nfc":                    {fuzzSymLink, ".git/caf\u00e9"},
		"target-dotgit-cafe-nfd":                    {fuzzSymLink, ".git/cafe\u0301"},
		"target-kelvin-sign":                        {fuzzSymLink, "src/\u212aelvin.txt"},
		"target-dotdot-into-dotgit":                 {fuzzSymLink, "a/../.git"},
		"target-absolute-etc":                       {fuzzSymLink, "/etc"},
		"target-double-slash":                       {fuzzSymLink, "a//b"},
		"target-component-255-bytes":                {fuzzSymLink, "src/" + a},
		"target-component-256-bytes":                {fuzzSymLink, "src/" + a + "a"},
		"target-path-4097-bytes":                    {fuzzSymLink, strings.Repeat(a+"/", 15) + a + "/b"},
		"target-invalid-utf8":                       {fuzzSymLink, "src/\xffname"},
		"target-dotless-i":                          {fuzzSymLink, ".g\u0131t/config"},
		"target-ypogegrammeni-alpha":                {fuzzSymLink, "src/\u1fb3.txt"},
		"target-dot-slash-bin-cli":                  {fuzzSymLink, "./bin/cli.js"},
		"target-single-dot":                         {fuzzSymLink, "."},
		"dotdot-stays-in-tree":                      {"node_modules/a/l", "../b"},
		"dotdot-leaves-tree":                        {"node_modules/a/l", "../../src/x"},
		"dotdot-climbs-above-root":                  {"node_modules/a/l", "../../../x"},
		"dotdot-reaches-tree-root":                  {"node_modules/a/l", ".."},
		"dot-then-dotdot-stays-in-tree":             {"node_modules/a/l", "./../b"},
		"dotdot-vendor-stays-in-tree":               {"vendor/acme/lib/bin", "../../other/bin"},
		"dotdot-mixed-case-node-modules":            {"Node_Modules/a/l", "../b"},
		"dotdot-near-match-node-modules2":           {"node_modules2/a/l", "../b"},
		"dotdot-pnpm-workspace-link":                {"node_modules/@scope/pkg", "../../packages/pkg"},
	}
}

// TestFuzzSymlinkTargetOKSeedCorpus fails if a required seed file is missing, malformed, or holds a different
// value, so deleting or editing a seed cannot silently shrink the replayed corpus.
func TestFuzzSymlinkTargetOKSeedCorpus(t *testing.T) {
	dir := filepath.Join("testdata", "fuzz", "FuzzSymlinkTargetOK")
	for name, want := range fuzzSymRequiredSeeds() {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("seed %s: %v", name, err)
			continue
		}
		got, err := fuzzSymParseSeed(string(data))
		if err != nil {
			t.Errorf("seed %s: %v", name, err)
			continue
		}
		if got != want {
			t.Errorf("seed %s = %q, want %q", name, got, want)
		}
	}
	seeds := fuzzSymRequiredSeeds()
	for name, n := range map[string]int{
		"target-path-4097-bytes":     4097,
		"target-component-255-bytes": 4 + 255,
		"target-component-256-bytes": 4 + 256,
	} {
		if got := len(seeds[name][1]); got != n {
			t.Errorf("%s target is %d bytes, want %d", name, got, n)
		}
	}
}

// fuzzSymParseSeed decodes a two-string corpus file: the "go test fuzz v1" header line followed by two string(...)
// lines, the link path then the target, each holding a Go string literal.
func fuzzSymParseSeed(data string) ([2]string, error) {
	var out [2]string
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	if len(lines) != 3 || lines[0] != "go test fuzz v1" {
		return out, errors.New("want a \"go test fuzz v1\" header and two value lines")
	}
	for i, line := range lines[1:] {
		lit, ok := strings.CutPrefix(line, "string(")
		if !ok {
			return out, fmt.Errorf("value line %d does not start with string(", i+1)
		}
		lit, ok = strings.CutSuffix(lit, ")")
		if !ok {
			return out, fmt.Errorf("value line %d does not end with )", i+1)
		}
		v, err := strconv.Unquote(lit)
		if err != nil {
			return out, fmt.Errorf("value line %d: %w", i+1, err)
		}
		out[i] = v
	}
	return out, nil
}
