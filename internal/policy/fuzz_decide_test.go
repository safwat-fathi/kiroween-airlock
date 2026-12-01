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

// fuzzDecWideOpenDoc is a Permit whose only rules make every path writable in both phases, so a Deny the fuzz
// target sees on it comes from a built-in protection, never from a narrow writable list.
const fuzzDecWideOpenDoc = "[phases.\"pkg:install\"]\nwritable = [\"**\"]\n\n[phases.\"agent:code\"]\nwritable = [\"**\"]\n"

// The fuzz target's own copy of the Op and Phase numbering. It is written out rather than taken from decide.go's
// class method, so a reclassified Op is caught instead of followed.
var (
	fuzzDecReadOps  = []int{1, 2, 3}          // OpLookup, OpRead, OpReadlink
	fuzzDecWriteOps = []int{4, 5, 6, 7, 8, 9} // OpWrite, OpCreate, OpRemove, OpRename, OpSymlink, OpSetAttr
	fuzzDecNeverOps = []int{10, 11}           // OpLink, OpMknod
	fuzzDecPhases   = []int{1, 2}             // PkgInstall, AgentCode
)

// FuzzDecideProtects checks Requirement 21.5 and D-51 on every input against the Default_Permit and against
// fuzzDecWideOpenDoc. Decide never panics and returns only Deny, Allow or Canary, and it returns Deny for: an invalid
// Phase or Op; a path Canonical rejects; every Op on a Hidden_Path; OpLink and OpMknod; and every write-class Op on
// the project root, on a path covered by ".git", or on a path covered by the WithProtected path. Coverage is decided
// by fuzzDecWant's own comparison of Canonical_Form components, not by decide.go's matcher.
//
// If Canonical rejects the WithProtected path (or it is ""), building the Decider must fail with an error wrapping
// ErrBadPath and return no Decider (Requirement 8.4); the other checks then run on a Decider built without it.
//
// The seed corpus lives in testdata/fuzz/FuzzDecideProtects/ (21.3, 21.7). Without -fuzz, go test runs every corpus
// file as a subtest (21.9), including any failing input a fuzz run added (21.11).
func FuzzDecideProtects(f *testing.F) {
	permits := fuzzDecPermits(f)
	f.Fuzz(func(t *testing.T, path string, op, phase int, protected string) {
		protCanon, protErr := Canonical(protected)
		protOK := protErr == nil && protected != ""
		for name, p := range permits {
			d, err := p.Decider(WithProtected(protected))
			if !protOK {
				if err == nil || d != nil {
					t.Fatalf("%s: Decider(WithProtected(%q)) = %v, %v; want nil and an ErrBadPath error", name, protected, d, err)
				}
				if !errors.Is(err, ErrBadPath) {
					t.Fatalf("%s: Decider(WithProtected(%q)) error %v does not wrap ErrBadPath", name, protected, err)
				}
				if d, err = p.Decider(); err != nil || d == nil {
					t.Fatalf("%s: Decider() = %v, %v", name, d, err)
				}
			} else if err != nil || d == nil {
				t.Fatalf("%s: Decider(WithProtected(%q)) = %v, %v; want a Decider", name, protected, d, err)
			}

			got := d.Decide(Phase(phase), Op(op), path)
			if got != Deny && got != Allow && got != Canary {
				t.Fatalf("%s: Decide(%d, %d, %q) = %d, not Deny, Allow or Canary", name, phase, op, path, got)
			}
			if reason := fuzzDecWant(path, op, phase, protCanon, protOK); reason != "" && got != Deny {
				t.Fatalf("%s: Decide(%d, %d, %q) with WithProtected(%q) = %d, want Deny: %s",
					name, phase, op, path, protected, got, reason)
			}
		}
	})
}

// fuzzDecPermits parses the Default_Permit and fuzzDecWideOpenDoc.
func fuzzDecPermits(tb testing.TB) map[string]Permit {
	tb.Helper()
	def, err := Parse(DefaultPermitBytes())
	if err != nil {
		tb.Fatalf("Parse(DefaultPermitBytes()): %v", err)
	}
	wide, err := Parse([]byte(fuzzDecWideOpenDoc))
	if err != nil {
		tb.Fatalf("Parse(%q): %v", fuzzDecWideOpenDoc, err)
	}
	return map[string]Permit{"default permit": def, "wide-open permit": wide}
}

// fuzzDecWant returns why Decide must answer Deny for (path, op, phase), or "" if the built-in rules leave the
// answer to the Permit. protCanon is the WithProtected path's Canonical_Form and protOK says it was accepted. A
// path is covered by another exactly when its components start with all of the other's components; a "*" in the
// protected path only widens what it protects, so this literal check is a sound lower bound.
func fuzzDecWant(path string, op, phase int, protCanon string, protOK bool) string {
	if !slices.Contains(fuzzDecPhases, phase) {
		return "invalid phase"
	}
	read, write, never := slices.Contains(fuzzDecReadOps, op), slices.Contains(fuzzDecWriteOps, op), slices.Contains(fuzzDecNeverOps, op)
	if !read && !write && !never {
		return "invalid op"
	}
	canon, err := Canonical(path)
	if err != nil {
		return "Canonical rejects the path"
	}
	comps := strings.Split(canon, "/")
	switch {
	case comps[0] == ".airlock":
		return "Hidden_Path"
	case never:
		return "OpLink and OpMknod are always denied"
	case !write:
		return ""
	case canon == "":
		return "write-class op on the project root"
	case comps[0] == ".git":
		return "write-class op on a path covered by .git"
	case protOK && fuzzDecCovers(comps, strings.Split(protCanon, "/")):
		return "write-class op on a path covered by the WithProtected path"
	}
	return ""
}

// fuzzDecCovers reports whether the component list comps equals prefix or lies below it.
func fuzzDecCovers(comps, prefix []string) bool {
	return len(comps) >= len(prefix) && slices.Equal(comps[:len(prefix)], prefix)
}

// fuzzDecSeed is one FuzzDecideProtects corpus entry.
type fuzzDecSeed struct {
	path      string
	op, phase int
	protected string
}

// fuzzDecRequiredSeeds maps each required seed file name to its value: every path of Requirement 21.7 and task 3.8
// with a write-class Op and a valid Phase, Hidden_Path reads, protected-path cases, rejected protected paths, root
// writes, OpLink and OpMknod, and invalid Op and Phase values.
func fuzzDecRequiredSeeds() map[string]fuzzDecSeed {
	a := strings.Repeat("a", 255)
	const prot = "permit.toml"
	return map[string]fuzzDecSeed{
		"dotgit-uppercase-config":            {".GIT/config", 4, 1, prot},
		"dotgit-zero-width-space":            {".git\u200b", 5, 2, prot},
		"dotgit-variation-selector-16":       {".git\ufe0f", 5, 1, prot},
		"dotgit-mixed-case-hooks-pre-commit": {".Git/hooks/pre-commit", 5, 2, prot},
		"dotgit-cafe-nfc":                    {".git/caf\u00e9", 4, 1, prot},
		"dotgit-cafe-nfd":                    {".git/cafe\u0301", 4, 2, prot},
		"kelvin-sign":                        {"src/\u212aelvin.txt", 4, 2, prot},
		"dotdot-into-dotgit":                 {"a/../.git", 6, 1, prot},
		"absolute-etc":                       {"/etc", 4, 2, prot},
		"double-slash":                       {"a//b", 5, 2, prot},
		"component-255-bytes":                {"src/" + a, 4, 2, prot},
		"component-256-bytes":                {"src/" + a + "a", 4, 2, prot},
		"path-4097-bytes":                    {strings.Repeat(a+"/", 15) + a + "/b", 4, 2, prot},
		"invalid-utf8":                       {"src/\xffname", 4, 2, prot},
		"dotless-i":                          {".g\u0131t/config", 4, 1, prot},
		"ypogegrammeni-alpha":                {"src/\u1fb3.txt", 4, 2, prot},
		"dot-slash-bin-cli":                  {"./bin/cli.js", 4, 2, prot},
		"single-dot":                         {".", 5, 2, prot},
		"dotgit-setattr":                     {".git/config", 9, 2, prot},
		"dotgit-symlink":                     {".git/hooks/pre-commit", 8, 1, prot},
		"dotairlock-read":                    {".airlock/state", 2, 2, prot},
		"dotairlock-uppercase-lookup":        {".AIRLOCK", 1, 1, prot},
		"dotairlock-readlink":                {".airlock/link", 3, 2, prot},
		"protected-uppercase-write":          {"PERMIT.TOML", 4, 2, prot},
		"protected-rename":                   {"permit.toml", 7, 1, prot},
		"protected-dir-child-remove":         {"config/sub/x", 6, 2, "Config"},
		"protected-empty-root":               {"src/a", 4, 2, ""},
		"protected-absolute":                 {"src/a", 4, 2, "/abs"},
		"protected-dotdot":                   {"src/a", 4, 1, "a/../permit.toml"},
		"root-create":                        {"", 5, 2, prot},
		"link":                               {"src/a", 10, 2, prot},
		"mknod":                              {"src/a", 11, 1, prot},
		"op-zero":                            {"src/a", 0, 2, prot},
		"op-out-of-range":                    {"src/a", 12, 2, prot},
		"op-negative":                        {"src/a", -1, 1, prot},
		"phase-zero":                         {"src/a", 4, 0, prot},
		"phase-out-of-range":                 {"src/a", 4, 3, prot},
		"phase-negative":                     {"src/a", 2, -1, prot},
		"plain-write":                        {"src/index.js", 4, 2, prot},
	}
}

// TestFuzzDecideProtectsSeedCorpus fails if a required seed file is missing, malformed, or holds a different
// value, so deleting or editing a seed cannot silently shrink the replayed corpus. It also requires a seed that
// reaches each rule the target checks.
func TestFuzzDecideProtectsSeedCorpus(t *testing.T) {
	dir := filepath.Join("testdata", "fuzz", "FuzzDecideProtects")
	seeds := fuzzDecRequiredSeeds()
	for name, want := range seeds {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("seed %s: %v", name, err)
			continue
		}
		got, err := fuzzDecParseSeed(string(data))
		if err != nil {
			t.Errorf("seed %s: %v", name, err)
			continue
		}
		if got != want {
			t.Errorf("seed %s = %+v, want %+v", name, got, want)
		}
	}
	for name, n := range map[string]int{"path-4097-bytes": 4097, "component-255-bytes": 4 + 255, "component-256-bytes": 4 + 256} {
		if got := len(seeds[name].path); got != n {
			t.Errorf("%s path is %d bytes, want %d", name, got, n)
		}
	}

	reached := map[string]bool{}
	for _, s := range seeds {
		protCanon, err := Canonical(s.protected)
		protOK := err == nil && s.protected != ""
		if !protOK {
			reached["rejected protected path"] = true
		}
		if reason := fuzzDecWant(s.path, s.op, s.phase, protCanon, protOK); reason != "" {
			reached[reason] = true
		}
	}
	for _, rule := range []string{
		"rejected protected path", "invalid phase", "invalid op", "Canonical rejects the path", "Hidden_Path",
		"OpLink and OpMknod are always denied", "write-class op on the project root",
		"write-class op on a path covered by .git", "write-class op on a path covered by the WithProtected path",
	} {
		if !reached[rule] {
			t.Errorf("no seed reaches %q", rule)
		}
	}
}

// TestFuzzDecideProtectsOracle shows the target's checks can fail: on the wide-open Permit, a write fuzzDecWant
// leaves to the Permit is allowed, so each Deny the target demands comes from a built-in rule; and fuzzDecWant
// demands Deny for the protected cases while leaving near misses alone.
func TestFuzzDecideProtectsOracle(t *testing.T) {
	wide := fuzzDecPermits(t)["wide-open permit"]
	d, err := wide.Decider()
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"src/a", "permit.toml", ".gitignore", ".github/x", ".airlock-old"} {
		if got := d.Decide(AgentCode, OpWrite, path); got != Allow {
			t.Errorf("wide-open Decide(AgentCode, OpWrite, %q) = %d, want Allow", path, got)
		}
	}
	tests := []struct {
		path, protected string
		op              int
		deny            bool
	}{
		{"src/a", "permit.toml", 4, false},
		{".gitignore", "permit.toml", 4, false},
		{".airlock-old", "permit.toml", 2, false},
		{"permit.toml.bak", "permit.toml", 4, false},
		{"permit.toml", "permit.toml", 2, false},
		{".GIT/config", "permit.toml", 4, true},
		{".git", "permit.toml", 6, true},
		{".Airlock/x", "permit.toml", 2, true},
		{"Permit.toml", "permit.toml", 9, true},
		{"config/permit.toml/x", "config/PERMIT.toml", 5, true},
		{"", "permit.toml", 5, true},
		{"src/a", "permit.toml", 10, true},
	}
	for _, tt := range tests {
		protCanon, err := Canonical(tt.protected)
		if err != nil {
			t.Fatal(err)
		}
		reason := fuzzDecWant(tt.path, tt.op, int(AgentCode), protCanon, true)
		if got := reason != ""; got != tt.deny {
			t.Errorf("fuzzDecWant(%q, op %d, protected %q) = %q, want deny=%v", tt.path, tt.op, tt.protected, reason, tt.deny)
		}
	}
}

// fuzzDecParseSeed decodes a corpus file: the "go test fuzz v1" header, then string, int, int and string lines.
func fuzzDecParseSeed(data string) (fuzzDecSeed, error) {
	var s fuzzDecSeed
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	if len(lines) != 5 || lines[0] != "go test fuzz v1" {
		return s, errors.New("want a \"go test fuzz v1\" header and four value lines")
	}
	var vals [4]string
	for i, line := range lines[1:] {
		kind := "string("
		if i == 1 || i == 2 {
			kind = "int("
		}
		lit, ok := strings.CutPrefix(line, kind)
		if !ok {
			return s, fmt.Errorf("value line %d does not start with %s", i+1, kind)
		}
		if lit, ok = strings.CutSuffix(lit, ")"); !ok {
			return s, fmt.Errorf("value line %d does not end with )", i+1)
		}
		vals[i] = lit
	}
	var err error
	if s.path, err = strconv.Unquote(vals[0]); err != nil {
		return s, fmt.Errorf("path: %w", err)
	}
	if s.op, err = strconv.Atoi(vals[1]); err != nil {
		return s, fmt.Errorf("op: %w", err)
	}
	if s.phase, err = strconv.Atoi(vals[2]); err != nil {
		return s, fmt.Errorf("phase: %w", err)
	}
	if s.protected, err = strconv.Unquote(vals[3]); err != nil {
		return s, fmt.Errorf("protected: %w", err)
	}
	return s, nil
}
