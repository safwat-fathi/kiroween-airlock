package policy

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// FuzzCanonical checks Requirement 21.4 on every input: Canonical does not panic, an accepted input
// is idempotent (5.10) and its Canonical_Form has the output shape of 5.12, and a rejected input
// returns "" with an error that wraps ErrBadPath (5.9).
//
// The seed corpus lives in testdata/fuzz/FuzzCanonical/ (21.3, 21.7). Without -fuzz, go test runs
// every corpus file as a subtest (21.9), including any failing input a fuzz run added (21.11).
func FuzzCanonical(f *testing.F) {
	f.Fuzz(func(t *testing.T, path string) {
		got, err := Canonical(path)
		if err != nil {
			if got != "" {
				t.Fatalf("Canonical(%q) = %q, %v; want \"\" with the error", path, got, err)
			}
			if !errors.Is(err, ErrBadPath) {
				t.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", path, err)
			}
			return
		}
		if path != "" && got == "" {
			t.Fatalf("Canonical(%q) = \"\", nil; only the empty input denotes the root", path)
		}
		again, err := Canonical(got)
		if err != nil || again != got {
			t.Fatalf("Canonical(Canonical(%q)) = %q, %v; want %q, nil", path, again, err, got)
		}
		if problem := fuzzCanonShapeProblem(got); problem != "" {
			t.Fatalf("Canonical(%q) = %q: %s", path, got, problem)
		}
	})
}

// fuzzCanonShapeProblem describes the first way c breaks the Canonical_Form shape of Requirement 5.12
// and the length caps of 5.8 and 5.13, or returns "" if it has none. The empty string is the root.
func fuzzCanonShapeProblem(c string) string {
	if c == "" {
		return ""
	}
	if len(c) > maxPathBytes {
		return "longer than 4,096 bytes"
	}
	if !utf8.ValidString(c) {
		return "not valid UTF-8"
	}
	if !norm.NFC.IsNormalString(c) {
		return "not in NFC"
	}
	if strings.HasPrefix(c, "/") {
		return "leading /"
	}
	for _, r := range c {
		switch {
		case isRejectedRune(r):
			return "contains Rejected_Rune " + strconv.QuoteRune(r)
		case isCaseUnstable(r):
			return "contains Case_Unstable_Rune " + strconv.QuoteRune(r)
		case isYpogegrammeni(r):
			return "contains Ypogegrammeni_Rune " + strconv.QuoteRune(r)
		}
	}
	for i, comp := range strings.Split(c, "/") {
		switch {
		case comp == "":
			return "empty component " + strconv.Itoa(i)
		case comp == "." || comp == "..":
			return "component " + strconv.Itoa(i) + " is " + comp
		case len(comp) > maxComponentBytes:
			return "component " + strconv.Itoa(i) + " longer than 255 bytes"
		}
	}
	return ""
}

// fuzzCanonRequiredSeeds maps each required seed file name to its path value: every value of
// Requirement 21.7 and task 3.8, plus three accepted boundary values.
func fuzzCanonRequiredSeeds() map[string]string {
	a := strings.Repeat("a", 255)
	return map[string]string{
		"dotgit-uppercase-config":            ".GIT/config",
		"dotgit-zero-width-space":            ".git\u200b",
		"dotgit-variation-selector-16":       ".git\ufe0f",
		"dotgit-mixed-case-hooks-pre-commit": ".Git/hooks/pre-commit",
		"dotgit-cafe-nfc":                    ".git/caf\u00e9",
		"dotgit-cafe-nfd":                    ".git/cafe\u0301",
		"kelvin-sign":                        "src/\u212aelvin.txt",
		"dotdot-into-dotgit":                 "a/../.git",
		"absolute-etc":                       "/etc",
		"double-slash":                       "a//b",
		"component-255-bytes":                "src/" + a,
		"component-256-bytes":                "src/" + a + "a",
		"path-4097-bytes":                    strings.Repeat(a+"/", 15) + a + "/b",
		"invalid-utf8":                       "src/\xffname",
		"dotless-i":                          ".g\u0131t/config",
		"ypogegrammeni-alpha":                "src/\u1fb3.txt",
		"dot-slash-bin-cli":                  "./bin/cli.js",
		"single-dot":                         ".",
		"empty-root":                         "",
		"plain-accepted":                     "src/index.js",
		"path-4096-bytes":                    strings.Repeat(a+"/", 15) + strings.Repeat("b", 254) + "/c",
	}
}

// TestFuzzCanonicalSeedCorpus fails if a required seed file is missing, malformed, or holds a
// different value, so deleting or editing a seed cannot silently shrink the replayed corpus.
func TestFuzzCanonicalSeedCorpus(t *testing.T) {
	dir := filepath.Join("testdata", "fuzz", "FuzzCanonical")
	for name, want := range fuzzCanonRequiredSeeds() {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Errorf("seed %s: %v", name, err)
			continue
		}
		got, err := fuzzCanonParseSeed(string(data))
		if err != nil {
			t.Errorf("seed %s: %v", name, err)
			continue
		}
		if got != want {
			t.Errorf("seed %s = %q (%d bytes), want %q (%d bytes)", name, got, len(got), want, len(want))
		}
	}
	if n := len(fuzzCanonRequiredSeeds()["path-4097-bytes"]); n != 4097 {
		t.Errorf("path-4097-bytes seed is %d bytes", n)
	}
	if n := len(fuzzCanonRequiredSeeds()["path-4096-bytes"]); n != 4096 {
		t.Errorf("path-4096-bytes seed is %d bytes", n)
	}
}

// fuzzCanonParseSeed decodes a single-string corpus file: the "go test fuzz v1" header line followed
// by one string(...) line holding a Go string literal.
func fuzzCanonParseSeed(data string) (string, error) {
	lines := strings.Split(strings.TrimSuffix(data, "\n"), "\n")
	if len(lines) != 2 || lines[0] != "go test fuzz v1" {
		return "", errors.New("want a \"go test fuzz v1\" header and one value line")
	}
	lit, ok := strings.CutPrefix(lines[1], "string(")
	if !ok {
		return "", errors.New("value line does not start with string(")
	}
	lit, ok = strings.CutSuffix(lit, ")")
	if !ok {
		return "", errors.New("value line does not end with )")
	}
	return strconv.Unquote(lit)
}
