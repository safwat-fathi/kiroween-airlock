package policy

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// compilePatternForTest compiles src and fails the test if it is rejected.
func compilePatternForTest(t *testing.T, src string) pattern {
	t.Helper()
	p, err := compilePattern(src)
	if err != nil {
		t.Fatalf("compilePattern(%q) = %v, want nil", src, err)
	}
	return p
}

// patternMatchRow is one matcher decision: whether pattern matches path and whether it Covers path.
type patternMatchRow struct {
	pattern string
	path    string
	match   bool
	covers  bool
}

// patternMatchRows holds every example of Requirement 6 criteria 1 to 4, plus a few rows that pin down '*'
// placement, multi-'**' assignment and canonicalization of the path before matching.
var patternMatchRows = []patternMatchRow{
	// 6.1: literal components, anchored at the root, nothing left over.
	{".env", ".env", true, true},
	{".env", "a/.env", false, false},
	{".env", ".env/x", false, true},
	{"src/a", "src", false, false},
	{"src/a", "src/a", true, true},

	// 6.2: '*' matches within exactly one component, a leading '.' included, never '/'.
	{"*.js", "a.js", true, true},
	{"*.js", ".js", true, true},
	{"*.js", "a/b.js", false, false},
	{".env.*", ".env.", true, true},
	{".env.*", ".env.local", true, true},
	{".env.*", ".env", false, false},
	{"*", ".git", true, true},
	{"*", "a/b", false, true},
	{"a*a", "a", false, false},
	{"a*a", "aa", true, true},
	{"a*b*c", "abc", true, true},
	{"a*b*c", "axxbyyc", true, true},
	{"a*b*c", "acb", false, false},

	// 6.3: '**' matches zero or more whole components, first, middle or last.
	{"**/.env.*", ".env.local", true, true},
	{"**/.env.*", "a/b/.env.local", true, true},
	{"a/**/b", "a/b", true, true},
	{"a/**/b", "a/x/y/b", true, true},
	{"a/**/b", "a/x", false, false},
	{"a/**", "a", true, true},
	{"a/**", "a/x/y", true, true},
	{"a/**", "b", false, false},
	{"**", "a/b/c", true, true},
	// Two '**': some assignment of components to them must satisfy the whole pattern.
	{"**/a/**/a", "a/a", true, true},
	{"**/a/**/a", "x/a/y/z/a", true, true},
	{"**/a/**/a", "a", false, false},
	{"**/a/**/b", "x/a/y/b/z", false, true},

	// 6.4: Covers is a match on the path or on any leading run of its components.
	{"node_modules", "node_modules", true, true},
	{"node_modules", "node_modules/x/y.js", false, true},
	{"node_modules", "a/node_modules", false, false},
	{".git", ".git/hooks/pre-commit", false, true},

	// The empty path is the project root (Requirement 5.2): only an all-"**" pattern matches it.
	{"**", "", true, true},
	{"**/**", "", true, true},
	{"*", "", false, false},
	{"a/**", "", false, false},

	// The path is canonicalized before matching (case folding).
	{".env", ".ENV", true, true},
	{"node_modules", "Node_Modules/X/Y.js", false, true},
}

func TestPatternMatchTable(t *testing.T) {
	for _, r := range patternMatchRows {
		t.Run(r.pattern+" ~ "+r.path, func(t *testing.T) {
			p := compilePatternForTest(t, r.pattern)
			canon, err := Canonical(r.path)
			if err != nil {
				t.Fatalf("Canonical(%q) = %v, want nil", r.path, err)
			}
			if got := p.match(canon); got != r.match {
				t.Errorf("match(%q) = %v, want %v", canon, got, r.match)
			}
			if got := p.covers(canon); got != r.covers {
				t.Errorf("covers(%q) = %v, want %v", canon, got, r.covers)
			}
			if got, err := p.matchPath(r.path); err != nil || got != r.match {
				t.Errorf("matchPath(%q) = %v, %v, want %v, nil", r.path, got, err, r.match)
			}
			if got, err := p.coversPath(r.path); err != nil || got != r.covers {
				t.Errorf("coversPath(%q) = %v, %v, want %v, nil", r.path, got, err, r.covers)
			}
		})
	}
}

// TestPatternBadPathIsError checks that a path the Canonicalizer rejects yields an ErrBadPath error, never a
// plain "no match" (Requirement 6.6). The patterns used would match or Cover any accepted path.
func TestPatternBadPathIsError(t *testing.T) {
	badPaths := []string{"/a", "a/../b", "..", ".", "a//b", "a/", "a\x00b", "a\x1bb", "\xff", strings.Repeat("a", 256)}
	for _, src := range []string{"**", "*/**"} {
		p := compilePatternForTest(t, src)
		for _, path := range badPaths {
			got, err := p.matchPath(path)
			if !errors.Is(err, ErrBadPath) || got {
				t.Errorf("pattern %q: matchPath(%q) = %v, %v, want false and an ErrBadPath error", src, path, got, err)
			}
			got, err = p.coversPath(path)
			if !errors.Is(err, ErrBadPath) || got {
				t.Errorf("pattern %q: coversPath(%q) = %v, %v, want false and an ErrBadPath error", src, path, got, err)
			}
		}
	}
}

// patternAt returns a pattern of n components in which every component at an index i with i%every == 0 is "**"
// and every other component is star.
func patternAt(n, every int, star string) string {
	comps := make([]string, n)
	for i := range comps {
		if i%every == 0 {
			comps[i] = "**"
		} else {
			comps[i] = star
		}
	}
	return strings.Join(comps, "/")
}

func TestCompilePatternRejects(t *testing.T) {
	stars17 := strings.Repeat("a*", 17) + "b"
	tests := []struct {
		name    string
		src     string
		badPath bool // the cause is a Canonicalizer rejection, so the error wraps ErrBadPath (Decision E)
	}{
		{"empty", "", false},
		{"doublestar suffix", "a**", false},
		{"doublestar prefix", "**b", false},
		{"doublestar mixed in middle component", "a/x**y/b", false},
		{"triple star", "***", false},
		{"question mark", "a?.js", false},
		{"open bracket", "a[b", false},
		{"close bracket", "a]b", false},
		{"brackets", "[ab].js", false},
		{"open brace", "a{b", false},
		{"close brace", "a}b", false},
		{"braces", "*.{js,ts}", false},
		{"leading slash", "/etc/passwd", true},
		{"dotdot", "a/../b", true},
		{"dot", "./a", true},
		{"empty component", "a//b", true},
		{"trailing slash", "a/", true},
		{"control rune", "a\x07b", true},
		{"invalid utf-8", "a\xffb", true},
		{"component too long", strings.Repeat("a", 256), true},
		{"not canonical: upper case", "SRC/*.js", false},
		{"not canonical: NFD", "cafe\u0301", false},
		{"65 components", strings.Repeat("a/", 64) + "a", false},
		{"17 doublestars", patternAt(17, 1, ""), false},
		{"17 stars in one component", "src/" + stars17, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, err := compilePattern(tc.src)
			if err == nil {
				t.Fatalf("compilePattern(%q) = %+v, nil; want an error", tc.src, p)
			}
			if p.src != "" || p.comps != nil {
				t.Errorf("compilePattern(%q) returned a non-zero pattern %+v with its error", tc.src, p)
			}
			if !strings.Contains(err.Error(), `"`+tc.src+`"`) {
				t.Errorf("compilePattern(%q) error %q does not quote the pattern", tc.src, err)
			}
			if got := errors.Is(err, ErrBadPath); got != tc.badPath {
				t.Errorf("compilePattern(%q): errors.Is(err, ErrBadPath) = %v, want %v (err %v)", tc.src, got, tc.badPath, err)
			}
		})
	}
}

func TestCompilePatternAcceptsBounds(t *testing.T) {
	stars16 := strings.Repeat("a*", 16) + "b"
	for _, src := range []string{
		"*",
		"**",
		".env.*",
		"**/.env.*",
		"src/**/*.test.js",
		strings.Repeat("a/", 63) + "a", // 64 components
		patternAt(16, 1, ""),           // 16 "**"
		"src/" + stars16,               // 16 '*' in one component
		patternAt(64, 4, stars16),      // all three bounds at once
		strings.Repeat("**/", 16) + strings.TrimSuffix(strings.Repeat(stars16+"/", 48), "/"),
	} {
		p := compilePatternForTest(t, src)
		if p.src != src {
			t.Errorf("compilePattern(%q).src = %q", src, p.src)
		}
	}
}

// minDuration runs f runs times and returns the fastest run, so scheduler and -race noise from parallel tests
// cannot fail the bound while exponential behaviour, which is slow on every run, still does.
func minDuration(runs int, f func()) time.Duration {
	best := time.Duration(1<<63 - 1)
	for range runs {
		start := time.Now()
		f()
		if d := time.Since(start); d < best {
			best = d
		}
	}
	return best
}

// TestPatternMatchTiming checks the 10 ms matcher bound of Requirement 6.7 (Decision F) on adversarial input: a
// pattern at every structural limit against 4,096-byte paths of 'a'. The final 'b' of each star component never
// matches, which drives a backtracking matcher exponential. Paths are canonicalized before the timer starts.
func TestPatternMatchTiming(t *testing.T) {
	const bound = 10 * time.Millisecond
	stars16 := strings.Repeat("a*", 16) + "b"
	patterns := map[string]string{
		"interleaved":      patternAt(64, 4, stars16),
		"leading globstar": strings.Repeat("**/", 16) + strings.TrimSuffix(strings.Repeat(stars16+"/", 48), "/"),
	}
	a255 := strings.Repeat("a", 255)
	paths := map[string]string{
		"2048 one-byte components": strings.Repeat("a/", 2047) + "aa",
		"255-byte components":      strings.Repeat(a255+"/", 15) + a255[:254] + "/a",
	}
	for pname, src := range patterns {
		p := compilePatternForTest(t, src)
		if len(p.comps) != 64 {
			t.Fatalf("pattern %s has %d components, want 64", pname, len(p.comps))
		}
		for name, path := range paths {
			if len(path) != maxPathBytes {
				t.Fatalf("path %s is %d bytes, want %d", name, len(path), maxPathBytes)
			}
			canon, err := Canonical(path)
			if err != nil || canon != path {
				t.Fatalf("Canonical(path %s) = %d bytes, %v; want the path unchanged", name, len(canon), err)
			}
			var m, c bool
			dm := minDuration(5, func() { m = p.match(canon) })
			dc := minDuration(5, func() { c = p.covers(canon) })
			if m || c {
				t.Errorf("%s vs %s: match = %v, covers = %v, want false, false", pname, name, m, c)
			}
			if dm > bound {
				t.Errorf("%s vs %s: match took %v, over %v", pname, name, dm, bound)
			}
			if dc > bound {
				t.Errorf("%s vs %s: covers took %v, over %v", pname, name, dc, bound)
			}
			t.Logf("%s vs %s: match %v, covers %v", pname, name, dm, dc)
		}
	}
}
