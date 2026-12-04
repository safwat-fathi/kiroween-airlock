package egress

import (
	"strings"
	"testing"

	"airlock/internal/policy"
)

// testRoutes are the Registry_Routes of the rewrite tests. Two of them have overlapping upstreams.
func testRoutes() []policy.RegistryRoute {
	return []policy.RegistryRoute{
		{Registry: "npm", Prefix: "/pkg/npm/", Upstream: "https://registry.npm.test.example/", Host: "registry.npm.test.example"},
		{Registry: "pypi", Prefix: "/pkg/pypi/", Upstream: "https://pypi.test.example", Host: "pypi.test.example"},
		{Registry: "pypi", Prefix: "/pkg/files-pypi/", Upstream: "https://pypi.test.example/files/", Host: "pypi.test.example"},
		{Registry: "github", Prefix: "/pkg/gh-zip/", Upstream: "https://api.github.com/", Host: "api.github.com"},
	}
}

// TestRewriteMeta is the table of Requirement 26.3, 26.7 and 26.8.
func TestRewriteMeta(t *testing.T) {
	rw := newPkgRewriter(testRoutes())
	base := rewriteBase
	tests := []struct {
		name, in, want string
	}{
		{"empty body", "", ""},
		{"no match", `{"name":"left-pad","dist":{"tarball":"https://example.org/x.tgz"}}`, `{"name":"left-pad","dist":{"tarball":"https://example.org/x.tgz"}}`},
		{"plain match", `{"tarball":"https://registry.npm.test.example/left-pad/-/left-pad-1.0.0.tgz"}`, `{"tarball":"` + base + `/pkg/npm/left-pad/-/left-pad-1.0.0.tgz"}`},
		{"escaped match", `{"tarball":"https:\/\/registry.npm.test.example\/left-pad\/-\/a.tgz"}`, `{"tarball":"http:\/\/127.0.0.1:8080\/pkg\/npm\/left-pad\/-\/a.tgz"}`},
		{"upstream without a trailing slash", `see https://pypi.test.example/simple/x/`, `see ` + base + `/pkg/pypi/simple/x/`},
		{"the longer match wins", `https://pypi.test.example/files/ab/x.whl`, base + `/pkg/files-pypi/ab/x.whl`},
		{"the shorter match applies where the longer does not", `https://pypi.test.example/filesystem`, base + `/pkg/pypi/filesystem`},
		{"the escaped longer match wins", `https:\/\/pypi.test.example\/files\/ab`, `http:\/\/127.0.0.1:8080\/pkg\/files-pypi\/ab`},
		{"the query is kept", `https://registry.npm.test.example/a.tgz?token=1&x=https://registry.npm.test.example/`, base + `/pkg/npm/a.tgz?token=1&x=` + base + `/pkg/npm/`},
		{"the fragment is kept", `https://registry.npm.test.example/a.tgz#sha1=abc`, base + `/pkg/npm/a.tgz#sha1=abc`},
		{"several matches", `https://api.github.com/a https://registry.npm.test.example/b https://api.github.com/c`, base + `/pkg/gh-zip/a ` + base + `/pkg/npm/b ` + base + `/pkg/gh-zip/c`},
		{"adjacent matches", `https://api.github.com/https://api.github.com/`, base + `/pkg/gh-zip/` + base + `/pkg/gh-zip/`},
		{"the host without the slash is not a match", `https://registry.npm.test.example`, `https://registry.npm.test.example`},
		{"a longer host name is not a match", `https://registry.npm.test.example.evil.test/x`, `https://registry.npm.test.example.evil.test/x`},
		{"a scheme in capitals is not a match", `HTTPS://registry.npm.test.example/x`, `HTTPS://registry.npm.test.example/x`},
		{"http is not a match", `http://registry.npm.test.example/x`, `http://registry.npm.test.example/x`},
		{"the base is already present", `http://127.0.0.1:8080/pkg/npm/left-pad`, `http://127.0.0.1:8080/pkg/npm/left-pad`},
		{"the base next to a match", `http://127.0.0.1:8080/pkg/npm/a https://registry.npm.test.example/b`, `http://127.0.0.1:8080/pkg/npm/a ` + base + `/pkg/npm/b`},
		{"binary bytes", "\x00\xff https://api.github.com/\x00\xfe", "\x00\xff " + base + "/pkg/gh-zip/\x00\xfe"},
		{"a match at the very end", `x https://api.github.com/`, `x ` + base + `/pkg/gh-zip/`},
		{"a match at the very start", `https://api.github.com/ x`, base + `/pkg/gh-zip/ x`},
		{"a half escaped text is not a match", `https:\/\/api.github.com/a`, `https:\/\/api.github.com/a`},
		{"a prefix of a match at the end", `https://api.github.com`, `https://api.github.com`},
		{"the text that a replacement would leave next to a match", `hhttps://api.github.com/`, `h` + base + `/pkg/gh-zip/`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := string(rw.rewriteMeta([]byte(tc.in)))
			if got != tc.want {
				t.Errorf("rewrite(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
			if again := string(rw.rewriteMeta([]byte(got))); again != got {
				t.Errorf("rewriting the result again changed it:\n got %q\nwant %q", again, got)
			}
		})
	}
}

// TestRewriteMetaDoesNotChangeItsInput shows that rewriteMeta leaves the slice it is given as it was.
func TestRewriteMetaDoesNotChangeItsInput(t *testing.T) {
	rw := newPkgRewriter(testRoutes())
	in := []byte(`a https://api.github.com/x b`)
	before := string(in)
	_ = rw.rewriteMeta(in)
	if string(in) != before {
		t.Errorf("the input changed: %q", in)
	}
}

// TestRewriteRules shows the two Rewrite_Match texts of a route and their replacements, and that a route without a
// trailing slash gets one.
func TestRewriteRules(t *testing.T) {
	rw := newPkgRewriter([]policy.RegistryRoute{{Registry: "r", Prefix: "/pkg/npm/", Upstream: "https://r.test.example/v1", Host: "r.test.example"}})
	got := map[string]string{}
	for _, rule := range rw.rules {
		got[string(rule.match)] = string(rule.repl)
	}
	want := map[string]string{
		"https://r.test.example/v1/":     "http://127.0.0.1:8080/pkg/npm/",
		`https:\/\/r.test.example\/v1\/`: `http:\/\/127.0.0.1:8080\/pkg\/npm\/`,
	}
	if len(got) != len(want) {
		t.Fatalf("rules %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("rule for %q is %q, want %q", k, got[k], v)
		}
	}
	if !strings.HasPrefix(rewriteBase, "http://") {
		t.Errorf("rewriteBase %q", rewriteBase)
	}
}

// TestRewriteNoRoutes shows that a rewriter without routes changes nothing.
func TestRewriteNoRoutes(t *testing.T) {
	rw := newPkgRewriter(nil)
	in := "https://registry.npm.test.example/x"
	if got := string(rw.rewriteMeta([]byte(in))); got != in {
		t.Errorf("rewrite = %q, want the input", got)
	}
}
