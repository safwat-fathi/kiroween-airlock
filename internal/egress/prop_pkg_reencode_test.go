package egress

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 42: Upstream package requests are safely re-encoded, never a raw guest-byte copy
//
// For any (Pkg_Kind, rest) pair that the admission gate accepts, the path that the registry receives, decoded, is the
// matched rest under the Upstream path, and in its encoded form holds only unreserved characters and percent escapes, with
// no escaped slash that the guest did not write as a slash. Each iteration sends the pair as a decoded path.
//
// **Validates: Requirements 24.2**
func TestProp42PkgReencode(t *testing.T) {
	rig := newPkgRig(t)
	kinds := []string{"npm", "pypi", "files-pypi", "packagist", "gh-zip", "gh-codeload"}
	safe := regexp.MustCompile(`\A[A-Za-z0-9._~@+%/-]*\z`)
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		kind := rapid.SampledFrom(kinds).Draw(rt, "kind")
		rest := pkgValidRest(rt, kind)
		seen[kind]++

		_, handler := rig.fresh(t)
		req := pkgReq(t, "GET", "/pkg/"+kind+"/x")
		req.URL.Path = "/pkg/" + kind + "/" + rest
		req.URL.RawPath = ""
		res := serve(t, handler, req)
		got, ok := rig.Mock.Last()
		if res.Code != 200 || !ok {
			rt.Fatalf("%s %q: status %d, registry saw a request: %v", kind, rest, res.Code, ok)
		}
		decoded, err := url.PathUnescape(got.EscapedPath)
		if err != nil || decoded != got.Path || got.Path != "/"+rest {
			rt.Fatalf("%s %q: the registry got path %q (escaped %q), want /%s", kind, rest, got.Path, got.EscapedPath, rest)
		}
		if !safe.MatchString(got.EscapedPath) || strings.Count(got.EscapedPath, "/") != strings.Count(rest, "/")+1 {
			rt.Fatalf("%s %q: the escaped path %q holds a byte or a slash that the rest did not", kind, rest, got.EscapedPath)
		}
	})
	for _, k := range kinds {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %s request", k)
		}
	}
}
