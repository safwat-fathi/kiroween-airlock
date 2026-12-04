package egress

import (
	"net/http"
	"strings"
	"testing"
)

// TestPkgAdmission shows Requirement 23 criteria 1 to 6: the checks run in the stated order, each refusal has its status,
// one Deny_Event of component pkg, no registry request, no secret call and no cache file, and the same request with the
// defect removed is served (the control). Every row names the defect and the control that repairs it.
func TestPkgAdmission(t *testing.T) {
	tests := []struct {
		name    string
		method  string
		target  string
		status  int
		detail  string
		control string // the target of a GET that is served
	}{
		{"POST", "POST", "/pkg/npm/left-pad", 405, reasonPkgMethod, "/pkg/npm/left-pad"},
		{"PUT", "PUT", "/pkg/npm/left-pad", 405, reasonPkgMethod, "/pkg/npm/left-pad"},
		{"DELETE", "DELETE", "/pkg/npm/left-pad", 405, reasonPkgMethod, "/pkg/npm/left-pad"},
		{"PATCH", "PATCH", "/pkg/npm/left-pad", 405, reasonPkgMethod, "/pkg/npm/left-pad"},
		{"OPTIONS", "OPTIONS", "/pkg/npm/left-pad", 405, reasonPkgMethod, "/pkg/npm/left-pad"},
		{"lowercase get", "get", "/pkg/npm/left-pad", 405, reasonPkgMethod, "/pkg/npm/left-pad"},
		{"dot dot segment", "GET", "/pkg/npm/a/../b", 400, reasonPkgDotSegment, "/pkg/npm/@a/b-c"},
		{"encoded dot dot", "GET", "/pkg/npm/%2e%2e/b", 400, reasonPkgDotSegment, "/pkg/npm/@a/b-c"},
		{"mixed case encoded dots", "GET", "/pkg/npm/%2E%2e/b", 400, reasonPkgDotSegment, "/pkg/npm/@a/b-c"},
		{"single dot segment", "GET", "/pkg/npm/./b", 400, reasonPkgDotSegment, "/pkg/npm/@a/b-c"},
		{"encoded single dot", "GET", "/pkg/npm/%2e/b", 400, reasonPkgDotSegment, "/pkg/npm/@a/b-c"},
		{"dot dot as the kind", "GET", "/pkg/../npm/left-pad", 400, reasonPkgDotSegment, "/pkg/npm/left-pad"},
		{"dot dot at the end", "GET", "/pkg/npm/left-pad/..", 400, reasonPkgDotSegment, "/pkg/npm/left-pad"},
		{"unknown kind", "GET", "/pkg/cargo/serde", 404, reasonPkgNoRoute, "/pkg/npm/left-pad"},
		{"kind in capitals", "GET", "/pkg/NPM/left-pad", 404, reasonPkgNoRoute, "/pkg/npm/left-pad"},
		{"empty kind", "GET", "/pkg//left-pad", 404, reasonPkgNoRoute, "/pkg/npm/left-pad"},
		{"kind alone", "GET", "/pkg/npm", 404, reasonPkgPattern, "/pkg/npm/left-pad"},
		{"kind with a slash only", "GET", "/pkg/npm/", 404, reasonPkgPattern, "/pkg/npm/left-pad"},
		{"query string", "GET", "/pkg/npm/left-pad?x=1", 400, reasonPkgQuery, "/pkg/npm/left-pad"},
		{"empty query after a question mark", "GET", "/pkg/npm/left-pad?", 200, "", "/pkg/npm/left-pad"},
		{"query on a metadata path", "GET", "/pkg/pypi/simple/?a=b", 400, reasonPkgQuery, "/pkg/pypi/simple/"},
		{"query on an artifact path", "GET", "/pkg/files-pypi/packages/a?b", 400, reasonPkgQuery, "/pkg/files-pypi/packages/a"},
		{"npm with three segments", "GET", "/pkg/npm/a/b/c", 404, reasonPkgPattern, "/pkg/npm/@a/b"},
		{"npm with an extra trailing segment", "GET", "/pkg/npm/left-pad/extra", 404, reasonPkgPattern, "/pkg/npm/left-pad"},
		{"npm tarball without .tgz", "GET", "/pkg/npm/left-pad/-/left-pad-1.0.0.zip", 404, reasonPkgPattern, "/pkg/npm/left-pad/-/left-pad-1.0.0.tgz"},
		{"npm tarball with a trailing slash", "GET", "/pkg/npm/left-pad/-/a.tgz/", 404, reasonPkgPattern, "/pkg/npm/left-pad/-/a.tgz"},
		{"npm trailing slash", "GET", "/pkg/npm/left-pad/", 404, reasonPkgPattern, "/pkg/npm/left-pad"},
		{"npm empty segment", "GET", "/pkg/npm/@a//b", 404, reasonPkgPattern, "/pkg/npm/@a/b"},
		{"pypi simple with too many segments", "GET", "/pkg/pypi/simple/a/b/", 404, reasonPkgPattern, "/pkg/pypi/simple/a/"},
		{"pypi simple project without the slash", "GET", "/pkg/pypi/simple/requests", 404, reasonPkgPattern, "/pkg/pypi/simple/requests/"},
		{"pypi json with a trailing segment", "GET", "/pkg/pypi/pypi/requests/json/x", 404, reasonPkgPattern, "/pkg/pypi/pypi/requests/json"},
		{"pypi unknown top segment", "GET", "/pkg/pypi/other/requests/json", 404, reasonPkgPattern, "/pkg/pypi/pypi/requests/json"},
		{"files-pypi without packages", "GET", "/pkg/files-pypi/other/a", 404, reasonPkgPattern, "/pkg/files-pypi/packages/a"},
		{"files-pypi with no file", "GET", "/pkg/files-pypi/packages/", 404, reasonPkgPattern, "/pkg/files-pypi/packages/a"},
		{"files-pypi trailing slash", "GET", "/pkg/files-pypi/packages/a/", 404, reasonPkgPattern, "/pkg/files-pypi/packages/a"},
		{"packagist wrong file", "GET", "/pkg/packagist/packages.jsn", 404, reasonPkgPattern, "/pkg/packagist/packages.json"},
		{"packagist p2 without .json", "GET", "/pkg/packagist/p2/a/b", 404, reasonPkgPattern, "/pkg/packagist/p2/a/b.json"},
		{"packagist p2 with a missing package", "GET", "/pkg/packagist/p2/a.json", 404, reasonPkgPattern, "/pkg/packagist/p2/a/b.json"},
		{"packagist p2 with an extra segment", "GET", "/pkg/packagist/p2/a/b/c.json", 404, reasonPkgPattern, "/pkg/packagist/p2/a/b.json"},
		{"gh-zip without a ref", "GET", "/pkg/gh-zip/repos/o/r/zipball", 404, reasonPkgPattern, "/pkg/gh-zip/repos/o/r/zipball/v1"},
		{"gh-zip with another verb", "GET", "/pkg/gh-zip/repos/o/r/tarball/v1", 404, reasonPkgPattern, "/pkg/gh-zip/repos/o/r/zipball/v1"},
		{"gh-zip without repos", "GET", "/pkg/gh-zip/o/r/zipball/v1", 404, reasonPkgPattern, "/pkg/gh-zip/repos/o/r/zipball/v1"},
		{"gh-codeload with another verb", "GET", "/pkg/gh-codeload/o/r/tarball/v1", 404, reasonPkgPattern, "/pkg/gh-codeload/o/r/zip/v1"},
		{"gh-codeload without a ref", "GET", "/pkg/gh-codeload/o/r/zip", 404, reasonPkgPattern, "/pkg/gh-codeload/o/r/zip/v1"},
		{"non-ASCII byte in a segment", "GET", "/pkg/npm/l%C3%A9ft-pad", 404, reasonPkgPattern, "/pkg/npm/left-pad"},
		{"raw high byte in a segment", "GET", "/pkg/npm/l%FFft-pad", 404, reasonPkgPattern, "/pkg/npm/left-pad"},
		{"encoded slash that makes extra segments", "GET", "/pkg/npm/a%2fb%2fc", 404, reasonPkgPattern, "/pkg/npm/@a%2fb"},
		{"encoded slashes that decode to a tarball path", "GET", "/pkg/npm/a%2f-%2fb.tgz", 200, "", "/pkg/npm/a/-/b.tgz"},
		{"double encoded dot", "GET", "/pkg/npm/%252e%252e", 404, reasonPkgPattern, "/pkg/npm/left-pad"},
		{"percent sign left after decoding", "GET", "/pkg/npm/a%2541", 404, reasonPkgPattern, "/pkg/npm/a41"},
		{"space in a segment", "GET", "/pkg/npm/a%20b", 404, reasonPkgPattern, "/pkg/npm/a-b"},
		{"colon in a segment", "GET", "/pkg/npm/a%3ab", 404, reasonPkgPattern, "/pkg/npm/a-b"},
		{"backslash in a segment", "GET", "/pkg/npm/a%5cb", 404, reasonPkgPattern, "/pkg/npm/a-b"},
		{"NUL in a segment", "GET", "/pkg/npm/a%00b", 404, reasonPkgPattern, "/pkg/npm/a-b"},
		{"newline in a segment", "GET", "/pkg/npm/a%0ab", 404, reasonPkgPattern, "/pkg/npm/a-b"},
		{"tilde and plus are allowed", "GET", "/pkg/npm/a~b+c", 200, "", "/pkg/npm/a~b+c"},
	}
	rig := newPkgRig(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, handler := rig.fresh(t, withPkgCache(1<<20))
			res := serve(t, handler, pkgReq(t, tc.method, tc.target))
			if tc.status == 200 {
				// A row that the gate must accept: it reaches the registry.
				if res.Code != 200 || rig.Mock.Count() != 1 || h.Events.Len() != 0 {
					t.Fatalf("status %d, registry requests %d, events %+v; want 200, 1, none", res.Code, rig.Mock.Count(), h.Events.Events())
				}
				return
			}
			if res.Code != tc.status {
				t.Fatalf("status %d, want %d", res.Code, tc.status)
			}
			ev := h.RequireOneDeny(t, componentPkg, truncateField(pkgReq(t, tc.method, tc.target).URL.Path))
			if ev.Detail != tc.detail {
				t.Errorf("event detail %q, want %q", ev.Detail, tc.detail)
			}
			if rig.Mock.Count() != 0 || rig.Mock.Conns() != 0 || rig.Dial.Count() != 0 || h.Secrets.Count() != 0 {
				t.Errorf("registry requests %d, connections %d, dials %d, secret calls %d; want 0, 0, 0, 0",
					rig.Mock.Count(), rig.Mock.Conns(), rig.Dial.Count(), h.Secrets.Count())
			}
			if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
				t.Errorf("the cache directory holds %v; a refused request touches no cache file", names)
			}

			// The control: the repaired request is served.
			h.Events.Reset()
			ctl := pkgGet(t, handler, tc.control)
			if ctl.Code != 200 || rig.Mock.Count() != 1 || h.Events.Len() != 0 {
				t.Errorf("control %q: status %d, registry requests %d, events %+v; want 200, 1, none", tc.control, ctl.Code, rig.Mock.Count(), h.Events.Events())
			}
		})
	}
}

// TestPkgAdmissionOrder shows criterion 6: when two checks would refuse, the earlier one decides.
func TestPkgAdmissionOrder(t *testing.T) {
	tests := []struct {
		name   string
		method string
		target string
		status int
		detail string
	}{
		{"method before dot segment", "POST", "/pkg/npm/../x", 405, reasonPkgMethod},
		{"method before kind", "POST", "/pkg/cargo/x", 405, reasonPkgMethod},
		{"method before query", "POST", "/pkg/npm/x?q", 405, reasonPkgMethod},
		{"dot segment before kind", "GET", "/pkg/cargo/../x", 400, reasonPkgDotSegment},
		{"dot segment before query", "GET", "/pkg/npm/../x?q", 400, reasonPkgDotSegment},
		{"dot segment before pattern", "GET", "/pkg/npm/a/b/c/..", 400, reasonPkgDotSegment},
		{"kind before query", "GET", "/pkg/cargo/x?q", 404, reasonPkgNoRoute},
		{"kind before pattern", "GET", "/pkg/cargo/a/b/c/d", 404, reasonPkgNoRoute},
		{"query before pattern", "GET", "/pkg/npm/a/b/c?q", 400, reasonPkgQuery},
	}
	rig := newPkgRig(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h, handler := rig.fresh(t)
			res := serve(t, handler, pkgReq(t, tc.method, tc.target))
			if res.Code != tc.status {
				t.Fatalf("status %d, want %d", res.Code, tc.status)
			}
			if ev := h.RequireOneDeny(t, componentPkg, pkgReq(t, tc.method, tc.target).URL.Path); ev.Detail != tc.detail {
				t.Errorf("event detail %q, want %q", ev.Detail, tc.detail)
			}
		})
	}
}

// TestPkgAcceptedExamples shows that every example shape of the glossary is served, to the host of its route and with the
// path that the examples list, including "@scope%2fname".
func TestPkgAcceptedExamples(t *testing.T) {
	rig := newPkgRig(t)
	for _, s := range pkgSamples {
		t.Run(s.target, func(t *testing.T) {
			h, handler := rig.fresh(t)
			res := pkgGet(t, handler, "/pkg/"+s.target)
			if res.Code != 200 || h.Events.Len() != 0 {
				t.Fatalf("status %d, events %+v", res.Code, h.Events.Events())
			}
			got, ok := rig.Mock.Last()
			if !ok || got.Path != s.upstream || got.Method != "GET" || got.Host != hostOfKind[s.kind] {
				t.Errorf("registry saw %q %q on host %q, want GET %q on host %q", got.Method, got.Path, got.Host, s.upstream, hostOfKind[s.kind])
			}
			ok2, artifact := pkgMatch(s.kind, strings.TrimPrefix(s.upstream, "/"))
			if s.kind == pkgKindNPM {
				ok2, artifact = pkgMatch(s.kind, strings.TrimPrefix(strings.ReplaceAll(s.upstream, "%2f", "/"), "/"))
			}
			if !ok2 || artifact != s.artifact {
				t.Errorf("pkgMatch = %v, artifact %v; want true and %v", ok2, artifact, s.artifact)
			}
		})
	}
}

// TestPkgHeadIsAdmitted shows that a HEAD passes the gate as a GET does, and reaches the registry as a HEAD.
func TestPkgHeadIsAdmitted(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t)
	res := serve(t, handler, pkgReq(t, "HEAD", "/pkg/npm/left-pad"))
	if res.Code != 200 || h.Events.Len() != 0 {
		t.Fatalf("status %d, events %+v", res.Code, h.Events.Events())
	}
	if got, _ := rig.Mock.Last(); got.Method != "HEAD" {
		t.Errorf("registry method %q, want HEAD", got.Method)
	}
}

// TestPkgKindAliases shows design decision C-1: with a permit whose routes for files-pypi, gh-zip and gh-codeload use
// other prefixes, those kinds answer 404 with no alias, and are served once PkgKindAliases maps each kind to a prefix that
// the Permit holds. The aliases do not change the Cache_Key, which stays the path that the guest asked for.
func TestPkgKindAliases(t *testing.T) {
	doc := testPermitTOML
	for _, k := range []string{"files-pypi", "gh-zip", "gh-codeload"} {
		doc = strings.Replace(doc, `prefix = "/pkg/`+k+`/"`, `prefix = "/pkg/x-`+k+`/"`, 1)
	}
	permit := mustPermit(t, doc)
	rig := newPkgRig(t)
	targets := map[string]string{
		"files-pypi":  "/pkg/files-pypi/packages/a",
		"gh-zip":      "/pkg/gh-zip/repos/o/r/zipball/v1",
		"gh-codeload": "/pkg/gh-codeload/o/r/zip/v1",
	}
	for kind, target := range targets {
		h, handler := rig.freshPermit(t, permit)
		if res := pkgGet(t, handler, target); res.Code != 404 {
			t.Errorf("%s without an alias: status %d, want 404", kind, res.Code)
		}
		if ev := h.RequireOneDeny(t, componentPkg, target); ev.Detail != reasonPkgNoRoute {
			t.Errorf("%s without an alias: event detail %q", kind, ev.Detail)
		}
		if rig.Mock.Count() != 0 {
			t.Errorf("%s without an alias: %d registry requests", kind, rig.Mock.Count())
		}

		h, handler = rig.freshPermit(t, permit, withPkgKindAliases(map[string]string{kind: "x-" + kind}))
		if res := pkgGet(t, handler, target); res.Code != 200 || h.Events.Len() != 0 {
			t.Errorf("%s with an alias: status %d, events %+v", kind, res.Code, h.Events.Events())
		}
		if rig.Mock.Count() != 1 {
			t.Errorf("%s with an alias: %d registry requests, want 1", kind, rig.Mock.Count())
		}
	}

	// An alias to a prefix that the Permit does not hold gives 404, and an alias for another kind changes nothing.
	h, handler := rig.freshPermit(t, permit, withPkgKindAliases(map[string]string{"files-pypi": "nothing", "npm": "pypi"}))
	if res := pkgGet(t, handler, "/pkg/files-pypi/packages/a"); res.Code != 404 {
		t.Errorf("alias to a missing prefix: status %d, want 404", res.Code)
	}
	if res := pkgGet(t, handler, "/pkg/npm/left-pad"); res.Code != 200 {
		t.Errorf("npm aliased to the pypi route: status %d, want 200", res.Code)
	}
	if got, _ := rig.Mock.Last(); got.Host != testHostPyPI {
		t.Errorf("npm aliased to the pypi route went to host %q, want %q", got.Host, testHostPyPI)
	}
	_ = h
}

// TestPkgMatchTable is the pure table of the six Pkg_Path_Patterns: accepted and refused rests, and the classification
// of an accepted path as an Artifact_Path or a Metadata_Path.
func TestPkgMatchTable(t *testing.T) {
	type row struct {
		kind     pkgKind
		rest     string
		ok       bool
		artifact bool
	}
	rows := []row{
		{pkgKindNPM, "left-pad", true, false},
		{pkgKindNPM, "@a/b", true, false},
		{pkgKindNPM, "left-pad/-/x.tgz", true, true},
		{pkgKindNPM, "@a/b/-/x.tgz", true, true},
		{pkgKindNPM, "a.b_c~d+e@f-g", true, false},
		{pkgKindNPM, "", false, false},
		{pkgKindNPM, "a/b", false, false},
		{pkgKindNPM, "@/b", false, false},
		{pkgKindNPM, "@a/", false, false},
		{pkgKindNPM, "a/-/x.tar", false, false},
		{pkgKindNPM, "a/-/.tgz", false, false},
		{pkgKindNPM, "a/-/x.tgz/", false, false},
		{pkgKindNPM, "a/-/b/x.tgz", false, false},
		{pkgKindNPM, "./a", false, false},
		{pkgKindNPM, "..", false, false},
		{pkgKindNPM, ".", false, false},
		{pkgKindNPM, "a b", false, false},
		{pkgKindNPM, "a\n", false, false},
		{pkgKindPyPI, "simple/", true, false},
		{pkgKindPyPI, "simple/a/", true, false},
		{pkgKindPyPI, "pypi/a/json", true, false},
		{pkgKindPyPI, "pypi/a/1.0/json", true, false},
		{pkgKindPyPI, "simple", false, false},
		{pkgKindPyPI, "simple//", false, false},
		{pkgKindPyPI, "simple/a", false, false},
		{pkgKindPyPI, "pypi/a/jsonx", false, false},
		{pkgKindPyPI, "pypi/a/b/c/json", false, false},
		{pkgKindPyPI, "simple/../", false, false},
		{pkgKindFilesPyPI, "packages/a", true, true},
		{pkgKindFilesPyPI, "packages/a/b/c", true, true},
		{pkgKindFilesPyPI, "packages", false, false},
		{pkgKindFilesPyPI, "packages/", false, false},
		{pkgKindFilesPyPI, "packages/a/", false, false},
		{pkgKindFilesPyPI, "packages/a/../b", false, false},
		{pkgKindFilesPyPI, "other/a", false, false},
		{pkgKindPackagist, "packages.json", true, false},
		{pkgKindPackagist, "p2/a/b.json", true, false},
		{pkgKindPackagist, "p2/a/b~dev.json", true, false},
		{pkgKindPackagist, "packagesxjson", false, false},
		{pkgKindPackagist, "p2/a/b.jsonx", false, false},
		{pkgKindPackagist, "p2/a/b", false, false},
		{pkgKindPackagist, "p2/a.json", false, false},
		{pkgKindGHZip, "repos/o/r/zipball/v1", true, true},
		{pkgKindGHZip, "repos/o/r/zipball/a/b/c", true, true},
		{pkgKindGHZip, "repos/o/r/zipball", false, false},
		{pkgKindGHZip, "repos/o/r/zipball/", false, false},
		{pkgKindGHZip, "repos/o/zipball/v1", false, false},
		{pkgKindGHZip, "repos/o/r/zipball/a//b", false, false},
		{pkgKindGHCodeload, "o/r/zip/v1", true, true},
		{pkgKindGHCodeload, "o/r/legacy.zip/a/b", true, true},
		{pkgKindGHCodeload, "o/r/zipx/v1", false, false},
		{pkgKindGHCodeload, "o/r/zip", false, false},
		{pkgKindGHCodeload, "o/zip/v1", false, false},
		{pkgKindGHCodeload, "o/r/zip/..", false, false},
		{pkgKind("cargo"), "serde", false, false},
		{pkgKind(""), "x", false, false},
	}
	for _, r := range rows {
		ok, artifact := pkgMatch(r.kind, r.rest)
		if ok != r.ok || artifact != r.artifact {
			t.Errorf("pkgMatch(%q, %q) = %v, %v; want %v, %v", r.kind, r.rest, ok, artifact, r.ok, r.artifact)
		}
	}
}

// TestHasPkgDotSegment is the table of the dot-segment rule.
func TestHasPkgDotSegment(t *testing.T) {
	for s, want := range map[string]bool{
		"": false, "a": false, "a/b": false, ".": true, "..": true, "a/./b": true, "a/..": true, "../a": true,
		"...": false, ".a": false, "a.": false, "a/.../b": false, "a/%2e/b": false, "a//b": false,
	} {
		if got := hasPkgDotSegment(s); got != want {
			t.Errorf("hasPkgDotSegment(%q) = %v, want %v", s, got, want)
		}
	}
}

// TestPkgInactiveIsNotServed shows Requirement 4.7 from the package side: with the package proxy off, a /pkg/ request is
// not served by the package branch.
func TestPkgInactiveIsNotServed(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgProxy(false))
	res := pkgGet(t, handler, "/pkg/npm/left-pad")
	if res.Code == 200 || rig.Mock.Count() != 0 {
		t.Errorf("status %d, registry requests %d; want a refusal and none", res.Code, rig.Mock.Count())
	}
	for _, ev := range h.Events.Events() {
		if ev.Component == componentPkg {
			t.Errorf("the package branch ran while inactive: %+v", ev)
		}
	}
	_ = http.StatusOK
}

// TestPkgRoutePrefixIsExact shows that a route is found by its whole prefix: a Permit whose only npm-like route is
// /pkg/npmx/ does not serve the kind npm, and /pkg/npm-extra/ does not either.
func TestPkgRoutePrefixIsExact(t *testing.T) {
	rig := newPkgRig(t)
	for _, prefix := range []string{"/pkg/npmx/", "/pkg/npm-extra/", "/pkg/n/", "/pkg/npm2/"} {
		permit := mustPermit(t, strings.Replace(testPermitTOML, `prefix = "/pkg/npm/"`, `prefix = "`+prefix+`"`, 1))
		h, handler := rig.freshPermit(t, permit)
		if res := pkgGet(t, handler, "/pkg/npm/left-pad"); res.Code != 404 {
			t.Errorf("route %s: status %d, want 404", prefix, res.Code)
		}
		if ev := h.RequireOneDeny(t, componentPkg, "/pkg/npm/left-pad"); ev.Detail != reasonPkgNoRoute {
			t.Errorf("route %s: event detail %q", prefix, ev.Detail)
		}
		if rig.Mock.Count() != 0 {
			t.Errorf("route %s: %d registry requests", prefix, rig.Mock.Count())
		}
	}
}

// TestPkgUnknownKindWithARoute checks Requirement 23.3: a Registry_Route whose Prefix names no Pkg_Kind serves nothing,
// and the refusal is the route refusal, before any path check.
func TestPkgUnknownKindWithARoute(t *testing.T) {
	rig := newPkgRig(t)
	permit := mustPermit(t, strings.Replace(testPermitTOML, `prefix = "/pkg/npm/"`, `prefix = "/pkg/other/"`, 1))
	h, handler := rig.freshPermit(t, permit)
	if res := pkgGet(t, handler, "/pkg/other/left-pad"); res.Code != 404 {
		t.Errorf("status %d, want 404", res.Code)
	}
	if ev := h.RequireOneDeny(t, componentPkg, "/pkg/other/left-pad"); ev.Detail != reasonPkgNoRoute {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonPkgNoRoute)
	}
	if rig.Mock.Count() != 0 {
		t.Errorf("%d registry requests, want 0", rig.Mock.Count())
	}
}
