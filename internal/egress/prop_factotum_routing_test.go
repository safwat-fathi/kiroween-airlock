package egress

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"airlock/internal/policy"

	"pgregory.net/rapid"
)

// Feature: egress, Property 15: Factotum routing safety
//
// For any set of configured Provider_Routes, including overlapping prefixes, and any request path, including paths
// that differ from a configured Prefix only in letter case, trailing slash or a percent-encoded ".", the Handler sends
// an upstream request only when the decoded path begins with some Prefix byte for byte, the route is the one with the
// longest such Prefix, and the Route_Rest holds no "." or ".." segment after decoding.
//
// Each iteration draws a subset of a pool of nested and sibling prefixes ("/a/", "/a/b/", "/a/b/c/", "/ab/", ...),
// writes a permit for it, builds a Handler, and sends one request whose path is a pool prefix, altered by a drawn
// variant (as written, letter case, no trailing slash, an inserted "%2e", one byte percent-encoded), followed by drawn
// segments (ordinary names, ".", "..", encoded dots, an encoded slash). The expected outcome comes from a model that
// is written in this file: percent-decode the path with pctDecode, take the longest configured prefix, and split the
// rest at "/". A refusal must be 404 with one Deny_Event, no Secret_Func call and no dial; a forwarded request must
// reach the one host of the route that the model chose, with the Upstream path joined to the rest.
//
// Counters fail the run unless forwarded and refused requests, a nested prefix that won over a shorter one, and every
// variant (case, trailing slash, encoded dot, encoded byte) occurred. The fixed table below runs the examples of the
// requirement through the same check.
//
// **Validates: Requirements 11.1, 11.3, 11.5**

var p15Pool = []string{"/a/", "/a/b/", "/a/b/c/", "/ab/", "/z/", "/a-b/"}

var p15Segments = []string{
	"x", "v1", "a", "b", "c", "a.b", ".a", "...", "a%2fb", "%2f",
	".", "..", "%2e", "%2E", "%2e%2e", "%2E%2E", ".%2e", "%2e.", "%2e%2E/x",
}

type p15Verdict int

const (
	p15NoRoute p15Verdict = iota
	p15Dot
	p15Forward
)

// p15Model is the expected outcome for target. configured are the prefixes of the permit in order. It returns the
// verdict, the index of the longest matching prefix, the decoded rest, and whether a shorter prefix matched too.
func p15Model(configured []string, target string) (v p15Verdict, idx int, rest string, nested bool) {
	decoded, ok := pctDecode(target)
	if !ok {
		return p15NoRoute, -1, "", false
	}
	idx = -1
	for i, p := range configured {
		if strings.HasPrefix(decoded, p) {
			if idx >= 0 {
				nested = true
			}
			if idx < 0 || len(p) > len(configured[idx]) {
				idx = i
			}
		}
	}
	if idx < 0 {
		return p15NoRoute, -1, "", false
	}
	rest = decoded[len(configured[idx]):]
	for _, seg := range strings.Split(rest, "/") {
		if seg == "." || seg == ".." {
			return p15Dot, idx, rest, nested
		}
	}
	return p15Forward, idx, rest, nested
}

// p15Doc returns testPermitTOML with its provider tables replaced by one provider per prefix: provider i is named
// "p<i>", has the host "p<i>.test.example", the upstream path "/u<i>/" and the credential "env:AIRLOCK_P<i>".
func p15Doc(prefixes []string) string {
	var b strings.Builder
	for i, p := range prefixes {
		fmt.Fprintf(&b, "[[egress.providers]]\nname = \"p%d\"\nprefix = %q\nupstream = \"https://p%d.test.example/u%d/\"\n"+
			"auth_header = \"x-api-key\"\ncredential = \"env:AIRLOCK_P%d\"\n\n", i, p, i, i, i)
	}
	from := strings.Index(testPermitTOML, "[[egress.providers]]")
	to := strings.Index(testPermitTOML, "[[mcp]]")
	return testPermitTOML[:from] + b.String() + testPermitTOML[to:]
}

type p15Run struct {
	t   *testing.T
	rig *factotumRig

	forwarded, noRoute, dot, nested  int
	caseRefused, slashRefused        int
	encodedDotRefused, encodedByteOK int
}

// check sends target to a Handler that is configured with prefixes and compares the outcome with the model.
func (r *p15Run) check(f fataler, prefixes []string, target string) {
	permit, err := policy.Parse([]byte(p15Doc(prefixes)))
	if err != nil {
		f.Fatalf("policy.Parse of the generated permit: %v", err)
	}
	h, handler := r.rig.fresh(r.t, permit)
	req := httptest.NewRequest(http.MethodGet, target, nil)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)

	verdict, idx, rest, nested := p15Model(prefixes, target)
	decoded, _ := pctDecode(target)
	if verdict != p15Forward {
		if res.Code != http.StatusNotFound {
			f.Fatalf("target %q (prefixes %q): status %d, want 404", target, prefixes, res.Code)
		}
		oneDeny(f, h, componentFactotum, decoded)
		if r.rig.Mock.Count() != 0 || r.rig.Dial.Count() != 0 || h.Secrets.Count() != 0 {
			f.Fatalf("target %q (prefixes %q): refused, but upstream requests %d, dials %d, secret calls %d",
				target, prefixes, r.rig.Mock.Count(), r.rig.Dial.Count(), h.Secrets.Count())
		}
		if verdict == p15NoRoute {
			r.noRoute++
		} else {
			r.dot++
		}
		return
	}

	if res.Code != http.StatusOK || r.rig.Mock.Count() != 1 {
		f.Fatalf("target %q (prefixes %q): status %d, upstream requests %d; want 200 and 1", target, prefixes, res.Code, r.rig.Mock.Count())
	}
	got, _ := r.rig.Mock.Last()
	wantHost := fmt.Sprintf("p%d.test.example", idx)
	wantPath := fmt.Sprintf("/u%d/", idx) + rest
	if got.Host != wantHost || got.Path != wantPath {
		f.Fatalf("target %q (prefixes %q): upstream saw host %q path %q; want %q and %q", target, prefixes, got.Host, got.Path, wantHost, wantPath)
	}
	if addrs := r.rig.Dial.Addrs(); len(addrs) != 1 || addrs[0] != wantHost+":443" {
		f.Fatalf("target %q: dialed %v, want only %s:443", target, addrs, wantHost)
	}
	if calls := h.Secrets.Calls(); len(calls) != 1 || calls[0] != fmt.Sprintf("env:AIRLOCK_P%d", idx) {
		f.Fatalf("target %q: secret calls %v, want the credential of route %d only", target, calls, idx)
	}
	if h.Events.Len() != 0 {
		f.Fatalf("target %q: a forwarded request emitted %+v", target, h.Events.Events())
	}
	r.forwarded++
	if nested {
		r.nested++
	}
}

func TestProp15FactotumRoutingSafety(t *testing.T) {
	hosts := make([]string, len(p15Pool))
	for i := range hosts {
		hosts[i] = fmt.Sprintf("p%d.test.example", i)
	}
	run := &p15Run{t: t, rig: newFactotumRig(t, hosts...)}

	rapid.Check(t, func(rt *rapid.T) {
		prefixes := rapid.SliceOfNDistinct(rapid.SampledFrom(p15Pool), 1, 5, rapid.ID[string]).Draw(rt, "configured prefixes")
		base := rapid.SampledFrom(p15Pool).Draw(rt, "base prefix")

		variant := rapid.IntRange(0, 4).Draw(rt, "variant")
		altered := base
		switch variant {
		case 1:
			altered = caseVariant(rt, base, "prefix")
		case 2:
			altered = strings.TrimSuffix(base, "/")
		case 3:
			i := rapid.IntRange(1, len(base)).Draw(rt, "dot position")
			altered = base[:i] + "%2e" + base[i:]
		case 4:
			i := rapid.IntRange(1, len(base)-1).Draw(rt, "encoded byte")
			altered = base[:i] + fmt.Sprintf("%%%02x", base[i]) + base[i+1:]
		}
		segs := rapid.SliceOfN(rapid.SampledFrom(p15Segments), 0, 4).Draw(rt, "segments")
		target := altered + strings.Join(segs, "/")

		run.check(rt, prefixes, target)
		verdict, _, _, _ := p15Model(prefixes, target)
		switch {
		case variant == 1 && altered != base && verdict == p15NoRoute:
			run.caseRefused++
		case variant == 2 && verdict == p15NoRoute:
			run.slashRefused++
		case variant == 3 && verdict == p15NoRoute:
			run.encodedDotRefused++
		case variant == 4 && verdict == p15Forward:
			run.encodedByteOK++
		}
	})

	// The fixed examples of Requirement 11.5, through the same check.
	for _, tc := range []struct {
		prefixes []string
		target   string
	}{
		{[]string{"/a/", "/a/b/"}, "/a/b/x"},
		{[]string{"/a/", "/a/b/"}, "/a/bx"},
		{[]string{"/a/", "/a/b/"}, "/A/b/x"},
		{[]string{"/a/b/"}, "/a/b"},
		{[]string{"/a/b/"}, "/a/b%2e/x"},
		{[]string{"/a/", "/a/b/"}, "/a/%2e%2e/b/x"},
		{[]string{"/a/", "/a/b/"}, "/a/%2E%2E"},
		{[]string{"/a/"}, "/a/x/%2e%2e/y"},
		{[]string{"/a/"}, "/a/x%2f..%2fy"},
		{[]string{"/a/"}, "/%61/x"},
		{[]string{"/a/", "/a/b/c/"}, "/a/b/c/"},
	} {
		run.check(t, tc.prefixes, tc.target)
	}

	if run.forwarded == 0 || run.noRoute == 0 || run.dot == 0 || run.nested == 0 ||
		run.caseRefused == 0 || run.slashRefused == 0 || run.encodedDotRefused == 0 || run.encodedByteOK == 0 {
		vacuous(t, "vacuous run: forwarded %d, no route %d, dot segment %d, nested prefix won %d, case refused %d, "+
			"slash refused %d, encoded dot refused %d, encoded byte forwarded %d",
			run.forwarded, run.noRoute, run.dot, run.nested, run.caseRefused, run.slashRefused, run.encodedDotRefused, run.encodedByteOK)
	}
}
