package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 16: Arbitrary method strings outside GET/HEAD/POST are refused
//
// For any HTTP method string that is not exactly GET, HEAD or POST, a Factotum request is refused with 405.
//
// Each iteration draws a method: one of the three allowed names, a case variant of one of them, a near miss ("GET ",
// "GE", "GETS"), a common other method, or an arbitrary string of 0 to 12 runes (the empty string and non-token bytes
// included, since the Handler is called directly). The model is the test's own membership check. A refused request
// must give 405, one Deny_Event, no Secret_Func call, no dial and no upstream request. An allowed request is the
// control: it is forwarded with its method unchanged. The exact string CONNECT is left out because the dispatcher
// sends it to the CONNECT branch before Factotum sees it. Counters fail the run unless allowed names, case variants of
// them and arbitrary strings were all drawn.
//
// **Validates: Requirements 12.1**

func TestProp16FactotumMethods(t *testing.T) {
	rig := newFactotumRig(t, testHostModelCo, testHostBearerCo)
	permit := testPermit(t)
	allowed := []string{"GET", "HEAD", "POST"}
	near := []string{"GET ", " GET", "GE", "GETS", "get", "Post", "head", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "PROPFIND", "Connect", "G\x00ET", ""}
	var sawAllowed, sawVariant, sawArbitrary, sawRefused int

	check := func(rt fataler, method string) {
		want := method == "GET" || method == "HEAD" || method == "POST"
		h, handler := rig.fresh(t, permit)
		req := &http.Request{Method: method, URL: &url.URL{Path: "/provider/modelco/x"}, Header: http.Header{}, Body: http.NoBody, Host: "guest"}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)

		if want {
			sawAllowed++
			got, ok := rig.Mock.Last()
			if res.Code != http.StatusOK || !ok || rig.Mock.Count() != 1 || got.Method != method || h.Events.Len() != 0 {
				rt.Fatalf("method %q: status %d, upstream requests %d; want 200, 1 and the same method", method, res.Code, rig.Mock.Count())
			}
			return
		}
		sawRefused++
		if res.Code != http.StatusMethodNotAllowed {
			rt.Fatalf("method %q: status %d, want 405", method, res.Code)
		}
		oneDeny(rt, h, componentFactotum, "/provider/modelco/x")
		if rig.Mock.Count() != 0 || rig.Dial.Count() != 0 || h.Secrets.Count() != 0 {
			rt.Fatalf("method %q: refused, but upstream requests %d, dials %d, secret calls %d", method, rig.Mock.Count(), rig.Dial.Count(), h.Secrets.Count())
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		var method string
		switch rapid.IntRange(0, 3).Draw(rt, "kind") {
		case 0:
			method = rapid.SampledFrom(allowed).Draw(rt, "allowed")
		case 1:
			method = caseVariant(rt, rapid.SampledFrom([]string{"get", "head", "post"}).Draw(rt, "word"), "method")
			sawVariant++
		case 2:
			method = rapid.SampledFrom(near).Draw(rt, "near miss")
		default:
			method = rapid.StringN(0, 12, -1).Draw(rt, "arbitrary")
			sawArbitrary++
		}
		if method == http.MethodConnect {
			rt.Skip("CONNECT is dispatched before Factotum")
		}
		check(rt, method)
	})

	// Every fixed name runs on every run, so that no method of the list depends on the generator.
	for _, m := range append(append([]string{}, near...), allowed...) {
		check(t, m)
	}
	if sawAllowed == 0 || sawVariant == 0 || sawArbitrary == 0 || sawRefused == 0 {
		vacuous(t, "vacuous run: allowed %d, case variants %d, arbitrary %d, refused %d", sawAllowed, sawVariant, sawArbitrary, sawRefused)
	}
}
