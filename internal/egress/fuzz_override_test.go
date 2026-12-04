package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// FuzzMethodOverride feeds arbitrary header names and raw query strings to the Factotum checks of Requirements 12.2 to
// 12.4. For every input it asserts three things, with a model that is written in this file and shares no code with the
// Handler: the Handler never panics; a refusal with 400 happens exactly when the header rule of Property 17 or the
// query rule of Property 18 matches; and a request that matches neither rule is never refused by these checks, so it
// reaches the upstream or fails in the transport (a header name that is not valid on the wire gives 502). A
// refused request calls no Secret_Func and dials nothing.
//
// The seed corpus is in testdata/fuzz/FuzzMethodOverride: a "_method" pair after ";", "x_http_method",
// "X-HTTP-Method-Override", "%5Fmethod", "$httpMethod", "%zz", an empty query, and a key with no "=".
func FuzzMethodOverride(f *testing.F) {
	f.Add("X-Request-Id", "a=1&b=2")
	f.Add("X-HTTP-Method-Override", "")

	rig := newFactotumRig(f, testHostModelCo, testHostBearerCo)
	h, handler := rig.fresh(f, testPermit(f))

	f.Fuzz(func(t *testing.T, name, rawQuery string) {
		h.Events.Reset()
		rig.Mock.Reset()
		rig.Dial.Reset()
		h.Secrets.Reset()

		norm := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		wantHeader := strings.Contains(norm, "method-override") || norm == "x-http-method" || norm == "x-method"
		wantQuery := fuzzQueryRefused(rawQuery)

		hdr := http.Header{}
		if name != "" {
			hdr[name] = []string{"v"}
		}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, &http.Request{Method: "GET", URL: &url.URL{Path: "/provider/modelco/x", RawQuery: rawQuery}, Header: hdr, Body: http.NoBody, Host: "guest"})

		if wantHeader || wantQuery {
			if res.Code != http.StatusBadRequest {
				t.Fatalf("name %q, query %q: status %d, want 400", name, rawQuery, res.Code)
			}
			if rig.Mock.Count() != 0 || rig.Dial.Count() != 0 || h.Secrets.Count() != 0 || h.Events.Len() != 1 {
				t.Fatalf("name %q, query %q: refused, but upstream requests %d, dials %d, secret calls %d, events %d",
					name, rawQuery, rig.Mock.Count(), rig.Dial.Count(), h.Secrets.Count(), h.Events.Len())
			}
			return
		}
		// A status of 400 can still come from the upstream: a raw query with a space makes a request line that the
		// Mock_Upstream rejects, and the Handler relays that answer. What must not happen is a refusal by these checks,
		// which carries one of the fixed reasons of factotum.go.
		for _, ev := range h.Events.Events() {
			switch ev.Detail {
			case reasonFactotumOverrideHeader, reasonFactotumOverrideParam, reasonFactotumBadQuery, reasonFactotumMethod, reasonFactotumPathRestricted, reasonFactotumNoRoute, reasonFactotumDotSegment:
				t.Fatalf("name %q, query %q: refused by a check (%q) although neither rule matches", name, rawQuery, ev.Detail)
			}
		}
		if res.Code == http.StatusOK && rig.Mock.Count() != 1 {
			t.Fatalf("name %q, query %q: 200 with %d upstream requests", name, rawQuery, rig.Mock.Count())
		}
	})
}

// fuzzQueryRefused is the query model of Property 18: a pair whose key is "_method" or "$httpMethod" (raw or
// unescaped, any letter case), or a key or value that does not unescape.
func fuzzQueryRefused(raw string) bool {
	for _, pair := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
		k, v, _ := strings.Cut(pair, "=")
		if lk := strings.ToLower(k); lk == "_method" || lk == "$httpmethod" {
			return true
		}
		dk, okK := pctDecode(strings.ReplaceAll(k, "+", " "))
		_, okV := pctDecode(strings.ReplaceAll(v, "+", " "))
		if !okK || !okV {
			return true
		}
		if l := strings.ToLower(dk); l == "_method" || l == "$httpmethod" {
			return true
		}
	}
	return false
}
