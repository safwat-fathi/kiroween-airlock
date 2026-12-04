package egress

import (
	"net/http"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 41: Package-cache registry requests never carry a guest header beyond Accept
//
// For any set of guest request headers, including Authorization and Cookie, the request that a registry Mock_Upstream
// receives holds only the guest Accept header and headers that the Handler builds itself (Accept-Encoding, set to
// identity, and the User-Agent of the HTTP client).
//
// Each iteration draws one accepted path from the examples of the six kinds, a method (GET or HEAD), and 0 to 12 guest
// headers. A name is one of a list of the headers that matter (Authorization, Cookie, Proxy-Authorization, X-Api-Key, Range,
// If-None-Match, If-Modified-Since, Referer, Origin, X-Forwarded-For, Forwarded, Via, Connection, Upgrade, Te, Content-Type,
// Content-Length, Transfer-Encoding, Accept-Encoding, Accept-Language, User-Agent, Host, X-Method-Override) or a random token,
// in a random letter case; its value starts with a marker "GV<n>-". A guest Accept is drawn as well. The check is on every
// request that the registry mock recorded: the only header names are Accept, Accept-Encoding and User-Agent; the Accept is
// the guest's, byte for byte, or absent when the guest sent none; Accept-Encoding is identity; no value holds a marker; and
// the User-Agent is not the guest's. Counters fail the run unless both methods, a guest Authorization, a guest Cookie and a
// guest Accept were drawn.
//
// **Validates: Requirements 23.7**

func TestProp41PkgRegistryHeaders(t *testing.T) {
	rig := newPkgRig(t)
	names := []string{
		"Authorization", "Cookie", "Proxy-Authorization", "X-Api-Key", "Range", "If-None-Match", "If-Modified-Since", "Referer", "Origin",
		"X-Forwarded-For", "Forwarded", "Via", "Connection", "Upgrade", "Te", "Content-Type", "Content-Length", "Transfer-Encoding",
		"Accept-Encoding", "Accept-Language", "User-Agent", "Host", "X-Method-Override",
	}
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		sample := rapid.SampledFrom(pkgSamples).Draw(rt, "path")
		method := rapid.SampledFrom([]string{"GET", "HEAD"}).Draw(rt, "method")
		seen[method]++
		header := http.Header{}
		for i := range rapid.IntRange(0, 12).Draw(rt, "header count") {
			name := rapid.OneOf(rapid.SampledFrom(names), rapid.StringMatching(`[A-Za-z][A-Za-z0-9-]{0,10}`)).Draw(rt, "name")
			switch strings.ToLower(name) {
			case "authorization":
				seen["authorization"]++
			case "cookie":
				seen["cookie"]++
			case "accept":
				continue // the guest Accept is drawn below
			}
			header.Add(caseVariant(rt, name, "case"), "GV"+itoa(i)+"-"+rapid.StringMatching(`[!-~]{0,10}`).Draw(rt, "value"))
		}
		accept := ""
		if rapid.Bool().Draw(rt, "accept") {
			accept = rapid.SampledFrom([]string{"application/json", "application/vnd.npm.install-v1+json; q=1.0, */*; q=0.8", "text/html", "*/*"}).Draw(rt, "accept value")
			header.Set("Accept", accept)
			seen["accept"]++
		}

		h, handler := rig.fresh(t)
		req := pkgReq(t, method, "/pkg/"+sample.target)
		req.Header = header
		res := serve(t, handler, req)
		if res.Code != 200 || h.Events.Len() != 0 {
			rt.Fatalf("status %d, events %+v", res.Code, h.Events.Events())
		}
		reqs := rig.Mock.Requests()
		if len(reqs) != 1 {
			rt.Fatalf("%d registry requests, want 1", len(reqs))
		}
		got := reqs[0]
		for name, vals := range got.Header {
			switch name {
			case "Accept", "Accept-Encoding", "User-Agent":
			default:
				rt.Fatalf("header %s reached the registry: %q", name, vals)
			}
			for _, v := range vals {
				if strings.Contains(v, "GV") {
					rt.Fatalf("a guest value reached the registry in %s: %q", name, v)
				}
			}
		}
		if got.Header.Get("Accept") != accept || (accept == "" && len(got.Header.Values("Accept")) != 0) {
			rt.Fatalf("Accept %q, want %q", got.Header.Get("Accept"), accept)
		}
		if got.Header.Get("Accept-Encoding") != "identity" {
			rt.Fatalf("Accept-Encoding %q, want identity", got.Header.Get("Accept-Encoding"))
		}
	})
	for _, k := range []string{"GET", "HEAD", "authorization", "cookie", "accept"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
