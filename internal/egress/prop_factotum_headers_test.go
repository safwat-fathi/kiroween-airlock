package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 24: Factotum header stripping and injection
//
// For any generated set of guest request headers, including every Guest_Credential_Headers name with arbitrary values,
// the request that a Mock_Upstream receives holds none of the guest's Guest_Credential_Headers values and holds the
// injected AuthHeader exactly once, with the resolved secret (and the AuthScheme and one space when the route has one).
//
// The permit has three providers: x-api-key with no scheme, authorization with "Bearer", and a custom header
// "x-custom-key" with "Token". Each iteration draws one of them and builds the guest header map by hand, so that names
// keep the letter case the generator gave them: each of the nine fixed credential names with a drawn probability, up to
// three X-Forwarded-* names, the route's own AuthHeader, a Connection header that names a credential header, and up to
// four ordinary X-Keep-* headers. Every guest value starts with "guest-" and holds a random token, so a leak is found by
// value and not only by name. The model is written here: the expected AuthHeader value comes from testSecretValue and
// the scheme, no upstream value may contain "guest-", no X-Forwarded-* or fixed credential name other than the
// AuthHeader may be present with a guest value, the AuthHeader holds exactly one value, and every X-Keep-* header
// arrives unchanged. (The transport adds its own Accept-Encoding: gzip, which holds no guest value.) Counters fail the
// run unless every fixed name, a non-canonical name, an X-Forwarded-* name, a Connection header, an ordinary header
// and each of the three providers occurred.
//
// **Validates: Requirements 15.1, 15.7**

func TestProp24FactotumHeaders(t *testing.T) {
	const customHost = "api.customco.test.example"
	custom := `[[egress.providers]]
name = "customco"
prefix = "/provider/customco/"
upstream = "https://` + customHost + `/"
auth_header = "x-custom-key"
auth_scheme = "Token"
credential = "env:AIRLOCK_CUSTOMCO"

[[mcp]]`
	permit := mustPermit(t, strings.Replace(testPermitTOML, "[[mcp]]", custom, 1))
	rig := newFactotumRig(t, testHostModelCo, testHostBearerCo, customHost)

	type provider struct{ path, header, scheme, ref string }
	providers := []provider{
		{"/provider/modelco/x", "x-api-key", "", testCredModelCo},
		{"/provider/bearerco/x", "authorization", "Bearer ", testCredBearerCo},
		{"/provider/customco/x", "x-custom-key", "Token ", "env:AIRLOCK_CUSTOMCO"},
	}
	fixed := []string{"authorization", "proxy-authorization", "x-api-key", "api-key", "cookie", "cookie2", "forwarded", "x-real-ip", "accept-encoding"}
	tok := rapid.StringMatching(`[a-z0-9]{1,12}`)
	seenName := map[string]int{}
	seenProv := map[string]int{}
	var nonCanonical, forwarded, conn, keepSent int

	rapid.Check(t, func(rt *rapid.T) {
		prov := rapid.SampledFrom(providers).Draw(rt, "provider")
		seenProv[prov.ref]++
		hdr := http.Header{}
		guestSeq := 0
		add := func(name, label string) {
			guestSeq++
			hdr[name] = append(hdr[name], "guest-"+tok.Draw(rt, label+" value")+"-"+string(rune('a'+guestSeq%26)))
			if name != http.CanonicalHeaderKey(name) {
				nonCanonical++
			}
		}
		for _, n := range fixed {
			if rapid.Bool().Draw(rt, "send "+n) {
				add(caseVariant(rt, n, n), n)
				seenName[n]++
			}
		}
		for i := range rapid.IntRange(0, 3).Draw(rt, "forwarded count") {
			add(caseVariant(rt, "x-forwarded-"+tok.Draw(rt, "forwarded name")+string(rune('a'+i)), "xf"), "xf")
			forwarded++
		}
		if rapid.Bool().Draw(rt, "send the route AuthHeader") {
			add(caseVariant(rt, prov.header, "auth"), "auth")
		}
		if rapid.Bool().Draw(rt, "name a header in Connection") {
			hdr["Connection"] = []string{rapid.SampledFrom([]string{prov.header, "x-api-key", "authorization"}).Draw(rt, "named") + ", close"}
			conn++
		}
		keep := map[string]string{}
		for i := range rapid.IntRange(0, 4).Draw(rt, "keep count") {
			name := "X-Keep-" + tok.Draw(rt, "keep name") + string(rune('a'+i))
			v := tok.Draw(rt, "keep value")
			hdr[name] = []string{v}
			keep[name] = v
			keepSent++
		}

		h, handler := rig.fresh(t, permit)
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, &http.Request{Method: "POST", URL: &url.URL{Path: prov.path}, Header: hdr, Body: http.NoBody, Host: "guest"})
		if res.Code != http.StatusOK {
			rt.Fatalf("headers %v: status %d, want 200 (events %+v)", hdr, res.Code, h.Events.Events())
		}
		got, ok := rig.Mock.Last()
		if !ok {
			rt.Fatalf("the upstream received no request")
		}
		for name, values := range got.Header {
			for _, v := range values {
				if strings.Contains(v, "guest-") {
					rt.Fatalf("a guest value reached the upstream as %s: %q (guest headers %v)", name, v, hdr)
				}
			}
			if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") {
				rt.Fatalf("an X-Forwarded-* header reached the upstream: %s", name)
			}
		}
		if vals := got.Header.Values(prov.header); len(vals) != 1 || vals[0] != prov.scheme+testSecretValue(prov.ref) {
			rt.Fatalf("%s at the upstream = %q, want exactly [%q] (guest headers %v)", prov.header, vals, prov.scheme+testSecretValue(prov.ref), hdr)
		}
		for _, n := range fixed {
			if n == prov.header {
				continue
			}
			for _, v := range got.Header.Values(n) {
				if n != "accept-encoding" || v != "gzip" {
					rt.Fatalf("credential header %s reached the upstream with %q", n, v)
				}
			}
		}
		for name, v := range keep {
			if got.Header.Get(name) != v {
				rt.Fatalf("the ordinary header %s = %q did not arrive: %v", name, v, got.Header)
			}
		}
	})

	for _, n := range fixed {
		if seenName[n] == 0 {
			vacuous(t, "vacuous run: the credential header %s was never sent", n)
		}
	}
	for _, p := range providers {
		if seenProv[p.ref] == 0 {
			vacuous(t, "vacuous run: provider %s was never drawn", p.ref)
		}
	}
	if nonCanonical == 0 || forwarded == 0 || conn == 0 || keepSent == 0 {
		vacuous(t, "vacuous run: non-canonical names %d, X-Forwarded-* %d, Connection %d, ordinary headers %d", nonCanonical, forwarded, conn, keepSent)
	}
}
