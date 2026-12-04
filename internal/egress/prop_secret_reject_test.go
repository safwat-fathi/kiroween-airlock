package egress

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 22: Bad secret values are rejected without ever reaching the guest or the upstream
//
// For any Secret_Func result that is an error, an empty string, or a string that holds a byte below 0x20 or equal to
// 0x7f, and for any route with an empty Credential, the Handler responds 502, opens no upstream connection, and emits
// one Deny_Event that names only the Credential_Reference.
//
// Each iteration draws one of the two providers and one outcome: an error (with or without a value returned beside
// it), the empty string, a secret with one control byte inserted at a drawn position, an empty Credential on the
// route (set on the Handler's own copy), or a good secret as the control. A bad outcome must give 502, one Deny_Event
// whose detail is the fixed text plus the reference and nothing else, no byte of the secret or of the error text in
// the event or the guest body, no upstream connection and no dial. The good secret must be forwarded in the
// AuthHeader, with the AuthScheme when the route has one. Counters fail the run unless every outcome occurred for both
// providers.
//
// **Validates: Requirements 14.5**

func TestProp22BadSecretsAreRejected(t *testing.T) {
	rig := newFactotumRig(t, testHostModelCo, testHostBearerCo)
	permit := testPermit(t)
	type provider struct{ path, ref, header, scheme string }
	providers := []provider{
		{"/provider/modelco/x", testCredModelCo, "X-Api-Key", ""},
		{"/provider/bearerco/x", testCredBearerCo, "Authorization", "Bearer "},
	}
	seen := map[string]int{}
	const secretMark, errMark = "tsvp22-", "p22err-"

	rapid.Check(t, func(rt *rapid.T) {
		prov := rapid.SampledFrom(providers).Draw(rt, "provider")
		kind := rapid.SampledFrom([]string{"error", "error with value", "empty", "control byte", "empty credential", "good"}).Draw(rt, "outcome")
		seen[kind+" "+prov.ref]++

		secret := ""
		var secretErr error
		switch kind {
		case "error":
			secretErr = errors.New(errMark + rapid.StringMatching(`[a-z0-9]{1,10}`).Draw(rt, "error text"))
		case "error with value":
			secret = secretMark + "withvalue"
			secretErr = errors.New(errMark + "x")
		case "control byte":
			b := rapid.OneOf(rapid.SampledFrom([]int{0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x7f}), rapid.IntRange(0, 0x1f)).Draw(rt, "control byte")
			secret = secretMark + rapid.StringMatching(`[a-z0-9]{1,10}`).Draw(rt, "head") + string(rune(b)) + rapid.StringMatching(`[a-z0-9]{0,10}`).Draw(rt, "tail")
		case "good":
			secret = rapid.OneOf(rapid.StringMatching(`[!-~]{1,40}`), rapid.SampledFrom([]string{"a b", "~~~", "!!!", "a\u00e9b"})).Draw(rt, "good secret")
		}

		h, handler := rig.fresh(t, permit, withSecretFunc(func(string) (string, error) { return secret, secretErr }))
		wantRef := prov.ref
		if kind == "empty credential" {
			c := h.Concrete()
			for i := range c.providers {
				if c.providers[i].Credential == prov.ref {
					c.providers[i].Credential = ""
				}
			}
			c.factotum = newFactotumBranch(c)
			handler = h.Wrap(c)
			wantRef = ""
		}

		res := httptest.NewRecorder()
		handler.ServeHTTP(res, &http.Request{Method: "GET", URL: &url.URL{Path: prov.path}, Header: http.Header{}, Body: http.NoBody, Host: "guest"})

		if kind == "good" {
			got, ok := rig.Mock.Last()
			if res.Code != http.StatusOK || !ok || got.Header.Get(prov.header) != prov.scheme+secret || h.Events.Len() != 0 {
				rt.Fatalf("good secret %q: status %d, header %q; want 200 and %q", secret, res.Code, got.Header.Get(prov.header), prov.scheme+secret)
			}
			return
		}
		if res.Code != http.StatusBadGateway {
			rt.Fatalf("%s: status %d, want 502", kind, res.Code)
		}
		ev := oneDeny(rt, h, componentFactotum, prov.path)
		if ev.Detail != reasonFactotumCredential+wantRef {
			rt.Fatalf("%s: event detail %q, want %q", kind, ev.Detail, reasonFactotumCredential+wantRef)
		}
		for _, text := range []string{ev.Detail, res.Body.String()} {
			if strings.Contains(text, secretMark) || strings.Contains(text, errMark) {
				rt.Fatalf("%s: the secret or the error text reached the event or the guest: %q", kind, text)
			}
		}
		if rig.Mock.Count() != 0 || rig.Mock.Conns() != 0 || rig.Dial.Count() != 0 {
			rt.Fatalf("%s: upstream requests %d, connections %d, dials %d; want 0, 0, 0", kind, rig.Mock.Count(), rig.Mock.Conns(), rig.Dial.Count())
		}
		if kind == "empty credential" && h.Secrets.Count() != 0 {
			rt.Fatalf("empty credential: Secret_Func called %d times, want 0", h.Secrets.Count())
		}
	})
	for _, kind := range []string{"error", "error with value", "empty", "control byte", "empty credential", "good"} {
		for _, p := range providers {
			if seen[kind+" "+p.ref] == 0 {
				vacuous(t, "vacuous run: outcome %q never drawn for %s", kind, p.ref)
			}
		}
	}
}
