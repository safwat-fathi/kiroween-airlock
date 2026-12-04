package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 19: Path-restriction matching
//
// For any configured list of allowed Route_Rest prefixes for a Provider_Route and any Route_Rest, a Factotum request
// is refused with 403 exactly when the list is non-empty and Route_Rest begins with none of its entries.
//
// Each iteration draws a list of 0 to 4 entries (from a pool of API-like prefixes, the empty string, and arbitrary
// strings), builds a Handler with that list for the modelco provider, and sends a Route_Rest that is either an entry
// followed by a drawn tail or an arbitrary string over [a-z0-9/_-] (no dots, so the dot rule never applies). The model
// is a loop over the list written in this file. A refused request must give 403, one Deny_Event, no Secret_Func call,
// no dial and no upstream request; an allowed one is forwarded. A second request to the bearerco provider, which has no
// restriction, is always forwarded. Counters fail the run unless refused requests, allowed requests with a non-empty
// list, an empty list, an empty entry, and a Route_Rest that begins with an entry only after its first byte (the
// refusal that a "contains" check would miss) all occurred.
//
// **Validates: Requirements 13.1**

func TestProp19PathRestriction(t *testing.T) {
	rig := newFactotumRig(t, testHostModelCo, testHostBearerCo)
	permit := testPermit(t)
	pool := []string{"v1/", "v1/messages", "v1/models", "v2/", "x/y/", "models", "messages/"}
	restRE := rapid.StringMatching(`[a-z0-9/_-]{0,14}`)
	var refused, allowed, emptyList, emptyEntry, inner int

	rapid.Check(t, func(rt *rapid.T) {
		entries := rapid.SliceOfN(rapid.OneOf(rapid.SampledFrom(pool), rapid.Just(""), restRE), 0, 4).Draw(rt, "entries")
		var rest string
		switch {
		case len(entries) > 0 && rapid.Bool().Draw(rt, "start from an entry"):
			rest = rapid.SampledFrom(entries).Draw(rt, "entry") + restRE.Draw(rt, "tail")
		case len(entries) > 0 && rapid.Bool().Draw(rt, "end with an entry"):
			rest = restRE.Draw(rt, "head") + rapid.SampledFrom(entries).Draw(rt, "entry")
		default:
			rest = restRE.Draw(rt, "rest")
		}

		want := len(entries) == 0
		for _, e := range entries {
			if strings.HasPrefix(rest, e) {
				want = true
			}
		}

		h, handler := rig.fresh(t, permit, withProviderPathPrefixes(map[string][]string{"modelco": entries}))
		path := "/provider/modelco/" + rest
		req := &http.Request{Method: "GET", URL: &url.URL{Path: path}, Header: http.Header{}, Body: http.NoBody, Host: "guest"}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)

		if want {
			allowed++
			if len(entries) == 0 {
				emptyList++
			}
			for _, e := range entries {
				if e == "" {
					emptyEntry++
				}
			}
			if res.Code != http.StatusOK || rig.Mock.Count() != 1 || h.Events.Len() != 0 {
				rt.Fatalf("entries %q, rest %q: status %d, upstream requests %d; want 200 and 1", entries, rest, res.Code, rig.Mock.Count())
			}
		} else {
			refused++
			for _, e := range entries {
				if e != "" && strings.Contains(rest, e) {
					inner++
				}
			}
			if res.Code != http.StatusForbidden {
				rt.Fatalf("entries %q, rest %q: status %d, want 403", entries, rest, res.Code)
			}
			oneDeny(rt, h, componentFactotum, path)
			if rig.Mock.Count() != 0 || rig.Dial.Count() != 0 || h.Secrets.Count() != 0 {
				rt.Fatalf("entries %q, rest %q: refused, but upstream requests %d, dials %d, secret calls %d", entries, rest, rig.Mock.Count(), rig.Dial.Count(), h.Secrets.Count())
			}
		}

		// The control: another provider has no restriction.
		before := rig.Mock.Count()
		res = httptest.NewRecorder()
		handler.ServeHTTP(res, &http.Request{Method: "GET", URL: &url.URL{Path: "/provider/bearerco/" + rest}, Header: http.Header{}, Body: http.NoBody, Host: "guest"})
		if res.Code != http.StatusOK || rig.Mock.Count() != before+1 {
			rt.Fatalf("an unrestricted provider with rest %q: status %d, upstream requests %d -> %d", rest, res.Code, before, rig.Mock.Count())
		}
	})
	if refused == 0 || allowed == 0 || emptyList == 0 || emptyEntry == 0 || inner == 0 {
		vacuous(t, "vacuous run: refused %d, allowed %d, empty list %d, empty entry %d, entry found only inside the rest %d", refused, allowed, emptyList, emptyEntry, inner)
	}
}
