package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 17: Method-override header detection
//
// For any header name, a Factotum request is refused with 400 exactly when the name, lowercased with every "_"
// replaced by "-", contains "method-override" or equals "x-http-method" or "x-method".
//
// Each iteration draws a name from three sources: a fragment generator that joins "method", "override", "x", "http"
// and an arbitrary token with "-" or "_" (so prefix, suffix, underscore and case variants of the override names
// appear, and so do near misses such as "method-overrid" and "x-methods"), the fixed names, and an arbitrary token of
// letters, digits, "-" and "_". The name is stored as the header map key with the case the generator gave it, since the
// Handler is called directly. The model is written here with strings.ToLower, strings.ReplaceAll and strings.Contains,
// apart from the Handler's own function. A refused request must give 400, one Deny_Event, no Secret_Func call, no dial
// and no upstream request; any other name is forwarded. Counters fail the run unless refused and forwarded requests,
// underscore variants, upper case variants and names with a prefix and with a suffix around "method-override" all
// occurred.
//
// **Validates: Requirements 12.2, 12.6**

func TestProp17MethodOverrideHeader(t *testing.T) {
	rig := newFactotumRig(t, testHostModelCo, testHostBearerCo)
	permit := testPermit(t)
	frag := []string{"method", "override", "x", "http", "-", "_", "method-override", "method_override", "methods", "overrid"}
	fixed := []string{"X-HTTP-Method-Override", "X-HTTP-Method", "X-Method", "x_http_method", "X_METHOD", "X-Methods", "X-HTTP-Methods", "Method", "Override", "Accept", "X-Request-Id"}
	var refused, forwarded, underscore, upper, prefixed, suffixed int

	rapid.Check(t, func(rt *rapid.T) {
		var name string
		switch rapid.IntRange(0, 2).Draw(rt, "source") {
		case 0:
			parts := rapid.SliceOfN(rapid.SampledFrom(frag), 1, 5).Draw(rt, "fragments")
			name = caseVariant(rt, strings.Join(parts, rapid.SampledFrom([]string{"", "-", "_"}).Draw(rt, "joiner")), "fragments")
		case 1:
			name = caseVariant(rt, rapid.SampledFrom(fixed).Draw(rt, "fixed"), "fixed")
		default:
			name = rapid.StringMatching(`[A-Za-z0-9_-]{1,20}`).Draw(rt, "token")
		}
		norm := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		want := strings.Contains(norm, "method-override") || norm == "x-http-method" || norm == "x-method"

		h, handler := rig.fresh(t, permit)
		req := &http.Request{Method: "GET", URL: &url.URL{Path: "/provider/modelco/x"}, Header: http.Header{name: {"v"}}, Body: http.NoBody, Host: "guest"}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)

		if !want {
			forwarded++
			if res.Code != http.StatusOK || rig.Mock.Count() != 1 || h.Events.Len() != 0 {
				rt.Fatalf("header %q: status %d, upstream requests %d, events %+v; want 200, 1, none", name, res.Code, rig.Mock.Count(), h.Events.Events())
			}
			return
		}
		refused++
		if strings.Contains(name, "_") {
			underscore++
		}
		if name != strings.ToLower(name) {
			upper++
		}
		if i := strings.Index(norm, "method-override"); i > 0 {
			prefixed++
		} else if i == 0 && len(norm) > len("method-override") {
			suffixed++
		}
		if res.Code != http.StatusBadRequest {
			rt.Fatalf("header %q: status %d, want 400", name, res.Code)
		}
		oneDeny(rt, h, componentFactotum, "/provider/modelco/x")
		if rig.Mock.Count() != 0 || rig.Dial.Count() != 0 || h.Secrets.Count() != 0 {
			rt.Fatalf("header %q: refused, but upstream requests %d, dials %d, secret calls %d", name, rig.Mock.Count(), rig.Dial.Count(), h.Secrets.Count())
		}
	})
	if refused == 0 || forwarded == 0 || underscore == 0 || upper == 0 || prefixed == 0 || suffixed == 0 {
		vacuous(t, "vacuous run: refused %d, forwarded %d, underscore %d, upper case %d, prefixed %d, suffixed %d", refused, forwarded, underscore, upper, prefixed, suffixed)
	}
}
