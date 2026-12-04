package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 18: Method-override query-parameter detection
//
// For any raw query string built from pairs separated by "&" or ";", with keys and values in raw or percent-escaped
// form, a Factotum request is refused with 400 exactly when some pair's key, compared raw or unescaped, is "_method"
// or "$httpMethod" (without regard to letter case), or when some key or value fails to unescape.
//
// Each iteration draws 0 to 6 pairs and the separator before each (including doubled and trailing separators, which
// make empty pairs). A key comes from override spellings (raw, case variants, "%5Fmethod", "%24httpMethod", one letter
// escaped), unrelated look-alikes ("method", "_methods", "x_method", "httpMethod"), and keys with a bad escape. A value
// is empty, absent, plain, validly escaped or badly escaped. The model is written here: split at "&" and ";", cut at
// the first "=", decode with pctDecode (a "%" without two hex digits fails), and compare the lower case key. A refused
// request must give 400, one Deny_Event, no Secret_Func call, no dial and no upstream request. Any other query is
// forwarded and reaches the upstream byte for byte. Counters fail the run unless each kind of refusal (raw override,
// escaped override, ";"-separated override, bad key, bad value) and forwarded non-empty queries occurred.
//
// **Validates: Requirements 12.3, 12.4**

func TestProp18MethodOverrideQuery(t *testing.T) {
	rig := newFactotumRig(t, testHostModelCo, testHostBearerCo)
	permit := testPermit(t)
	overrideKeys := []string{"_method", "$httpMethod", "_METHOD", "$HTTPMETHOD", "$HttpMethod", "%5Fmethod", "%5fMETHOD", "%24httpMethod", "%24HTTPMETHOD", "_%6Dethod", "%5F%6d%65thod", "%24http%4Dethod"}
	plainKeys := []string{"a", "b2", "method", "_methods", "x_method", "httpMethod", "$http", "%5Fmethods", "%24httpMethods", "q", "max_tokens", "%20", "a%2Fb"}
	badKeys := []string{"%zz", "%", "%4", "a%g1", "%5Fmethod%"}
	goodValues := []string{"", "1", "%20", "a+b", "%2B", "DELETE", "%5Fmethod", "x%3Dy"}
	badValues := []string{"%zz", "%", "%4", "%G1", "a%"}
	var rawOverride, escOverride, semiOverride, badKey, badValue, forwardedQuery int

	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(0, 6).Draw(rt, "pair count")
		var q strings.Builder
		for i := 0; i < n; i++ {
			if i > 0 || rapid.Bool().Draw(rt, "leading separator") {
				q.WriteString(rapid.SampledFrom([]string{"&", ";", "&&", ";&"}).Draw(rt, "separator"))
			}
			var key string
			switch rapid.IntRange(0, 3).Draw(rt, "key kind") {
			case 0:
				key = rapid.SampledFrom(overrideKeys).Draw(rt, "override key")
			case 1, 2:
				key = rapid.SampledFrom(plainKeys).Draw(rt, "plain key")
			default:
				key = rapid.SampledFrom(badKeys).Draw(rt, "bad key")
			}
			q.WriteString(key)
			switch rapid.IntRange(0, 3).Draw(rt, "value kind") {
			case 0:
			case 1, 2:
				q.WriteString("=" + rapid.SampledFrom(goodValues).Draw(rt, "value"))
			default:
				q.WriteString("=" + rapid.SampledFrom(badValues).Draw(rt, "bad value"))
			}
		}
		if rapid.Bool().Draw(rt, "trailing separator") {
			q.WriteString(";")
		}
		raw := q.String()

		// The model.
		var override, rawHit, escHit, bad, badK, badV bool
		for _, pair := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' }) {
			k, v, _ := strings.Cut(pair, "=")
			lk := strings.ToLower(k)
			if lk == "_method" || lk == "$httpmethod" {
				override, rawHit = true, true
			}
			dk, okK := pctDecode(strings.ReplaceAll(k, "+", " "))
			if !okK {
				bad, badK = true, true
			} else if l := strings.ToLower(dk); l == "_method" || l == "$httpmethod" {
				override = true
				if strings.ToLower(k) != l {
					escHit = true
				}
			}
			if _, okV := pctDecode(strings.ReplaceAll(v, "+", " ")); !okV {
				bad, badV = true, true
			}
		}

		h, handler := rig.fresh(t, permit)
		req := &http.Request{Method: "GET", URL: &url.URL{Path: "/provider/modelco/x", RawQuery: raw}, Header: http.Header{}, Body: http.NoBody, Host: "guest"}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)

		if !override && !bad {
			got, ok := rig.Mock.Last()
			if res.Code != http.StatusOK || !ok || rig.Mock.Count() != 1 || got.RawQuery != raw || h.Events.Len() != 0 {
				rt.Fatalf("query %q: status %d, upstream requests %d, upstream query %q; want 200, 1 and the same query", raw, res.Code, rig.Mock.Count(), got.RawQuery)
			}
			if raw != "" {
				forwardedQuery++
			}
			return
		}
		if rawHit {
			rawOverride++
			if strings.Contains(raw, ";") {
				semiOverride++
			}
		}
		if escHit {
			escOverride++
		}
		if badK {
			badKey++
		}
		if badV {
			badValue++
		}
		if res.Code != http.StatusBadRequest {
			rt.Fatalf("query %q: status %d, want 400", raw, res.Code)
		}
		oneDeny(rt, h, componentFactotum, "/provider/modelco/x")
		if rig.Mock.Count() != 0 || rig.Dial.Count() != 0 || h.Secrets.Count() != 0 {
			rt.Fatalf("query %q: refused, but upstream requests %d, dials %d, secret calls %d", raw, rig.Mock.Count(), rig.Dial.Count(), h.Secrets.Count())
		}
	})
	if rawOverride == 0 || escOverride == 0 || semiOverride == 0 || badKey == 0 || badValue == 0 || forwardedQuery == 0 {
		vacuous(t, "vacuous run: raw override %d, escaped override %d, ';' override %d, bad key %d, bad value %d, forwarded queries %d",
			rawOverride, escOverride, semiOverride, badKey, badValue, forwardedQuery)
	}
}
