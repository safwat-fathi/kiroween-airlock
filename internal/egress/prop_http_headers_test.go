package egress

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 14: Plain-HTTP header stripping
//
// For any generated set of request headers, including Proxy-Authorization, every Proxy-* name and every hop-by-hop
// header name, the request that a Mock_Upstream receives through the plain-HTTP proxy holds none of them.
//
// Each iteration builds a request by hand, so that header names keep the letter case the generator gave them, and
// sends it through a Handler that was built once. The set holds Proxy-* names of any case and length, a drawn subset of
// the hop-by-hop names, a Connection header whose tokens name other headers (which the standard library removes and
// the property checks; those names and Connection itself keep the canonical form that net/http gives every header it
// parses), the Connection tokens upgrade and close, and ordinary headers that must arrive unchanged. The forbidden
// list below is written out in the test from RFC 9110 and Requirement 10.5, and it does not read hopByHopHeaders.
//
// A counter fails the run when no Proxy-* name, no hop-by-hop name and no header named by Connection was sent, and
// the ordinary headers are the control: a Handler that dropped every header would fail on them.
//
// **Validates: Requirements 10.5**

var p14HopByHop = []string{
	"keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade",
}

func TestProp14PlainHTTPHeaderStripping(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newMockUpstream(t)
	useDial(t, map[string]string{"tunnel.test.example:80": mock.Addr()})
	handler := h.Handler()

	var sentProxy, sentHop, sentNamed, sentKeep int

	rapid.Check(t, func(rt *rapid.T) {
		tok := rapid.StringMatching(`[a-z0-9-]{1,10}`)
		val := rapid.StringMatching(`[a-zA-Z0-9]{1,16}`)

		hdr := http.Header{"Accept": {"text/plain"}}
		forbidden := map[string]bool{} // lower case names that the upstream must not see
		keep := map[string]string{}    // canonical names and values that it must see

		for i := range rapid.IntRange(0, 4).Draw(rt, "proxy count") {
			name := caseVariant(rt, "proxy-"+tok.Draw(rt, "proxy token")+fmt.Sprint(i), "proxy name")
			hdr[name] = []string{val.Draw(rt, "proxy value")}
			forbidden[strings.ToLower(name)] = true
			sentProxy++
		}
		for _, name := range p14HopByHop {
			if rapid.Bool().Draw(rt, "send "+name) {
				hdr[caseVariant(rt, name, name)] = []string{val.Draw(rt, "hop value")}
				forbidden[name] = true
				sentHop++
			}
		}
		var connTokens []string
		for i := range rapid.IntRange(0, 3).Draw(rt, "named count") {
			name := "x-named-" + tok.Draw(rt, "named token") + fmt.Sprint(i)
			// The names that Connection lists keep the canonical form that net/http gives every header it parses, which
			// is the form that the standard library's own removal looks up.
			hdr[http.CanonicalHeaderKey(name)] = []string{val.Draw(rt, "named value")}
			connTokens = append(connTokens, caseVariant(rt, name, "named token case"))
			forbidden[name] = true
			sentNamed++
		}
		for _, extra := range []string{"upgrade", "close", "keep-alive"} {
			if rapid.Bool().Draw(rt, "token "+extra) {
				connTokens = append(connTokens, caseVariant(rt, extra, extra))
			}
		}
		if len(connTokens) > 0 {
			hdr["Connection"] = []string{strings.Join(connTokens, ", ")}
		}
		forbidden["connection"] = true
		for i := range rapid.IntRange(0, 4).Draw(rt, "keep count") {
			name := "X-Keep-" + tok.Draw(rt, "keep token") + fmt.Sprint(i)
			v := val.Draw(rt, "keep value")
			hdr[name] = []string{v}
			keep[http.CanonicalHeaderKey(name)] = v
			sentKeep++
		}

		mock.Reset()
		req := directProxyRequest(t, http.MethodGet, "http://tunnel.test.example/p", nil, nil)
		req.Header = hdr
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)
		if res.Code != http.StatusOK {
			rt.Fatalf("status %d, want 200", res.Code)
		}
		got, ok := mock.Last()
		if !ok {
			rt.Fatalf("the mock received no request")
		}
		for name := range got.Header {
			lower := strings.ToLower(name)
			if forbidden[lower] || strings.HasPrefix(lower, "proxy-") {
				rt.Fatalf("the upstream saw %q (sent headers: %v)", name, hdr)
			}
		}
		if got.Header.Get("Accept") != "text/plain" {
			rt.Fatalf("the ordinary header Accept did not arrive: %v", got.Header)
		}
		for name, v := range keep {
			if got.Header.Get(name) != v {
				rt.Fatalf("the ordinary header %s = %q did not arrive: %v", name, v, got.Header)
			}
		}
		if got.Header.Get("Te") != "" || got.Header.Get("Upgrade") != "" {
			rt.Fatalf("Te or Upgrade reached the upstream: %v", got.Header)
		}
	})

	if sentProxy == 0 || sentHop == 0 || sentNamed == 0 || sentKeep == 0 {
		vacuous(t, "vacuous run: Proxy-* %d, hop-by-hop %d, named by Connection %d, ordinary %d", sentProxy, sentHop, sentNamed, sentKeep)
	}
}
