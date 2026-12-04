package egress

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"airlock/internal/policy"
)

// Tests of factotum.go: the checks that decide whether a request may use a provider credential (Requirements 11 to
// 14.5). Forwarding, header handling and the redaction of error bodies are tested in factotum_proxy_test.go and
// redact_test.go.
//
// Every refusal row asserts the status, one Deny_Event (component factotum, target the decoded path, a fixed reason),
// zero requests at the Mock_Upstream and zero Secret_Func calls (except the rows of Requirement 14.5, which are about
// the secret), and each row has a control: the same request with the refusing condition removed, which the upstream
// receives (Requirement 31.3).

// factotumFixture is a Handler with a TLS Mock_Upstream behind the two provider hosts of testPermit.
type factotumFixture struct {
	h       *egressHarness
	handler http.Handler
	mock    *mockUpstream
	rec     *dialRecorder
}

func newFactotumFixture(t *testing.T, opts ...configOption) *factotumFixture {
	t.Helper()
	h := newEgressTestConfig(t, testPermit(t), opts...)
	mock := newTLSMockUpstream(t)
	rec := useDial(t, map[string]string{
		testHostModelCo + ":443":  mock.Addr(),
		testHostBearerCo + ":443": mock.Addr(),
	})
	return &factotumFixture{h: h, handler: h.Handler(), mock: mock, rec: rec}
}

// send runs req through the Handler.
func (f *factotumFixture) send(t *testing.T, req *http.Request) *serveResult {
	t.Helper()
	return serve(t, f.handler, req)
}

// newGuestRequest builds a request the way net/http's server hands it to the Handler: an origin-form target and no URL
// host. header holds name and value pairs.
func newGuestRequest(method, target string, header ...string) *http.Request {
	req := httptest.NewRequest(method, target, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return req
}

// factotumRow is one refusal row of the decision table.
type factotumRow struct {
	name    string
	req     *http.Request
	status  int
	target  string // the decoded path, as the event names it
	detail  string
	control *http.Request // the same request with the refusing condition removed
	opts    []configOption
}

const (
	fModel   = "/provider/modelco/"
	fControl = "/provider/modelco/v1/messages"
)

func factotumRows() []factotumRow {
	ok := func() *http.Request { return newGuestRequest(http.MethodGet, fControl) }
	rows := []factotumRow{
		// Requirement 11.2: no route.
		{name: "no route", req: newGuestRequest("GET", "/other/x"), status: 404, target: "/other/x", detail: reasonFactotumNoRoute, control: ok()},
		{name: "root path", req: newGuestRequest("GET", "/"), status: 404, target: "/", detail: reasonFactotumNoRoute, control: ok()},
		{name: "prefix without its trailing slash", req: newGuestRequest("GET", "/provider/modelco"), status: 404, target: "/provider/modelco", detail: reasonFactotumNoRoute, control: ok()},
		{name: "prefix in upper case", req: newGuestRequest("GET", "/PROVIDER/modelco/x"), status: 404, target: "/PROVIDER/modelco/x", detail: reasonFactotumNoRoute, control: ok()},
		{name: "prefix with a doubled slash", req: newGuestRequest("GET", "/provider//modelco/x"), status: 404, target: "/provider//modelco/x", detail: reasonFactotumNoRoute, control: ok()},
		{name: "encoded dot in the prefix", req: newGuestRequest("GET", "/provider/modelco%2E/x"), status: 404, target: "/provider/modelco./x", detail: reasonFactotumNoRoute, control: ok()},
		{name: "package path while the cache is off", req: newGuestRequest("GET", "/pkg/npm/left-pad"), status: 404, target: "/pkg/npm/left-pad", detail: reasonFactotumNoRoute, control: ok()},
		{name: "mcp-like path under another name", req: newGuestRequest("GET", "/mcpx"), status: 404, target: "/mcpx", detail: reasonFactotumNoRoute, control: ok()},

		// Requirement 11.3: a dot segment in Route_Rest, after decoding.
		{name: "dot dot", req: newGuestRequest("GET", fModel+".."), status: 404, target: "/provider/modelco/..", detail: reasonFactotumDotSegment, control: ok()},
		{name: "dot dot with a slash", req: newGuestRequest("GET", fModel+"../x"), status: 404, target: "/provider/modelco/../x", detail: reasonFactotumDotSegment, control: ok()},
		{name: "encoded dot dot", req: newGuestRequest("GET", fModel+"%2e%2e"), status: 404, target: "/provider/modelco/..", detail: reasonFactotumDotSegment, control: ok()},
		{name: "encoded dot dot in upper case", req: newGuestRequest("GET", fModel+"%2E%2E"), status: 404, target: "/provider/modelco/..", detail: reasonFactotumDotSegment, control: ok()},
		{name: "dot dot in the middle", req: newGuestRequest("GET", fModel+"a/%2e%2e/b"), status: 404, target: "/provider/modelco/a/../b", detail: reasonFactotumDotSegment, control: ok()},
		{name: "mixed encoded dot dot", req: newGuestRequest("GET", fModel+".%2e/x"), status: 404, target: "/provider/modelco/../x", detail: reasonFactotumDotSegment, control: ok()},
		{name: "single dot", req: newGuestRequest("GET", fModel+"./x"), status: 404, target: "/provider/modelco/./x", detail: reasonFactotumDotSegment, control: ok()},
		{name: "encoded slash around dot dot", req: newGuestRequest("GET", fModel+"a%2f..%2fb"), status: 404, target: "/provider/modelco/a/../b", detail: reasonFactotumDotSegment, control: ok()},
		{name: "trailing dot dot", req: newGuestRequest("GET", fModel+"a/.."), status: 404, target: "/provider/modelco/a/..", detail: reasonFactotumDotSegment, control: ok()},

		// Requirement 12.1: the method.
		{name: "PUT", req: newGuestRequest("PUT", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
		{name: "DELETE", req: newGuestRequest("DELETE", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
		{name: "PATCH", req: newGuestRequest("PATCH", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
		{name: "OPTIONS", req: newGuestRequest("OPTIONS", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
		{name: "TRACE", req: newGuestRequest("TRACE", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
		{name: "lower case get", req: newGuestRequest("get", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
		{name: "lower case post", req: newGuestRequest("post", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
		{name: "an extension method", req: newGuestRequest("PROPFIND", fControl), status: 405, target: fControl, detail: reasonFactotumMethod, control: ok()},
	}

	// Requirement 12.2: method override headers, whatever the value.
	for _, h := range []string{
		"X-HTTP-Method-Override", "x_http_method_override", "X-Method", "X-HTTP-Method", "Foo-Method-Override-Bar",
		"METHOD-OVERRIDE", "X_Method_Override", "x-method-override", "Pre_Method-Override",
	} {
		rows = append(rows, factotumRow{
			name: "override header " + h, req: newGuestRequest("GET", fControl, h, "DELETE"), status: 400, target: fControl,
			detail: reasonFactotumOverrideHeader, control: newGuestRequest("GET", fControl, "X-Methods", "DELETE"),
		})
	}
	rows = append(rows, factotumRow{
		name: "override header with a harmless value", req: newGuestRequest("POST", fControl, "X-HTTP-Method-Override", "POST"),
		status: 400, target: fControl, detail: reasonFactotumOverrideHeader, control: newGuestRequest("POST", fControl),
	})

	// Requirements 12.3 and 12.4: override parameters and bad escapes in the query.
	for _, q := range []string{
		"_method=DELETE", "%5Fmethod=DELETE", "%5fMETHOD=DELETE", "$httpMethod=PUT", "%24httpMethod=PUT", "$HTTPMETHOD=PUT",
		"a=1;_method=DELETE", "_method=DELETE;a=1", "a=1&_method=DELETE", "_method", "_Method=", "a=1;;_method=x",
	} {
		rows = append(rows, factotumRow{
			name: "override parameter " + q, req: newGuestRequest("GET", fControl+"?"+q), status: 400, target: fControl,
			detail: reasonFactotumOverrideParam, control: newGuestRequest("GET", fControl+"?a=1;b=2&c=%20"),
		})
	}
	for _, q := range []string{"%zz", "a=%zz", "%zz=1", "a=1;b=%zz", "a=%", "a=%4", "a=1&b=%g1"} {
		rows = append(rows, factotumRow{
			name: "query that does not unescape " + q, req: newGuestRequest("GET", fControl+"?"+q), status: 400, target: fControl,
			detail: reasonFactotumBadQuery, control: newGuestRequest("GET", fControl+"?a=1;b=2&c=%20"),
		})
	}
	return rows
}

// TestFactotumRefusals is the decision table for the order of Requirements 11 to 13. Each row is refused with its
// status and one event, no Secret_Func call and no upstream request, and its control is forwarded.
func TestFactotumRefusals(t *testing.T) {
	for _, row := range factotumRows() {
		t.Run(row.name, func(t *testing.T) {
			f := newFactotumFixture(t, row.opts...)
			res := f.send(t, row.req)
			if res.Code != row.status {
				t.Fatalf("status %d, want %d", res.Code, row.status)
			}
			ev := f.h.RequireOneDeny(t, componentFactotum, row.target)
			if ev.Detail != row.detail {
				t.Errorf("event detail %q, want %q", ev.Detail, row.detail)
			}
			if f.mock.Count() != 0 || f.rec.Count() != 0 || f.mock.Conns() != 0 {
				t.Errorf("upstream requests %d, dials %d, connections %d; want 0, 0, 0", f.mock.Count(), f.rec.Count(), f.mock.Conns())
			}
			if f.h.Secrets.Count() != 0 {
				t.Errorf("Secret_Func was called %d times, want 0: %v", f.h.Secrets.Count(), f.h.Secrets.Calls())
			}

			// The control.
			f.h.Events.Reset()
			res = f.send(t, row.control)
			if res.Code != http.StatusOK || f.mock.Count() != 1 {
				t.Fatalf("control: status %d, upstream requests %d; want 200 and 1", res.Code, f.mock.Count())
			}
			if f.h.Events.Len() != 0 {
				t.Errorf("control: events %+v, want none", f.h.Events.Events())
			}
		})
	}
}

// TestFactotumCheckOrder shows the order of the checks for a request that fails several of them: the first check that
// fails decides the status.
func TestFactotumCheckOrder(t *testing.T) {
	restrict := withProviderPathPrefixes(map[string][]string{"modelco": {"v1/"}})
	tests := []struct {
		name   string
		req    *http.Request
		status int
		detail string
	}{
		{"no route before a dot segment and a bad method", newGuestRequest("PUT", "/other/../x"), 404, reasonFactotumNoRoute},
		{"dot segment before the method", newGuestRequest("PUT", fModel+"../x"), 404, reasonFactotumDotSegment},
		{"method before the override header", newGuestRequest("PUT", fControl, "X-Method", "x"), 405, reasonFactotumMethod},
		{"override header before the query", newGuestRequest("GET", fControl+"?_method=x", "X-Method", "x"), 400, reasonFactotumOverrideHeader},
		{"override parameter before the restriction", newGuestRequest("GET", fModel+"v2/x?_method=x"), 400, reasonFactotumOverrideParam},
		{"method before the restriction", newGuestRequest("PUT", fModel+"v2/x"), 405, reasonFactotumMethod},
		{"restriction before the secret", newGuestRequest("GET", fModel+"v2/x"), 403, reasonFactotumPathRestricted},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFactotumFixture(t, restrict)
			// The secret would fail, so a check that ran after it would show as 502.
			f.h.Secrets.SetErr(testCredModelCo, errors.New("egress test: secret failure"))
			res := f.send(t, tc.req)
			if res.Code != tc.status {
				t.Fatalf("status %d, want %d", res.Code, tc.status)
			}
			if ev := f.h.RequireOneDeny(t, componentFactotum, tc.req.URL.Path); ev.Detail != tc.detail {
				t.Errorf("event detail %q, want %q", ev.Detail, tc.detail)
			}
			if f.h.Secrets.Count() != 0 || f.rec.Count() != 0 {
				t.Errorf("Secret_Func calls %d, dials %d; want 0, 0", f.h.Secrets.Count(), f.rec.Count())
			}
		})
	}
}

// TestFactotumPathRestriction shows Requirement 13: a route with a Path_Restriction forwards only a Route_Rest that
// begins with one of its entries, a route without one forwards every path, and the restriction is keyed by the
// provider name.
func TestFactotumPathRestriction(t *testing.T) {
	restrict := withProviderPathPrefixes(map[string][]string{"modelco": {"v1/messages", "v1/models"}})
	f := newFactotumFixture(t, restrict)

	for _, rest := range []string{"v1/messages", "v1/messages/batch", "v1/models", "v1/models/x"} {
		f.h.Events.Reset()
		f.mock.Reset()
		if res := f.send(t, newGuestRequest("GET", fModel+rest)); res.Code != http.StatusOK || f.mock.Count() != 1 {
			t.Errorf("allowed path %q: status %d, upstream requests %d", rest, res.Code, f.mock.Count())
		}
	}
	for _, rest := range []string{"v2/messages", "v1/message", "V1/messages", "/v1/messages", "x/v1/messages", ""} {
		f.h.Events.Reset()
		f.mock.Reset()
		f.h.Secrets.Reset()
		res := f.send(t, newGuestRequest("GET", fModel+rest))
		if res.Code != http.StatusForbidden || f.mock.Count() != 0 || f.h.Secrets.Count() != 0 {
			t.Errorf("path %q outside the restriction: status %d, upstream requests %d, secret calls %d; want 403, 0, 0",
				rest, res.Code, f.mock.Count(), f.h.Secrets.Count())
		}
		f.h.RequireOneDeny(t, componentFactotum, fModel+rest)
	}

	// Controls: another provider has no restriction here, and an empty entry list restricts nothing.
	f.h.Events.Reset()
	f.mock.Reset()
	if res := f.send(t, newGuestRequest("GET", "/provider/bearerco/anything")); res.Code != http.StatusOK || f.mock.Count() != 1 {
		t.Errorf("a provider without a restriction: status %d, upstream requests %d", res.Code, f.mock.Count())
	}
	empty := newFactotumFixture(t, withProviderPathPrefixes(map[string][]string{"modelco": {}}))
	if res := empty.send(t, newGuestRequest("GET", fModel+"anything")); res.Code != http.StatusOK {
		t.Errorf("an empty restriction list: status %d, want 200", res.Code)
	}
	nilMap := newFactotumFixture(t)
	if res := nilMap.send(t, newGuestRequest("GET", fModel+"anything")); res.Code != http.StatusOK {
		t.Errorf("no restriction map: status %d, want 200", res.Code)
	}
}

// TestFactotumPrivateRestrictionCopy shows that the Handler holds its own copy of Config.ProviderPathPrefixes: a
// change that the caller makes to the map after New changes nothing (Requirement 2.3).
func TestFactotumPrivateRestrictionCopy(t *testing.T) {
	prefixes := map[string][]string{"modelco": {"v1/"}}
	f := newFactotumFixture(t, withProviderPathPrefixes(prefixes))
	prefixes["modelco"][0] = "v2/"
	prefixes["modelco"] = append(prefixes["modelco"], "")
	if res := f.send(t, newGuestRequest("GET", fModel+"v2/x")); res.Code != http.StatusForbidden {
		t.Errorf("v2/x after the caller edited its map: status %d, want 403", res.Code)
	}
	if res := f.send(t, newGuestRequest("GET", fModel+"v1/x")); res.Code != http.StatusOK {
		t.Errorf("v1/x after the caller edited its map: status %d, want 200", res.Code)
	}
}

// TestFactotumPkgPathIsNotAPackageRequest shows Requirement 4.5 as Factotum sees it: with the package proxy on in the
// agent phase, /pkg/x reaches Factotum and gets 404, and nothing is sent upstream.
func TestFactotumPkgPathIsNotAPackageRequest(t *testing.T) {
	f := newFactotumFixture(t, withPhase(policy.AgentCode), withPkgProxy(true))
	res := f.send(t, newGuestRequest("GET", "/pkg/npm/left-pad"))
	if res.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", res.Code)
	}
	if ev := f.h.RequireOneDeny(t, componentFactotum, "/pkg/npm/left-pad"); ev.Detail != reasonFactotumNoRoute {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonFactotumNoRoute)
	}
	if f.mock.Count() != 0 || f.h.Secrets.Count() != 0 {
		t.Errorf("upstream requests %d, secret calls %d; want 0, 0", f.mock.Count(), f.h.Secrets.Count())
	}

	// The control: with the package proxy active the same path is served by the package branch, which is not Factotum.
	// The path names no package kind, so the package branch refuses it before it opens a connection.
	active := newFactotumFixture(t, withPkgProxy(true))
	active.send(t, newGuestRequest("GET", "/pkg/nokind/left-pad"))
	if ev := active.h.RequireOneDeny(t, componentPkg, "/pkg/nokind/left-pad"); ev.Detail == reasonFactotumNoRoute {
		t.Errorf("an active package proxy sent /pkg/ to Factotum: %+v", ev)
	}
}

// TestFactotumSecretFailures shows Requirement 14.5: a secret that cannot be used gives 502, no upstream connection and
// an event that names the Credential_Reference and carries neither the error text nor the secret. Each row has a
// control with a good secret.
func TestFactotumSecretFailures(t *testing.T) {
	const leak = "tsv-error-text-marker"
	tests := []struct {
		name   string
		secret func(ref string) (string, error)
		calls  int // Secret_Func calls that the request is expected to make
	}{
		{"error", func(string) (string, error) { return "", errors.New("egress test: " + leak) }, 1},
		{"error with a value", func(string) (string, error) { return "tsv-with-error", errors.New(leak) }, 1},
		{"empty value", func(string) (string, error) { return "", nil }, 1},
		{"newline in the value", func(string) (string, error) { return "tsv-a\nb", nil }, 1},
		{"carriage return in the value", func(string) (string, error) { return "tsv-a\rb", nil }, 1},
		{"NUL in the value", func(string) (string, error) { return "tsv-a\x00b", nil }, 1},
		{"DEL in the value", func(string) (string, error) { return "tsv-a\x7fb", nil }, 1},
		{"tab in the value", func(string) (string, error) { return "tsv-a\tb", nil }, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFactotumFixture(t, withSecretFunc(tc.secret))
			res := f.send(t, newGuestRequest("GET", fControl))
			if res.Code != http.StatusBadGateway {
				t.Fatalf("status %d, want 502", res.Code)
			}
			ev := f.h.RequireOneDeny(t, componentFactotum, fControl)
			if ev.Detail != reasonFactotumCredential+testCredModelCo {
				t.Errorf("event detail %q, want the reference %q", ev.Detail, testCredModelCo)
			}
			for _, text := range []string{leak, "tsv-with-error", "tsv-a"} {
				if strings.Contains(ev.Detail, text) || strings.Contains(res.Body.String(), text) {
					t.Errorf("the event or the response holds %q: %+v %q", text, ev, res.Body.String())
				}
			}
			if f.h.Secrets.Count() != tc.calls {
				t.Errorf("Secret_Func calls %d, want %d", f.h.Secrets.Count(), tc.calls)
			}
			if f.mock.Count() != 0 || f.rec.Count() != 0 {
				t.Errorf("upstream requests %d, dials %d; want 0, 0", f.mock.Count(), f.rec.Count())
			}

			// The failure is not cached: with a good secret the next request is forwarded.
			f.h.Secrets.SetFunc(func(string) (string, error) { return "tsv-good", nil })
			f.h.Events.Reset()
			if res := f.send(t, newGuestRequest("GET", fControl)); res.Code != http.StatusOK || f.mock.Count() != 1 {
				t.Fatalf("control: status %d, upstream requests %d; want 200 and 1", res.Code, f.mock.Count())
			}
		})
	}
}

// TestFactotumEmptyCredential shows the other half of Requirement 14.5: a route with an empty Credential gives 502 with
// no Secret_Func call and no upstream connection. policy.Parse never produces such a route, so the test sets the field
// on the Handler's own copy.
func TestFactotumEmptyCredential(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newTLSMockUpstream(t)
	rec := useDial(t, map[string]string{testHostModelCo + ":443": mock.Addr()})
	concrete := h.Concrete()
	// Rebuild the branch from the edited route list.
	concrete.providers[0].Credential = ""
	concrete.factotum = newFactotumBranch(concrete)
	handler := h.Wrap(concrete)

	res := serve(t, handler, newGuestRequest("GET", fControl))
	if res.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", res.Code)
	}
	if ev := h.RequireOneDeny(t, componentFactotum, fControl); ev.Detail != reasonFactotumCredential {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonFactotumCredential)
	}
	if h.Secrets.Count() != 0 || mock.Count() != 0 || rec.Count() != 0 {
		t.Errorf("Secret_Func calls %d, upstream requests %d, dials %d; want 0, 0, 0", h.Secrets.Count(), mock.Count(), rec.Count())
	}

	// The control: the other route, which has a credential, is served by the same Handler.
	h.Events.Reset()
	useDial(t, map[string]string{testHostBearerCo + ":443": mock.Addr()})
	if res := serve(t, handler, newGuestRequest("GET", "/provider/bearerco/x")); res.Code != http.StatusOK {
		t.Fatalf("control: status %d, want 200", res.Code)
	}
}

// TestFactotumUpstreamURL shows Requirement 11.4: the guest's query string goes through unchanged, the path of the
// Upstream is joined to Route_Rest, and only the host of the matched Upstream is dialed.
func TestFactotumUpstreamURL(t *testing.T) {
	tests := []struct {
		name         string
		target       string
		wantHost     string // the host that the Handler dials
		wantPath     string // decoded
		wantEscaped  string
		wantRawQuery string
	}{
		{"upstream without a path", "/provider/modelco/v1/messages", testHostModelCo, "/v1/messages", "/v1/messages", ""},
		{"upstream path joined to the rest", "/provider/bearerco/messages", testHostBearerCo, "/v1/messages", "/v1/messages", ""},
		{"empty rest", "/provider/bearerco/", testHostBearerCo, "/v1/", "/v1/", ""},
		{"query unchanged", "/provider/modelco/x?a=1&b=%20c&d", testHostModelCo, "/x", "/x", "a=1&b=%20c&d"},
		{"query with semicolons unchanged", "/provider/modelco/x?a=1;b=2&c=%2B", testHostModelCo, "/x", "/x", "a=1;b=2&c=%2B"},
		{"empty query marker", "/provider/modelco/x?", testHostModelCo, "/x", "/x", ""},
		{"encoded slash becomes a slash", "/provider/modelco/a%2Fb", testHostModelCo, "/a/b", "/a/b", ""},
		{"encoded percent stays encoded", "/provider/modelco/a%252Fb", testHostModelCo, "/a%2Fb", "/a%252Fb", ""},
		{"encoded space", "/provider/modelco/a%20b", testHostModelCo, "/a b", "/a%20b", ""},
		{"dots inside a segment", "/provider/modelco/a..b/.c", testHostModelCo, "/a..b/.c", "/a..b/.c", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFactotumFixture(t)
			res := f.send(t, newGuestRequest("GET", tc.target))
			if res.Code != http.StatusOK {
				t.Fatalf("status %d, want 200", res.Code)
			}
			got, ok := f.mock.Last()
			if !ok || f.mock.Count() != 1 {
				t.Fatalf("upstream requests %d, want 1", f.mock.Count())
			}
			if got.Path != tc.wantPath || got.EscapedPath != tc.wantEscaped || got.RawQuery != tc.wantRawQuery {
				t.Errorf("upstream saw path %q (escaped %q) query %q; want %q (%q) %q",
					got.Path, got.EscapedPath, got.RawQuery, tc.wantPath, tc.wantEscaped, tc.wantRawQuery)
			}
			if addrs := f.rec.Addrs(); len(addrs) != 1 || addrs[0] != tc.wantHost+":443" {
				t.Errorf("dialed %v, want exactly [%s:443]", addrs, tc.wantHost)
			}
			if got.Host != tc.wantHost {
				t.Errorf("upstream Host %q, want %q", got.Host, tc.wantHost)
			}
		})
	}
}

// TestFactotumLongestPrefixWins shows Requirement 11.1 with a permit whose two providers have nested prefixes: the
// longest byte-exact prefix decides, and each goes to its own host with its own credential.
func TestFactotumLongestPrefixWins(t *testing.T) {
	doc := strings.Replace(testPermitTOML, `[[mcp]]`, `[[egress.providers]]
name = "deep"
prefix = "/provider/modelco/deep/"
upstream = "https://api.bearerco.test.example/deep/"
auth_header = "authorization"
auth_scheme = "Bearer"
credential = "env:AIRLOCK_DEEP"

[[mcp]]`, 1)
	h := newEgressTestConfig(t, mustPermit(t, doc))
	mock := newTLSMockUpstream(t)
	rec := useDial(t, map[string]string{testHostModelCo + ":443": mock.Addr(), testHostBearerCo + ":443": mock.Addr()})

	serve(t, h.Handler(), newGuestRequest("GET", "/provider/modelco/deep/x"))
	serve(t, h.Handler(), newGuestRequest("GET", "/provider/modelco/shallow/x"))
	reqs := mock.Requests()
	if len(reqs) != 2 {
		t.Fatalf("upstream requests %d, want 2", len(reqs))
	}
	if reqs[0].Host != testHostBearerCo || reqs[0].Path != "/deep/x" || reqs[0].Header.Get("Authorization") != "Bearer "+testSecretValue("env:AIRLOCK_DEEP") {
		t.Errorf("the nested prefix was not chosen: host %q path %q authorization %q", reqs[0].Host, reqs[0].Path, reqs[0].Header.Get("Authorization"))
	}
	if reqs[1].Host != testHostModelCo || reqs[1].Path != "/shallow/x" || reqs[1].Header.Get("X-Api-Key") != testSecretValue(testCredModelCo) {
		t.Errorf("the shorter prefix was not chosen: host %q path %q key %q", reqs[1].Host, reqs[1].Path, reqs[1].Header.Get("X-Api-Key"))
	}
	if addrs := rec.Addrs(); len(addrs) != 2 || addrs[0] != testHostBearerCo+":443" || addrs[1] != testHostModelCo+":443" {
		t.Errorf("dialed %v", addrs)
	}
}

// TestFactotumTargetIsTruncated shows Requirement 2.10 for the target of a Factotum refusal: a path of 4,096 bytes
// enters the event as at most 128 bytes.
func TestFactotumTargetIsTruncated(t *testing.T) {
	f := newFactotumFixture(t)
	path := "/other/" + strings.Repeat("é", 2048)
	res := f.send(t, newGuestRequest("GET", path))
	if res.Code != http.StatusNotFound {
		t.Fatalf("status %d, want 404", res.Code)
	}
	evs := f.h.Events.Events()
	if len(evs) != 1 || len(evs[0].Target) > maxEventFieldBytes || !strings.HasPrefix(path, evs[0].Target) {
		t.Fatalf("events %+v, want one event with a target of at most %d bytes that starts the path", evs, maxEventFieldBytes)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The pure helpers
// ---------------------------------------------------------------------------------------------------------------

func TestMatchProvider(t *testing.T) {
	routes := []policy.ProviderRoute{
		{Provider: "a", Prefix: "/p/"},
		{Provider: "b", Prefix: "/p/long/"},
		{Provider: "c", Prefix: "/q/"},
	}
	tests := []struct {
		path string
		want int // -1: no match
		rest string
	}{
		{"/p/x", 0, "x"},
		{"/p/", 0, ""},
		{"/p/long/x", 1, "x"},
		{"/p/long/", 1, ""},
		{"/p/lon/x", 0, "lon/x"},
		{"/p/longer", 0, "longer"},
		{"/q/y/z", 2, "y/z"},
		{"/p", -1, ""},
		{"/P/x", -1, ""},
		{"p/x", -1, ""},
		{"/pp/x", -1, ""},
		{"", -1, ""},
	}
	for _, tc := range tests {
		idx, rest, ok := matchProvider(routes, tc.path)
		if tc.want < 0 {
			if ok {
				t.Errorf("matchProvider(%q) matched route %d", tc.path, idx)
			}
			continue
		}
		if !ok || idx != tc.want || rest != tc.rest {
			t.Errorf("matchProvider(%q) = %d, %q, %v; want %d, %q", tc.path, idx, rest, ok, tc.want, tc.rest)
		}
	}
	// The order of the list does not matter.
	rev := []policy.ProviderRoute{routes[2], routes[1], routes[0]}
	if idx, _, _ := matchProvider(rev, "/p/long/x"); rev[idx].Provider != "b" {
		t.Errorf("a reversed list chose %q", rev[idx].Provider)
	}
	if _, _, ok := matchProvider(nil, "/p/x"); ok {
		t.Error("an empty list matched")
	}
}

func TestHasDotSegment(t *testing.T) {
	for rest, want := range map[string]bool{
		"": false, "a": false, "a/b": false, ".": true, "..": true, "a/..": true, "../a": true, "a/./b": true,
		"...": false, "a..": false, "..a": false, ".a": false, "a.": false, "a/.../b": false, "a//b": false, "/..": true, "a/../": true,
		".%2e": false, // the argument is already decoded
	} {
		if got := hasDotSegment(rest); got != want {
			t.Errorf("hasDotSegment(%q) = %v, want %v", rest, got, want)
		}
	}
}

func TestIsMethodOverrideHeader(t *testing.T) {
	for name, want := range map[string]bool{
		"X-HTTP-Method-Override": true, "x-http-method-override": true, "X_HTTP_METHOD_OVERRIDE": true,
		"X-Method-Override": true, "Method-Override": true, "Foo-Method-Override": true, "Method-Override-Foo": true,
		"FooMethod-OverrideBar": true, "x_method_override": true, "X-HTTP-Method": true, "x_http_method": true,
		"X-Method": true, "X_METHOD": true,
		"Method": false, "X-Methods": false, "X-HTTP-Methods": false, "X-Http": false, "Override": false, "Method-Overrid": false,
		"Methodoverride": false, "Method Override": false, "Method.Override": false, "Accept": false, "": false,
		"X-Method-Name": false, "Y-X-Method": false, "X-HTTP-Method-X": false,
	} {
		if got := isMethodOverrideHeader(name); got != want {
			t.Errorf("isMethodOverrideHeader(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestScanQuery(t *testing.T) {
	for q, want := range map[string]queryVerdict{
		"":                queryOK,
		"a=1":             queryOK,
		"a=1&b=2":         queryOK,
		"a=1;b=2":         queryOK,
		"a=%20&b=%2B":     queryOK,
		"a=1&&b=2":        queryOK,
		";;&&":            queryOK,
		"method=x":        queryOK,
		"_methods=x":      queryOK,
		"x_method=x":      queryOK,
		"a=_method":       queryOK,
		"a=%24httpMethod": queryOK,
		"httpMethod=x":    queryOK,
		"_method=x":       queryOverride,
		"_METHOD=x":       queryOverride,
		"%5fMethod=x":     queryOverride,
		"$httpmethod=x":   queryOverride,
		"%24HTTPMETHOD=x": queryOverride,
		"a=1;_method=x":   queryOverride,
		"a=1&$httpMethod": queryOverride,
		"_method":         queryOverride,
		"_method=%zz":     queryOverride, // the override is found before the bad escape matters
		"%zz=1&_method=x": queryOverride,
		"a=%zz&_method=x": queryOverride,
		"%zz":             queryBadEscape,
		"a=%zz":           queryBadEscape,
		"a=1;b=%":         queryBadEscape,
		"a=%4":            queryBadEscape,
		"%=1":             queryBadEscape,
		"a=1&b=%g1&c=2":   queryBadEscape,
	} {
		if got := scanQuery(q); got != want {
			t.Errorf("scanQuery(%q) = %v, want %v", q, got, want)
		}
	}
}

func TestPathAllowed(t *testing.T) {
	tests := []struct {
		rest     string
		prefixes []string
		want     bool
	}{
		{"v1/x", nil, true},
		{"v1/x", []string{}, true},
		{"", nil, true},
		{"v1/x", []string{"v1/"}, true},
		{"v1/x", []string{"v2/", "v1/"}, true},
		{"v1/x", []string{"v2/"}, false},
		{"V1/x", []string{"v1/"}, false},
		{"v1", []string{"v1/"}, false},
		{"", []string{"v1/"}, false},
		{"anything", []string{""}, true},
		{"/v1/x", []string{"v1/"}, false},
	}
	for _, tc := range tests {
		if got := pathAllowed(tc.rest, tc.prefixes); got != tc.want {
			t.Errorf("pathAllowed(%q, %q) = %v, want %v", tc.rest, tc.prefixes, got, tc.want)
		}
	}
}

func TestJoinUpstreamPath(t *testing.T) {
	for _, tc := range []struct{ upstream, rest, want string }{
		{"/", "v1/x", "/v1/x"},
		{"/v1/", "messages", "/v1/messages"},
		{"", "v1/x", "/v1/x"},
		{"", "", "/"},
		{"/v1", "messages", "/v1messages"}, // concatenation, with no path.Clean (Requirement 11.4)
		{"/v1/", "", "/v1/"},
		{"/a/./b/", "../c", "/a/./b/../c"}, // never cleaned; the dot checks ran on Route_Rest before this
	} {
		if got := joinUpstreamPath(tc.upstream, tc.rest); got != tc.want {
			t.Errorf("joinUpstreamPath(%q, %q) = %q, want %q", tc.upstream, tc.rest, got, tc.want)
		}
	}
}
