package egress

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"airlock/internal/policy"
)

// Tests of httpproxy.go: plain-HTTP proxying (Requirement 10). Admission rows go through a real server and a raw
// loopback client that writes an absolute-form request, as a guest with HTTP_PROXY set does. Forwarding rows call the
// Handler directly with a request that the test builds, which lets them set a Host field and header names that
// net/http's parser would change.

// rawProxyRequest writes one absolute-form request on a new connection to srv and returns the parsed response with
// its body read. extra holds header lines without the line ending. The Host header is the URL's host unless extra
// names one.
func rawProxyRequest(t testing.TB, srv *httpServer, method, absoluteURL string, extra ...string) (*http.Response, string) {
	t.Helper()
	u, err := url.Parse(absoluteURL)
	if err != nil {
		t.Fatalf("parse %q: %v", absoluteURL, err)
	}
	conn := srv.RawConn(t)
	_ = conn.SetDeadline(time.Now().Add(connectTestTimeout))
	var b strings.Builder
	b.WriteString(method + " " + absoluteURL + " HTTP/1.1\r\n")
	b.WriteString("Host: " + u.Host + "\r\n")
	for _, line := range extra {
		b.WriteString(line + "\r\n")
	}
	b.WriteString("Connection: close\r\n\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		t.Fatalf("write the request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read the response to %s %s: %v", method, absoluteURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the body: %v", err)
	}
	return resp, string(body)
}

// directProxyRequest builds a plain-HTTP proxy request the way net/http's server would hand it to the Handler, with
// the URL in absolute form and headers that the test controls exactly.
func directProxyRequest(t testing.TB, method, absoluteURL string, hdr http.Header, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, absoluteURL, body)
	if err != nil {
		t.Fatalf("build the request %q: %v", absoluteURL, err)
	}
	// NewRequest drops an empty port ("host:" becomes "host"). The server does not, so keep the text as written.
	if u, err := url.Parse(absoluteURL); err == nil {
		req.URL.Host = u.Host
		req.Host = u.Host
	}
	for k, v := range hdr {
		req.Header[k] = v
	}
	return req
}

// plainRefusalRow is one row of the decision table of Requirement 10.
type plainRefusalRow struct {
	name    string
	url     string // the absolute-form request target
	target  string // URL.Host, as the event names it
	detail  string
	control string // the same request with the refusing condition removed
	// pkgProxy is the setting for the refusal, controlPkgProxy for the control.
	pkgProxy, controlPkgProxy bool
}

func plainRefusalRows() []plainRefusalRow {
	const ok = "http://tunnel.test.example/path"
	return []plainRefusalRow{
		{name: "scheme https", url: "https://tunnel.test.example/path", target: "tunnel.test.example", detail: reasonHTTPScheme, control: ok},
		{name: "port 8080", url: "http://tunnel.test.example:8080/path", target: "tunnel.test.example:8080", detail: reasonHTTPPort, control: ok},
		{name: "port 443", url: "http://tunnel.test.example:443/path", target: "tunnel.test.example:443", detail: reasonHTTPPort, control: ok},
		{name: "port with a leading zero", url: "http://tunnel.test.example:080/path", target: "tunnel.test.example:080", detail: reasonHTTPPort, control: ok},
		{name: "empty port", url: "http://tunnel.test.example:/path", target: "tunnel.test.example:", detail: reasonHTTPPort, control: ok},
		{name: "IPv4 literal", url: "http://1.2.3.4/path", target: "1.2.3.4", detail: reasonHostIPLiteral, control: ok},
		{name: "IPv4 literal on port 80", url: "http://1.2.3.4:80/path", target: "1.2.3.4:80", detail: reasonHostIPLiteral, control: ok},
		{name: "IPv4 literal in hexadecimal", url: "http://0x7f.1/path", target: "0x7f.1", detail: reasonHostIPLiteral, control: ok},
		{name: "IPv6 literal", url: "http://[::1]/path", target: "[::1]", detail: reasonHostIPLiteral, control: ok},
		{name: "github.com", url: "http://github.com/path", target: "github.com", detail: reasonHostGitHub, control: ok},
		{name: "a name under github.com", url: "http://api.github.com/path", target: "api.github.com", detail: reasonHostGitHub, control: ok},
		{name: "host that is not allowlisted", url: "http://other.test.example/path", target: "other.test.example", detail: reasonHostNotAllowed, control: ok},
		{name: "a trailing dot", url: "http://tunnel.test.example./path", target: "tunnel.test.example.", detail: reasonHostNotAllowed, control: ok},
		{name: "host of the other phase", url: "http://agent.test.example/path", target: "agent.test.example", detail: reasonHostNotAllowed, control: "http://install.test.example/path"},
		{
			name: "registry host with the package proxy on", url: "http://registry.npm.test.example/path", target: "registry.npm.test.example",
			detail: reasonHostRegistry, pkgProxy: true, control: "http://registry.npm.test.example/path", controlPkgProxy: false,
		},
		{
			name: "registry host in upper case with the package proxy on", url: "http://Registry.NPM.test.example/path", target: "Registry.NPM.test.example",
			detail: reasonHostRegistry, pkgProxy: true, control: "http://Registry.NPM.test.example/path", controlPkgProxy: false,
		},
	}
}

// plainUpstreamRoutes maps every host that a row or its control may dial on port 80 to the mock.
func plainUpstreamRoutes(m *mockUpstream) map[string]string {
	return map[string]string{
		"tunnel.test.example:80":       m.Addr(),
		"install.test.example:80":      m.Addr(),
		"agent.test.example:80":        m.Addr(),
		"registry.npm.test.example:80": m.Addr(),
	}
}

// TestPlainHTTPRefusals is the decision table of Requirement 10 (criteria 1 to 3 and 8). Each row is refused with
// 403, one Deny_Event (component http, target the URL host as the guest wrote it, the fixed reason) and no dial, and
// the Mock_Upstream receives nothing. Each row has a control that removes the refusing condition and is forwarded.
func TestPlainHTTPRefusals(t *testing.T) {
	permit := connectRegistryPermit(t)
	for _, row := range plainRefusalRows() {
		t.Run(row.name, func(t *testing.T) {
			t.Run("over HTTP", func(t *testing.T) {
				h := newEgressTestConfig(t, permit, withPkgProxy(row.pkgProxy))
				mock := newMockUpstream(t)
				rec := useDial(t, plainUpstreamRoutes(mock))
				srv := serveOverHTTP(t, h.Handler())

				resp, _ := rawProxyRequest(t, srv, http.MethodGet, row.url)
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("GET %s: status %d, want 403", row.url, resp.StatusCode)
				}
				ev := h.RequireOneDeny(t, componentHTTP, row.target)
				if ev.Detail != row.detail {
					t.Errorf("GET %s: event detail %q, want %q", row.url, ev.Detail, row.detail)
				}
				if rec.Count() != 0 || mock.Count() != 0 || mock.Conns() != 0 {
					t.Errorf("GET %s: %d dials, %d upstream requests, %d upstream connections; want 0, 0, 0",
						row.url, rec.Count(), mock.Count(), mock.Conns())
				}
				if h.Secrets.Count() != 0 {
					t.Errorf("GET %s: Secret_Func was called %d times, want 0", row.url, h.Secrets.Count())
				}
			})

			t.Run("direct", func(t *testing.T) {
				h := newEgressTestConfig(t, permit, withPkgProxy(row.pkgProxy))
				mock := newMockUpstream(t)
				rec := useDial(t, plainUpstreamRoutes(mock))

				res := serve(t, h.Handler(), directProxyRequest(t, http.MethodGet, row.url, nil, nil))
				if res.Code != http.StatusForbidden {
					t.Fatalf("GET %s: status %d, want 403", row.url, res.Code)
				}
				ev := h.RequireOneDeny(t, componentHTTP, row.target)
				if ev.Detail != row.detail {
					t.Errorf("GET %s: event detail %q, want %q", row.url, ev.Detail, row.detail)
				}
				if rec.Count() != 0 || mock.Count() != 0 {
					t.Errorf("GET %s: %d dials and %d upstream requests, want 0 and 0", row.url, rec.Count(), mock.Count())
				}
			})

			t.Run("control", func(t *testing.T) {
				h := newEgressTestConfig(t, permit, withPkgProxy(row.controlPkgProxy))
				mock := newMockUpstream(t)
				rec := useDial(t, plainUpstreamRoutes(mock))
				srv := serveOverHTTP(t, h.Handler())

				resp, body := rawProxyRequest(t, srv, http.MethodGet, row.control)
				if resp.StatusCode != http.StatusOK || body != "ok" {
					t.Fatalf("control GET %s: status %d, body %q; want 200 and the mock's reply", row.control, resp.StatusCode, body)
				}
				if rec.Count() != 1 || mock.Count() != 1 {
					t.Errorf("control GET %s: %d dials and %d upstream requests, want 1 and 1", row.control, rec.Count(), mock.Count())
				}
				if h.Events.Len() != 0 {
					t.Errorf("control GET %s: events %+v, want none", row.control, h.Events.Events())
				}
			})
		})
	}
}

// TestPlainHTTPRegistryAgentPhase is the control that shows the registry rule needs PkgProxy_Active: with the proxy
// flag on in the agent phase, a registry host that is a Connect_Host is forwarded (Requirements 4.7, 10.3).
func TestPlainHTTPRegistryAgentPhase(t *testing.T) {
	h := newEgressTestConfig(t, connectRegistryPermit(t), withPhase(policy.AgentCode), withPkgProxy(true))
	mock := newMockUpstream(t)
	rec := useDial(t, plainUpstreamRoutes(mock))
	srv := serveOverHTTP(t, h.Handler())

	resp, _ := rawProxyRequest(t, srv, http.MethodGet, "http://registry.npm.test.example/x")
	if resp.StatusCode != http.StatusOK || rec.Count() != 1 || h.Events.Len() != 0 {
		t.Fatalf("status %d, dials %d, events %+v; want 200, 1 and none", resp.StatusCode, rec.Count(), h.Events.Events())
	}
}

// TestPlainHTTPForwardsRequest shows what an admitted request looks like upstream: the method, the path and query in
// their wire form, the body, and a lowercase host dialed on port 80 while the Host header keeps the URL host as written.
func TestPlainHTTPForwardsRequest(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newMockUpstream(t)
	rec := useDial(t, plainUpstreamRoutes(mock))

	req := directProxyRequest(t, http.MethodPost, "http://Tunnel.Test.Example/a%2Fb/c?x=1&y=%20z", http.Header{"Content-Type": {"text/plain"}}, strings.NewReader("hello body"))
	res := serve(t, h.Handler(), req)
	if res.Code != http.StatusOK || res.Body.String() != "ok" {
		t.Fatalf("status %d, body %q; want 200 and the mock's reply", res.Code, res.Body.String())
	}
	got, ok := mock.Last()
	if !ok || mock.Count() != 1 {
		t.Fatalf("the mock received %d requests, want 1", mock.Count())
	}
	if got.Method != http.MethodPost || got.Path != "/a/b/c" || got.EscapedPath != "/a%2Fb/c" || got.RawQuery != "x=1&y=%20z" {
		t.Errorf("upstream saw %s path %q (escaped %q) query %q", got.Method, got.Path, got.EscapedPath, got.RawQuery)
	}
	if string(got.Body) != "hello body" || got.Header.Get("Content-Type") != "text/plain" {
		t.Errorf("upstream body %q, content type %q", got.Body, got.Header.Get("Content-Type"))
	}
	if got.Host != "Tunnel.Test.Example" {
		t.Errorf("upstream Host %q, want the URL host as written", got.Host)
	}
	if addrs := rec.Addrs(); len(addrs) != 1 || addrs[0] != "tunnel.test.example:80" {
		t.Errorf("dialed %v, want exactly [tunnel.test.example:80]", addrs)
	}
	for _, name := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded", "Via"} {
		if v := got.Header.Get(name); v != "" {
			t.Errorf("upstream saw %s: %q, which the Handler must not add", name, v)
		}
	}
}

// TestPlainHTTPHostHeaderReplaced shows Requirement 10.4: whatever the guest sent in its own Host header, the upstream
// receives the URL host. The request is built by hand, so that the guest's Host value survives.
func TestPlainHTTPHostHeaderReplaced(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newMockUpstream(t)
	useDial(t, plainUpstreamRoutes(mock))

	req := directProxyRequest(t, http.MethodGet, "http://tunnel.test.example/", http.Header{"Host": {"evil.test.example"}}, nil)
	req.Host = "evil.test.example"
	res := serve(t, h.Handler(), req)
	if res.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", res.Code)
	}
	got, _ := mock.Last()
	if got.Host != "tunnel.test.example" {
		t.Errorf("upstream Host %q, want %q", got.Host, "tunnel.test.example")
	}

	// Control: with no guest Host at all the upstream still sees the URL host, so the replacement is not what supplies it.
	mock.Reset()
	req = directProxyRequest(t, http.MethodGet, "http://tunnel.test.example/", nil, nil)
	req.Host = ""
	serve(t, h.Handler(), req)
	if got, _ := mock.Last(); got.Host != "tunnel.test.example" {
		t.Errorf("control: upstream Host %q, want %q", got.Host, "tunnel.test.example")
	}
}

// TestPlainHTTPStripsProxyHeaders shows Requirement 10.5: Proxy-Authorization, Proxy-Connection, every other Proxy-*
// header, the hop-by-hop headers and the headers that the Connection header names do not reach the upstream, and the
// guest's other headers do.
func TestPlainHTTPStripsProxyHeaders(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newMockUpstream(t)
	useDial(t, plainUpstreamRoutes(mock))

	hdr := http.Header{
		"Proxy-Authorization": {"Basic dGVzdA=="},
		"Proxy-Connection":    {"keep-alive"},
		"Proxy-X":             {"1"},
		"proxy-lower":         {"1"}, // a name that is not in canonical form
		"PROXY-UPPER":         {"1"},
		"Proxy-Authenticate":  {"x"},
		"Connection":          {"X-Secret-Hop, Keep-Alive, Upgrade"},
		"X-Secret-Hop":        {"named by Connection"},
		"Keep-Alive":          {"timeout=5"},
		"Te":                  {"trailers"},
		"Trailer":             {"X-Trailer"},
		"Upgrade":             {"websocket"},
		"Accept":              {"text/plain"},
		"X-Custom":            {"kept"},
		"Authorization":       {"Bearer guest-owned"},
	}
	res := serve(t, h.Handler(), directProxyRequest(t, http.MethodGet, "http://tunnel.test.example/", hdr, nil))
	if res.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", res.Code)
	}
	got, ok := mock.Last()
	if !ok {
		t.Fatal("the mock received no request")
	}
	for name := range got.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "proxy-") {
			t.Errorf("upstream saw %s", name)
		}
	}
	for _, name := range []string{"Connection", "X-Secret-Hop", "Keep-Alive", "Te", "Trailer", "Upgrade"} {
		if v := got.Header.Get(name); v != "" {
			t.Errorf("upstream saw %s: %q", name, v)
		}
	}
	// The controls: headers that are not proxy or hop-by-hop headers arrive as the guest wrote them.
	for name, want := range map[string]string{"Accept": "text/plain", "X-Custom": "kept", "Authorization": "Bearer guest-owned"} {
		if v := got.Header.Get(name); v != want {
			t.Errorf("upstream saw %s = %q, want %q", name, v, want)
		}
	}
}

// TestPlainHTTPDropsURLUserInfo shows that user information in the URL does not become an Authorization header.
func TestPlainHTTPDropsURLUserInfo(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newMockUpstream(t)
	useDial(t, plainUpstreamRoutes(mock))

	res := serve(t, h.Handler(), directProxyRequest(t, http.MethodGet, "http://guest:guestpw@tunnel.test.example/", nil, nil))
	if res.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", res.Code)
	}
	if got, _ := mock.Last(); got.Header.Get("Authorization") != "" {
		t.Errorf("upstream saw Authorization %q built from the URL's user information", got.Header.Get("Authorization"))
	}
}

// TestPlainHTTPRelaysRedirect shows Requirement 10.6: a 302 from the upstream reaches the guest with its Location,
// and the upstream sees exactly one request.
func TestPlainHTTPRelaysRedirect(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newMockUpstream(t)
	other := newMockUpstream(t) // where the redirect points; it must never be asked
	rec := useDial(t, plainUpstreamRoutes(mock))
	mock.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://tunnel.test.example/elsewhere?x=1")
		w.WriteHeader(http.StatusFound)
	})
	srv := serveOverHTTP(t, h.Handler())

	resp, _ := rawProxyRequest(t, srv, http.MethodGet, "http://tunnel.test.example/start")
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://tunnel.test.example/elsewhere?x=1" {
		t.Fatalf("status %d, Location %q; want the redirect relayed", resp.StatusCode, resp.Header.Get("Location"))
	}
	if mock.Count() != 1 || rec.Count() != 1 || other.Count() != 0 {
		t.Errorf("upstream requests %d, dials %d, other %d; want 1, 1, 0", mock.Count(), rec.Count(), other.Count())
	}
	if h.Events.Len() != 0 {
		t.Errorf("a relayed upstream status emitted events: %+v", h.Events.Events())
	}
}

// TestPlainHTTPRelaysUpstreamStatus shows that an upstream error status is relayed unchanged and emits nothing
// (Requirement 2.9).
func TestPlainHTTPRelaysUpstreamStatus(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	mock := newMockUpstream(t)
	useDial(t, plainUpstreamRoutes(mock))
	mock.Respond(http.StatusTeapot, "short and stout")
	srv := serveOverHTTP(t, h.Handler())

	resp, body := rawProxyRequest(t, srv, http.MethodGet, "http://tunnel.test.example/")
	if resp.StatusCode != http.StatusTeapot || body != "short and stout" {
		t.Fatalf("status %d, body %q; want the upstream's reply", resp.StatusCode, body)
	}
	if h.Events.Len() != 0 {
		t.Errorf("events %+v, want none", h.Events.Events())
	}
}

// TestPlainHTTPDialFailureGives502 shows Requirement 10.7: a failed dial gives 502 and one event, and the control with
// a live upstream succeeds.
func TestPlainHTTPDialFailureGives502(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	rec := useDial(t, map[string]string{"tunnel.test.example:80": closed})
	srv := serveOverHTTP(t, h.Handler())

	resp, _ := rawProxyRequest(t, srv, http.MethodGet, "http://tunnel.test.example/")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	ev := h.RequireOneDeny(t, componentHTTP, "tunnel.test.example")
	if ev.Detail != reasonHTTPUpstream {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonHTTPUpstream)
	}
	if rec.Count() != 1 {
		t.Errorf("%d dials, want 1", rec.Count())
	}

	mock := newMockUpstream(t)
	useDial(t, map[string]string{"tunnel.test.example:80": mock.Addr()})
	h.Events.Reset()
	resp, _ = rawProxyRequest(t, srv, http.MethodGet, "http://tunnel.test.example/")
	if resp.StatusCode != http.StatusOK || h.Events.Len() != 0 {
		t.Fatalf("control: status %d, events %+v; want 200 and none", resp.StatusCode, h.Events.Events())
	}
}

// TestPlainHTTPProductionDialRefusesLoopback shows that a plain-HTTP request whose host resolves to a non-public
// address is refused by the production dial seam: 502, and the loopback listener sees no connection.
func TestPlainHTTPProductionDialRefusesLoopback(t *testing.T) {
	permit := mustPermit(t, "[egress]\nconnect_hosts = [\"localhost\"]\n")
	h := newEgressTestConfig(t, permit)
	mock := newMockUpstream(t)
	// No useDial: the trampoline calls SafeDial.DialContext, the production value of the seam.
	srv := serveOverHTTP(t, h.Handler())

	resp, _ := rawProxyRequest(t, srv, http.MethodGet, "http://localhost/")
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", resp.StatusCode)
	}
	ev := h.RequireOneDeny(t, componentHTTP, "localhost")
	if ev.Detail != reasonHTTPNonPublicIP {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonHTTPNonPublicIP)
	}
	if mock.Conns() != 0 {
		t.Errorf("the loopback listener saw %d connections, want 0", mock.Conns())
	}
}

// TestSplitURLHost is the table of the host and port splitter.
func TestSplitURLHost(t *testing.T) {
	tests := []struct {
		in       string
		host     string
		port     string
		hasPort  bool
		describe string
	}{
		{"host", "host", "", false, "no port"},
		{"host:80", "host", "80", true, "port 80"},
		{"host:", "host", "", true, "empty port"},
		{":80", "", "80", true, "empty host"},
		{"[::1]", "[::1]", "", false, "bracketed IPv6"},
		{"[::1]:80", "[::1]", "80", true, "bracketed IPv6 with a port"},
		{"[::1]:", "[::1]", "", true, "bracketed IPv6 with an empty port"},
		{"[::1", "[::1", "", false, "unclosed bracket"},
		{"[::1]x", "[::1]x", "", false, "junk after the bracket"},
		{"a:b:c", "a:b", "c", true, "two colons"},
	}
	for _, tc := range tests {
		host, port, hasPort := splitURLHost(tc.in)
		if host != tc.host || port != tc.port || hasPort != tc.hasPort {
			t.Errorf("%s: splitURLHost(%q) = %q, %q, %v; want %q, %q, %v", tc.describe, tc.in, host, port, hasPort, tc.host, tc.port, tc.hasPort)
		}
	}
}

// TestStripProxyHeaders is the table of the header cleaner.
func TestStripProxyHeaders(t *testing.T) {
	h := http.Header{
		"Proxy-Authorization": {"x"}, "Proxy-Connection": {"x"}, "Proxy-Anything": {"x"}, "proxy-lower": {"x"},
		"Connection": {"x"}, "Keep-Alive": {"x"}, "Te": {"x"}, "Trailer": {"x"}, "Transfer-Encoding": {"x"}, "Upgrade": {"x"},
		"Proxy": {"kept: the name has no dash"}, "Proxyx-Y": {"kept"}, "X-Proxy-Y": {"kept"}, "Accept": {"kept"},
	}
	stripProxyHeaders(h)
	want := map[string]bool{"Proxy": true, "Proxyx-Y": true, "X-Proxy-Y": true, "Accept": true}
	for name := range h {
		if !want[name] {
			t.Errorf("header %q survived", name)
		}
	}
	for name := range want {
		if _, ok := h[name]; !ok {
			t.Errorf("header %q was removed", name)
		}
	}
}
