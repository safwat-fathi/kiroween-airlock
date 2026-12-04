package egress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"airlock/internal/policy"
)

// Tests of connect.go: CONNECT admission (Requirement 8) and the tunnel (Requirement 9).
//
// The admission table runs every row twice. The first run goes through a real HTTP server and a raw loopback client,
// as a guest would. The second calls the Handler directly with a request that the test builds by hand. The second run
// is needed because net/http's server parses the CONNECT target before the Handler runs and answers 400 on its own
// to a target whose port has a sign or a second colon ("host:+443", "host:443:443"). No Handler code runs for such a
// request, so no Deny_Event is possible for it (see the Notes of tasks.md). The direct run shows that the Handler's
// own checks refuse the same targets with 403 and one event.

const connectTestTimeout = 10 * time.Second

// connectRegistryPermit is testPermit with the host of the npm registry route added to the general Connect_Hosts, so
// that Requirement 8.7 is the only rule that can refuse a CONNECT to that host. Without the addition the host is
// refused as "not a connect host" and the registry rule is never reached.
func connectRegistryPermit(t testing.TB) policy.Permit {
	t.Helper()
	const from = `connect_hosts = ["tunnel.test.example"]`
	const to = `connect_hosts = ["tunnel.test.example", "registry.npm.test.example"]`
	if strings.Count(testPermitTOML, from) != 1 {
		t.Fatalf("testPermitTOML does not hold the general connect_hosts line exactly once")
	}
	return mustPermit(t, strings.Replace(testPermitTOML, from, to, 1))
}

// rawConnect sends one CONNECT request for target on a new connection to srv and returns the status line, the headers
// that follow it (as one string, up to the empty line) and the reader that holds the rest of the stream.
func rawConnect(t testing.TB, srv *httpServer, target string) (status, headers string, conn net.Conn, br *bufio.Reader) {
	t.Helper()
	conn = srv.RawConn(t)
	_ = conn.SetDeadline(time.Now().Add(connectTestTimeout))
	if _, err := io.WriteString(conn, "CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"); err != nil {
		t.Fatalf("write CONNECT %q: %v", target, err)
	}
	br = bufio.NewReader(conn)
	status, headers = readStatusAndHeaders(t, br)
	return status, headers, conn, br
}

// readStatusAndHeaders reads a status line and the header lines after it, up to and including the empty line.
func readStatusAndHeaders(t testing.TB, br *bufio.Reader) (status, headers string) {
	t.Helper()
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read the status line: %v (got %q)", err, status)
	}
	var h strings.Builder
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read the headers: %v (got %q)", err, line)
		}
		if line == "\r\n" {
			return strings.TrimRight(status, "\r\n"), h.String()
		}
		h.WriteString(line)
	}
}

// directConnectRequest builds a CONNECT request whose URL.Host is target, the way net/http's server would hand it to
// the Handler, but without the server's own parse of the target.
func directConnectRequest(target string) *http.Request {
	return (&http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Host: target},
		Host:   target,
		Header: http.Header{},
	}).WithContext(context.Background())
}

// statusCodeOf returns the code of a status line such as "HTTP/1.1 403 Forbidden".
func statusCodeOf(t testing.TB, line string) int {
	t.Helper()
	f := strings.Fields(line)
	if len(f) < 2 {
		t.Fatalf("status line %q has no code", line)
	}
	code, err := strconv.Atoi(f[1])
	if err != nil {
		t.Fatalf("status line %q: %v", line, err)
	}
	return code
}

// connectRefusalRow is one row of the admission decision table (Requirement 8).
type connectRefusalRow struct {
	name   string
	target string // the request target as the guest writes it
	detail string // the fixed reason that the Deny_Event carries
	// serverStatus is what net/http's server answers for the target before the Handler runs. Zero means the server
	// passes the request on, and the Handler refuses it with 403.
	serverStatus int
	// control is the same request with the refusing condition removed. It is admitted and must reach the upstream.
	control string
	// pkgProxy turns the Pkg_Proxy on for the refusal. controlPkgProxy is the setting of the control run.
	pkgProxy, controlPkgProxy bool
}

func connectRefusalRows() []connectRefusalRow {
	const ok = "tunnel.test.example:443"
	return []connectRefusalRow{
		{name: "no port", target: "tunnel.test.example", detail: reasonConnectTarget, control: ok},
		{name: "empty port", target: "tunnel.test.example:", detail: reasonConnectPortNotNumber, control: ok},
		{name: "empty host", target: ":443", detail: reasonHostEmpty, control: ok},
		{name: "port 80", target: "tunnel.test.example:80", detail: reasonConnectPortNot443, control: ok},
		{name: "port with a leading zero", target: "tunnel.test.example:0443", detail: reasonConnectPortNot443, control: ok},
		{name: "port 8443", target: "tunnel.test.example:8443", detail: reasonConnectPortNot443, control: ok},
		{name: "port 4430", target: "tunnel.test.example:4430", detail: reasonConnectPortNot443, control: ok},
		{name: "port with a sign", target: "tunnel.test.example:+443", detail: reasonConnectPortNotNumber, serverStatus: http.StatusBadRequest, control: ok},
		{name: "second colon", target: "tunnel.test.example:443:443", detail: reasonConnectTarget, serverStatus: http.StatusBadRequest, control: ok},
		{name: "non-numeric port", target: "tunnel.test.example:https", detail: reasonConnectPortNotNumber, serverStatus: http.StatusBadRequest, control: ok},
		{name: "hexadecimal port", target: "tunnel.test.example:0x1bb", detail: reasonConnectPortNotNumber, serverStatus: http.StatusBadRequest, control: ok},
		{name: "IPv4 literal", target: "1.2.3.4:443", detail: reasonHostIPLiteral, control: ok},
		{name: "IPv4 literal in hexadecimal", target: "0x7f.1:443", detail: reasonHostIPLiteral, control: ok},
		{name: "IPv6 literal", target: "[::1]:443", detail: reasonHostIPLiteral, control: ok},
		{name: "github.com", target: "github.com:443", detail: reasonHostGitHub, control: ok},
		{name: "a name under github.com", target: "api.github.com:443", detail: reasonHostGitHub, control: ok},
		{name: "github.com in upper case", target: "GitHub.COM:443", detail: reasonHostGitHub, control: ok},
		{name: "host that is not allowlisted", target: "other.test.example:443", detail: reasonHostNotAllowed, control: ok},
		{name: "a trailing dot", target: "tunnel.test.example.:443", detail: reasonHostNotAllowed, control: ok},
		{name: "host of the other phase", target: "agent.test.example:443", detail: reasonHostNotAllowed, control: "install.test.example:443"},
		{
			name: "registry host with the package proxy on", target: "registry.npm.test.example:443",
			detail: reasonHostRegistry, pkgProxy: true, control: "registry.npm.test.example:443", controlPkgProxy: false,
		},
		{
			name: "registry host in upper case with the package proxy on", target: "Registry.NPM.Test.Example:443",
			detail: reasonHostRegistry, pkgProxy: true, control: "Registry.NPM.Test.Example:443", controlPkgProxy: false,
		},
	}
}

// connectUpstreamRoutes maps each host that a row or its control may dial to the raw upstream.
func connectUpstreamRoutes(up *rawUpstream) map[string]string {
	return map[string]string{
		"tunnel.test.example:443":       up.Addr(),
		"install.test.example:443":      up.Addr(),
		"agent.test.example:443":        up.Addr(),
		"registry.npm.test.example:443": up.Addr(),
	}
}

// TestConnectAdmissionRefusals is the decision table of Requirement 8 (criteria 2 to 8). Each row is refused with 403,
// one Deny_Event (component connect, target host:port as the guest wrote it, the fixed reason) and no dial. Each row
// has a control that removes the refusing condition and is admitted: the upstream gets a connection and the guest a
// 200.
func TestConnectAdmissionRefusals(t *testing.T) {
	for _, row := range connectRefusalRows() {
		t.Run(row.name, func(t *testing.T) {
			permit := connectRegistryPermit(t)
			phase := policy.PkgInstall

			// Through a real server, as a guest does.
			t.Run("over HTTP", func(t *testing.T) {
				h := newEgressTestConfig(t, permit, withPhase(phase), withPkgProxy(row.pkgProxy))
				up := newRawUpstream(t, rawEcho)
				rec := useDial(t, connectUpstreamRoutes(up))
				srv := serveOverHTTP(t, h.Handler())

				status, _, _, _ := rawConnect(t, srv, row.target)
				if row.serverStatus != 0 {
					// net/http answered before the Handler ran, so there is no event to expect, and nothing was dialed.
					if got := statusCodeOf(t, status); got != row.serverStatus {
						t.Fatalf("CONNECT %q: status line %q, want %d from the server", row.target, status, row.serverStatus)
					}
					if h.Events.Len() != 0 {
						t.Errorf("CONNECT %q: the server rejected the target, but %d events were recorded: %+v",
							row.target, h.Events.Len(), h.Events.Events())
					}
				} else {
					if got := statusCodeOf(t, status); got != http.StatusForbidden {
						t.Fatalf("CONNECT %q: status line %q, want 403", row.target, status)
					}
					ev := h.RequireOneDeny(t, componentConnect, row.target)
					if ev.Detail != row.detail {
						t.Errorf("CONNECT %q: event detail %q, want %q", row.target, ev.Detail, row.detail)
					}
				}
				if rec.Count() != 0 {
					t.Errorf("CONNECT %q: %d dials, want 0: %v", row.target, rec.Count(), rec.Addrs())
				}
				if up.Conns() != 0 {
					t.Errorf("CONNECT %q: the upstream saw %d connections, want 0", row.target, up.Conns())
				}
				if h.Secrets.Count() != 0 {
					t.Errorf("CONNECT %q: Secret_Func was called %d times, want 0", row.target, h.Secrets.Count())
				}
			})

			// Calling the Handler directly, for the targets that the server rejects first.
			t.Run("direct", func(t *testing.T) {
				h := newEgressTestConfig(t, permit, withPhase(phase), withPkgProxy(row.pkgProxy))
				up := newRawUpstream(t, rawEcho)
				rec := useDial(t, connectUpstreamRoutes(up))

				res := serve(t, h.Handler(), directConnectRequest(row.target))
				if res.Code != http.StatusForbidden {
					t.Fatalf("CONNECT %q: status %d, want 403", row.target, res.Code)
				}
				ev := h.RequireOneDeny(t, componentConnect, row.target)
				if ev.Detail != row.detail {
					t.Errorf("CONNECT %q: event detail %q, want %q", row.target, ev.Detail, row.detail)
				}
				if rec.Count() != 0 || up.Conns() != 0 {
					t.Errorf("CONNECT %q: %d dials and %d upstream connections, want 0 and 0", row.target, rec.Count(), up.Conns())
				}
				if h.Secrets.Count() != 0 {
					t.Errorf("CONNECT %q: Secret_Func was called %d times, want 0", row.target, h.Secrets.Count())
				}
			})

			// The control: the same request with the refusing condition removed.
			t.Run("control", func(t *testing.T) {
				h := newEgressTestConfig(t, permit, withPhase(phase), withPkgProxy(row.controlPkgProxy))
				up := newRawUpstream(t, rawEcho)
				rec := useDial(t, connectUpstreamRoutes(up))
				srv := serveOverHTTP(t, h.Handler())

				status, _, _, _ := rawConnect(t, srv, row.control)
				if got := statusCodeOf(t, status); got != http.StatusOK {
					t.Fatalf("control CONNECT %q: status line %q, want 200", row.control, status)
				}
				if rec.Count() != 1 {
					t.Errorf("control CONNECT %q: %d dials, want 1", row.control, rec.Count())
				}
				if h.Events.Len() != 0 {
					t.Errorf("control CONNECT %q: events %+v, want none", row.control, h.Events.Events())
				}
			})
		})
	}
}

// TestConnectRegistryHostAgentPhase is the control that shows the registry rule depends on PkgProxy_Active, which
// needs the pkg:install phase as well as the flag (Requirements 4.7, 8.7): in the agent phase the flag alone does not
// refuse a registry host that is a Connect_Host.
func TestConnectRegistryHostAgentPhase(t *testing.T) {
	// The agent phase has its own Connect_Host list, so the registry host is added to the general list of the permit
	// that connectRegistryPermit builds, which both phases read.
	permit := connectRegistryPermit(t)
	h := newEgressTestConfig(t, permit, withPhase(policy.AgentCode), withPkgProxy(true))
	up := newRawUpstream(t, rawEcho)
	rec := useDial(t, connectUpstreamRoutes(up))
	srv := serveOverHTTP(t, h.Handler())

	status, _, _, _ := rawConnect(t, srv, "registry.npm.test.example:443")
	if got := statusCodeOf(t, status); got != http.StatusOK {
		t.Fatalf("status line %q, want 200: PkgProxy with the agent phase is not PkgProxy_Active", status)
	}
	if rec.Count() != 1 || h.Events.Len() != 0 {
		t.Errorf("dials %d (want 1), events %+v (want none)", rec.Count(), h.Events.Events())
	}
}

// TestStep9ConnectNonAllowlistedHostRefused is the first of the three step 9 statements of the Introduction: a CONNECT
// to a host that the Permit does not allow is refused. The control is a CONNECT to an allowlisted host in the same
// session, which the upstream receives.
func TestStep9ConnectNonAllowlistedHostRefused(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
	up := newRawUpstream(t, rawEcho)
	rec := useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
	srv := serveOverHTTP(t, h.Handler())

	status, _, _, _ := rawConnect(t, srv, "evil.test.example:443")
	if got := statusCodeOf(t, status); got != http.StatusForbidden {
		t.Fatalf("CONNECT to a host that is not allowlisted: status line %q, want 403", status)
	}
	ev := h.RequireOneDeny(t, componentConnect, "evil.test.example:443")
	if ev.Detail != reasonHostNotAllowed {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonHostNotAllowed)
	}
	if rec.Count() != 0 || up.Conns() != 0 {
		t.Fatalf("a refused CONNECT dialed: %d dials, %d upstream connections", rec.Count(), up.Conns())
	}

	status, _, _, _ = rawConnect(t, srv, "tunnel.test.example:443")
	if got := statusCodeOf(t, status); got != http.StatusOK {
		t.Fatalf("control: CONNECT to an allowlisted host: status line %q, want 200", status)
	}
	if rec.Count() != 1 {
		t.Errorf("control: %d dials, want 1", rec.Count())
	}
}

// TestStep9ConnectRegistryRefusedWhilePkgProxyOn is the second step 9 statement: a CONNECT to a registry host is
// refused while the package proxy is on, even when the host is a Connect_Host, so that a package manager cannot
// bypass the GET-only /pkg/ cache. The controls remove the one condition each: the proxy off, and the agent phase.
func TestStep9ConnectRegistryRefusedWhilePkgProxyOn(t *testing.T) {
	const target = "registry.npm.test.example:443"
	permit := connectRegistryPermit(t)

	if hosts, err := permit.ConnectHosts(policy.PkgInstall); err != nil || !containsString(hosts, "registry.npm.test.example") {
		t.Fatalf("setup: the registry host is not a Connect_Host (%v, %v), so the test would not reach Requirement 8.7", hosts, err)
	}

	t.Run("refused with the package proxy on", func(t *testing.T) {
		h := newEgressTestConfig(t, permit, withPkgProxy(true))
		up := newRawUpstream(t, rawEcho)
		rec := useDial(t, connectUpstreamRoutes(up))
		srv := serveOverHTTP(t, h.Handler())

		status, _, _, _ := rawConnect(t, srv, target)
		if got := statusCodeOf(t, status); got != http.StatusForbidden {
			t.Fatalf("status line %q, want 403", status)
		}
		ev := h.RequireOneDeny(t, componentConnect, target)
		if ev.Detail != reasonHostRegistry {
			t.Errorf("event detail %q, want %q: the refusal must come from the registry rule", ev.Detail, reasonHostRegistry)
		}
		if rec.Count() != 0 || up.Conns() != 0 {
			t.Errorf("%d dials and %d upstream connections, want 0 and 0", rec.Count(), up.Conns())
		}
	})

	t.Run("control: admitted with the package proxy off", func(t *testing.T) {
		h := newEgressTestConfig(t, permit, withPkgProxy(false))
		up := newRawUpstream(t, rawEcho)
		rec := useDial(t, connectUpstreamRoutes(up))
		srv := serveOverHTTP(t, h.Handler())

		status, _, _, _ := rawConnect(t, srv, target)
		if got := statusCodeOf(t, status); got != http.StatusOK {
			t.Fatalf("status line %q, want 200", status)
		}
		if rec.Count() != 1 || h.Events.Len() != 0 {
			t.Errorf("dials %d (want 1), events %+v (want none)", rec.Count(), h.Events.Events())
		}
	})
}

func containsString(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// TestConnectDialsLowercaseHostOnPort443 shows that the name that admission checked is the name that is dialed
// (Requirements 8.1, 9.1): an ASCII upper case host is lowercased, and the dial goes to port 443.
func TestConnectDialsLowercaseHostOnPort443(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	up := newRawUpstream(t, rawEcho)
	rec := useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
	srv := serveOverHTTP(t, h.Handler())

	status, _, _, _ := rawConnect(t, srv, "TUNNEL.Test.Example:443")
	if got := statusCodeOf(t, status); got != http.StatusOK {
		t.Fatalf("status line %q, want 200", status)
	}
	addrs := rec.Addrs()
	if len(addrs) != 1 || addrs[0] != "tunnel.test.example:443" {
		t.Fatalf("dialed %v, want exactly [tunnel.test.example:443]", addrs)
	}
	if calls := rec.Calls(); calls[0].Network != "tcp" {
		t.Errorf("dial network %q, want tcp", calls[0].Network)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The tunnel (Requirement 9)
// ---------------------------------------------------------------------------------------------------------------

// TestConnectDialFailureGives502 shows Requirement 9.2: when the dial fails the guest gets 502 on the unhijacked
// connection, an event is emitted, and no tunnel opens (no "200 Connection Established" ever appears).
func TestConnectDialFailureGives502(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	// A port that nothing listens on: listen, note the address, close.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	rec := useDial(t, map[string]string{"tunnel.test.example:443": closed})
	srv := serveOverHTTP(t, h.Handler())

	status, headers, _, _ := rawConnect(t, srv, "tunnel.test.example:443")
	if got := statusCodeOf(t, status); got != http.StatusBadGateway {
		t.Fatalf("status line %q, want 502", status)
	}
	if strings.Contains(status, "Connection Established") {
		t.Fatalf("a tunnel was opened: %q", status)
	}
	ev := h.RequireOneDeny(t, componentConnect, "tunnel.test.example:443")
	if ev.Detail != reasonConnectDialFailed {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonConnectDialFailed)
	}
	if rec.Count() != 1 {
		t.Errorf("%d dials, want 1", rec.Count())
	}
	// The response is an ordinary one that the server wrote itself: it has a length and no tunnel follows it.
	if !strings.Contains(strings.ToLower(headers), "content-length: 0") {
		t.Errorf("headers %q: want an ordinary response with content-length: 0", headers)
	}

	// Control: the same request with a live upstream opens the tunnel.
	up := newRawUpstream(t, rawEcho)
	useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
	status, _, _, _ = rawConnect(t, srv, "tunnel.test.example:443")
	if got := statusCodeOf(t, status); got != http.StatusOK {
		t.Fatalf("control: status line %q, want 200", status)
	}
}

// TestConnectProductionDialRefusesLoopback shows that a CONNECT whose host resolves to a non-public address is
// refused by the production dial seam: 502, the event names the address rule, and the loopback listener sees no
// connection. "localhost" resolves from the hosts file, so no test traffic leaves the machine.
func TestConnectProductionDialRefusesLoopback(t *testing.T) {
	permit := mustPermit(t, "[egress]\nconnect_hosts = [\"localhost\"]\n")
	h := newEgressTestConfig(t, permit)
	up := newRawUpstream(t, rawEcho)
	// No useDial: the trampoline calls SafeDial.DialContext, the production value of the seam.
	srv := serveOverHTTP(t, h.Handler())

	status, _, _, _ := rawConnect(t, srv, "localhost:443")
	if got := statusCodeOf(t, status); got != http.StatusBadGateway {
		t.Fatalf("status line %q, want 502", status)
	}
	ev := h.RequireOneDeny(t, componentConnect, "localhost:443")
	if ev.Detail != reasonConnectDialNonPublic {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonConnectDialNonPublic)
	}
	if up.Conns() != 0 {
		t.Errorf("the loopback listener saw %d connections, want 0", up.Conns())
	}
}

// TestConnectWithoutHijackerGives500 shows Requirement 9.4: a writer that cannot be hijacked gets 500 with one event,
// and the upstream connection that the dial opened is closed again.
func TestConnectWithoutHijackerGives500(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	upstreamSawEOF := make(chan struct{})
	up := newRawUpstream(t, func(c net.Conn) {
		_, _ = io.Copy(io.Discard, c) // returns when the Handler closes its side
		close(upstreamSawEOF)
	})
	rec := useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})

	res := serve(t, h.Handler(), directConnectRequest("tunnel.test.example:443"))
	if res.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", res.Code)
	}
	ev := h.RequireOneDeny(t, componentConnect, "tunnel.test.example:443")
	if ev.Detail != reasonConnectNoHijacker {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonConnectNoHijacker)
	}
	if rec.Count() != 1 {
		t.Errorf("%d dials, want 1: the dial comes before the hijack (Requirement 9.1)", rec.Count())
	}
	select {
	case <-upstreamSawEOF:
	case <-time.After(connectTestTimeout):
		t.Fatal("the upstream connection was not closed")
	}
}

// errHijack is what failingHijacker returns.
var errHijack = errors.New("egress test: hijack refused")

// failingHijacker is a ResponseWriter that can be hijacked and whose hijack fails.
type failingHijacker struct {
	http.ResponseWriter
	err error
}

func (f failingHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) { return nil, nil, f.err }

// TestConnectFailedHijackGives500 shows the other half of Requirement 9.4: a hijack that fails closes the upstream
// connection and gives 500 when nothing was written. A hijack that fails because someone else owns the connection
// (http.ErrHijacked) allows no status, and the event is still emitted.
func TestConnectFailedHijackGives500(t *testing.T) {
	cases := []struct {
		name       string
		err        error
		wantStatus int
		wantDetail string
	}{
		{"hijack refused", errHijack, http.StatusInternalServerError, reasonConnectHijackFailed},
		{"already hijacked", http.ErrHijacked, 0, reasonConnectHijackFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newEgressTestConfig(t, testPermit(t))
			upstreamSawEOF := make(chan struct{})
			up := newRawUpstream(t, func(c net.Conn) {
				_, _ = io.Copy(io.Discard, c)
				close(upstreamSawEOF)
			})
			useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})

			inner := h.Handler()
			wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				inner.ServeHTTP(failingHijacker{ResponseWriter: w, err: tc.err}, r)
			})
			res := serve(t, wrapped, directConnectRequest("tunnel.test.example:443"))
			if tc.wantStatus != 0 && res.Code != tc.wantStatus {
				t.Errorf("status %d, want %d", res.Code, tc.wantStatus)
			}
			if tc.wantStatus == 0 && res.Result().StatusCode != http.StatusOK {
				t.Errorf("a status was written although the connection belongs to someone else: %d", res.Code)
			}
			ev := h.RequireOneDeny(t, componentConnect, "tunnel.test.example:443")
			if ev.Detail != tc.wantDetail {
				t.Errorf("event detail %q, want %q", ev.Detail, tc.wantDetail)
			}
			select {
			case <-upstreamSawEOF:
			case <-time.After(connectTestTimeout):
				t.Fatal("the upstream connection was not closed")
			}
		})
	}
}

// TestConnectTunnelForwardsBufferedBytes shows Requirement 9.5: bytes that the server had already read from the guest
// when the connection was hijacked reach the upstream first, in order, and the 200 line comes before any reply.
func TestConnectTunnelForwardsBufferedBytes(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	up := newRawUpstream(t, rawEcho)
	rec := useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
	srv := serveOverHTTP(t, h.Handler())

	conn := srv.RawConn(t)
	_ = conn.SetDeadline(time.Now().Add(connectTestTimeout))
	// The first bytes of the guest's TLS hello share one write with the CONNECT request, so the server's reader holds
	// them when the Handler hijacks.
	const early, late = "hello-early", "-late"
	if _, err := io.WriteString(conn, "CONNECT TUNNEL.test.example:443 HTTP/1.1\r\nHost: x\r\n\r\n"+early); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || status != "HTTP/1.1 200 Connection Established\r\n" {
		t.Fatalf("status line %q, %v", status, err)
	}
	if blank, err := br.ReadString('\n'); err != nil || blank != "\r\n" {
		t.Fatalf("the line after the status is %q, %v; want an empty line and no header", blank, err)
	}
	if _, err := io.WriteString(conn, late); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	echo, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read the echo: %v", err)
	}
	if string(echo) != early+late {
		t.Fatalf("echo %q, want %q: the buffered bytes were lost or reordered", echo, early+late)
	}
	if rec.Count() != 1 || h.Events.Len() != 0 {
		t.Errorf("dials %d (want 1), events %+v (want none)", rec.Count(), h.Events.Events())
	}
}

// TestConnectTunnelHalfClose shows Requirement 9.6: when the guest closes its write side, the upstream sees the end
// of the stream and can still send its reply, which the guest reads completely before the tunnel closes. The upstream
// here sends nothing until it has seen the end of the guest's stream, so a Handler that closed both sides at the
// first end of stream would lose the reply.
func TestConnectTunnelHalfClose(t *testing.T) {
	const reply = "reply-after-eof:"
	up := newRawUpstream(t, func(c net.Conn) {
		got, _ := io.ReadAll(c) // returns at the guest's half-close
		_, _ = io.WriteString(c, reply+strconv.Itoa(len(got))+":")
		_, _ = c.Write(bytes.Repeat([]byte{'z'}, 100_000))
		if cw, ok := c.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	})
	h := newEgressTestConfig(t, testPermit(t))
	useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
	srv := serveOverHTTP(t, h.Handler())

	status, _, conn, br := rawConnect(t, srv, "tunnel.test.example:443")
	if got := statusCodeOf(t, status); got != http.StatusOK {
		t.Fatalf("status line %q, want 200", status)
	}
	if _, err := io.WriteString(conn, "0123456789"); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(br)
	if err != nil {
		t.Fatalf("read the reply: %v", err)
	}
	want := reply + "10:" + strings.Repeat("z", 100_000)
	if string(got) != want {
		t.Fatalf("the reply is %d bytes and differs from the %d expected; head %q", len(got), len(want), head(got, 40))
	}
}

func head(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}

// TestConnectTunnelEnds shows that the tunnel ends, and the other side is told, when either peer goes away.
func TestConnectTunnelEnds(t *testing.T) {
	t.Run("guest closes the connection", func(t *testing.T) {
		upstreamSawEOF := make(chan struct{})
		up := newRawUpstream(t, func(c net.Conn) {
			_, _ = io.Copy(io.Discard, c)
			close(upstreamSawEOF)
		})
		h := newEgressTestConfig(t, testPermit(t))
		useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
		srv := serveOverHTTP(t, h.Handler())

		status, _, conn, _ := rawConnect(t, srv, "tunnel.test.example:443")
		if got := statusCodeOf(t, status); got != http.StatusOK {
			t.Fatalf("status line %q, want 200", status)
		}
		_ = conn.Close()
		select {
		case <-upstreamSawEOF:
		case <-time.After(connectTestTimeout):
			t.Fatal("the upstream never saw the end of the guest's stream")
		}
	})

	t.Run("upstream closes the connection", func(t *testing.T) {
		up := newRawUpstream(t, func(c net.Conn) {
			_, _ = io.WriteString(c, "bye")
		})
		h := newEgressTestConfig(t, testPermit(t))
		useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
		srv := serveOverHTTP(t, h.Handler())

		status, _, _, br := rawConnect(t, srv, "tunnel.test.example:443")
		if got := statusCodeOf(t, status); got != http.StatusOK {
			t.Fatalf("status line %q, want 200", status)
		}
		got, err := io.ReadAll(br)
		if err != nil || string(got) != "bye" {
			t.Fatalf("read after the upstream closed: %q, %v; want %q and the end of the stream", got, err, "bye")
		}
	})
}

// TestServeTunnelWithoutHalfClose runs serveTunnel on connections that cannot half-close (net.Pipe). The end of one
// direction then closes the peer whole, so the other side still sees the end of the stream, and the function returns.
func TestServeTunnelWithoutHalfClose(t *testing.T) {
	guest, guestSide := net.Pipe()
	up, upSide := net.Pipe()
	defer guest.Close()
	defer up.Close()

	done := make(chan struct{})
	go func() {
		serveTunnel(guestSide, nil, upSide)
		close(done)
	}()

	_ = guest.SetDeadline(time.Now().Add(connectTestTimeout))
	_ = up.SetDeadline(time.Now().Add(connectTestTimeout))
	established := make([]byte, len(connectEstablished))
	if _, err := io.ReadFull(guest, established); err != nil || string(established) != connectEstablished {
		t.Fatalf("established line %q, %v", established, err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = io.WriteString(guest, "ping")
	}()
	got := make([]byte, 4)
	if _, err := io.ReadFull(up, got); err != nil || string(got) != "ping" {
		t.Fatalf("upstream got %q, %v", got, err)
	}
	wg.Wait()

	_ = guest.Close()
	select {
	case <-done:
	case <-time.After(connectTestTimeout):
		t.Fatal("serveTunnel did not return after the guest went away")
	}
	if _, err := up.Read(got); err == nil {
		t.Fatal("the upstream end is still open after the tunnel ended")
	}
}
