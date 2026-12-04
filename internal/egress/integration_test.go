package egress

import (
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"airlock/internal/policy"
)

// Integration checks of Requirements 7.3, 7.4, 7.5 and 31.3: the production dial seam, the environment proxy variables and
// the certificate checks, each through the real branches of the Handler.

// loopbackPermitTOML names "localhost" as the upstream of every kind of request, so that the production dial resolves it
// to a loopback address from the hosts file and no test traffic leaves the machine.
const loopbackPermitTOML = `
[egress]
connect_hosts = ["localhost"]

[[egress.registries]]
name = "npm"

  [[egress.registries.routes]]
  prefix = "/pkg/npm/"
  upstream = "https://localhost/"

[[egress.providers]]
name = "modelco"
prefix = "/provider/modelco/"
upstream = "https://localhost/"
auth_header = "x-api-key"
credential = "env:AIRLOCK_MODELCO"

[[mcp]]
name = "open"
url = "https://localhost/"
tools = ["echo"]
`

// loopbackLeg runs one kind of request against a Handler whose upstream is a loopback mock. With production true the dial
// seam is left in place; otherwise it is mapped to the mock. It reports whether the request succeeded, how many
// connections the mock accepted, and the events.
type loopbackLeg struct {
	name string
	run  func(t *testing.T, production bool) (ok bool, conns int, events []Event)
}

func loopbackLegs() []loopbackLeg {
	permit := func(t *testing.T) policy.Permit { return mustPermit(t, loopbackPermitTOML) }
	secrets := withSecrets(map[string]string{testCredModelCo: "test-secret"})
	return []loopbackLeg{
		{"CONNECT", func(t *testing.T, production bool) (bool, int, []Event) {
			h := newEgressTestConfig(t, permit(t))
			up := newRawUpstream(t, rawEcho)
			if !production {
				useDial(t, map[string]string{"localhost:443": up.Addr()})
			}
			srv := serveOverHTTP(t, h.Handler())
			status, _, conn, _ := rawConnect(t, srv, "localhost:443")
			if conn != nil {
				defer conn.Close()
			}
			return statusCodeOf(t, status) == 200, up.Conns(), h.Events.Events()
		}},
		{"plain HTTP", func(t *testing.T, production bool) (bool, int, []Event) {
			h := newEgressTestConfig(t, permit(t))
			mock := newMockUpstream(t)
			if !production {
				useDial(t, map[string]string{"localhost:80": mock.Addr()})
			}
			srv := serveOverHTTP(t, h.Handler())
			resp, _ := rawProxyRequest(t, srv, http.MethodGet, "http://localhost/")
			return resp.StatusCode == 200, mock.Conns(), h.Events.Events()
		}},
		{"Factotum", func(t *testing.T, production bool) (bool, int, []Event) {
			h := newEgressTestConfig(t, permit(t), secrets)
			mock := newTLSMockUpstream(t, "localhost")
			if !production {
				useDial(t, map[string]string{"localhost:443": mock.Addr()})
			}
			res := serve(t, h.Handler(), pkgReq(t, "GET", "/provider/modelco/v1/models"))
			return res.Code == 200 && res.Body.String() == "ok", mock.Conns(), h.Events.Events()
		}},
		{"MCP", func(t *testing.T, production bool) (bool, int, []Event) {
			h := newEgressTestConfig(t, permit(t))
			mock := &mcpMock{mockUpstream: newTLSMockUpstream(t, "localhost")}
			mock.SetHandler(mock.handle)
			if !production {
				useDial(t, map[string]string{"localhost:443": mock.Addr()})
			}
			res := mcpPost(h.Handler(), "open", validListBody, nil)
			return res.Code == 200 && strings.Contains(res.Body.String(), `"result"`), mock.Conns(), h.Events.Events()
		}},
		{"/pkg/", func(t *testing.T, production bool) (bool, int, []Event) {
			h := newEgressTestConfig(t, permit(t), withPkgProxy(true))
			mock := newTLSMockUpstream(t, "localhost")
			if !production {
				useDial(t, map[string]string{"localhost:443": mock.Addr()})
			}
			res := serve(t, h.Handler(), pkgReq(t, "GET", "/pkg/npm/left-pad"))
			return res.Code == 200 && res.Body.String() == "ok", mock.Conns(), h.Events.Events()
		}},
	}
}

// TestProductionDialRefusesLoopbackUpstreams shows Requirement 7.3 for all five kinds of request. With the production dial
// in place, a request whose upstream resolves to a loopback address is refused with a Deny_Event, and the loopback mock
// accepts no connection. The same request succeeds with the seam installed, which shows that the refusal is the work of
// the dial check and not of a mistake in the request.
func TestProductionDialRefusesLoopbackUpstreams(t *testing.T) {
	for _, leg := range loopbackLegs() {
		t.Run(leg.name+" refused", func(t *testing.T) {
			ok, conns, events := leg.run(t, true)
			if ok {
				t.Error("the request succeeded through the production dial")
			}
			if conns != 0 {
				t.Errorf("the loopback mock accepted %d connections, want 0", conns)
			}
			// The detail names the address rule, so a refusal for any other reason (nothing listens on the port, say) does
			// not count: the check is of the production dial and not of the loopback address.
			if len(events) != 1 || events[0].Detail != "upstream address is not a public IP" {
				t.Errorf("events %+v, want one Deny_Event for the address rule", events)
			}
		})
		t.Run(leg.name+" control", func(t *testing.T) {
			ok, conns, events := leg.run(t, false)
			if !ok || conns == 0 || len(events) != 0 {
				t.Errorf("control: ok %v, mock connections %d, events %+v; want success, some connections, no events", ok, conns, events)
			}
		})
	}
}

// TestProxyEnvironmentIsIgnored shows Requirement 7.4: with HTTP_PROXY, HTTPS_PROXY, ALL_PROXY and NO_PROXY set to a
// recording loopback listener, an upstream request of the package proxy and of the Factotum still goes through the dial
// seam to its mock, and the listener accepts no connection. A probe first shows that net/http would use the variables, so
// that a run in which they had no effect cannot pass.
func TestProxyEnvironmentIsIgnored(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepted atomic.Int64
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			_ = c.Close()
		}
	}()
	t.Cleanup(func() { _ = ln.Close(); <-done })

	proxy := "http://" + ln.Addr().String()
	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(name, proxy)
	}
	t.Setenv("NO_PROXY", "")
	t.Setenv("no_proxy", "")

	probe, _ := http.NewRequest("GET", "https://probe.test.example/", nil)
	if u, err := http.ProxyFromEnvironment(probe); err != nil || u == nil || u.Host != ln.Addr().String() {
		t.Fatalf("the probe: net/http does not use the proxy variables (%v, %v); the test would prove nothing", u, err)
	}

	mock := newTLSMockUpstream(t)
	rec := useDial(t, map[string]string{testHostNPM + ":443": mock.Addr(), testHostModelCo + ":443": mock.Addr()})
	h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true), withSecrets(map[string]string{testCredModelCo: "test-secret"}))
	handler := h.Handler()
	if res := pkgGet(t, handler, "/pkg/npm/left-pad"); res.Code != 200 {
		t.Errorf("/pkg/: status %d", res.Code)
	}
	if res := serve(t, handler, pkgReq(t, "GET", "/provider/modelco/v1/models")); res.Code != 200 {
		t.Errorf("Factotum: status %d", res.Code)
	}
	if mock.Count() != 2 || rec.Count() < 2 {
		t.Errorf("the mock saw %d requests and the seam %d dials, want 2 and at least 2", mock.Count(), rec.Count())
	}
	if n := accepted.Load(); n != 0 {
		t.Errorf("the recording listener accepted %d connections, want 0", n)
	}
}

// TestUpstreamCertificateChecks shows Requirement 7.5: a certificate for another host name, and one signed by a CA that
// the Handler does not trust, each give a refusal with a Deny_Event and no request reaches the handler of the upstream; the
// trusted one succeeds. Each case runs through the package proxy and through the Factotum.
func TestUpstreamCertificateChecks(t *testing.T) {
	kinds := []struct {
		name, host string
		request    func(t *testing.T, h http.Handler) *serveResult
	}{
		{"/pkg/", testHostNPM, func(t *testing.T, h http.Handler) *serveResult { return pkgGet(t, h, "/pkg/npm/left-pad") }},
		{"Factotum", testHostModelCo, func(t *testing.T, h http.Handler) *serveResult {
			return serve(t, h, pkgReq(t, "GET", "/provider/modelco/v1/models"))
		}},
	}
	for _, k := range kinds {
		for _, tc := range []struct {
			name  string
			mock  func(t *testing.T) *mockUpstream
			works bool
		}{
			{"trusted", func(t *testing.T) *mockUpstream { return newTLSMockUpstream(t, k.host) }, true},
			{"wrong host name", func(t *testing.T) *mockUpstream { return newTLSMockUpstream(t, "other.test.example") }, false},
			{"untrusted CA", func(t *testing.T) *mockUpstream { return newTLSMockUpstreamWithCA(t, newTestCA(t), k.host) }, false},
		} {
			t.Run(k.name+"/"+tc.name, func(t *testing.T) {
				mock := tc.mock(t)
				useDial(t, map[string]string{k.host + ":443": mock.Addr()})
				h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true), withSecrets(map[string]string{testCredModelCo: "test-secret"}))
				res := k.request(t, h.Handler())
				if tc.works {
					if res.Code != 200 || mock.Count() != 1 || h.Events.Len() != 0 {
						t.Fatalf("status %d, requests %d, events %+v; want 200, 1, none", res.Code, mock.Count(), h.Events.Events())
					}
					return
				}
				if res.Code != http.StatusBadGateway || mock.Count() != 0 || h.Events.Len() == 0 {
					t.Errorf("status %d, requests %d, events %+v; want 502, 0 and a Deny_Event", res.Code, mock.Count(), h.Events.Events())
				}
				if body, _ := io.ReadAll(res.Body); strings.Contains(string(body), "certificate") && strings.Contains(string(body), "x509") {
					t.Errorf("the error body leaks the verifier's message: %q", body)
				}
			})
		}
	}
}
