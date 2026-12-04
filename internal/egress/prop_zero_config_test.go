package egress

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 2: Zero-Config refuses everything
//
// For any request of any of the five kinds (CONNECT, plain HTTP, Factotum, MCP, package proxy), a Handler built from the
// zero Config (or from a Config that holds only an Emit callback) answers with a refusal status, makes no dial, and a
// Handler built from a full Config reaches an upstream with the same request.
//
// Each iteration draws one kind and the parts of a request of that kind that the full Config accepts: a Connect_Host of
// either phase for CONNECT; a host and a path for plain HTTP; a provider, a method and a rest for Factotum; a server for
// MCP; an accepted example of any shape of any kind for the package proxy. The Handler is served over a real listener so
// that CONNECT runs in full. The check is that the zero-Config Handler gives a status of 400 or above, that the dial seam
// saw no attempt and the upstream mocks no connection, that a Config with only Emit emits at most one event per request,
// and that the same request to the full-Config Handler (the control, with every upstream mapped to a mock) succeeds with a
// status below 400. Counters fail the run unless each of the five kinds was drawn.
//
// **Validates: Requirements 2.7**

// fiveKinds are the five kinds of request, in the order of Requirement 4.
var fiveKinds = []string{"connect", "plain", "factotum", "mcp", "pkg"}

// fiveRequest is one drawn request of one kind.
type fiveRequest struct {
	kind   string
	target string // CONNECT target, plain-HTTP URL, or origin-form path
	method string
	body   string
}

// drawFiveRequest draws a request of kind that the full test Config accepts in the pkg:install phase.
func drawFiveRequest(rt *rapid.T, kind string) fiveRequest {
	switch kind {
	case "connect":
		return fiveRequest{kind: kind, target: rapid.SampledFrom([]string{testHostConnect, testHostInstallOnly}).Draw(rt, "connect host") + ":443"}
	case "plain":
		host := rapid.SampledFrom([]string{testHostConnect, testHostInstallOnly}).Draw(rt, "plain host")
		return fiveRequest{kind: kind, method: "GET", target: "http://" + host + "/" + rapid.StringMatching(`[a-z0-9]{0,8}`).Draw(rt, "plain path")}
	case "factotum":
		return fiveRequest{kind: kind, method: rapid.SampledFrom([]string{"GET", "POST"}).Draw(rt, "factotum method"),
			target: "/provider/" + rapid.SampledFrom([]string{"modelco", "bearerco"}).Draw(rt, "provider") + "/" + rapid.StringMatching(`[a-z0-9]{1,8}(/[a-z0-9]{1,8}){0,2}`).Draw(rt, "rest")}
	case "mcp":
		return fiveRequest{kind: kind, method: "POST", target: "/mcp/" + rapid.SampledFrom([]string{"docs", "open"}).Draw(rt, "server"), body: validListBody}
	default:
		return fiveRequest{kind: kind, method: "GET", target: "/pkg/" + rapid.SampledFrom(pkgSamples).Draw(rt, "pkg sample").target}
	}
}

// fiveUpstreams starts the mocks behind every host of the test permit and installs the dial seam. The generic mock is
// one TLS mock that answers 200 "ok" and, for the MCP hosts, speaks the MCP protocol.
func fiveUpstreams(t *testing.T) (rec *dialRecorder, reached func() int) {
	t.Helper()
	tls := newTLSMockUpstream(t)
	mcp := &mcpMock{mockUpstream: tls}
	tls.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.Host, "mcp.") {
			mcp.handle(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	})
	plain := newMockUpstream(t)
	raw := newRawUpstream(t, rawEcho)
	routes := map[string]string{}
	for _, h := range testAllHosts {
		routes[h+":443"] = tls.Addr()
	}
	for _, h := range []string{testHostConnect, testHostInstallOnly} {
		routes[h+":443"] = raw.Addr()
		routes[h+":80"] = plain.Addr()
	}
	rec = useDial(t, routes)
	// reached counts what the upstreams received: requests for the HTTP mocks, connections for the raw one. A kept-alive
	// connection is reused without a dial, so the dial count alone cannot show that a request reached an upstream.
	return rec, func() int { return tls.Count() + plain.Count() + raw.Conns() }
}

// sendFive sends r to srv and returns the status. CONNECT and plain HTTP go through a raw client, the rest through the
// HTTP client of srv.
func sendFive(t testing.TB, srv *httpServer, r fiveRequest) int {
	t.Helper()
	switch r.kind {
	case "connect":
		status, _, conn, _ := rawConnect(t, srv, r.target)
		if conn != nil {
			defer conn.Close()
		}
		return statusCodeOf(t, status)
	case "plain":
		resp, _ := rawProxyRequest(t, srv, r.method, r.target)
		return resp.StatusCode
	}
	req, err := http.NewRequest(r.method, srv.URL+r.target, strings.NewReader(r.body))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.HTTPClient().Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", r.method, r.target, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

func TestProp2ZeroConfigRefusesEverything(t *testing.T) {
	isolateEnv(t)
	rec, reached := fiveUpstreams(t)

	zero := serveOverHTTP(t, New(Config{}))
	var emitted eventLog
	emitOnly := serveOverHTTP(t, New(Config{Emit: emitted.Emit}))
	full := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
	control := serveOverHTTP(t, full.Handler())
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		kind := rapid.SampledFrom(fiveKinds).Draw(rt, "kind")
		seen[kind]++
		req := drawFiveRequest(rt, kind)

		rec.Reset()
		emitted.Reset()
		before := reached()
		if status := sendFive(t, zero, req); status < 400 {
			rt.Fatalf("%+v: the zero Config answered %d", req, status)
		}
		if status := sendFive(t, emitOnly, req); status < 400 {
			rt.Fatalf("%+v: the Emit-only Config answered %d", req, status)
		}
		if emitted.Len() > 1 {
			rt.Fatalf("%+v: %d events for one request", req, emitted.Len())
		}
		if rec.Count() != 0 || reached() != before {
			rt.Fatalf("%+v: the zero Config reached an upstream (%d dials, %d requests)", req, rec.Count(), reached()-before)
		}

		rec.Reset()
		if status := sendFive(t, control, req); status >= 400 || reached() == before && rec.Count() == 0 {
			rt.Fatalf("%+v: the full Config answered %d and the upstream received %d requests; want success", req, status, reached()-before)
		}
		// An upstream counts a connection a moment after the dial, so wait for it. A late count would else be
		// read as the next iteration's request.
		waitFor(t, "the upstream to count the request", func() bool { return reached() > before })
	})
	for _, k := range fiveKinds {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q request", k)
		}
	}
}
