package egress

import (
	"bufio"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"airlock/internal/policy"
)

// Tests of the shared helpers in helpers_test.go. A helper that is meant to report a problem is run against a
// recordingTB, and the test asserts that it reported; each such test has a control that shows the helper stays quiet
// when nothing is wrong, so that neither half can pass on its own.

// parseLeaf parses one DER certificate.
func parseLeaf(der []byte) (*x509.Certificate, error) { return x509.ParseCertificate(der) }

// verifyOptions returns the options that verify a server certificate for dnsName against roots.
func verifyOptions(dnsName string, roots *x509.CertPool) x509.VerifyOptions {
	return x509.VerifyOptions{DNSName: dnsName, Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
}

// selftestContext returns a context that ends after ten seconds.
func selftestContext(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// requireErrorContaining fails the test unless errs holds exactly want entries and each contains the substring at
// the same index. A nil substring list only checks the count.
func requireErrorContaining(t *testing.T, errs []string, subs ...string) {
	t.Helper()
	if len(errs) != len(subs) {
		t.Fatalf("recorded %d errors %q, want %d", len(errs), errs, len(subs))
	}
	for i, sub := range subs {
		if !strings.Contains(errs[i], sub) {
			t.Errorf("error %d = %q, want it to contain %q", i, errs[i], sub)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// recordingTB
// ---------------------------------------------------------------------------------------------------------------

func TestRecordingTB(t *testing.T) {
	rt := newRecordingTB(t)

	t.Run("records errors without failing the real test", func(t *testing.T) {
		rt.Helper()
		rt.Errorf("bad %d", 1)
		rt.Error("worse", 2)
		got := rt.Errors()
		if len(got) != 2 || got[0] != "bad 1" || got[1] != "worse2" {
			t.Fatalf("Errors() = %q, want [\"bad 1\" \"worse2\"]", got)
		}
		if t.Failed() {
			t.Fatal("the real test was marked failed by a recorded error")
		}
		// Errors returns a copy.
		got[0] = "changed"
		if rt.Errors()[0] != "bad 1" {
			t.Fatal("Errors() shares memory with the recorder")
		}
	})

	t.Run("cleanups run last first, once, on request", func(t *testing.T) {
		rt2 := newRecordingTB(t)
		var order []int
		rt2.Cleanup(func() { order = append(order, 1) })
		rt2.Cleanup(func() { order = append(order, 2) })
		if len(order) != 0 {
			t.Fatalf("a cleanup ran before RunCleanups: %v", order)
		}
		rt2.RunCleanups()
		if len(order) != 2 || order[0] != 2 || order[1] != 1 {
			t.Fatalf("cleanup order = %v, want [2 1]", order)
		}
		rt2.RunCleanups()
		if len(order) != 2 {
			t.Fatalf("a second RunCleanups ran cleanups again: %v", order)
		}
	})

	t.Run("a cleanup that registers another cleanup is run too", func(t *testing.T) {
		rt2 := newRecordingTB(t)
		ran := false
		rt2.Cleanup(func() { rt2.Cleanup(func() { ran = true }) })
		rt2.RunCleanups()
		if !ran {
			t.Fatal("a cleanup registered during RunCleanups never ran")
		}
	})

	t.Run("Fatalf records and Run reports it", func(t *testing.T) {
		rt2 := newRecordingTB(t)
		if !rt2.Run(func() { rt2.Fatalf("boom %s", "x") }) {
			t.Fatal("Run did not report the Fatalf")
		}
		requireErrorContaining(t, rt2.Errors(), "boom x")

		if !rt2.Run(func() { rt2.FailNow() }) {
			t.Fatal("Run did not report FailNow")
		}
		// Control: a function that does not call Fatal is not reported.
		if rt2.Run(func() { rt2.Errorf("not fatal") }) {
			t.Fatal("Run reported a function that only called Errorf")
		}
	})

	t.Run("Run passes other panics through", func(t *testing.T) {
		rt2 := newRecordingTB(t)
		defer func() {
			if p := recover(); p != "other" {
				t.Fatalf("recovered %v, want the original panic \"other\"", p)
			}
		}()
		rt2.Run(func() { panic("other") })
		t.Fatal("Run swallowed a panic that is not a Fatal call")
	})
}

// ---------------------------------------------------------------------------------------------------------------
// The test permit
// ---------------------------------------------------------------------------------------------------------------

func TestMustPermit(t *testing.T) {
	t.Run("a valid document parses", func(t *testing.T) {
		rt := newRecordingTB(t)
		p := mustPermit(rt, `[egress]
connect_hosts = ["ok.test.example"]
`)
		hosts, err := p.ConnectHosts(policy.PkgInstall)
		if err != nil || len(hosts) != 1 || hosts[0] != "ok.test.example" {
			t.Fatalf("ConnectHosts = %v, %v; want [ok.test.example]", hosts, err)
		}
		if len(rt.Errors()) != 0 {
			t.Fatalf("mustPermit reported %q for a valid document", rt.Errors())
		}
	})

	t.Run("an invalid document is fatal", func(t *testing.T) {
		rt := newRecordingTB(t)
		if !rt.Run(func() { mustPermit(rt, "this is = [not toml") }) {
			t.Fatal("mustPermit did not fail the test for an invalid document")
		}
		requireErrorContaining(t, rt.Errors(), "policy.Parse")
	})

	t.Run("a document the policy package rejects is fatal", func(t *testing.T) {
		rt := newRecordingTB(t)
		bad := "[egress]\nconnect_hosts = [\"github.com\"]\n"
		if !rt.Run(func() { mustPermit(rt, bad) }) {
			t.Fatal("mustPermit accepted github.com as a connect host")
		}
	})
}

// TestTestPermitMatchesConstants keeps testPermitTOML, the testHost* and testCred* constants and testAllHosts in
// step, so a test that names a constant gets the host the permit holds.
func TestTestPermitMatchesConstants(t *testing.T) {
	p := testPermit(t)

	pkgHosts, err := p.ConnectHosts(policy.PkgInstall)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(pkgHosts, ","), testHostConnect+","+testHostInstallOnly; got != want {
		t.Errorf("pkg:install connect hosts = %q, want %q", got, want)
	}
	agentHosts, err := p.ConnectHosts(policy.AgentCode)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(agentHosts, ","), testHostConnect+","+testHostAgentOnly; got != want {
		t.Errorf("agent:code connect hosts = %q, want %q", got, want)
	}

	// The six Pkg_Kind names are reachable: each has a route whose prefix is /pkg/<kind>/.
	wantRoutes := map[string]string{
		"/pkg/npm/":         testHostNPM,
		"/pkg/pypi/":        testHostPyPI,
		"/pkg/files-pypi/":  testHostPyPIFiles,
		"/pkg/packagist/":   testHostPackagist,
		"/pkg/gh-zip/":      testHostGitHubAPI,
		"/pkg/gh-codeload/": testHostGitHubCodeload,
	}
	gotRoutes := map[string]string{}
	for _, r := range p.RegistryRoutes() {
		gotRoutes[r.Prefix] = r.Host
		if r.Credential != "" {
			t.Errorf("registry route %s has credential %q, want none (A-11)", r.Prefix, r.Credential)
		}
	}
	if len(gotRoutes) != len(wantRoutes) {
		t.Errorf("registry routes = %v, want %v", gotRoutes, wantRoutes)
	}
	for prefix, host := range wantRoutes {
		if gotRoutes[prefix] != host {
			t.Errorf("registry route %s host = %q, want %q", prefix, gotRoutes[prefix], host)
		}
	}

	providers := map[string]policy.ProviderRoute{}
	for _, r := range p.ProviderRoutes() {
		providers[r.Provider] = r
	}
	if r := providers["modelco"]; r.Host != testHostModelCo || r.Credential != testCredModelCo || r.AuthHeader != "x-api-key" || r.AuthScheme != "" {
		t.Errorf("provider modelco = %+v", r)
	}
	if r := providers["bearerco"]; r.Host != testHostBearerCo || r.Credential != testCredBearerCo ||
		r.AuthHeader != "authorization" || r.AuthScheme != "Bearer" || !strings.HasSuffix(r.Upstream, "/v1/") {
		t.Errorf("provider bearerco = %+v", r)
	}

	docs, ok := p.MCPServer("docs")
	if !ok || docs.Credential != testCredMCPDocs || !strings.Contains(docs.URL, testHostMCPDocs) {
		t.Errorf("MCP server docs = %+v, %v", docs, ok)
	}
	if !p.MCPToolAllowed("docs", "search") || !p.MCPToolAllowed("docs", "fetch") || p.MCPToolAllowed("docs", "echo") {
		t.Error("MCP server docs allowlist is not {search, fetch}")
	}
	open, ok := p.MCPServer("open")
	if !ok || open.Credential != "" || !strings.Contains(open.URL, testHostMCPOpen) || !p.MCPToolAllowed("open", "echo") {
		t.Errorf("MCP server open = %+v, %v", open, ok)
	}

	// testAllHosts is exactly the set of hosts the permit holds.
	got := map[string]bool{}
	for _, h := range append(append([]string(nil), pkgHosts...), agentHosts...) {
		got[h] = true
	}
	for _, r := range p.RegistryRoutes() {
		got[r.Host] = true
	}
	for _, r := range p.ProviderRoutes() {
		got[r.Host] = true
	}
	for _, m := range p.MCPServers() {
		u, err := url.Parse(m.URL)
		if err != nil {
			t.Fatal(err)
		}
		got[u.Hostname()] = true
	}
	want := map[string]bool{}
	for _, h := range testAllHosts {
		want[h] = true
	}
	if len(want) != len(testAllHosts) {
		t.Errorf("testAllHosts holds a duplicate: %v", testAllHosts)
	}
	var missing, extra []string
	for h := range want {
		if !got[h] {
			missing = append(missing, h)
		}
	}
	for h := range got {
		if !want[h] {
			extra = append(extra, h)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 || len(extra) > 0 {
		t.Errorf("testAllHosts and the permit differ: in testAllHosts only %v, in the permit only %v", missing, extra)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The dial seam
// ---------------------------------------------------------------------------------------------------------------

func TestUseDialRoutesAndCounts(t *testing.T) {
	t.Run("an exact host:port key reaches the mock through the production transport", func(t *testing.T) {
		mock := newMockUpstream(t)
		rec := useDial(t, map[string]string{testHostNPM + ":80": mock.Addr()})
		if rec.Count() != 0 {
			t.Fatalf("Count() = %d before any dial, want 0", rec.Count())
		}

		client := &http.Client{Transport: newTransport(), Timeout: 10 * time.Second}
		resp, err := client.Get("http://" + testHostNPM + "/probe")
		if err != nil {
			t.Fatalf("GET through newTransport and the seam: %v", err)
		}
		_ = resp.Body.Close()
		client.CloseIdleConnections()

		if resp.StatusCode != http.StatusOK {
			t.Errorf("status = %d, want 200", resp.StatusCode)
		}
		if mock.Count() != 1 {
			t.Errorf("the mock received %d requests, want 1", mock.Count())
		}
		if rec.Count() != 1 {
			t.Errorf("rec.Count() = %d, want 1", rec.Count())
		}
		if got := rec.Addrs(); len(got) != 1 || got[0] != testHostNPM+":80" {
			t.Errorf("rec.Addrs() = %v, want [%s:80]", got, testHostNPM)
		}
		calls := rec.Calls()
		if len(calls) != 1 || calls[0].Target != mock.Addr() || calls[0].Network != "tcp" {
			t.Errorf("rec.Calls() = %+v, want one tcp call with target %s", calls, mock.Addr())
		}
		if len(rec.Unexpected()) != 0 {
			t.Errorf("rec.Unexpected() = %v, want none", rec.Unexpected())
		}
	})

	t.Run("a host-only key covers every port, and an exact key wins", func(t *testing.T) {
		wide, exact := newMockUpstream(t), newMockUpstream(t)
		rec := useDial(t, map[string]string{
			"Host.Test.Example":      wide.Addr(), // key case does not matter
			"host.test.example:8443": exact.Addr(),
		})
		client := &http.Client{Transport: newTransport(), Timeout: 10 * time.Second}
		for _, u := range []string{"http://host.test.example:81/a", "http://host.test.example:8443/b"} {
			resp, err := client.Get(u)
			if err != nil {
				t.Fatalf("GET %s: %v", u, err)
			}
			_ = resp.Body.Close()
		}
		client.CloseIdleConnections()
		if wide.Count() != 1 || exact.Count() != 1 {
			t.Errorf("wide mock got %d requests and exact mock got %d, want 1 and 1", wide.Count(), exact.Count())
		}
		if rec.Count() != 2 {
			t.Errorf("rec.Count() = %d, want 2", rec.Count())
		}
	})
}

func TestUseDialReportsAnUnmappedAddress(t *testing.T) {
	mock := newMockUpstream(t)
	rt := newRecordingTB(t)
	rec := useDial(rt, map[string]string{"mapped.test.example:443": mock.Addr()})

	// Control: a mapped address connects and reports nothing.
	conn, err := dial(selftestContext(t), "tcp", "mapped.test.example:443")
	if err != nil {
		t.Fatalf("dial of a mapped address: %v", err)
	}
	_ = conn.Close()
	if len(rt.Errors()) != 0 || len(rec.Unexpected()) != 0 {
		t.Fatalf("a mapped address was reported: errors %q, unexpected %v", rt.Errors(), rec.Unexpected())
	}

	// An address that is not mapped is refused, counted and reported.
	conn, err = dial(selftestContext(t), "tcp", "other.test.example:443")
	if err == nil {
		_ = conn.Close()
		t.Fatal("dial of an unmapped address succeeded, want an error")
	}
	if !errors.Is(err, errUnexpectedDial) {
		t.Errorf("error = %v, want one that wraps errUnexpectedDial", err)
	}
	requireErrorContaining(t, rt.Errors(), "other.test.example:443")
	if got := rec.Unexpected(); len(got) != 1 || got[0] != "other.test.example:443" {
		t.Errorf("rec.Unexpected() = %v, want [other.test.example:443]", got)
	}
	if rec.Count() != 2 {
		t.Errorf("rec.Count() = %d, want 2 (the mapped and the unmapped dial)", rec.Count())
	}

	rec.Reset()
	if rec.Count() != 0 || len(rec.Unexpected()) != 0 {
		t.Errorf("after Reset: Count() = %d, Unexpected() = %v, want none", rec.Count(), rec.Unexpected())
	}
}

func TestUseDialRejectsATargetThatIsNotLoopback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target string
		fatal  bool
	}{
		{"a public IPv4 address", "8.8.8.8:443", true},
		{"a private IPv4 address", "10.0.0.1:443", true},
		{"a host name", "localhost:443", true},
		{"no port", "127.0.0.1", true},
		{"empty", "", true},
		{"loopback IPv4", "127.0.0.1:9", false}, // controls: both loopback families are accepted
		{"loopback IPv6", "[::1]:9", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := newRecordingTB(t)
			before := testDialCurrent.Load()
			fatal := rt.Run(func() { useDial(rt, map[string]string{"a.test.example:443": tc.target}) })
			if fatal != tc.fatal {
				t.Fatalf("useDial fatal = %v, want %v (errors %q)", fatal, tc.fatal, rt.Errors())
			}
			if tc.fatal {
				requireErrorContaining(t, rt.Errors(), "loopback")
				if testDialCurrent.Load() != before {
					t.Error("a rejected useDial left a recorder installed")
				}
			}
			rt.RunCleanups()
		})
	}
}

func TestUseDialRestoresTheSeam(t *testing.T) {
	portA, acceptedA := dialTestListen(t)
	portB, acceptedB := dialTestListen(t)
	addrA, addrB := net.JoinHostPort("127.0.0.1", portA), net.JoinHostPort("127.0.0.1", portB)

	// Production behaviour: a loopback address is refused by SafeDial. These dials use IP literals, so nothing is
	// resolved.
	requireRefused := func(addr string) {
		t.Helper()
		conn, err := dial(selftestContext(t), "tcp", addr)
		if err == nil {
			_ = conn.Close()
			t.Fatalf("dial %s succeeded, want a refusal by SafeDial", addr)
		}
		if !errors.Is(err, ErrNonPublicIP) {
			t.Fatalf("dial %s = %v, want an error that wraps ErrNonPublicIP", addr, err)
		}
	}
	requireRefused(addrA)
	dialTestExpectNoConn(t, acceptedA)

	outer := newRecordingTB(t)
	useDial(outer, map[string]string{"x.test.example:80": addrA})
	conn, err := dial(selftestContext(t), "tcp", "x.test.example:80")
	if err != nil {
		t.Fatalf("dial through the outer seam: %v", err)
	}
	_ = conn.Close()
	dialTestExpectConn(t, acceptedA)

	// A nested seam shadows the outer one completely.
	inner := newRecordingTB(t)
	useDial(inner, map[string]string{"y.test.example:80": addrB})
	conn, err = dial(selftestContext(t), "tcp", "y.test.example:80")
	if err != nil {
		t.Fatalf("dial through the inner seam: %v", err)
	}
	_ = conn.Close()
	dialTestExpectConn(t, acceptedB)
	if _, err = dial(selftestContext(t), "tcp", "x.test.example:80"); !errors.Is(err, errUnexpectedDial) {
		t.Fatalf("the inner seam answered a name that only the outer seam maps: %v", err)
	}

	// Cleanup of the inner seam brings the outer one back.
	inner.RunCleanups()
	conn, err = dial(selftestContext(t), "tcp", "x.test.example:80")
	if err != nil {
		t.Fatalf("dial after the inner cleanup: %v", err)
	}
	_ = conn.Close()
	dialTestExpectConn(t, acceptedA)

	// Cleanup of the outer seam brings production behaviour back.
	outer.RunCleanups()
	requireRefused(addrA)
	if testDialCurrent.Load() != nil {
		t.Error("a recorder is still installed after every cleanup ran")
	}

	// A late call on a finished recorder is refused and does not report to the finished test.
	late := newRecordingTB(t)
	rec := useDial(late, map[string]string{"z.test.example:80": addrA})
	late.RunCleanups()
	rec.mu.Lock()
	done := rec.done
	rec.mu.Unlock()
	if !done {
		t.Fatal("the recorder was not marked done by its cleanup")
	}
	if _, err := rec.dial(selftestContext(t), "tcp", "other.test.example:80"); !errors.Is(err, errUnexpectedDial) {
		t.Fatalf("late dial = %v, want errUnexpectedDial", err)
	}
	if len(late.Errors()) != 0 {
		t.Fatalf("a late dial reported to a finished test: %q", late.Errors())
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Test certificates and the TLS mock
// ---------------------------------------------------------------------------------------------------------------

func TestTLSMockUpstream(t *testing.T) {
	mock := newTLSMockUpstream(t, testHostNPM)
	if upstreamRootCAs == nil {
		t.Fatal("newTLSMockUpstream did not install its CA through upstreamRootCAs")
	}
	if mock.CA == nil || !strings.HasPrefix(mock.URL, "https://127.0.0.1:") {
		t.Fatalf("mock CA = %v, URL = %q", mock.CA, mock.URL)
	}
	rec := useDial(t, map[string]string{
		testHostNPM + ":443": mock.Addr(),
		"other.test.example": mock.Addr(), // a name that the certificate does not cover
	})

	client := &http.Client{Transport: newTransport(), Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()

	t.Run("a name in the certificate verifies", func(t *testing.T) {
		resp, err := client.Get("https://" + testHostNPM + "/x")
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		_ = resp.Body.Close()
		last, ok := mock.Last()
		if !ok || !last.TLS || last.Host != testHostNPM {
			t.Errorf("last request = %+v, %v; want a TLS request for %s", last, ok, testHostNPM)
		}
	})

	t.Run("a name that is not in the certificate fails verification", func(t *testing.T) {
		before := mock.Count()
		_, err := client.Get("https://other.test.example/x")
		if err == nil {
			t.Fatal("GET for a name outside the certificate succeeded, want a verification error")
		}
		if !strings.Contains(err.Error(), "x509") {
			t.Errorf("error = %v, want an x509 verification error", err)
		}
		if mock.Count() != before {
			t.Errorf("the mock received a request although the handshake failed")
		}
	})

	if rec.Count() != 2 {
		t.Errorf("rec.Count() = %d, want 2", rec.Count())
	}
	if mock.Conns() != 2 {
		t.Errorf("mock.Conns() = %d, want 2 (one finished handshake, one refused by the client)", mock.Conns())
	}
}

func TestTLSMockUpstreamWithAnUntrustedCA(t *testing.T) {
	ca := newTestCA(t)
	mock := newTLSMockUpstreamWithCA(t, ca, testHostPyPI)
	useDial(t, map[string]string{testHostPyPI + ":443": mock.Addr()})

	// Without trust: the handshake fails and the mock sees a connection and no request.
	client := &http.Client{Transport: newTransport(), Timeout: 10 * time.Second}
	_, err := client.Get("https://" + testHostPyPI + "/x")
	client.CloseIdleConnections()
	if err == nil || !strings.Contains(err.Error(), "x509") {
		t.Fatalf("GET with an untrusted CA = %v, want an x509 error", err)
	}
	if mock.Count() != 0 || mock.Conns() != 1 {
		t.Fatalf("mock saw %d requests and %d connections, want 0 and 1", mock.Count(), mock.Conns())
	}

	// Control: once the CA is trusted, the same request succeeds, so the failure above was the trust.
	useTestCA(t, ca)
	client = &http.Client{Transport: newTransport(), Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + testHostPyPI + "/x")
	client.CloseIdleConnections()
	if err != nil {
		t.Fatalf("GET after useTestCA: %v", err)
	}
	_ = resp.Body.Close()
	if mock.Count() != 1 {
		t.Fatalf("mock saw %d requests after useTestCA, want 1", mock.Count())
	}
}

func TestUseTestCARestoresAndAccumulates(t *testing.T) {
	rt := newRecordingTB(t)
	prev := upstreamRootCAs
	caA, caB := newTestCA(t), newTestCA(t)

	useTestCA(rt, caA)
	afterA := upstreamRootCAs
	if afterA == nil || afterA == prev {
		t.Fatal("useTestCA did not install a pool")
	}
	useTestCA(rt, caB)
	afterB := upstreamRootCAs
	if afterB == afterA {
		t.Fatal("a second useTestCA replaced nothing")
	}
	// The pool holds both authorities. Verify a leaf of each against the combined pool.
	for name, ca := range map[string]*testCA{"A": caA, "B": caB} {
		leaf := ca.Issue(t, "leaf.test.example")
		parsed, err := parseLeaf(leaf.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parsed.Verify(verifyOptions("leaf.test.example", afterB)); err != nil {
			t.Errorf("a certificate of CA %s does not verify against the accumulated pool: %v", name, err)
		}
	}
	// Control: an unrelated CA does not verify, so the check above is not trivially true.
	stranger := newTestCA(t).Issue(t, "leaf.test.example")
	parsed, err := parseLeaf(stranger.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parsed.Verify(verifyOptions("leaf.test.example", afterB)); err == nil {
		t.Error("a certificate of an unrelated CA verified against the pool")
	}

	rt.RunCleanups()
	if upstreamRootCAs != prev {
		t.Error("upstreamRootCAs was not restored")
	}
}

func TestTestCAIssueNeedsANameAndIsScoped(t *testing.T) {
	rt := newRecordingTB(t)
	ca := newTestCA(t)
	if !rt.Run(func() { ca.Issue(rt) }) {
		t.Fatal("Issue with no names did not fail the test")
	}
	// Control: with a name it works and records nothing.
	rt2 := newRecordingTB(t)
	cert := ca.Issue(rt2, "a.test.example", "b.test.example")
	if len(rt2.Errors()) != 0 || len(cert.Certificate) != 1 {
		t.Fatalf("Issue reported %q or returned %d certificates", rt2.Errors(), len(cert.Certificate))
	}
	parsed, err := parseLeaf(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(parsed.DNSNames, ","); got != "a.test.example,b.test.example" {
		t.Errorf("DNSNames = %q", got)
	}
	if _, err := parsed.Verify(verifyOptions("c.test.example", ca.Pool())); err == nil {
		t.Error("the certificate verified for a name it was not issued for")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Mock upstreams
// ---------------------------------------------------------------------------------------------------------------

func TestMockUpstreamRecordsRequests(t *testing.T) {
	mock := newMockUpstream(t)
	client := mock.HTTPClient()

	// The control for every count below: nothing has been sent yet.
	if mock.Count() != 0 || mock.Conns() != 0 || len(mock.Requests()) != 0 {
		t.Fatalf("a new mock reports Count %d, Conns %d, Requests %d; want zeros", mock.Count(), mock.Conns(), len(mock.Requests()))
	}
	if _, ok := mock.Last(); ok {
		t.Fatal("Last() of a new mock reported a request")
	}

	req, err := http.NewRequest(http.MethodPost, mock.URL+"/a%2Fb/c%20d?x=1&y=%7E", strings.NewReader("hello"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-Probe", "one")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Errorf("default response = %d %q, want 200 \"ok\"", resp.StatusCode, body)
	}

	if mock.Count() != 1 || mock.Conns() != 1 {
		t.Fatalf("Count = %d, Conns = %d after one request, want 1 and 1", mock.Count(), mock.Conns())
	}
	got := mock.Requests()[0]
	if got.Method != http.MethodPost {
		t.Errorf("Method = %q", got.Method)
	}
	if got.RequestURI != "/a%2Fb/c%20d?x=1&y=%7E" {
		t.Errorf("RequestURI = %q, want the exact wire form", got.RequestURI)
	}
	if got.Path != "/a/b/c d" {
		t.Errorf("Path = %q, want the decoded path", got.Path)
	}
	if got.EscapedPath != "/a%2Fb/c%20d" {
		t.Errorf("EscapedPath = %q, want the encoded path", got.EscapedPath)
	}
	if got.RawQuery != "x=1&y=%7E" {
		t.Errorf("RawQuery = %q", got.RawQuery)
	}
	if got.Header.Get("X-Probe") != "one" {
		t.Errorf("Header X-Probe = %q", got.Header.Get("X-Probe"))
	}
	if string(got.Body) != "hello" || got.ContentLength != 5 {
		t.Errorf("Body = %q, ContentLength = %d", got.Body, got.ContentLength)
	}
	if got.TLS || got.Host != strings.TrimPrefix(mock.URL, "http://") {
		t.Errorf("TLS = %v, Host = %q", got.TLS, got.Host)
	}

	// A second request, with a scripted answer and a handler that can still read the recorded body.
	mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.Copy(w, r.Body)
	})
	resp, err = client.Post(mock.URL+"/echo", "text/plain", strings.NewReader("ping"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || string(body) != "ping" {
		t.Errorf("scripted response = %d %q, want 202 \"ping\"", resp.StatusCode, body)
	}
	last, ok := mock.Last()
	if !ok || last.Path != "/echo" || string(last.Body) != "ping" || mock.Count() != 2 || mock.Conns() != 2 {
		t.Errorf("after the second request: Last = %+v, %v; Count = %d; Conns = %d", last, ok, mock.Count(), mock.Conns())
	}

	mock.Respond(http.StatusTeapot, "short and stout")
	resp, err = client.Get(mock.URL + "/tea")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTeapot || string(body) != "short and stout" {
		t.Errorf("Respond = %d %q", resp.StatusCode, body)
	}

	// Requests returns a copy.
	reqs := mock.Requests()
	reqs[0].Method = "CHANGED"
	if mock.Requests()[0].Method != http.MethodPost {
		t.Error("Requests() shares memory with the recorder")
	}

	mock.Reset()
	if mock.Count() != 0 || mock.Conns() != 0 {
		t.Errorf("after Reset: Count = %d, Conns = %d", mock.Count(), mock.Conns())
	}
}

func TestMockUpstreamStopsAtCleanup(t *testing.T) {
	rt := newRecordingTB(t)
	mock := newMockUpstream(rt)
	addr := mock.Addr()

	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("the mock does not accept connections before its cleanup: %v", err)
	}
	_ = conn.Close()

	rt.RunCleanups()
	if conn, err := net.DialTimeout("tcp", addr, 2*time.Second); err == nil {
		_ = conn.Close()
		t.Fatal("the mock still accepts connections after its cleanup")
	}
	if len(rt.Errors()) != 0 {
		t.Fatalf("the cleanup reported %q", rt.Errors())
	}
}

func TestRawUpstream(t *testing.T) {
	rt := newRecordingTB(t)
	u := newRawUpstream(rt, rawEcho)
	if u.Conns() != 0 {
		t.Fatalf("Conns() = %d before any connection, want 0", u.Conns())
	}

	conn, err := net.DialTimeout("tcp", u.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("hello tunnel")); err != nil {
		t.Fatal(err)
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	// rawEcho echoes until it sees the half-close, then half-closes back, so ReadAll ends.
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "hello tunnel" {
		t.Fatalf("echo = %q, %v; want \"hello tunnel\"", got, err)
	}
	if u.Conns() != 1 {
		t.Errorf("Conns() = %d, want 1", u.Conns())
	}

	// A connection whose handler never returns is released by the cleanup, and the cleanup does not report a hang.
	started := make(chan struct{})
	stuck := make(chan struct{})
	u2 := newRawUpstream(rt, func(c net.Conn) {
		close(started)
		_, _ = c.Read(make([]byte, 1)) // blocks until the peer sends or the cleanup closes the connection
		close(stuck)
	})
	c2, err := net.DialTimeout("tcp", u2.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c2.Close() }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("the raw upstream never started the connection handler")
	}
	rt.RunCleanups()
	select {
	case <-stuck:
	case <-time.After(5 * time.Second):
		t.Fatal("the cleanup did not release a blocked connection handler")
	}
	if len(rt.Errors()) != 0 {
		t.Fatalf("the cleanups reported %q", rt.Errors())
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Recorders and the Config builder
// ---------------------------------------------------------------------------------------------------------------

func TestEventLog(t *testing.T) {
	var l eventLog
	if l.Len() != 0 || len(l.Events()) != 0 {
		t.Fatal("a new log is not empty")
	}

	const goroutines, each = 16, 25
	var wg sync.WaitGroup
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < each; i++ {
				l.Emit(Event{Component: "connect", Target: "x"})
			}
		}()
	}
	wg.Wait()
	if l.Len() != goroutines*each {
		t.Fatalf("Len() = %d, want %d", l.Len(), goroutines*each)
	}

	evs := l.Events()
	evs[0].Component = "changed"
	if l.Events()[0].Component != "connect" {
		t.Error("Events() shares memory with the log")
	}
	l.Reset()
	if l.Len() != 0 {
		t.Errorf("Len() = %d after Reset", l.Len())
	}
}

func TestHaltSwitch(t *testing.T) {
	var h haltSwitch
	if h.Halted() {
		t.Fatal("a new switch is halted")
	}
	h.Set(true)
	if !h.Halted() {
		t.Fatal("Set(true) did not halt")
	}
	h.Set(false)
	if h.Halted() {
		t.Fatal("Set(false) did not resume")
	}
	if h.Calls() != 3 {
		t.Fatalf("Calls() = %d, want 3", h.Calls())
	}
}

func TestSecretStub(t *testing.T) {
	permit := testPermit(t)
	s := newSecretStub(permit)

	t.Run("the permit's credentials have a default answer, other references have none", func(t *testing.T) {
		for _, ref := range []string{testCredModelCo, testCredBearerCo, testCredMCPDocs} {
			v, err := s.Resolve(ref)
			if err != nil || v != testSecretValue(ref) || v == "" {
				t.Errorf("Resolve(%s) = %q, %v; want the default value", ref, v, err)
			}
		}
		if testSecretValue(testCredModelCo) == testSecretValue(testCredBearerCo) {
			t.Error("two references share one default secret")
		}
		if _, err := s.Resolve("env:AIRLOCK_UNKNOWN"); !errors.Is(err, errSecretNotStubbed) {
			t.Errorf("Resolve of an unknown reference = %v, want errSecretNotStubbed", err)
		}
		if got := s.Count(); got != 4 {
			t.Errorf("Count() = %d, want 4", got)
		}
		if got := s.CountFor(testCredModelCo); got != 1 {
			t.Errorf("CountFor(modelco) = %d, want 1", got)
		}
		calls := s.Calls()
		if len(calls) != 4 || calls[3] != "env:AIRLOCK_UNKNOWN" {
			t.Errorf("Calls() = %v", calls)
		}
	})

	t.Run("Set, SetErr, SetFunc and Reset", func(t *testing.T) {
		s.Reset()
		if s.Count() != 0 {
			t.Fatalf("Count() = %d after Reset", s.Count())
		}
		s.Set(testCredModelCo, "chosen")
		if v, err := s.Resolve(testCredModelCo); v != "chosen" || err != nil {
			t.Errorf("after Set: %q, %v", v, err)
		}
		boom := errors.New("boom")
		s.SetErr(testCredModelCo, boom)
		if _, err := s.Resolve(testCredModelCo); !errors.Is(err, boom) {
			t.Errorf("after SetErr: %v", err)
		}
		s.Set(testCredModelCo, "again") // Set clears an earlier error
		if v, err := s.Resolve(testCredModelCo); v != "again" || err != nil {
			t.Errorf("after Set over an error: %q, %v", v, err)
		}
		s.SetFunc(func(ref string) (string, error) { return "from-func:" + ref, nil })
		if v, err := s.Resolve(testCredBearerCo); v != "from-func:"+testCredBearerCo || err != nil {
			t.Errorf("after SetFunc: %q, %v", v, err)
		}
		if s.Count() != 4 {
			t.Errorf("Count() = %d, want 4: SetFunc must not stop the recording", s.Count())
		}
	})

	t.Run("a function that blocks does not block the stub", func(t *testing.T) {
		blocking := newSecretStub(permit)
		release := make(chan struct{})
		blocking.SetFunc(func(string) (string, error) { <-release; return "v", nil })
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _ = blocking.Resolve(testCredModelCo)
		}()
		// While the first caller is inside the function, the stub still records and still answers other calls.
		deadline := time.Now().Add(5 * time.Second)
		for blocking.Count() == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the first call was never recorded")
			}
			time.Sleep(time.Millisecond)
		}
		if blocking.Count() != 1 || blocking.CountFor(testCredModelCo) != 1 {
			t.Fatalf("Count() = %d while a call is blocked, want 1", blocking.Count())
		}
		close(release)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the blocked call did not return")
		}
	})
}

func TestNewEgressTestConfigDefaults(t *testing.T) {
	permit := testPermit(t)
	e := newEgressTestConfig(t, permit)
	cfg := e.Config

	if cfg.Phase != policy.PkgInstall || cfg.PkgProxy {
		t.Errorf("Phase = %v, PkgProxy = %v; want pkg:install and false", cfg.Phase, cfg.PkgProxy)
	}
	if cfg.Halted == nil || cfg.Secret == nil || cfg.Emit == nil {
		t.Fatal("a callback of the default Config is nil")
	}
	if cfg.PkgCacheDir != "" || cfg.PkgCacheMax != 0 || cfg.ProviderPathPrefixes != nil || cfg.PkgKindAliases != nil {
		t.Errorf("cache or map defaults are not empty: %+v", cfg)
	}
	if !cfg.Permit.Equal(permit) {
		t.Error("Config.Permit is not the permit passed in")
	}

	// The callbacks are wired to the recorders.
	cfg.Emit(Event{Component: "connect", Target: "t"})
	if e.Events.Len() != 1 {
		t.Errorf("Emit did not reach the event log: Len() = %d", e.Events.Len())
	}
	if cfg.Halted() {
		t.Error("Halted() = true on a new harness")
	}
	e.Halt.Set(true)
	if !cfg.Halted() || e.Halt.Calls() != 2 {
		t.Errorf("Halted() after Set(true) did not follow the switch (calls %d)", e.Halt.Calls())
	}
	if v, err := cfg.Secret(testCredModelCo); err != nil || v != testSecretValue(testCredModelCo) {
		t.Errorf("Secret = %q, %v", v, err)
	}
	if e.Secrets.Count() != 1 {
		t.Errorf("Secret did not reach the stub: Count() = %d", e.Secrets.Count())
	}

	if e.Handler() == nil || e.Concrete() == nil {
		t.Fatal("Handler or Concrete returned nil")
	}
	// Concrete is the handler type itself, and not wrapped.
	if _, ok := e.Handler().(*testHandler); !ok {
		t.Error("Handler() is not wrapped by Wrap")
	}
}

func TestNewEgressTestConfigOptions(t *testing.T) {
	permit := testPermit(t)
	boom := errors.New("boom")
	prefixes := map[string][]string{"modelco": {"v1/"}}
	aliases := map[string]string{"files-pypi": "pypi-files"}

	e := newEgressTestConfig(t, permit,
		withPhase(policy.AgentCode),
		withPkgProxy(true),
		withSecrets(map[string]string{testCredModelCo: "chosen"}),
		withProviderPathPrefixes(prefixes),
		withPkgKindAliases(aliases),
		withConfig(func(c *Config) { c.Emit = nil }),
	)
	cfg := e.Config
	if cfg.Phase != policy.AgentCode || !cfg.PkgProxy {
		t.Errorf("Phase = %v, PkgProxy = %v", cfg.Phase, cfg.PkgProxy)
	}
	if v, _ := cfg.Secret(testCredModelCo); v != "chosen" {
		t.Errorf("withSecrets: Secret = %q", v)
	}
	if len(cfg.ProviderPathPrefixes["modelco"]) != 1 || cfg.PkgKindAliases["files-pypi"] != "pypi-files" {
		t.Errorf("maps: %v, %v", cfg.ProviderPathPrefixes, cfg.PkgKindAliases)
	}
	if cfg.Emit != nil {
		t.Error("withConfig did not run, or did not run last")
	}

	t.Run("withSecretFunc decides and the stub still records", func(t *testing.T) {
		e := newEgressTestConfig(t, permit, withSecretFunc(func(string) (string, error) { return "", boom }))
		if _, err := e.Config.Secret(testCredModelCo); !errors.Is(err, boom) {
			t.Errorf("Secret error = %v, want boom", err)
		}
		if e.Secrets.Count() != 1 {
			t.Errorf("Count() = %d, want 1", e.Secrets.Count())
		}
	})

	t.Run("withPkgCache gives a fresh directory that is not created and isolates the environment", func(t *testing.T) {
		e := newEgressTestConfig(t, permit, withPkgCache(4096))
		dir := e.Config.PkgCacheDir
		if !filepath.IsAbs(dir) || e.Config.PkgCacheMax != 4096 {
			t.Fatalf("PkgCacheDir = %q, PkgCacheMax = %d", dir, e.Config.PkgCacheMax)
		}
		if _, err := os.Lstat(dir); err == nil {
			t.Errorf("%s exists; the cache must create its own directory (Requirement 28.1)", dir)
		}
		if _, err := os.Lstat(filepath.Dir(dir)); err != nil {
			t.Errorf("the parent of the cache directory does not exist: %v", err)
		}
		for _, name := range isolatedEnvVars {
			if os.Getenv(name) == "" {
				t.Errorf("%s is not set after withPkgCache (Requirement 30.1)", name)
			}
		}

		// Two harnesses never share a directory.
		other := newEgressTestConfig(t, permit, withPkgCache(1))
		if other.Config.PkgCacheDir == dir {
			t.Error("two harnesses share one cache directory")
		}
	})

	t.Run("withPkgCacheDir uses the directory it is given", func(t *testing.T) {
		e := newEgressTestConfig(t, permit, withPkgCacheDir("/chosen/dir", 7))
		if e.Config.PkgCacheDir != "/chosen/dir" || e.Config.PkgCacheMax != 7 {
			t.Errorf("PkgCacheDir = %q, PkgCacheMax = %d", e.Config.PkgCacheDir, e.Config.PkgCacheMax)
		}
	})

	t.Run("a recordingTB works as the test", func(t *testing.T) {
		rt := newRecordingTB(t)
		e := newEgressTestConfig(rt, permit, withPkgCache(10))
		if e.Config.PkgCacheDir == "" {
			t.Error("withPkgCache did not set the directory for a recordingTB")
		}
	})
}

func TestRequireOneDeny(t *testing.T) {
	deny := func(component, target string) Event {
		return Event{Component: component, Phase: policy.AgentCode, Target: target, Decision: "deny", Detail: "d"}
	}
	tests := []struct {
		name   string
		events []Event
		want   []string // one substring per expected error; none means the call must stay quiet
	}{
		{"control: exactly the expected event", []Event{deny("connect", "h:443")}, nil},
		{"no event", nil, []string{"recorded 0 events"}},
		{"two events", []Event{deny("connect", "h:443"), deny("connect", "h:443")}, []string{"recorded 2 events"}},
		{"wrong component", []Event{deny("http", "h:443")}, []string{`component = "http"`}},
		{"wrong target", []Event{deny("connect", "other:443")}, []string{`target = "other:443"`}},
		{"not a deny", []Event{{Component: "connect", Phase: policy.AgentCode, Target: "h:443", Decision: "allow"}}, []string{`decision = "allow"`}},
		{"wrong phase", []Event{{Component: "connect", Phase: policy.PkgInstall, Target: "h:443", Decision: "deny"}}, []string{"phase"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := newRecordingTB(t)
			e := newEgressTestConfig(rt, testPermit(t), withPhase(policy.AgentCode))
			for _, ev := range tc.events {
				e.Events.Emit(ev)
			}
			got := e.RequireOneDeny(rt, "connect", "h:443")
			requireErrorContaining(t, rt.Errors(), tc.want...)
			if len(tc.events) > 0 && got != tc.events[0] {
				t.Errorf("returned %+v, want the first recorded event %+v", got, tc.events[0])
			}
			if len(tc.events) == 0 && got != (Event{}) {
				t.Errorf("returned %+v for no events, want the zero Event", got)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------
// serve and serveOverHTTP
// ---------------------------------------------------------------------------------------------------------------

func TestServeRecordsTheResponse(t *testing.T) {
	rt := newRecordingTB(t)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen", r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
		_, _ = io.WriteString(w, "body")
	})
	res := serve(rt, h, httptest.NewRequest(http.MethodGet, "/some/path", nil))
	if res.Code != http.StatusTeapot || res.Body.String() != "body" || res.Header().Get("X-Seen") != "/some/path" {
		t.Fatalf("response = %d %q %q", res.Code, res.Body.String(), res.Header().Get("X-Seen"))
	}
	if res.Aborted || res.Panic != nil || len(rt.Errors()) != 0 {
		t.Fatalf("Aborted = %v, Panic = %v, errors = %q", res.Aborted, res.Panic, rt.Errors())
	}
}

func TestServeReportsAnEventAfterTheStatus(t *testing.T) {
	emit := func(e *egressHarness) {
		e.Config.Emit(Event{Component: componentConnect, Target: "t", Decision: decisionDeny})
	}
	tests := []struct {
		name    string
		handler func(e *egressHarness) http.HandlerFunc
		late    bool
	}{
		{"control: event before WriteHeader", func(e *egressHarness) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { emit(e); w.WriteHeader(http.StatusForbidden) }
		}, false},
		{"control: event and no status at all", func(e *egressHarness) http.HandlerFunc {
			return func(_ http.ResponseWriter, _ *http.Request) { emit(e) }
		}, false},
		{"event after WriteHeader", func(e *egressHarness) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden); emit(e) }
		}, true},
		{"event after an implicit 200 by Write", func(e *egressHarness) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "x"); emit(e) }
		}, true},
		{"event after Flush", func(e *egressHarness) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { w.(http.Flusher).Flush(); emit(e) }
		}, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rt := newRecordingTB(t)
			e := newEgressTestConfig(rt, testPermit(t))
			serve(rt, e.Wrap(tc.handler(e)), httptest.NewRequest(http.MethodGet, "/x", nil))
			if !tc.late {
				requireErrorContaining(t, rt.Errors())
				return
			}
			requireErrorContaining(t, rt.Errors(), "Requirement 2.9")
			// The report is consumed: running the cleanups, which check again, finds nothing new.
			rt.RunCleanups()
			requireErrorContaining(t, rt.Errors(), "Requirement 2.9")
		})
	}

	t.Run("an unwrapped handler is not checked", func(t *testing.T) {
		rt := newRecordingTB(t)
		e := newEgressTestConfig(rt, testPermit(t))
		h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK); emit(e) })
		serve(rt, h, httptest.NewRequest(http.MethodGet, "/x", nil))
		requireErrorContaining(t, rt.Errors())
	})

	t.Run("the check is quiet while several requests are in flight", func(t *testing.T) {
		rt := newRecordingTB(t)
		e := newEgressTestConfig(rt, testPermit(t))
		inFlight := make(chan struct{})
		release := make(chan struct{})
		blocker := e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			close(inFlight)
			<-release
		}))
		go func() {
			rec := httptest.NewRecorder()
			blocker.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/blocked", nil))
		}()
		select {
		case <-inFlight:
		case <-time.After(5 * time.Second):
			t.Fatal("the blocking request never started")
		}
		other := e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK); emit(e) }))
		serve(rt, other, httptest.NewRequest(http.MethodGet, "/x", nil))
		close(release)
		requireErrorContaining(t, rt.Errors())
	})
}

func TestServeHandlesPanicsAndHangs(t *testing.T) {
	t.Run("ErrAbortHandler sets Aborted", func(t *testing.T) {
		rt := newRecordingTB(t)
		h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
		res := serve(rt, h, httptest.NewRequest(http.MethodGet, "/x", nil))
		if !res.Aborted || res.Panic != nil || len(rt.Errors()) != 0 {
			t.Fatalf("Aborted = %v, Panic = %v, errors = %q", res.Aborted, res.Panic, rt.Errors())
		}
	})

	t.Run("another panic is reported and stored", func(t *testing.T) {
		rt := newRecordingTB(t)
		h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("kaboom") })
		res := serve(rt, h, httptest.NewRequest(http.MethodGet, "/x", nil))
		if res.Aborted || res.Panic != "kaboom" {
			t.Fatalf("Aborted = %v, Panic = %v", res.Aborted, res.Panic)
		}
		requireErrorContaining(t, rt.Errors(), "kaboom")
	})

	t.Run("a hang is a failure that ends the test early, and the handler's context ends", func(t *testing.T) {
		withLimit(t, &testServeTimeout, 100*time.Millisecond)
		rt := newRecordingTB(t)
		released := make(chan struct{})
		h := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			close(released)
		})
		start := time.Now()
		if !rt.Run(func() { serve(rt, h, httptest.NewRequest(http.MethodGet, "/x", nil)) }) {
			t.Fatal("serve did not fail the test for a handler that hangs")
		}
		if time.Since(start) > 5*time.Second {
			t.Fatalf("serve took %v to give up", time.Since(start))
		}
		requireErrorContaining(t, rt.Errors(), "did not return")
		select {
		case <-released:
		case <-time.After(5 * time.Second):
			t.Fatal("the handler's context was not cancelled after the timeout")
		}
	})

	t.Run("a handler that ignores its context is given up on by the watchdog", func(t *testing.T) {
		withLimit(t, &testServeTimeout, 50*time.Millisecond)
		rt := newRecordingTB(t)
		block := make(chan struct{})
		t.Cleanup(func() { close(block) }) // releases the abandoned handler goroutine
		h := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-block })
		start := time.Now()
		if !rt.Run(func() { serve(rt, h, httptest.NewRequest(http.MethodGet, "/x", nil)) }) {
			t.Fatal("serve did not fail the test for a handler that ignores its context")
		}
		if d := time.Since(start); d < testServeTimeout+testServeGrace || d > 10*time.Second {
			t.Fatalf("serve gave up after %v, want just over %v", d, testServeTimeout+testServeGrace)
		}
		requireErrorContaining(t, rt.Errors(), "did not return")
	})

	t.Run("a deadline that the test put on the request is not reported", func(t *testing.T) {
		rt := newRecordingTB(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			w.WriteHeader(http.StatusGatewayTimeout)
		})
		res := serve(rt, h, httptest.NewRequest(http.MethodGet, "/x", nil).WithContext(ctx))
		if res.Code != http.StatusGatewayTimeout || len(rt.Errors()) != 0 {
			t.Fatalf("Code = %d, errors = %q", res.Code, rt.Errors())
		}
	})

	t.Run("control: a prompt handler under the same lowered timeout", func(t *testing.T) {
		withLimit(t, &testServeTimeout, 100*time.Millisecond)
		rt := newRecordingTB(t)
		res := serve(rt, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }),
			httptest.NewRequest(http.MethodGet, "/x", nil))
		if res.Code != http.StatusNoContent || len(rt.Errors()) != 0 {
			t.Fatalf("Code = %d, errors = %q", res.Code, rt.Errors())
		}
	})
}

// TestTrackStatusKeepsTheCapabilitiesOfTheWriter shows that a handler sees a Hijacker and a Flusher exactly when the
// writer underneath is one, so a test of "the writer cannot be hijacked" tests that.
func TestTrackStatusKeepsTheCapabilitiesOfTheWriter(t *testing.T) {
	type plain struct{ http.ResponseWriter }
	type hijackOnly struct {
		http.ResponseWriter
		http.Hijacker
	}
	tests := []struct {
		name       string
		w          http.ResponseWriter
		wantFlush  bool
		wantHijack bool
	}{
		{"recorder: flushes, cannot hijack", httptest.NewRecorder(), true, false},
		{"neither", plain{httptest.NewRecorder()}, false, false},
		{"hijack only", hijackOnly{httptest.NewRecorder(), nil}, false, true},
		{"both", struct {
			http.ResponseWriter
			http.Hijacker
			http.Flusher
		}{httptest.NewRecorder(), nil, httptest.NewRecorder()}, true, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w, st := trackStatus(tc.w)
			_, canFlush := w.(http.Flusher)
			_, canHijack := w.(http.Hijacker)
			if canFlush != tc.wantFlush || canHijack != tc.wantHijack {
				t.Fatalf("Flusher = %v, Hijacker = %v; want %v and %v", canFlush, canHijack, tc.wantFlush, tc.wantHijack)
			}
			if st.written.Load() {
				t.Error("a new tracker reports a written status")
			}
		})
	}
}

func TestServeOverHTTP(t *testing.T) {
	seen := make(chan string, 8)
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.Method + " " + r.RequestURI
		w.WriteHeader(http.StatusForbidden)
	})
	e := newEgressTestConfig(t, testPermit(t))
	srv := serveOverHTTP(t, e.Wrap(inner))
	next := func(t *testing.T) string {
		t.Helper()
		select {
		case s := <-seen:
			return s
		case <-time.After(5 * time.Second):
			t.Fatal("the handler saw no request")
			return ""
		}
	}

	t.Run("an origin-form request through HTTPClient", func(t *testing.T) {
		resp, err := srv.HTTPClient().Get(srv.URL + "/direct?q=1")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", resp.StatusCode)
		}
		if got := next(t); got != "GET /direct?q=1" {
			t.Fatalf("handler saw %q", got)
		}
	})

	t.Run("ProxyClient sends an absolute-form request for http", func(t *testing.T) {
		resp, err := srv.ProxyClient(t, nil).Get("http://" + testHostConnect + "/p")
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got, want := next(t), "GET http://"+testHostConnect+"/p"; got != want {
			t.Fatalf("handler saw %q, want %q", got, want)
		}
	})

	t.Run("ProxyClient sends CONNECT for https", func(t *testing.T) {
		// The handler answers 403 to the CONNECT, so the client reports an error; what matters is what it sent.
		_, err := srv.ProxyClient(t, nil).Get("https://" + testHostConnect + "/")
		if err == nil {
			t.Fatal("the request succeeded although the proxy refused the tunnel")
		}
		if got, want := next(t), "CONNECT "+testHostConnect+":443"; got != want {
			t.Fatalf("handler saw %q, want %q", got, want)
		}
	})

	t.Run("RawConn speaks to the server", func(t *testing.T) {
		conn := srv.RawConn(t)
		if _, err := io.WriteString(conn, "GET /raw HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil || !strings.HasPrefix(line, "HTTP/1.1 403") {
			t.Fatalf("status line = %q, %v", line, err)
		}
		if got := next(t); got != "GET /raw" {
			t.Fatalf("handler saw %q", got)
		}
	})
}

func TestServeOverHTTPReportsALateEventAtCleanup(t *testing.T) {
	rt := newRecordingTB(t)
	e := newEgressTestConfig(rt, testPermit(t))
	srv := serveOverHTTP(rt, e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		e.Config.Emit(Event{Component: componentConnect, Target: "late", Decision: decisionDeny})
	})))
	resp, err := srv.HTTPClient().Get(srv.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if len(rt.Errors()) != 0 {
		t.Fatalf("reported before the cleanup: %q", rt.Errors())
	}
	rt.RunCleanups()
	requireErrorContaining(t, rt.Errors(), "Requirement 2.9")
}

// TestServeOverHTTPServesAHijackedConnection shows that the real writer of serveOverHTTP can hijack through the
// tracker, which is what the CONNECT tests need.
func TestServeOverHTTPServesAHijackedConnection(t *testing.T) {
	e := newEgressTestConfig(t, testPermit(t))
	srv := serveOverHTTP(t, e.Wrap(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\nhi")
		_ = rw.Flush()
	})))
	conn := srv.RawConn(t)
	if _, err := io.WriteString(conn, "CONNECT x.test.example:443 HTTP/1.1\r\nHost: x.test.example:443\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(conn)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read: %v", err)
	}
	if !strings.HasPrefix(string(got), "HTTP/1.1 200 Connection Established") || !strings.HasSuffix(string(got), "hi") {
		t.Fatalf("hijacked response = %q", got)
	}
}
