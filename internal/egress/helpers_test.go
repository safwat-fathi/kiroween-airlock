package egress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"airlock/internal/policy"
	"pgregory.net/rapid"
)

// Shared test support for the egress spec (Requirements 30, 31). Tasks 3.4 to 15 build on the names below, so the
// names and signatures are stable. The tests of these helpers are in helpers_selftest_test.go.
//
// Index (full documentation sits at each definition):
//
//	The test permit
//	  const testPermitTOML; consts testHost*, testCred*; var testAllHosts
//	  func mustPermit(t testing.TB, doc string) policy.Permit
//	  func testPermit(t testing.TB) policy.Permit
//
//	A testing.TB that records instead of failing
//	  func newRecordingTB(t testing.TB) *recordingTB
//	  (*recordingTB) Errors() []string; RunCleanups(); Run(fn func()) (fatal bool)
//
//	The dial seam
//	  func useDial(t testing.TB, routes map[string]string) *dialRecorder
//	  (*dialRecorder) Count() int; Calls() []dialCall; Addrs() []string; Unexpected() []string; Reset()
//
//	Test certificates
//	  func newTestCA(t testing.TB) *testCA
//	  (*testCA) Pool() *x509.CertPool; Issue(t testing.TB, names ...string) tls.Certificate
//	  func useTestCA(t testing.TB, cas ...*testCA)
//
//	Mock upstreams
//	  func newMockUpstream(t testing.TB) *mockUpstream
//	  func newTLSMockUpstream(t testing.TB, names ...string) *mockUpstream
//	  func newTLSMockUpstreamWithCA(t testing.TB, ca *testCA, names ...string) *mockUpstream
//	  (*mockUpstream) Addr() string; Count() int; Conns() int; Requests() []recordedRequest;
//	      Last() (recordedRequest, bool); Respond(status int, body string); SetHandler(h http.HandlerFunc);
//	      Reset(); HTTPClient() *http.Client
//	  func newRawUpstream(t testing.TB, serveConn func(conn net.Conn)) *rawUpstream
//	  func rawEcho(conn net.Conn)
//	  (*rawUpstream) Addr() string; Conns() int
//
//	Recorders and the Config builder
//	  func newEgressTestConfig(t testing.TB, permit policy.Permit, opts ...configOption) *egressHarness
//	  options: withPhase, withPkgProxy, withSecrets, withSecretFunc, withPkgCache, withPkgCacheDir,
//	      withProviderPathPrefixes, withPkgKindAliases, withConfig
//	  (*egressHarness) Handler() http.Handler; Concrete() *handler; Wrap(inner http.Handler) http.Handler;
//	      RequireOneDeny(t testing.TB, component, target string) Event
//	  type eventLog, haltSwitch, secretStub (methods documented at their definitions)
//
//	Serving a request
//	  func serve(t testing.TB, h http.Handler, req *http.Request) *serveResult
//	  func serveOverHTTP(t testing.TB, h http.Handler) *httpServer
//	  (*httpServer) Addr() string; HTTPClient() *http.Client; ProxyClient(t testing.TB, roots *x509.CertPool) *http.Client;
//	      RawConn(t testing.TB) net.Conn
//
// Rules for every test that uses these helpers: never call t.Parallel (the dial seam, upstreamRootCAs and the
// limits are package-level variables), and install the dial seam with useDial before the first request, never by
// assigning dial.

// testDiscardLog is the ErrorLog of every httptest server in this file, so a TLS handshake that a test makes fail
// on purpose does not print to standard error.
var testDiscardLog = log.New(io.Discard, "", 0)

// ---------------------------------------------------------------------------------------------------------------
// The test permit
// ---------------------------------------------------------------------------------------------------------------

// testPermitTOML is the permit that most tests use. Every host is a name below the reserved ".example" domain, so
// nothing here can resolve, except api.github.com and codeload.github.com, which the policy package accepts only as
// registry upstreams and which the dial seam maps to a loopback mock like every other host.
//
// What it holds:
//
//	Connect_Hosts     tunnel.test.example (both phases); install.test.example (pkg:install only);
//	                  agent.test.example (agent:code only)
//	Registry_Routes   /pkg/npm/ /pkg/pypi/ /pkg/files-pypi/ /pkg/packagist/ /pkg/gh-zip/ /pkg/gh-codeload/
//	                  (the six Pkg_Kind names of Requirement 24.1, so every kind is reachable; the embedded
//	                  default permit uses other prefixes, see C-1). No registry carries a credential (A-11).
//	Provider_Routes   modelco  /provider/modelco/   x-api-key, no scheme,  env:AIRLOCK_MODELCO
//	                  bearerco /provider/bearerco/  authorization + Bearer, env:AIRLOCK_BEARERCO,
//	                           upstream path /v1/ (so a test sees the upstream path joined to Route_Rest)
//	MCP_Servers       docs  https://mcp.docs.test.example/rpc  tools search, fetch  env:AIRLOCK_DOCS_MCP
//	                  open  https://mcp.open.test.example/     tools echo           no credential
//
// A test that needs another shape (overlapping prefixes, a tool named "*") writes its own document and passes it to
// mustPermit. To test against the embedded default permit use mustPermit(t, string(policy.DefaultPermitBytes())).
//
// TestTestPermitMatchesConstants keeps this document and the testHost* and testCred* constants in step.
const testPermitTOML = `
package_outputs = ["node_modules", "vendor"]

[egress]
connect_hosts = ["tunnel.test.example"]
agents = ["claude"]

[[egress.registries]]
name = "npm"

  [[egress.registries.routes]]
  prefix = "/pkg/npm/"
  upstream = "https://registry.npm.test.example/"

[[egress.registries]]
name = "pypi"

  [[egress.registries.routes]]
  prefix = "/pkg/pypi/"
  upstream = "https://pypi.test.example/"

  [[egress.registries.routes]]
  prefix = "/pkg/files-pypi/"
  upstream = "https://files.pypi.test.example/"

[[egress.registries]]
name = "packagist"

  [[egress.registries.routes]]
  prefix = "/pkg/packagist/"
  upstream = "https://repo.packagist.test.example/"

[[egress.registries]]
name = "github"

  [[egress.registries.routes]]
  prefix = "/pkg/gh-zip/"
  upstream = "https://api.github.com/"

  [[egress.registries.routes]]
  prefix = "/pkg/gh-codeload/"
  upstream = "https://codeload.github.com/"

[[egress.providers]]
name = "modelco"
prefix = "/provider/modelco/"
upstream = "https://api.modelco.test.example/"
auth_header = "x-api-key"
credential = "env:AIRLOCK_MODELCO"

[[egress.providers]]
name = "bearerco"
prefix = "/provider/bearerco/"
upstream = "https://api.bearerco.test.example/v1/"
auth_header = "authorization"
auth_scheme = "Bearer"
credential = "env:AIRLOCK_BEARERCO"

[[mcp]]
name = "docs"
url = "https://mcp.docs.test.example/rpc"
tools = ["search", "fetch"]
credential = "env:AIRLOCK_DOCS_MCP"

[[mcp]]
name = "open"
url = "https://mcp.open.test.example/"
tools = ["echo"]

[phases."pkg:install"]
connect_hosts = ["install.test.example"]

[phases."agent:code"]
connect_hosts = ["agent.test.example"]
`

// The hosts of testPermitTOML.
const (
	testHostConnect        = "tunnel.test.example"         // Connect_Host of both phases
	testHostInstallOnly    = "install.test.example"        // Connect_Host of pkg:install only
	testHostAgentOnly      = "agent.test.example"          // Connect_Host of agent:code only
	testHostNPM            = "registry.npm.test.example"   // /pkg/npm/
	testHostPyPI           = "pypi.test.example"           // /pkg/pypi/
	testHostPyPIFiles      = "files.pypi.test.example"     // /pkg/files-pypi/
	testHostPackagist      = "repo.packagist.test.example" // /pkg/packagist/
	testHostGitHubAPI      = "api.github.com"              // /pkg/gh-zip/
	testHostGitHubCodeload = "codeload.github.com"         // /pkg/gh-codeload/
	testHostModelCo        = "api.modelco.test.example"    // provider modelco
	testHostBearerCo       = "api.bearerco.test.example"   // provider bearerco, upstream path /v1/
	testHostMCPDocs        = "mcp.docs.test.example"       // MCP server docs
	testHostMCPOpen        = "mcp.open.test.example"       // MCP server open
)

// The Credential_References of testPermitTOML.
const (
	testCredModelCo  = "env:AIRLOCK_MODELCO"
	testCredBearerCo = "env:AIRLOCK_BEARERCO"
	testCredMCPDocs  = "env:AIRLOCK_DOCS_MCP"
)

// testAllHosts is every host name of testPermitTOML. newTLSMockUpstream issues its certificate for all of them when
// it is given no names.
var testAllHosts = []string{
	testHostConnect, testHostInstallOnly, testHostAgentOnly,
	testHostNPM, testHostPyPI, testHostPyPIFiles, testHostPackagist, testHostGitHubAPI, testHostGitHubCodeload,
	testHostModelCo, testHostBearerCo, testHostMCPDocs, testHostMCPOpen,
}

// mustPermit parses doc with policy.Parse and fails the test (t.Fatalf) when it is not a valid permit.
//
//	func mustPermit(t testing.TB, doc string) policy.Permit
func mustPermit(t testing.TB, doc string) policy.Permit {
	t.Helper()
	p, err := policy.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	return p
}

// testPermit returns the parsed testPermitTOML.
//
//	func testPermit(t testing.TB) policy.Permit
func testPermit(t testing.TB) policy.Permit {
	t.Helper()
	return mustPermit(t, testPermitTOML)
}

// ---------------------------------------------------------------------------------------------------------------
// recordingTB: a testing.TB that records instead of failing
// ---------------------------------------------------------------------------------------------------------------

// recordingTB wraps a testing.TB and takes over Helper, Errorf, Error, Fatalf, Fatal, FailNow and Cleanup. Errors
// and fatal calls are recorded and do not fail the real test, and cleanups are held until RunCleanups. A test of a
// helper passes a *recordingTB where the helper takes a testing.TB, and then asserts on what the helper reported.
// That is how a helper that is meant to report a problem is shown to report it (security-invariants: a passing test
// must be able to fail).
//
// Fatalf, Fatal and FailNow record the message and panic with recordingTBFatal. Run catches that panic. Every other
// method (Name, Logf, TempDir, Setenv and so on) reaches the embedded real TB.
//
//	func newRecordingTB(t testing.TB) *recordingTB
//	func (r *recordingTB) Errors() []string      // every Errorf, Error, Fatalf and Fatal message, in order
//	func (r *recordingTB) Helper()               // counts the call
//	func (r *recordingTB) Cleanup(f func())      // holds f
//	func (r *recordingTB) RunCleanups()          // runs the held cleanups, last first, once
//	func (r *recordingTB) Run(fn func()) (fatal bool) // runs fn, and reports whether it called Fatal*/FailNow
type recordingTB struct {
	testing.TB

	mu       sync.Mutex
	errs     []string
	cleanups []func()
	helpers  int
}

// recordingTBFatal is the panic value of a Fatal* call on a recordingTB.
type recordingTBFatal struct{}

// newRecordingTB returns a recordingTB over t. It registers RunCleanups with t.Cleanup, so a test that forgets to
// call RunCleanups does not leak the cleanups of the helpers it exercised.
func newRecordingTB(t testing.TB) *recordingTB {
	t.Helper()
	r := &recordingTB{TB: t}
	t.Cleanup(r.RunCleanups)
	return r
}

func (r *recordingTB) record(msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs = append(r.errs, msg)
}

func (r *recordingTB) Helper() {
	r.mu.Lock()
	r.helpers++
	r.mu.Unlock()
}

func (r *recordingTB) Errorf(format string, args ...any) { r.record(fmt.Sprintf(format, args...)) }
func (r *recordingTB) Error(args ...any)                 { r.record(fmt.Sprint(args...)) }

func (r *recordingTB) Fatalf(format string, args ...any) {
	r.record(fmt.Sprintf(format, args...))
	panic(recordingTBFatal{})
}

func (r *recordingTB) Fatal(args ...any) {
	r.record(fmt.Sprint(args...))
	panic(recordingTBFatal{})
}

func (r *recordingTB) FailNow() { panic(recordingTBFatal{}) }

func (r *recordingTB) Cleanup(f func()) {
	r.mu.Lock()
	r.cleanups = append(r.cleanups, f)
	r.mu.Unlock()
}

// Errors returns a copy of the recorded messages.
func (r *recordingTB) Errors() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.errs...)
}

// RunCleanups runs the held cleanups, the last one registered first, and forgets them, so a second call does
// nothing.
func (r *recordingTB) RunCleanups() {
	for {
		r.mu.Lock()
		n := len(r.cleanups)
		if n == 0 {
			r.mu.Unlock()
			return
		}
		f := r.cleanups[n-1]
		r.cleanups = r.cleanups[:n-1]
		r.mu.Unlock()
		f()
	}
}

// Run calls fn and reports whether it ended in Fatal, Fatalf or FailNow on r. Any other panic passes through.
func (r *recordingTB) Run(fn func()) (fatal bool) {
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(recordingTBFatal); !ok {
				panic(p)
			}
			fatal = true
		}
	}()
	fn()
	return false
}

// closeWithin runs fn, which closes something, and reports a test error when it takes longer than 10 seconds. A
// server that cannot shut down then fails the test and does not hang it (every wait in a test has a deadline).
func closeWithin(t testing.TB, what string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Errorf("%s did not shut down within 10s", what)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The dial seam (Requirement 30.2)
// ---------------------------------------------------------------------------------------------------------------

// errUnexpectedDial is wrapped by the error that the test seam returns for an address the test did not map.
var errUnexpectedDial = errors.New("egress test: dial to an address that the test did not map")

// dialCall is one call of the dial seam. Address is the address argument as the Handler passed it ("host:port").
// Target is the loopback address the seam connected to, or "" when the address was not mapped.
type dialCall struct {
	Network string
	Address string
	Target  string
}

// dialRecorder is the state of one useDial installation. All methods are safe for concurrent use.
//
//	func (d *dialRecorder) Count() int          // every call of the seam, mapped or not
//	func (d *dialRecorder) Calls() []dialCall   // copy of every call, in order
//	func (d *dialRecorder) Addrs() []string     // the Address of every call, in order
//	func (d *dialRecorder) Unexpected() []string // the Address of every call that was not mapped
//	func (d *dialRecorder) Reset()              // forget the recorded calls; the routes stay
type dialRecorder struct {
	t      testing.TB
	routes map[string]string // lower-case key: "host:port" or "host", value: loopback "ip:port"

	mu         sync.Mutex
	done       bool // set by the cleanup; a late call is refused without reporting to a finished test
	calls      []dialCall
	unexpected []string
}

// testDialCurrent is the recorder that the seam trampoline forwards to. Nil means production behaviour.
var testDialCurrent atomic.Pointer[dialRecorder]

// The package-level dial variable is written once, here, before any test goroutine exists. Every later change goes
// through testDialCurrent, so a connection attempt that a transport goroutine starts after a test has ended never
// races with a write to dial. With no useDial in force the trampoline calls SafeDial.DialContext, which is the
// production value of the seam: a test that never calls useDial sees exactly what production code sees, and a
// request to a loopback mock is refused with ErrNonPublicIP (Requirement 7.3).
func init() { dial = testDialTrampoline }

func testDialTrampoline(ctx context.Context, network, address string) (net.Conn, error) {
	if rec := testDialCurrent.Load(); rec != nil {
		return rec.dial(ctx, network, address)
	}
	return SafeDial.DialContext(ctx, network, address)
}

// useDial replaces the dial seam for the rest of t and returns the recorder of its calls. Every upstream
// connection of the Handler then ends at a loopback address that the test chose, or fails.
//
// routes maps the address that the Handler dials to the loopback address to connect to, usually mockUpstream.Addr():
//
//	rec := useDial(t, map[string]string{
//		"registry.npm.test.example:443": mock.Addr(), // exactly "host:port"
//		"api.modelco.test.example":      mock2.Addr(), // host only: any port of that host
//	})
//
// Keys compare in lower case; an exact "host:port" key wins over a host-only key. A value must be an IP address
// and port on a loopback interface, and useDial fails the test (t.Fatalf) for any other value, so no test can
// reach a real host (Requirement 30.5).
//
// A dial to an address that no key covers is counted, calls t.Errorf and returns an error that wraps
// errUnexpectedDial. A dial after the test has ended is refused without reporting. The recorder counts every call,
// so rec.Count() == 0 is the assertion "the Handler dialed nothing" (Requirements 8.8, 31.2).
//
// Calls nest: a second useDial in the same test shadows the first until its own cleanup runs.
//
//	func useDial(t testing.TB, routes map[string]string) *dialRecorder
func useDial(t testing.TB, routes map[string]string) *dialRecorder {
	t.Helper()
	rec := &dialRecorder{t: t, routes: make(map[string]string, len(routes))}
	for key, target := range routes {
		ap, err := netip.ParseAddrPort(target)
		if err != nil || !ap.Addr().IsLoopback() {
			t.Fatalf("useDial: route %q targets %q, which is not a loopback IP address and port (Requirement 30.5)", key, target)
		}
		rec.routes[strings.ToLower(key)] = target
	}
	prev := testDialCurrent.Swap(rec)
	t.Cleanup(func() {
		rec.mu.Lock()
		rec.done = true
		rec.mu.Unlock()
		testDialCurrent.Store(prev)
	})
	return rec
}

// lookup returns the loopback target for address, or "" and false.
func (d *dialRecorder) lookup(address string) (string, bool) {
	if target, ok := d.routes[strings.ToLower(address)]; ok {
		return target, true
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		if target, ok := d.routes[strings.ToLower(host)]; ok {
			return target, true
		}
	}
	return "", false
}

func (d *dialRecorder) dial(ctx context.Context, network, address string) (net.Conn, error) {
	target, ok := d.lookup(address)

	d.mu.Lock()
	d.calls = append(d.calls, dialCall{Network: network, Address: address, Target: target})
	if !ok {
		d.unexpected = append(d.unexpected, address)
		if !d.done {
			// The lock is held so that the cleanup cannot mark the recorder done between this check and the report:
			// t.Errorf on a finished test panics.
			d.t.Errorf("dial seam: the Handler dialed %q (network %q), which the test did not map; mapped: %s", address, network, d.routeKeys())
		}
		d.mu.Unlock()
		return nil, fmt.Errorf("%w: %s", errUnexpectedDial, address)
	}
	d.mu.Unlock()

	nd := net.Dialer{Timeout: 5 * time.Second}
	return nd.DialContext(ctx, "tcp", target)
}

func (d *dialRecorder) routeKeys() string {
	keys := make([]string, 0, len(d.routes))
	for k := range d.routes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return "[" + strings.Join(keys, " ") + "]"
}

func (d *dialRecorder) Count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.calls)
}

func (d *dialRecorder) Calls() []dialCall {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]dialCall(nil), d.calls...)
}

func (d *dialRecorder) Addrs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, len(d.calls))
	for i, c := range d.calls {
		out[i] = c.Address
	}
	return out
}

func (d *dialRecorder) Unexpected() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.unexpected...)
}

func (d *dialRecorder) Reset() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = nil
	d.unexpected = nil
}

// ---------------------------------------------------------------------------------------------------------------
// Test certificates (Requirement 30.2)
// ---------------------------------------------------------------------------------------------------------------

// testCA is a certificate authority that exists for one test. It signs the certificates of the TLS mock upstreams.
// The Handler trusts it only through useTestCA, which sets upstreamRootCAs; no test turns verification off.
//
//	func newTestCA(t testing.TB) *testCA
//	func (ca *testCA) Pool() *x509.CertPool                                // a pool that holds only this CA
//	func (ca *testCA) Issue(t testing.TB, names ...string) tls.Certificate // leaf for the DNS names and 127.0.0.1
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

// testSerial returns a random certificate serial number.
func testSerial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("serial number: %v", err)
	}
	return n
}

func newTestCA(t testing.TB) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               pkix.Name{CommonName: "airlock egress test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &testCA{cert: cert, key: key, pool: pool}
}

func (ca *testCA) Pool() *x509.CertPool { return ca.pool }

// Issue returns a server certificate signed by ca. It is valid for each of names as a DNS name, and for 127.0.0.1,
// so a control request straight to the mock's loopback URL verifies too. It fails the test when names is empty.
func (ca *testCA) Issue(t testing.TB, names ...string) tls.Certificate {
	t.Helper()
	if len(names) == 0 {
		t.Fatalf("testCA.Issue: no host names")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: testSerial(t),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     append([]string(nil), names...),
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// useTestCA makes the Handler trust cas for the rest of t, through the upstreamRootCAs seam. Each call adds to the
// roots that are already installed (a test with several TLS mocks calls it for each CA, or newTLSMockUpstream does
// it) and the cleanup puts the previous value back. The system roots are not added, so a test that uses the seam
// trusts nothing but its own CAs.
//
// newTransport reads upstreamRootCAs when it builds a transport, and New builds the transports, so call useTestCA
// before the Handler is built.
//
//	func useTestCA(t testing.TB, cas ...*testCA)
func useTestCA(t testing.TB, cas ...*testCA) {
	t.Helper()
	prev := upstreamRootCAs
	pool := x509.NewCertPool()
	if prev != nil {
		pool = prev.Clone()
	}
	for _, ca := range cas {
		pool.AddCert(ca.cert)
	}
	upstreamRootCAs = pool
	t.Cleanup(func() { upstreamRootCAs = prev })
}

// testHTTPClient returns a client for talking to a mock or to the Handler directly: no proxy, no keep-alive (so a
// connection count is a request count), no redirect following (so a relayed redirect can be inspected), and a
// 10 second deadline on the whole exchange. roots is the pool that verifies an https server; nil means the system
// roots.
//
//	func testHTTPClient(roots *x509.CertPool) *http.Client
func testHTTPClient(roots *x509.CertPool) *http.Client {
	tr := &http.Transport{
		Proxy:               nil,
		DisableKeepAlives:   true,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Mock upstreams (Requirement 30.2)
// ---------------------------------------------------------------------------------------------------------------

// mockBodyCap is the most request-body bytes that a mock upstream records. Any further bytes are read and dropped.
const mockBodyCap = 8 << 20

// recordedRequest is one request that a mock upstream received.
type recordedRequest struct {
	Method        string
	RequestURI    string      // the request target exactly as it came on the wire, query included
	Path          string      // r.URL.Path, percent-decoded
	EscapedPath   string      // r.URL.EscapedPath(): the path in the encoded form the Handler sent
	RawQuery      string      // r.URL.RawQuery
	Host          string      // r.Host, the Host header
	Header        http.Header // a copy; Host is not in it (see Host)
	Body          []byte      // at most mockBodyCap bytes
	ContentLength int64
	TLS           bool // the request arrived over TLS
}

// mockUpstream is an httptest server on a loopback address that stands in for a registry, a model provider or an
// MCP server. It records every request (method, raw and decoded path, headers, body) and counts requests and
// connections, and it answers with a response the test scripts (200 "ok" by default). Every method is safe for
// concurrent use.
//
// URL is the loopback base URL, "http://127.0.0.1:port" or "https://127.0.0.1:port". CA is the authority that signed
// a TLS mock's certificate, nil for a plain mock. Map the host name that the Handler dials to Addr() with useDial.
//
//	func newMockUpstream(t testing.TB) *mockUpstream                                   // plain HTTP
//	func newTLSMockUpstream(t testing.TB, names ...string) *mockUpstream               // TLS, CA trusted by the Handler
//	func newTLSMockUpstreamWithCA(t testing.TB, ca *testCA, names ...string) *mockUpstream // TLS, CA not trusted
//	func (m *mockUpstream) Addr() string                  // "127.0.0.1:port": the value for useDial
//	func (m *mockUpstream) Count() int                    // requests received
//	func (m *mockUpstream) Conns() int                    // TCP connections accepted, handshake failures included
//	func (m *mockUpstream) Requests() []recordedRequest   // copy of every request, in order
//	func (m *mockUpstream) Last() (recordedRequest, bool) // the latest request
//	func (m *mockUpstream) Respond(status int, body string) // answer every request with this, from now on
//	func (m *mockUpstream) SetHandler(h http.HandlerFunc) // answer every request with h, from now on
//	func (m *mockUpstream) Reset()                        // forget the recorded requests and the counts
//	func (m *mockUpstream) HTTPClient() *http.Client      // a client that talks to this mock directly (control requests)
type mockUpstream struct {
	URL string
	CA  *testCA

	srv   *httptest.Server
	conns atomic.Int64

	mu      sync.Mutex
	reqs    []recordedRequest
	handler http.Handler
}

func newMockUpstream(t testing.TB) *mockUpstream {
	t.Helper()
	return startMock(t, nil, nil)
}

// newTLSMockUpstream starts a TLS mock whose certificate is valid for names (every host of testAllHosts when names
// is empty), signed by a fresh CA that the Handler trusts for the rest of t (useTestCA). Use it when the request
// is supposed to succeed.
func newTLSMockUpstream(t testing.TB, names ...string) *mockUpstream {
	t.Helper()
	ca := newTestCA(t)
	m := newTLSMockUpstreamWithCA(t, ca, names...)
	useTestCA(t, ca)
	return m
}

// newTLSMockUpstreamWithCA is newTLSMockUpstream with a CA the caller supplies and without trusting it. A test of
// an untrusted certificate (Requirement 7.5) passes a CA that it never hands to useTestCA.
func newTLSMockUpstreamWithCA(t testing.TB, ca *testCA, names ...string) *mockUpstream {
	t.Helper()
	if len(names) == 0 {
		names = testAllHosts
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{ca.Issue(t, names...)}, MinVersion: tls.VersionTLS12}
	return startMock(t, cfg, ca)
}

func startMock(t testing.TB, tlsCfg *tls.Config, ca *testCA) *mockUpstream {
	t.Helper()
	m := &mockUpstream{CA: ca}
	m.handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok")
	})
	srv := httptest.NewUnstartedServer(http.HandlerFunc(m.serve))
	srv.Config.ErrorLog = testDiscardLog
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			m.conns.Add(1)
		}
	}
	if tlsCfg != nil {
		srv.TLS = tlsCfg
		srv.StartTLS()
	} else {
		srv.Start()
	}
	m.srv = srv
	m.URL = srv.URL
	t.Cleanup(func() {
		closeWithin(t, "mock upstream", func() {
			srv.CloseClientConnections()
			srv.Close()
		})
	})
	return m
}

// serve records the request and then hands it to the scripted handler. The body is read before the handler runs,
// and handed on again, so a scripted handler can still read it.
func (m *mockUpstream) serve(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, mockBodyCap))
	_, _ = io.Copy(io.Discard, r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))

	rec := recordedRequest{
		Method:        r.Method,
		RequestURI:    r.RequestURI,
		Path:          r.URL.Path,
		EscapedPath:   r.URL.EscapedPath(),
		RawQuery:      r.URL.RawQuery,
		Host:          r.Host,
		Header:        r.Header.Clone(),
		Body:          body,
		ContentLength: r.ContentLength,
		TLS:           r.TLS != nil,
	}
	m.mu.Lock()
	m.reqs = append(m.reqs, rec)
	h := m.handler
	m.mu.Unlock()
	h.ServeHTTP(w, r)
}

func (m *mockUpstream) Addr() string { return m.srv.Listener.Addr().String() }

func (m *mockUpstream) Count() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.reqs)
}

func (m *mockUpstream) Conns() int { return int(m.conns.Load()) }

func (m *mockUpstream) Requests() []recordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]recordedRequest(nil), m.reqs...)
}

func (m *mockUpstream) Last() (recordedRequest, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.reqs) == 0 {
		return recordedRequest{}, false
	}
	return m.reqs[len(m.reqs)-1], true
}

func (m *mockUpstream) Respond(status int, body string) {
	m.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	})
}

func (m *mockUpstream) SetHandler(h http.HandlerFunc) {
	m.mu.Lock()
	m.handler = h
	m.mu.Unlock()
}

func (m *mockUpstream) Reset() {
	m.mu.Lock()
	m.reqs = nil
	m.mu.Unlock()
	m.conns.Store(0)
}

func (m *mockUpstream) HTTPClient() *http.Client {
	if m.CA != nil {
		return testHTTPClient(m.CA.Pool())
	}
	return testHTTPClient(nil)
}

// rawUpstreamDeadline is the deadline that newRawUpstream sets on every connection it accepts.
const rawUpstreamDeadline = 15 * time.Second

// rawUpstream is a TCP listener on 127.0.0.1 for the tests that need byte-level control of the upstream: a tunnel
// echo, a response that announces more bytes than it sends, a half-close. Each accepted connection gets a deadline
// of rawUpstreamDeadline and is handed to serveConn on its own goroutine; the connection is closed when serveConn
// returns. The cleanup closes the listener and every live connection, and waits for the goroutines.
//
//	func newRawUpstream(t testing.TB, serveConn func(conn net.Conn)) *rawUpstream
//	func (u *rawUpstream) Addr() string // "127.0.0.1:port": the value for useDial
//	func (u *rawUpstream) Conns() int   // connections accepted
//	func rawEcho(conn net.Conn)         // a serveConn that echoes until the peer half-closes, then half-closes back
type rawUpstream struct {
	ln    net.Listener
	conns atomic.Int64
	wg    sync.WaitGroup

	mu     sync.Mutex
	closed bool
	live   map[net.Conn]struct{}
}

func newRawUpstream(t testing.TB, serveConn func(conn net.Conn)) *rawUpstream {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	u := &rawUpstream{ln: ln, live: make(map[net.Conn]struct{})}
	u.wg.Add(1)
	go func() {
		defer u.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u.conns.Add(1)
			u.mu.Lock()
			if u.closed {
				u.mu.Unlock()
				_ = c.Close()
				return
			}
			u.live[c] = struct{}{}
			u.wg.Add(1)
			u.mu.Unlock()
			go func() {
				defer u.wg.Done()
				defer func() {
					u.mu.Lock()
					delete(u.live, c)
					u.mu.Unlock()
					_ = c.Close()
				}()
				_ = c.SetDeadline(time.Now().Add(rawUpstreamDeadline))
				serveConn(c)
			}()
		}
	}()
	t.Cleanup(func() {
		u.mu.Lock()
		u.closed = true
		for c := range u.live {
			_ = c.Close()
		}
		u.mu.Unlock()
		_ = ln.Close()
		closeWithin(t, "raw upstream", u.wg.Wait)
	})
	return u
}

func (u *rawUpstream) Addr() string { return u.ln.Addr().String() }
func (u *rawUpstream) Conns() int   { return int(u.conns.Load()) }

func rawEcho(conn net.Conn) {
	_, _ = io.Copy(conn, conn)
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Recorders: events, halt, secrets
// ---------------------------------------------------------------------------------------------------------------

// eventLog records every Event that the Handler emits. Its Emit method is the Config.Emit of newEgressTestConfig.
// It also watches the order of an Event and the response status (Requirement 2.9): see egressHarness.Wrap.
//
//	func (l *eventLog) Emit(ev Event)       // the Config.Emit function
//	func (l *eventLog) Events() []Event     // copy of every event, in order
//	func (l *eventLog) Len() int
//	func (l *eventLog) Reset()              // forget the events
type eventLog struct {
	mu       sync.Mutex
	events   []Event
	inflight []*statusTracker // requests that run through a Wrap'd handler right now
	late     []Event          // events that were emitted after the status of the only request in flight
}

func (l *eventLog) Emit(ev Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, ev)
	// With exactly one request in flight, the event belongs to it. With several the owner is unknown, and the
	// check stays quiet: a missed late event is better than a false report.
	if len(l.inflight) == 1 && l.inflight[0].written.Load() {
		l.late = append(l.late, ev)
	}
}

func (l *eventLog) Events() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Event(nil), l.events...)
}

func (l *eventLog) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.events)
}

func (l *eventLog) Reset() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = nil
	l.late = nil
}

func (l *eventLog) enter(st *statusTracker) {
	l.mu.Lock()
	l.inflight = append(l.inflight, st)
	l.mu.Unlock()
}

func (l *eventLog) leave(st *statusTracker) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, x := range l.inflight {
		if x == st {
			l.inflight = append(l.inflight[:i], l.inflight[i+1:]...)
			return
		}
	}
}

// checkEmitOrder reports, through t.Errorf, every event that was emitted after its response status, and forgets
// them.
func (l *eventLog) checkEmitOrder(t testing.TB) {
	t.Helper()
	l.mu.Lock()
	late := l.late
	l.late = nil
	l.mu.Unlock()
	for _, ev := range late {
		t.Errorf("Emit ran after the response status was written (Requirement 2.9): component %q, target %q", ev.Component, ev.Target)
	}
}

// haltSwitch is the Config.Halted of newEgressTestConfig. It starts not halted and counts its calls.
//
//	func (h *haltSwitch) Halted() bool // the Config.Halted function; counts the call
//	func (h *haltSwitch) Set(v bool)   // halt (true) or resume (false)
//	func (h *haltSwitch) Calls() int   // number of Halted calls so far
type haltSwitch struct {
	halted atomic.Bool
	calls  atomic.Int64
}

func (h *haltSwitch) Halted() bool { h.calls.Add(1); return h.halted.Load() }
func (h *haltSwitch) Set(v bool)   { h.halted.Store(v) }
func (h *haltSwitch) Calls() int   { return int(h.calls.Load()) }

// errSecretNotStubbed is the error of a secretStub for a reference that it holds no answer for.
var errSecretNotStubbed = errors.New("egress test: no secret stubbed for this reference")

// testSecretValue is the secret that a default secretStub answers for ref: a fixed, unique, fake value. It is never
// a real credential, and it matches no pattern of the secret scan.
func testSecretValue(ref string) string {
	sum := sha256.Sum256([]byte(ref))
	return "tsv-" + hex.EncodeToString(sum[:])[:24]
}

// secretStub is the Config.Secret of newEgressTestConfig. It records every call, and answers from a table. A new
// stub answers testSecretValue(ref) for every Credential_Reference that the permit names (providers, MCP servers
// and registries), and errSecretNotStubbed for any other reference.
//
//	func newSecretStub(permit policy.Permit) *secretStub
//	func (s *secretStub) Resolve(ref string) (string, error) // the Config.Secret function; records the call
//	func (s *secretStub) Set(ref, value string)              // answer value for ref
//	func (s *secretStub) SetErr(ref string, err error)       // answer err for ref
//	func (s *secretStub) SetFunc(fn func(ref string) (string, error)) // fn decides every answer, after the call is recorded
//	func (s *secretStub) Calls() []string                    // the ref of every call, in order
//	func (s *secretStub) Count() int                         // number of calls
//	func (s *secretStub) CountFor(ref string) int            // number of calls for ref
//	func (s *secretStub) Reset()                             // forget the recorded calls; the answers stay
//
// The function that SetFunc installs runs without a lock held, so it may block (a single-flight test holds the
// first caller inside it).
type secretStub struct {
	mu     sync.Mutex
	values map[string]string
	errs   map[string]error
	fn     func(ref string) (string, error)
	calls  []string
}

func newSecretStub(permit policy.Permit) *secretStub {
	s := &secretStub{values: make(map[string]string), errs: make(map[string]error)}
	add := func(ref string) {
		if ref != "" {
			s.values[ref] = testSecretValue(ref)
		}
	}
	for _, r := range permit.ProviderRoutes() {
		add(r.Credential)
	}
	for _, m := range permit.MCPServers() {
		add(m.Credential)
	}
	for _, r := range permit.RegistryRoutes() {
		add(r.Credential)
	}
	return s
}

func (s *secretStub) Resolve(ref string) (string, error) {
	s.mu.Lock()
	s.calls = append(s.calls, ref)
	fn := s.fn
	value, haveValue := s.values[ref]
	err := s.errs[ref]
	s.mu.Unlock()

	switch {
	case fn != nil:
		return fn(ref)
	case err != nil:
		return "", err
	case haveValue:
		return value, nil
	default:
		return "", errSecretNotStubbed
	}
}

func (s *secretStub) Set(ref, value string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values[ref] = value
	delete(s.errs, ref)
}

func (s *secretStub) SetErr(ref string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs[ref] = err
}

func (s *secretStub) SetFunc(fn func(ref string) (string, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fn = fn
}

func (s *secretStub) Calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

func (s *secretStub) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *secretStub) CountFor(ref string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if c == ref {
			n++
		}
	}
	return n
}

func (s *secretStub) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = nil
}

// ---------------------------------------------------------------------------------------------------------------
// The Config builder
// ---------------------------------------------------------------------------------------------------------------

// egressHarness is a Config together with the recorders that its callbacks are wired to.
//
//	Config   the Config to pass to New; change a field before building the Handler to test another shape
//	Permit   the permit the harness was built with
//	Events   Config.Emit records here
//	Halt     Config.Halted reads here (not halted until Halt.Set(true))
//	Secrets  Config.Secret answers from here
//
// The methods:
//
//	func (e *egressHarness) Handler() http.Handler // Wrap(New(e.Config)): the Handler under test
//	func (e *egressHarness) Concrete() *handler    // newHandler(e.Config), not wrapped, for tests that replace a branch
//	func (e *egressHarness) Wrap(inner http.Handler) http.Handler // inner, with the Requirement 2.9 order check
//	func (e *egressHarness) RequireOneDeny(t testing.TB, component, target string) Event
//
// Wrap puts a thin handler around inner that watches, for each request, whether an Event is emitted after the
// response status was written. serve reports such an event at once; a handler that serveOverHTTP serves reports it in
// a cleanup at the end of the test. The check needs the event log of this harness, so build the Handler through
// Handler or Wrap and not through New(e.Config) when the order matters. It is skipped while several requests are in
// flight, because then an event cannot be tied to one of them.
type egressHarness struct {
	t testing.TB

	Config  Config
	Permit  policy.Permit
	Events  *eventLog
	Halt    *haltSwitch
	Secrets *secretStub

	orderOnce sync.Once
}

// configOption changes a harness that newEgressTestConfig has just built.
type configOption func(e *egressHarness)

// newEgressTestConfig returns a harness for permit. The defaults:
//
//	Phase                 policy.PkgInstall (so withPkgProxy(true) makes PkgProxy_Active without a second option)
//	PkgProxy              false
//	Halted, Secret, Emit  the recorders of the harness
//	PkgCacheDir/Max       empty/0: the package cache is off
//	ProviderPathPrefixes, PkgKindAliases  nil
//
// Options apply in order, after the defaults.
//
//	func newEgressTestConfig(t testing.TB, permit policy.Permit, opts ...configOption) *egressHarness
func newEgressTestConfig(t testing.TB, permit policy.Permit, opts ...configOption) *egressHarness {
	t.Helper()
	e := &egressHarness{
		t:       t,
		Permit:  permit,
		Events:  &eventLog{},
		Halt:    &haltSwitch{},
		Secrets: newSecretStub(permit),
	}
	e.Config = Config{
		Permit: permit,
		Phase:  policy.PkgInstall,
		Halted: e.Halt.Halted,
		Secret: e.Secrets.Resolve,
		Emit:   e.Events.Emit,
	}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// withPhase sets Config.Phase.
//
//	func withPhase(ph policy.Phase) configOption
func withPhase(ph policy.Phase) configOption {
	return func(e *egressHarness) { e.Config.Phase = ph }
}

// withPkgProxy sets Config.PkgProxy. The package cache is active only together with the pkg:install phase.
//
//	func withPkgProxy(on bool) configOption
func withPkgProxy(on bool) configOption {
	return func(e *egressHarness) { e.Config.PkgProxy = on }
}

// withSecrets sets the stub's answer for each reference in values.
//
//	func withSecrets(values map[string]string) configOption
func withSecrets(values map[string]string) configOption {
	return func(e *egressHarness) {
		for ref, v := range values {
			e.Secrets.Set(ref, v)
		}
	}
}

// withSecretFunc makes fn decide every secret answer. The stub still records each call.
//
//	func withSecretFunc(fn func(ref string) (string, error)) configOption
func withSecretFunc(fn func(ref string) (string, error)) configOption {
	return func(e *egressHarness) { e.Secrets.SetFunc(fn) }
}

// withPkgCache turns the package cache on: PkgCacheDir is a not yet created directory below t.TempDir(), and
// PkgCacheMax is max. When t is a *testing.T it also calls isolateEnv, because the test now touches files
// (Requirement 30.1).
//
//	func withPkgCache(max int64) configOption
func withPkgCache(max int64) configOption {
	return func(e *egressHarness) {
		if tt, ok := e.t.(*testing.T); ok {
			isolateEnv(tt)
		}
		e.Config.PkgCacheDir = filepath.Join(e.t.TempDir(), "pkgcache")
		e.Config.PkgCacheMax = max
	}
}

// withPkgCacheDir is withPkgCache with a directory the test chose, for example one that is not writable.
//
//	func withPkgCacheDir(dir string, max int64) configOption
func withPkgCacheDir(dir string, max int64) configOption {
	return func(e *egressHarness) {
		if tt, ok := e.t.(*testing.T); ok {
			isolateEnv(tt)
		}
		e.Config.PkgCacheDir = dir
		e.Config.PkgCacheMax = max
	}
}

// withProviderPathPrefixes sets Config.ProviderPathPrefixes (design decision C-2).
//
//	func withProviderPathPrefixes(m map[string][]string) configOption
func withProviderPathPrefixes(m map[string][]string) configOption {
	return func(e *egressHarness) { e.Config.ProviderPathPrefixes = m }
}

// withPkgKindAliases sets Config.PkgKindAliases (design decision C-1).
//
//	func withPkgKindAliases(m map[string]string) configOption
func withPkgKindAliases(m map[string]string) configOption {
	return func(e *egressHarness) { e.Config.PkgKindAliases = m }
}

// withConfig is the escape hatch: fn changes the Config in place, after every other option before it. Use it for
// nil callbacks, for example withConfig(func(c *Config) { c.Emit = nil }).
//
//	func withConfig(fn func(c *Config)) configOption
func withConfig(fn func(c *Config)) configOption {
	return func(e *egressHarness) { fn(&e.Config) }
}

func (e *egressHarness) Handler() http.Handler { return e.Wrap(New(e.Config)) }

func (e *egressHarness) Concrete() *handler { return newHandler(e.Config) }

func (e *egressHarness) Wrap(inner http.Handler) http.Handler {
	e.orderOnce.Do(func() {
		e.t.Cleanup(func() { e.Events.checkEmitOrder(e.t) })
	})
	return &testHandler{inner: inner, log: e.Events}
}

// RequireOneDeny reports a test error unless the harness recorded exactly one Event and it is a Deny_Event with
// the given component and target and the Phase of Config. It returns that Event (the zero Event when none was
// recorded), so a test can check the Detail as well. Pass the target as the Handler truncates it (at most 128 bytes).
func (e *egressHarness) RequireOneDeny(t testing.TB, component, target string) Event {
	t.Helper()
	evs := e.Events.Events()
	if len(evs) != 1 {
		t.Errorf("recorded %d events, want exactly one Deny_Event (component %q, target %q): %+v", len(evs), component, target, evs)
		if len(evs) == 0 {
			return Event{}
		}
	}
	ev := evs[0]
	if ev.Component != component {
		t.Errorf("event component = %q, want %q", ev.Component, component)
	}
	if ev.Target != target {
		t.Errorf("event target = %q, want %q", ev.Target, target)
	}
	if ev.Decision != decisionDeny {
		t.Errorf("event decision = %q, want %q", ev.Decision, decisionDeny)
	}
	if ev.Phase != e.Config.Phase {
		t.Errorf("event phase = %v, want %v", ev.Phase, e.Config.Phase)
	}
	return ev
}

// testHandler is the handler that egressHarness.Wrap returns. It passes every request to inner, through a writer that
// notes when the status has been written, and tells the event log which requests are in flight.
type testHandler struct {
	inner http.Handler
	log   *eventLog
}

func (h *testHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tw, st := trackStatus(w)
	h.log.enter(st)
	defer h.log.leave(st)
	h.inner.ServeHTTP(tw, r)
}

func (h *testHandler) checkEmitOrder(t testing.TB) {
	t.Helper()
	h.log.checkEmitOrder(t)
}

// statusTracker is a ResponseWriter that notes when the response status is written: by WriteHeader, by the first
// Write, or by Flush. It is a pass-through otherwise.
type statusTracker struct {
	http.ResponseWriter
	written atomic.Bool
}

func (s *statusTracker) WriteHeader(code int) {
	s.written.Store(true)
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusTracker) Write(p []byte) (int, error) {
	s.written.Store(true)
	return s.ResponseWriter.Write(p)
}

// Unwrap lets http.ResponseController reach the writer underneath.
func (s *statusTracker) Unwrap() http.ResponseWriter { return s.ResponseWriter }

type flushTracker struct{ *statusTracker }

func (f flushTracker) Flush() {
	f.written.Store(true)
	f.ResponseWriter.(http.Flusher).Flush()
}

type hijackTracker struct{ *statusTracker }

func (h hijackTracker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.ResponseWriter.(http.Hijacker).Hijack()
}

type flushHijackTracker struct{ *statusTracker }

func (f flushHijackTracker) Flush() {
	f.written.Store(true)
	f.ResponseWriter.(http.Flusher).Flush()
}

func (f flushHijackTracker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return f.ResponseWriter.(http.Hijacker).Hijack()
}

// trackStatus wraps w in a statusTracker that offers exactly the optional interfaces (Flusher, Hijacker) that w
// offers, so a test that serves a CONNECT request through a writer that cannot hijack still sees a writer that
// cannot hijack.
func trackStatus(w http.ResponseWriter) (http.ResponseWriter, *statusTracker) {
	st := &statusTracker{ResponseWriter: w}
	_, canFlush := w.(http.Flusher)
	_, canHijack := w.(http.Hijacker)
	switch {
	case canFlush && canHijack:
		return flushHijackTracker{st}, st
	case canFlush:
		return flushTracker{st}, st
	case canHijack:
		return hijackTracker{st}, st
	default:
		return st, st
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Serving a request
// ---------------------------------------------------------------------------------------------------------------

// testServeTimeout is how long serve waits for a handler. A test lowers it with withLimit to show a hang is reported.
var testServeTimeout = 30 * time.Second

// testServeGrace is how long after testServeTimeout the watchdog of serve waits before it gives up on a handler that
// ignores its context.
const testServeGrace = time.Second

// serveResult is what serve returns. It embeds the *httptest.ResponseRecorder that received the response, so Code,
// Body and Header() work as usual, with one difference to remember: Code is 200 when the handler wrote nothing.
// Result() gives the header as it stood when the status was written.
//
//	Aborted  the handler panicked with http.ErrAbortHandler (the way a handler aborts the guest connection)
//	Panic    the value of any other panic; serve has already reported it with t.Errorf
type serveResult struct {
	*httptest.ResponseRecorder
	Aborted bool
	Panic   any
}

// serve runs req against h and returns the recorded response. It runs the handler on its own goroutine, with a
// context that ends after testServeTimeout and a watchdog on the same period: a handler that hangs fails the test
// (t.Fatalf) and does not hang it. It recovers the handler's panics: http.ErrAbortHandler sets Aborted, and any other
// value is reported with t.Errorf and stored in Panic.
//
// When h came from egressHarness.Handler or Wrap, serve also reports, with t.Errorf, every Event that was emitted
// after the response status was written (Requirement 2.9).
//
// The ResponseWriter that h sees is a *httptest.ResponseRecorder, which can flush and cannot hijack. A test that
// needs CONNECT with a real hijack, or a streamed response, uses serveOverHTTP.
//
//	func serve(t testing.TB, h http.Handler, req *http.Request) *serveResult
func serve(t testing.TB, h http.Handler, req *http.Request) *serveResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(req.Context(), testServeTimeout)
	defer cancel()

	res := &serveResult{ResponseRecorder: httptest.NewRecorder()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			switch p := recover(); {
			case p == nil:
			case p == http.ErrAbortHandler:
				res.Aborted = true
			default:
				res.Panic = p
			}
		}()
		h.ServeHTTP(res.ResponseRecorder, req.WithContext(ctx))
	}()

	// The watchdog fires a little after the context deadline, so a handler that honours its context always returns
	// first and is reported by the deadline check below, and only a handler that ignores its context reaches the
	// watchdog.
	timer := time.NewTimer(testServeTimeout + testServeGrace)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
		cancel()
		t.Fatalf("serve: the Handler did not return within %v", testServeTimeout)
	}
	// A handler that honours its context returns when serve's own deadline passes. It still hung, so it is reported
	// the same way. A deadline or a cancel that the test itself put on req is not serve's, and is left alone.
	if ctx.Err() != nil && req.Context().Err() == nil {
		t.Fatalf("serve: the Handler did not return within %v", testServeTimeout)
	}

	if res.Panic != nil {
		t.Errorf("serve: the Handler panicked: %v", res.Panic)
	}
	if oc, ok := h.(interface{ checkEmitOrder(testing.TB) }); ok {
		oc.checkEmitOrder(t)
	}
	return res
}

// httpServer is an httptest server on a loopback address with the helpers that the CONNECT, plain-proxy and
// streaming tests need. The embedded *httptest.Server gives URL (the loopback base URL), Listener and Close.
//
//	func serveOverHTTP(t testing.TB, h http.Handler) *httpServer
//	func (s *httpServer) Addr() string                                   // "127.0.0.1:port"
//	func (s *httpServer) HTTPClient() *http.Client                       // a client that sends origin-form requests to s.URL
//	func (s *httpServer) ProxyClient(t testing.TB, roots *x509.CertPool) *http.Client // a client that uses s as its HTTP proxy
//	func (s *httpServer) RawConn(t testing.TB) net.Conn                  // a new TCP connection to s, closed at cleanup
//
// ProxyClient behaves like a guest that has HTTP_PROXY set to the Handler: a request for an http:// URL goes to the
// server in absolute form, and a request for an https:// URL first sends CONNECT host:443 and then runs TLS through
// the tunnel, verified against roots (nil: the system roots). Both clients and every RawConn carry deadlines.
type httpServer struct {
	*httptest.Server
}

func serveOverHTTP(t testing.TB, h http.Handler) *httpServer {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.Config.ErrorLog = testDiscardLog
	srv.Start()
	t.Cleanup(func() {
		closeWithin(t, "HTTP test server", func() {
			srv.CloseClientConnections()
			srv.Close()
		})
	})
	return &httpServer{Server: srv}
}

func (s *httpServer) Addr() string { return s.Listener.Addr().String() }

func (s *httpServer) HTTPClient() *http.Client { return testHTTPClient(nil) }

func (s *httpServer) ProxyClient(t testing.TB, roots *x509.CertPool) *http.Client {
	t.Helper()
	u, err := url.Parse(s.URL)
	if err != nil {
		t.Fatalf("parse test server URL %q: %v", s.URL, err)
	}
	c := testHTTPClient(roots)
	c.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
	return c
}

func (s *httpServer) RawConn(t testing.TB) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", s.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("connect to the test server: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// ---------------------------------------------------------------------------------------------------------------
// Generators shared by the property tests
// ---------------------------------------------------------------------------------------------------------------

// caseVariant returns s with each ASCII lower case letter turned to upper case when the matching bit of a drawn mask
// is set, so a property sees many ASCII case variants of one name. Bytes that are not lower case ASCII letters stay.
//
//	func caseVariant(t *rapid.T, s, label string) string
func caseVariant(t *rapid.T, s, label string) string {
	mask := rapid.Uint64().Draw(t, label+" case mask")
	b := []byte(s)
	for i, c := range b {
		if 'a' <= c && c <= 'z' && mask&(1<<(uint(i)%64)) != 0 {
			b[i] = c - ('a' - 'A')
		}
	}
	return string(b)
}

// lowerASCII is an independent ASCII lower-casing, written differently from asciiLower so that a property that uses
// it as part of a model does not share the code under test.
func lowerASCII(s string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, s)
}

// fataler is the part of testing.TB and *rapid.T that the helpers below need. A *rapid.T cannot be passed where a
// testing.TB is wanted, so a property reports through this.
type fataler interface {
	Fatalf(format string, args ...any)
}

// oneDeny fails f unless the harness recorded exactly one Event, and that Event is a Deny_Event with the given
// component and target and the Phase of the Config. It returns the Event. It is RequireOneDeny for a property.
//
//	func oneDeny(f fataler, e *egressHarness, component, target string) Event
func oneDeny(f fataler, e *egressHarness, component, target string) Event {
	evs := e.Events.Events()
	if len(evs) != 1 {
		f.Fatalf("recorded %d events, want exactly one Deny_Event (component %q, target %q): %+v", len(evs), component, target, evs)
	}
	ev := evs[0]
	if ev.Component != component || ev.Target != target || ev.Decision != decisionDeny || ev.Phase != e.Config.Phase {
		f.Fatalf("event %+v, want a Deny_Event of component %q, target %q, phase %v", ev, component, target, e.Config.Phase)
	}
	return ev
}

// factotumRig is the fixed part of a Factotum property: one TLS Mock_Upstream that answers for every host in hosts,
// and the dial routes to it. A property builds the rig once and calls fresh for each iteration, which gives the
// iteration its own harness (events, secret stub and secret cache) and forgets what the mock and the dial recorder
// saw. The mock keeps the handler that the property set.
//
//	func newFactotumRig(t testing.TB, hosts ...string) *factotumRig
//	func (r *factotumRig) fresh(permit policy.Permit, opts ...configOption) (*egressHarness, http.Handler)
type factotumRig struct {
	Mock *mockUpstream
	Dial *dialRecorder
}

func newFactotumRig(t testing.TB, hosts ...string) *factotumRig {
	t.Helper()
	mock := newTLSMockUpstream(t, hosts...)
	routes := make(map[string]string, len(hosts))
	for _, h := range hosts {
		routes[h+":443"] = mock.Addr()
	}
	return &factotumRig{Mock: mock, Dial: useDial(t, routes)}
}

func (r *factotumRig) fresh(t testing.TB, permit policy.Permit, opts ...configOption) (*egressHarness, http.Handler) {
	t.Helper()
	r.Mock.Reset()
	r.Dial.Reset()
	h := newEgressTestConfig(t, permit, opts...)
	return h, h.Handler()
}

// pctDecode is a percent-decoder for the model of a property: it turns each "%XX" into its byte and leaves every
// other byte alone, and it reports false for a "%" that is not followed by two hex digits. It is written apart from
// net/url so that a model that uses it does not share code with the Handler.
//
//	func pctDecode(s string) (string, bool)
func pctDecode(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			b.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			return "", false
		}
		hi, ok1 := hexVal(s[i+1])
		lo, ok2 := hexVal(s[i+2])
		if !ok1 || !ok2 {
			return "", false
		}
		b.WriteByte(hi<<4 | lo)
		i += 2
	}
	return b.String(), true
}

func hexVal(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// vacuityChecks is the number of checks from which a property test insists that its generator drew each class of input
// (the "vacuous run" guards). A class that is rare enough is missed now and then in a run of the default 100 checks, so
// the guard is a failure only from this many checks on, which the checkpoint runs (-rapid.checks=1000) and the mutation
// script meet. Below it the guard is only logged.
const vacuityChecks = 500

// vacuous reports a property test whose generator missed a class of input. It fails the test when -rapid.checks is at
// least vacuityChecks, and logs the message otherwise.
func vacuous(t testing.TB, format string, args ...any) {
	t.Helper()
	checks := 100
	if f := flag.Lookup("rapid.checks"); f != nil {
		if n, err := strconv.Atoi(f.Value.String()); err == nil {
			checks = n
		}
	}
	if checks >= vacuityChecks {
		t.Errorf(format, args...)
		return
	}
	t.Logf(format, args...)
}
