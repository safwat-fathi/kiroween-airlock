package egress

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"airlock/internal/policy"
)

// Tests of the Handler core: construction, the halt gate, the dispatch order and the refusal helper
// (Requirements 2.1, 2.4, 2.5, 2.9, 2.10, 3.1 to 3.3, 4.1 to 4.7, 31.1).
//
// The dispatch and halt tests replace the five branch functions of the handler with recording functions
// (coreRecordBranches), so what they show does not depend on what a branch does with a request. The tests that run
// the real branches only use requests that every implementation of a branch refuses before it dials, so they hold
// both for the stubs and for the finished branches.
//
// Helper names in this file start with "core", so that they cannot collide with the helpers of other test files.

// ---------------------------------------------------------------------------------------------------------------
// Recording branches
// ---------------------------------------------------------------------------------------------------------------

// coreBranch names one of the five branches of the Handler.
type coreBranch string

const (
	coreBranchConnect  coreBranch = "connect"
	coreBranchPlain    coreBranch = "plain"
	coreBranchPkg      coreBranch = "pkg"
	coreBranchMCP      coreBranch = "mcp"
	coreBranchFactotum coreBranch = "factotum"
)

// coreHit is one call of a recording branch: which branch ran, and the method and URL it was given.
type coreHit struct {
	branch coreBranch
	method string
	url    *url.URL
}

// coreRecorder holds the calls of the recording branches that coreRecordBranches installs.
type coreRecorder struct {
	mu   sync.Mutex
	hits []coreHit
}

func (c *coreRecorder) add(b coreBranch, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hits = append(c.hits, coreHit{branch: b, method: r.Method, url: r.URL})
}

// Hits returns a copy of every call, in order.
func (c *coreRecorder) Hits() []coreHit {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]coreHit(nil), c.hits...)
}

// Branches returns the branch of every call, in order.
func (c *coreRecorder) Branches() []coreBranch {
	hits := c.Hits()
	out := make([]coreBranch, len(hits))
	for i, h := range hits {
		out[i] = h.branch
	}
	return out
}

// coreRecordBranches replaces the five branch functions of h with functions that record the call and answer 204. It
// must run before the first request.
func coreRecordBranches(h *handler) *coreRecorder {
	rec := &coreRecorder{}
	record := func(b coreBranch) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			rec.add(b, r)
			w.WriteHeader(http.StatusNoContent)
		}
	}
	h.connect = record(coreBranchConnect)
	h.plain = record(coreBranchPlain)
	h.pkg = record(coreBranchPkg)
	h.mcp = record(coreBranchMCP)
	h.factotum = record(coreBranchFactotum)
	return rec
}

// coreNewRecorded builds a harness for the test permit with opts, and returns it with the handler whose branches
// record, wrapped so that serve reports an Event that comes after the status.
func coreNewRecorded(t *testing.T, opts ...configOption) (*egressHarness, http.Handler, *coreRecorder) {
	t.Helper()
	e := newEgressTestConfig(t, testPermit(t), opts...)
	h := e.Concrete()
	rec := coreRecordBranches(h)
	return e, e.Wrap(h), rec
}

// coreRequest builds a request without a body.
func coreRequest(method, target string) *http.Request {
	return httptest.NewRequest(method, target, nil)
}

// errCoreBodyRead is the error that a coreTripwireBody returns from Read.
var errCoreBodyRead = errors.New("egress test: the request body was read")

// coreTripwireBody is a request body that counts every Read and fails it, so that a test can show that the Handler
// never read the body.
type coreTripwireBody struct{ reads atomic.Int64 }

func (b *coreTripwireBody) Read([]byte) (int, error) {
	b.reads.Add(1)
	return 0, errCoreBodyRead
}

func (b *coreTripwireBody) Close() error { return nil }

// coreRequestKind is one kind of request of Requirement 3.4. build makes a request of that kind with the given
// body (nil for none). branch is the branch that a request of the kind reaches while the Pkg_Proxy is active.
type coreRequestKind struct {
	name   string
	branch coreBranch
	build  func(body io.Reader) *http.Request
}

func coreRequestKinds() []coreRequestKind {
	return []coreRequestKind{
		{"CONNECT", coreBranchConnect, func(b io.Reader) *http.Request {
			return httptest.NewRequest(http.MethodConnect, testHostConnect+":443", b)
		}},
		{"plain HTTP", coreBranchPlain, func(b io.Reader) *http.Request {
			return httptest.NewRequest(http.MethodGet, "http://"+testHostConnect+"/index", b)
		}},
		{"/pkg/", coreBranchPkg, func(b io.Reader) *http.Request {
			return httptest.NewRequest(http.MethodGet, "/pkg/npm/left-pad", b)
		}},
		{"/mcp/", coreBranchMCP, func(b io.Reader) *http.Request {
			return httptest.NewRequest(http.MethodPost, "/mcp/docs", b)
		}},
		{"provider path", coreBranchFactotum, func(b io.Reader) *http.Request {
			return httptest.NewRequest(http.MethodPost, "/provider/modelco/v1/messages", b)
		}},
	}
}

// coreRefusedRequest is a request that every implementation of its branch refuses before it dials, calls
// Secret_Func or reads the cache: the host or the route is not in the test permit. component is the Event component
// of that refusal.
type coreRefusedRequest struct {
	name      string
	component string
	build     func() *http.Request
}

func coreRefusedRequests() []coreRefusedRequest {
	return []coreRefusedRequest{
		{"CONNECT to a host that is not allowed", "connect", func() *http.Request {
			return coreRequest(http.MethodConnect, "notlisted.test.example:443")
		}},
		{"plain HTTP to a host that is not allowed", "http", func() *http.Request {
			return coreRequest(http.MethodGet, "http://notlisted.test.example/x")
		}},
		{"/pkg/ of an unknown kind", "pkg", func() *http.Request {
			return coreRequest(http.MethodGet, "/pkg/nokind/x")
		}},
		{"/mcp/ of an unknown server", "mcp", func() *http.Request {
			return coreRequest(http.MethodPost, "/mcp/nosuchserver")
		}},
		{"a path that no provider route holds", "factotum", func() *http.Request {
			return coreRequest(http.MethodGet, "/no/such/route")
		}},
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------------------------------------------

// TestHandlerCoreNewNeverReturnsNil covers Requirement 2.1: New returns a Handler for every Config, and that Handler
// can serve a request without a panic. serve reports a panic.
func TestHandlerCoreNewNeverReturnsNil(t *testing.T) {
	isolateEnv(t)
	full := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
	full.Config.PkgCacheDir = filepath.Join(t.TempDir(), "cache")
	full.Config.PkgCacheMax = 1 << 20
	full.Config.ProviderPathPrefixes = map[string][]string{"modelco": {"v1/"}}
	full.Config.PkgKindAliases = map[string]string{"files-pypi": "pypi-files"}

	nilCallbacks := newEgressTestConfig(t, testPermit(t), withConfig(func(c *Config) {
		c.Halted, c.Secret, c.Emit = nil, nil, nil
	}))

	tests := []struct {
		name string
		cfg  Config
	}{
		{"the zero Config", Config{}},
		{"a Config with every field set", full.Config},
		{"a Config with nil callbacks", nilCallbacks.Config},
		{"an invalid phase", newEgressTestConfig(t, testPermit(t), withPhase(policy.PhaseInvalid)).Config},
		{"a phase outside the declared constants", newEgressTestConfig(t, testPermit(t), withPhase(policy.Phase(99))).Config},
		{"PkgProxy on with the zero Permit", Config{PkgProxy: true, Phase: policy.PkgInstall}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			h := New(tc.cfg)
			if h == nil {
				t.Fatal("New returned nil")
			}
			serve(t, h, coreRequest(http.MethodGet, "/x"))
		})
	}
}

// TestHandlerCoreNilHaltedMeansNotHalted covers Requirement 2.4, with a control that shows the request is held back
// as soon as Halted exists and returns true.
func TestHandlerCoreNilHaltedMeansNotHalted(t *testing.T) {
	t.Run("nil Halted", func(t *testing.T) {
		_, h, rec := coreNewRecorded(t, withConfig(func(c *Config) { c.Halted = nil }))
		res := serve(t, h, coreRequest(http.MethodGet, "/x"))
		if res.Code != http.StatusNoContent {
			t.Errorf("status = %d, want 204 from the recording branch", res.Code)
		}
		if got := rec.Branches(); len(got) != 1 || got[0] != coreBranchFactotum {
			t.Errorf("branches reached = %v, want [factotum]", got)
		}
	})

	t.Run("control: a Halted that returns true", func(t *testing.T) {
		_, h, rec := coreNewRecorded(t, withConfig(func(c *Config) { c.Halted = func() bool { return true } }))
		res := serve(t, h, coreRequest(http.MethodGet, "/x"))
		if res.Code != http.StatusServiceUnavailable {
			t.Errorf("status = %d, want 503", res.Code)
		}
		if got := rec.Branches(); len(got) != 0 {
			t.Errorf("branches reached = %v, want none", got)
		}
	})
}

// TestHandlerCoreNilEmitDiscardsEvents covers Requirement 2.5. Each request below is refused by the branch it
// reaches. With Emit nil the Handler must refuse all of them without a panic. The control sends the same requests
// to a Handler with an Emit and shows that each refusal does produce exactly one Deny_Event, so the nil run really
// exercised the emitting paths.
func TestHandlerCoreNilEmitDiscardsEvents(t *testing.T) {
	t.Run("nil Emit", func(t *testing.T) {
		dials := useDial(t, map[string]string{})
		e := newEgressTestConfig(t, testPermit(t), withPkgProxy(true), withConfig(func(c *Config) { c.Emit = nil }))
		h := e.Handler()
		for _, rr := range coreRefusedRequests() {
			res := serve(t, h, rr.build())
			if res.Code < 400 {
				t.Errorf("%s: status = %d, want a refusal", rr.name, res.Code)
			}
		}
		if dials.Count() != 0 {
			t.Errorf("the Handler dialed %v while it refused every request", dials.Addrs())
		}
		if e.Events.Len() != 0 {
			t.Errorf("the event log holds %d events although Emit was nil", e.Events.Len())
		}
	})

	t.Run("control: Emit set", func(t *testing.T) {
		dials := useDial(t, map[string]string{})
		e := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
		h := e.Handler()
		refused := coreRefusedRequests()
		for _, rr := range refused {
			res := serve(t, h, rr.build())
			if res.Code < 400 {
				t.Errorf("%s: status = %d, want a refusal", rr.name, res.Code)
			}
		}
		if dials.Count() != 0 {
			t.Errorf("the Handler dialed %v while it refused every request", dials.Addrs())
		}
		events := e.Events.Events()
		if len(events) != len(refused) {
			t.Fatalf("recorded %d events for %d refusals: %+v", len(events), len(refused), events)
		}
		for i, rr := range refused {
			if events[i].Component != rr.component || events[i].Decision != "deny" {
				t.Errorf("%s: event = %+v, want a deny event of component %q", rr.name, events[i], rr.component)
			}
		}
	})
}

// TestHandlerCoreRefusalEmitsOneDenyEventWithThePhase covers Requirement 2.9 at the level of the Handler: one
// Deny_Event for one refusal, carrying the phase of the Config. serve reports an Event that arrives after the
// response status.
func TestHandlerCoreRefusalEmitsOneDenyEventWithThePhase(t *testing.T) {
	for _, tc := range []struct {
		name string
		ph   policy.Phase
	}{{"pkg:install", policy.PkgInstall}, {"agent:code", policy.AgentCode}} {
		ph := tc.ph
		t.Run(tc.name, func(t *testing.T) {
			e := newEgressTestConfig(t, testPermit(t), withPhase(ph))
			res := serve(t, e.Handler(), coreRequest(http.MethodGet, "/no/such/route"))
			if res.Code < 400 {
				t.Fatalf("status = %d, want a refusal", res.Code)
			}
			events := e.Events.Events()
			if len(events) != 1 {
				t.Fatalf("recorded %d events, want exactly one: %+v", len(events), events)
			}
			if ev := events[0]; ev.Component != "factotum" || ev.Decision != "deny" || ev.Phase != ph {
				t.Errorf("event = %+v, want a deny event of component factotum and phase %v", ev, ph)
			}
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The halt gate (Requirement 3)
// ---------------------------------------------------------------------------------------------------------------

// TestHandlerCoreHaltGateAsksOncePerRequest covers Requirement 3.2: Halted is called once for every request,
// whatever its kind, and the request then reaches its branch.
func TestHandlerCoreHaltGateAsksOncePerRequest(t *testing.T) {
	for _, kind := range coreRequestKinds() {
		t.Run(kind.name, func(t *testing.T) {
			e, h, rec := coreNewRecorded(t, withPkgProxy(true))
			for i := 1; i <= 3; i++ {
				res := serve(t, h, kind.build(nil))
				if res.Code != http.StatusNoContent {
					t.Fatalf("request %d: status = %d, want 204 from the recording branch", i, res.Code)
				}
				if got := e.Halt.Calls(); got != i {
					t.Fatalf("after %d requests Halted was called %d times, want %d", i, got, i)
				}
			}
			for i, b := range rec.Branches() {
				if b != kind.branch {
					t.Errorf("request %d reached %s, want %s", i+1, b, kind.branch)
				}
			}
			if got := len(rec.Hits()); got != 3 {
				t.Errorf("the branch ran %d times for 3 requests", got)
			}
		})
	}
}

// TestHandlerCoreHaltIsReadAgainForEveryRequest covers Requirements 3.1 and 3.2 together: the answer of Halted is
// never remembered, so a Session that halts stops the next request, and a Session that is not halted is not held
// back by an earlier answer.
func TestHandlerCoreHaltIsReadAgainForEveryRequest(t *testing.T) {
	for _, kind := range coreRequestKinds() {
		t.Run(kind.name, func(t *testing.T) {
			e, h, rec := coreNewRecorded(t, withPkgProxy(true))
			steps := []struct {
				halted   bool
				wantCode int
				wantHits int
			}{
				{false, http.StatusNoContent, 1},
				{true, http.StatusServiceUnavailable, 1},
				{true, http.StatusServiceUnavailable, 1},
				{false, http.StatusNoContent, 2},
				{true, http.StatusServiceUnavailable, 2},
			}
			for i, s := range steps {
				e.Halt.Set(s.halted)
				res := serve(t, h, kind.build(nil))
				if res.Code != s.wantCode {
					t.Fatalf("step %d (halted=%v): status = %d, want %d", i, s.halted, res.Code, s.wantCode)
				}
				if got := len(rec.Hits()); got != s.wantHits {
					t.Fatalf("step %d (halted=%v): the branch has run %d times, want %d", i, s.halted, got, s.wantHits)
				}
			}
			if got := e.Halt.Calls(); got != len(steps) {
				t.Errorf("Halted was called %d times for %d requests", got, len(steps))
			}
		})
	}
}

// TestHandlerCoreHaltedRequestsGet503AndNothingElse covers Requirements 3.1, 3.3 and 3.4 with the real branches: a
// halted Session gets 503, with no Event, no dial, no Secret_Func call and no read of the request body. Each kind
// has a control, run against recording branches, that shows the same request reaches its branch once the Session is
// not halted, and that a body which is read does trip the wire.
func TestHandlerCoreHaltedRequestsGet503AndNothingElse(t *testing.T) {
	for _, kind := range coreRequestKinds() {
		t.Run(kind.name, func(t *testing.T) {
			dials := useDial(t, map[string]string{})
			e := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
			e.Halt.Set(true)
			body := &coreTripwireBody{}

			res := serve(t, e.Handler(), kind.build(body))

			if res.Code != http.StatusServiceUnavailable {
				t.Errorf("status = %d, want 503", res.Code)
			}
			if got := e.Halt.Calls(); got != 1 {
				t.Errorf("Halted was called %d times, want 1", got)
			}
			if got := e.Events.Events(); len(got) != 0 {
				t.Errorf("the Handler emitted %+v, want no Event for a Halted_Response", got)
			}
			if dials.Count() != 0 {
				t.Errorf("the Handler dialed %v while halted", dials.Addrs())
			}
			if got := e.Secrets.Calls(); len(got) != 0 {
				t.Errorf("the Handler called Secret_Func for %v while halted", got)
			}
			if got := body.reads.Load(); got != 0 {
				t.Errorf("the Handler read the request body %d times while halted", got)
			}
		})

		t.Run("control: "+kind.name+" when not halted", func(t *testing.T) {
			e, h, rec := coreNewRecorded(t, withPkgProxy(true))
			res := serve(t, h, kind.build(nil))
			if res.Code != http.StatusNoContent {
				t.Errorf("status = %d, want 204 from the recording branch", res.Code)
			}
			if got := rec.Branches(); len(got) != 1 || got[0] != kind.branch {
				t.Errorf("branches reached = %v, want [%s]", got, kind.branch)
			}
			if got := e.Events.Len(); got != 0 {
				t.Errorf("recorded %d events, want 0", got)
			}
		})
	}

	t.Run("control: the tripwire body counts a read", func(t *testing.T) {
		body := &coreTripwireBody{}
		if _, err := io.ReadAll(body); !errors.Is(err, errCoreBodyRead) {
			t.Fatalf("ReadAll error = %v, want errCoreBodyRead", err)
		}
		if got := body.reads.Load(); got == 0 {
			t.Fatal("a read of the tripwire body was not counted")
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// Dispatch (Requirement 4)
// ---------------------------------------------------------------------------------------------------------------

// coreDispatchCase is one request, the Config options it is served under, and the one branch that must receive it.
type coreDispatchCase struct {
	name string
	req  func() *http.Request
	opts []configOption
	want coreBranch
}

// coreDispatchPair is a row of the decision table together with its control. The control flips exactly one
// condition of the row (the method, the path, the host, PkgProxy or the phase) and must reach another branch, so a
// row cannot pass because every request goes to the same place.
type coreDispatchPair struct {
	rule    string
	row     coreDispatchCase
	control coreDispatchCase
}

func coreDispatchPairs() []coreDispatchPair {
	pkgOn := []configOption{withPkgProxy(true)}
	pkgAgent := []configOption{withPkgProxy(true), withPhase(policy.AgentCode)}
	pkgBadPhase := []configOption{withPkgProxy(true), withPhase(policy.PhaseInvalid)}
	pkgOff := []configOption{withPkgProxy(false)}

	do := func(method, target string) func() *http.Request {
		return func() *http.Request { return coreRequest(method, target) }
	}
	c := func(name, method, target string, want coreBranch, opts []configOption) coreDispatchCase {
		return coreDispatchCase{name: name, req: do(method, target), opts: opts, want: want}
	}
	const host = testHostConnect
	const get, post, connect = http.MethodGet, http.MethodPost, http.MethodConnect

	return []coreDispatchPair{
		// Rule 2 of Requirement 4.6: CONNECT, before every other rule.
		{"4.1 CONNECT with a host",
			c("CONNECT host:443", connect, host+":443", coreBranchConnect, pkgOn),
			c("GET with the same host", get, "http://"+host+":443/", coreBranchPlain, pkgOn)},
		{"4.6 CONNECT wins over /pkg/",
			c("CONNECT /pkg/npm/x", connect, "/pkg/npm/x", coreBranchConnect, pkgOn),
			c("GET /pkg/npm/x", get, "/pkg/npm/x", coreBranchPkg, pkgOn)},
		{"4.6 CONNECT wins over /mcp/",
			c("CONNECT /mcp/docs", connect, "/mcp/docs", coreBranchConnect, pkgOn),
			c("GET /mcp/docs", get, "/mcp/docs", coreBranchMCP, pkgOn)},

		// Rule 3: a URL host, before /pkg/, /mcp and Factotum.
		{"4.2 a host",
			c("GET with a host", get, "http://"+host+"/index", coreBranchPlain, pkgOn),
			c("GET without a host", get, "/index", coreBranchFactotum, pkgOn)},
		{"4.6 a host wins over /pkg/",
			c("GET http://host/pkg/npm/x", get, "http://"+host+"/pkg/npm/x", coreBranchPlain, pkgOn),
			c("GET /pkg/npm/x", get, "/pkg/npm/x", coreBranchPkg, pkgOn)},
		{"4.6 a host wins over /mcp/",
			c("POST http://host/mcp/docs", post, "http://"+host+"/mcp/docs", coreBranchPlain, pkgOn),
			c("POST /mcp/docs", post, "/mcp/docs", coreBranchMCP, pkgOn)},
		{"4.6 a host wins over Factotum",
			c("POST http://host/provider/modelco/v1/x", post, "http://"+host+"/provider/modelco/v1/x", coreBranchPlain, pkgOn),
			c("POST /provider/modelco/v1/x", post, "/provider/modelco/v1/x", coreBranchFactotum, pkgOn)},

		// Rule 4: /pkg/, only while the Pkg_Proxy is active.
		{"4.3 /pkg/ while PkgProxy_Active",
			c("PkgProxy on, pkg:install", get, "/pkg/npm/x", coreBranchPkg, pkgOn),
			c("PkgProxy off, pkg:install", get, "/pkg/npm/x", coreBranchFactotum, pkgOff)},
		{"4.7 PkgProxy with phase agent:code",
			c("PkgProxy on, agent:code", get, "/pkg/x", coreBranchFactotum, pkgAgent),
			c("PkgProxy on, pkg:install", get, "/pkg/x", coreBranchPkg, pkgOn)},
		{"4.7 PkgProxy with an invalid phase",
			c("PkgProxy on, invalid phase", get, "/pkg/x", coreBranchFactotum, pkgBadPhase),
			c("PkgProxy on, pkg:install", get, "/pkg/x", coreBranchPkg, pkgOn)},
		{"4.3 the match is on the decoded path",
			c("/%70kg/npm/x", get, "/%70kg/npm/x", coreBranchPkg, pkgOn),
			c("/%70kgs/npm/x", get, "/%70kgs/npm/x", coreBranchFactotum, pkgOn)},

		// Rule 5: /mcp and /mcp/.
		{"4.4 /mcp",
			c("/mcp", get, "/mcp", coreBranchMCP, pkgOn),
			c("/mcpx", get, "/mcpx", coreBranchFactotum, pkgOn)},
		{"4.4 /mcp/<name>",
			c("/mcp/docs", post, "/mcp/docs", coreBranchMCP, pkgOn),
			c("/MCP/docs", post, "/MCP/docs", coreBranchFactotum, pkgOn)},
		{"4.4 /mcp/ with nothing after it",
			c("/mcp/", post, "/mcp/", coreBranchMCP, pkgOn),
			c("/mc/", post, "/mc/", coreBranchFactotum, pkgOn)},
		{"4.4 the match is on the decoded path",
			c("/%6dcp/x", post, "/%6dcp/x", coreBranchMCP, pkgOn),
			c("/%6dcpx", post, "/%6dcpx", coreBranchFactotum, pkgOn)},
		{"4.4 any method reaches the gateway, which decides on the method itself",
			c("PUT /mcp/docs", http.MethodPut, "/mcp/docs", coreBranchMCP, pkgOn),
			c("PUT /provider/modelco/v1/x", http.MethodPut, "/provider/modelco/v1/x", coreBranchFactotum, pkgOn)},

		// Rule 6 and criterion 8: everything else is Factotum.
		{"4.8 /pkgs/",
			c("/pkgs/x", get, "/pkgs/x", coreBranchFactotum, pkgOn),
			c("/pkg/x", get, "/pkg/x", coreBranchPkg, pkgOn)},
		{"4.8 /pkg with no slash",
			c("/pkg", get, "/pkg", coreBranchFactotum, pkgOn),
			c("/pkg/", get, "/pkg/", coreBranchPkg, pkgOn)},
		{"4.8 /PKG/ in capitals",
			c("/PKG/x", get, "/PKG/x", coreBranchFactotum, pkgOn),
			c("/pkg/x", get, "/pkg/x", coreBranchPkg, pkgOn)},
		{"4.5 the root path",
			c("/", get, "/", coreBranchFactotum, pkgOn),
			c("/mcp", get, "/mcp", coreBranchMCP, pkgOn)},
		{"4.5 a provider path",
			c("POST /provider/modelco/v1/messages", post, "/provider/modelco/v1/messages", coreBranchFactotum, pkgOn),
			c("POST /mcp/docs", post, "/mcp/docs", coreBranchMCP, pkgOn)},
	}
}

// coreRunDispatch serves the request of c to a Handler with recording branches and checks that exactly the wanted
// branch received it, with the method and decoded path of the original request.
func coreRunDispatch(t *testing.T, c coreDispatchCase) {
	t.Helper()
	_, h, rec := coreNewRecorded(t, c.opts...)
	req := c.req()
	wantMethod, wantPath := req.Method, req.URL.Path

	res := serve(t, h, req)

	hits := rec.Hits()
	if len(hits) != 1 {
		t.Fatalf("%d branches ran: %v, want exactly [%s]", len(hits), rec.Branches(), c.want)
	}
	if hits[0].branch != c.want {
		t.Fatalf("the request reached %s, want %s", hits[0].branch, c.want)
	}
	if res.Code != http.StatusNoContent {
		t.Errorf("status = %d, want 204 from the recording branch", res.Code)
	}
	if hits[0].method != wantMethod || hits[0].url == nil || hits[0].url.Path != wantPath {
		t.Errorf("the branch got %s %v, want %s with decoded path %q", hits[0].method, hits[0].url, wantMethod, wantPath)
	}
}

// TestDispatchDecisionTable covers Requirements 4.1 to 4.8 and 31.1: each row names the rule it shows, and its
// control flips one condition and must land on a different branch.
func TestDispatchDecisionTable(t *testing.T) {
	for _, p := range coreDispatchPairs() {
		t.Run(p.rule, func(t *testing.T) {
			t.Run("row: "+p.row.name, func(t *testing.T) { coreRunDispatch(t, p.row) })
			t.Run("control: "+p.control.name, func(t *testing.T) { coreRunDispatch(t, p.control) })
		})
	}
}

// TestDispatchTableIsConsistent guards the table. A control that reaches the same branch as its row proves nothing,
// and a table that never reaches one of the branches cannot show that branch is reachable.
func TestDispatchTableIsConsistent(t *testing.T) {
	reached := map[coreBranch]bool{}
	names := map[string]bool{}
	for _, p := range coreDispatchPairs() {
		if p.row.want == p.control.want {
			t.Errorf("%s: row and control both reach %s", p.rule, p.row.want)
		}
		reached[p.row.want] = true
		reached[p.control.want] = true
		for _, name := range []string{p.rule + "/" + p.row.name, p.rule + "/" + p.control.name} {
			if names[name] {
				t.Errorf("duplicate case name %q", name)
			}
			names[name] = true
		}
	}
	for _, b := range []coreBranch{coreBranchConnect, coreBranchPlain, coreBranchPkg, coreBranchMCP, coreBranchFactotum} {
		if !reached[b] {
			t.Errorf("no row of the table reaches the %s branch", b)
		}
	}
}

// TestDispatchRequestWithoutURLGoesToFactotum covers the guard in ServeHTTP: a request with no URL is treated as an
// empty URL, which no earlier rule claims. The branch gets a non-nil URL. The control shows that the same Handler
// still sends a request with a /mcp URL to the gateway.
func TestDispatchRequestWithoutURLGoesToFactotum(t *testing.T) {
	_, h, rec := coreNewRecorded(t, withPkgProxy(true))
	req := coreRequest(http.MethodGet, "/x")
	req.URL = nil

	res := serve(t, h, req)

	hits := rec.Hits()
	if len(hits) != 1 || hits[0].branch != coreBranchFactotum {
		t.Fatalf("branches reached = %v, want [factotum]", rec.Branches())
	}
	if hits[0].url == nil || hits[0].url.Host != "" || hits[0].url.Path != "" {
		t.Errorf("the branch got URL %v, want a non-nil empty URL", hits[0].url)
	}
	if res.Code != http.StatusNoContent {
		t.Errorf("status = %d, want 204 from the recording branch", res.Code)
	}

	// Control: a request with a URL is sent by that URL.
	serve(t, h, coreRequest(http.MethodPost, "/mcp/docs"))
	if got := rec.Branches(); len(got) != 2 || got[1] != coreBranchMCP {
		t.Errorf("branches reached = %v, want the second request to reach mcp", got)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The refusal helper (Requirements 2.9, 2.10)
// ---------------------------------------------------------------------------------------------------------------

// coreLog is an ordered log that the emit function and the response writer of a test both write to.
type coreLog struct {
	mu      sync.Mutex
	entries []string
}

func (l *coreLog) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, s)
}

func (l *coreLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.entries...)
}

// coreOrderWriter logs the moment that the status is written.
type coreOrderWriter struct {
	*httptest.ResponseRecorder
	log *coreLog
}

func (w *coreOrderWriter) WriteHeader(code int) {
	w.log.add("status " + strconv.Itoa(code))
	w.ResponseRecorder.WriteHeader(code)
}

// TestRefuseEmitsOnceBeforeTheStatus covers Requirement 2.9: refuse calls emit once, then writes the status, and
// touches nothing else of the response.
func TestRefuseEmitsOnceBeforeTheStatus(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusBadGateway} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			log := &coreLog{}
			w := &coreOrderWriter{ResponseRecorder: httptest.NewRecorder(), log: log}
			w.Header().Set("X-Probe", "kept")
			var events []Event

			refuse(w, func(ev Event) { log.add("emit"); events = append(events, ev) }, status, Event{Component: componentPkg, Target: "t", Detail: "d"})

			if got, want := strings.Join(log.get(), ","), "emit,status "+strconv.Itoa(status); got != want {
				t.Errorf("order = %q, want %q", got, want)
			}
			if len(events) != 1 {
				t.Errorf("emit was called %d times, want 1", len(events))
			}
			if w.Code != status {
				t.Errorf("status = %d, want %d", w.Code, status)
			}
			if w.Body.Len() != 0 {
				t.Errorf("refuse wrote a body: %q", w.Body.String())
			}
			if h := w.Header(); len(h) != 1 || h.Get("X-Probe") != "kept" {
				t.Errorf("headers = %v, want only the one the caller set", h)
			}
		})
	}
}

// TestRefuseWithNilEmitStillWritesTheStatus covers Requirement 2.5 for the helper itself: a nil emit is skipped and
// the status is still written.
func TestRefuseWithNilEmitStillWritesTheStatus(t *testing.T) {
	w := httptest.NewRecorder()
	refuse(w, nil, http.StatusTeapot, Event{Component: componentHTTP, Target: "t"})
	if w.Code != http.StatusTeapot {
		t.Errorf("status = %d, want 418", w.Code)
	}
	emitDeny(nil, Event{Component: componentHTTP, Target: strings.Repeat("x", 300)}) // must not panic
}

// TestRefuseEmitsADenyEvent covers the Decision and the pass-through fields: Decision is always "deny", whatever the
// caller put in it, and Component and Phase reach the sink unchanged.
func TestRefuseEmitsADenyEvent(t *testing.T) {
	for _, decision := range []string{"", "deny", "allow", "DENY"} {
		t.Run("caller decision "+strconv.Quote(decision), func(t *testing.T) {
			var events []Event
			refuse(httptest.NewRecorder(), func(ev Event) { events = append(events, ev) }, http.StatusForbidden, Event{
				Component: componentFactotum, Phase: policy.AgentCode, Target: "target", Decision: decision, Detail: "detail",
			})
			want := Event{Component: "factotum", Phase: policy.AgentCode, Target: "target", Decision: "deny", Detail: "detail"}
			if len(events) != 1 || events[0] != want {
				t.Errorf("events = %+v, want [%+v]", events, want)
			}
		})
	}
}

// coreTruncateCase is one input of the truncation table, with the length of the expected result.
type coreTruncateCase struct {
	name    string
	in      string
	wantLen int
}

func coreTruncateCases() []coreTruncateCase {
	return []coreTruncateCase{
		{"empty", "", 0},
		{"127 ASCII bytes", strings.Repeat("a", 127), 127},
		{"128 ASCII bytes", strings.Repeat("a", 128), 128},
		{"129 ASCII bytes", strings.Repeat("a", 129), 128},
		{"4096 ASCII bytes", strings.Repeat("a", 4096), 128},
		// A cut at 128 that falls on the start of a rune keeps the whole rune before it.
		{"2-byte runes, 130 bytes", strings.Repeat("é", 65), 128},
		{"2-byte runes, exactly 128 bytes", strings.Repeat("é", 64), 128},
		{"4-byte runes, 132 bytes", strings.Repeat("😀", 33), 128},
		{"2 ASCII bytes then 3-byte runes, cut on a boundary", "ab" + strings.Repeat("€", 43), 128},
		// A cut inside a rune moves back to the start of that rune.
		{"3-byte runes, cut inside the last rune", strings.Repeat("€", 43), 126},
		{"1 ASCII byte then 4-byte runes, cut after the first byte of the last rune", "a" + strings.Repeat("😀", 32), 125},
		{"3 ASCII bytes then 4-byte runes, cut inside the last rune", "abc" + strings.Repeat("😀", 32), 127},
		// Invalid UTF-8 has no boundary to respect, so the cut is a plain byte cut.
		{"invalid bytes, 200 of 0xFF", strings.Repeat("\xff", 200), 128},
		{"invalid bytes, 200 continuation bytes", strings.Repeat("\x80", 200), 128},
	}
}

// coreCheckTruncated checks the invariants of a truncated string against its input: at most 128 bytes, a prefix of
// the input, whole when the input fits, and, for valid UTF-8, valid UTF-8 that is cut as late as possible.
func coreCheckTruncated(t *testing.T, what, in, got string, wantLen int) {
	t.Helper()
	if len(got) != wantLen {
		t.Errorf("%s: len = %d, want %d", what, len(got), wantLen)
	}
	if len(got) > 128 {
		t.Errorf("%s: len = %d, want at most 128", what, len(got))
	}
	if !strings.HasPrefix(in, got) {
		t.Errorf("%s: %q is not a prefix of the input", what, got)
	}
	if len(in) <= 128 && got != in {
		t.Errorf("%s: a short input was changed: %q", what, got)
	}
	if utf8.ValidString(in) {
		if !utf8.ValidString(got) {
			t.Errorf("%s: the cut split a rune: %q", what, got)
		}
		if len(got) < len(in) {
			if _, size := utf8.DecodeRuneInString(in[len(got):]); len(got)+size <= 128 {
				t.Errorf("%s: cut earlier than needed: the next rune of %d bytes still fits after %d bytes", what, size, len(got))
			}
		}
	}
}

// TestRefuseTruncatesTargetAndDetailAtAUTF8Boundary covers Requirement 2.10 for the helper: Target and Detail leave
// refuse at most 128 bytes long, cut at a rune boundary when the input is valid UTF-8.
func TestRefuseTruncatesTargetAndDetailAtAUTF8Boundary(t *testing.T) {
	for _, tc := range coreTruncateCases() {
		t.Run(tc.name, func(t *testing.T) {
			coreCheckTruncated(t, "truncateField", tc.in, truncateField(tc.in), tc.wantLen)

			var events []Event
			refuse(httptest.NewRecorder(), func(ev Event) { events = append(events, ev) }, http.StatusForbidden,
				Event{Component: componentHTTP, Target: tc.in, Detail: tc.in})
			if len(events) != 1 {
				t.Fatalf("emit was called %d times, want 1", len(events))
			}
			coreCheckTruncated(t, "Target", tc.in, events[0].Target, tc.wantLen)
			coreCheckTruncated(t, "Detail", tc.in, events[0].Detail, tc.wantLen)
		})
	}
}

// TestRefuseEmitDenyTruncatesTargetButNotDetail covers the split of work between the two helpers: emitDeny cuts
// Target and leaves Detail alone, because the redacted error snippet of Requirement 16 is longer than 128 bytes;
// refuse is the one that bounds Detail.
func TestRefuseEmitDenyTruncatesTargetButNotDetail(t *testing.T) {
	long := strings.Repeat("x", 300)
	var events []Event
	emitDeny(func(ev Event) { events = append(events, ev) }, Event{Component: componentFactotum, Target: long, Detail: long, Decision: "allow"})
	if len(events) != 1 {
		t.Fatalf("emit was called %d times, want 1", len(events))
	}
	if got := events[0]; len(got.Target) != 128 || got.Detail != long || got.Decision != "deny" {
		t.Errorf("event: len(Target) = %d, Detail unchanged = %v, Decision = %q; want 128, true, \"deny\"",
			len(got.Target), got.Detail == long, got.Decision)
	}
}
