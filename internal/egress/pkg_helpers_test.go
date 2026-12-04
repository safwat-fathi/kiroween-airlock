package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"airlock/internal/policy"
)

// Helpers of the package-cache tests. The permit is testPermit, which holds a Registry_Route for each of the six
// Pkg_Kinds under the prefix /pkg/<kind>/.

// pkgHosts are the registry hosts of testPermit, in the order of the six kinds.
var pkgHosts = []string{testHostNPM, testHostPyPI, testHostPyPIFiles, testHostPackagist, testHostGitHubAPI, testHostGitHubCodeload}

// pkgSample is one accepted path of a kind, with the decoded path that the registry must receive.
type pkgSample struct {
	kind     pkgKind
	target   string // the request target as the guest writes it, after /pkg/
	upstream string // the decoded path the registry receives
	artifact bool
}

// pkgSamples holds accepted examples of every shape of every kind, from the glossary.
var pkgSamples = []pkgSample{
	{pkgKindNPM, "npm/left-pad", "/left-pad", false},
	{pkgKindNPM, "npm/@scope/name", "/@scope/name", false},
	{pkgKindNPM, "npm/@scope%2fname", "/@scope/name", false},
	{pkgKindNPM, "npm/left-pad/-/left-pad-1.3.0.tgz", "/left-pad/-/left-pad-1.3.0.tgz", true},
	{pkgKindNPM, "npm/@scope/name/-/name-1.0.0.tgz", "/@scope/name/-/name-1.0.0.tgz", true},
	{pkgKindPyPI, "pypi/simple/", "/simple/", false},
	{pkgKindPyPI, "pypi/simple/requests/", "/simple/requests/", false},
	{pkgKindPyPI, "pypi/pypi/requests/json", "/pypi/requests/json", false},
	{pkgKindPyPI, "pypi/pypi/requests/2.31.0/json", "/pypi/requests/2.31.0/json", false},
	{pkgKindFilesPyPI, "files-pypi/packages/ab/cd/requests-2.31.0-py3-none-any.whl", "/packages/ab/cd/requests-2.31.0-py3-none-any.whl", true},
	{pkgKindFilesPyPI, "files-pypi/packages/a", "/packages/a", true},
	{pkgKindPackagist, "packagist/packages.json", "/packages.json", false},
	{pkgKindPackagist, "packagist/p2/monolog/monolog.json", "/p2/monolog/monolog.json", false},
	{pkgKindPackagist, "packagist/p2/monolog/monolog~dev.json", "/p2/monolog/monolog~dev.json", false},
	{pkgKindGHZip, "gh-zip/repos/owner/repo/zipball/v1.0.0", "/repos/owner/repo/zipball/v1.0.0", true},
	{pkgKindGHZip, "gh-zip/repos/owner/repo/zipball/refs/heads/main", "/repos/owner/repo/zipball/refs/heads/main", true},
	{pkgKindGHCodeload, "gh-codeload/owner/repo/zip/v1.0.0", "/owner/repo/zip/v1.0.0", true},
	{pkgKindGHCodeload, "gh-codeload/owner/repo/legacy.zip/refs/tags/v1", "/owner/repo/legacy.zip/refs/tags/v1", true},
}

// hostOfKind is the registry host that serves a kind in testPermit.
var hostOfKind = map[pkgKind]string{
	pkgKindNPM: testHostNPM, pkgKindPyPI: testHostPyPI, pkgKindFilesPyPI: testHostPyPIFiles,
	pkgKindPackagist: testHostPackagist, pkgKindGHZip: testHostGitHubAPI, pkgKindGHCodeload: testHostGitHubCodeload,
}

// pkgRig is one TLS registry mock that stands behind every registry host of testPermit, with the Dial_Seam routed to
// it. fresh builds a Handler for one test, or one iteration of a property, with the package proxy active.
//
//	func newPkgRig(t testing.TB) *pkgRig
//	func (r *pkgRig) fresh(t testing.TB, opts ...configOption) (*egressHarness, http.Handler)
type pkgRig struct {
	*factotumRig
}

func newPkgRig(t testing.TB) *pkgRig {
	t.Helper()
	return &pkgRig{newFactotumRig(t, pkgHosts...)}
}

func (r *pkgRig) fresh(t testing.TB, opts ...configOption) (*egressHarness, http.Handler) {
	t.Helper()
	return r.freshPermit(t, testPermit(t), opts...)
}

func (r *pkgRig) freshPermit(t testing.TB, permit policy.Permit, opts ...configOption) (*egressHarness, http.Handler) {
	t.Helper()
	return r.factotumRig.fresh(t, permit, append([]configOption{withPkgProxy(true)}, opts...)...)
}

// pkgRequest builds a guest request for target, which is an origin-form request target: the path may hold percent
// escapes, and the query follows "?". The URL's Path is the decoded path, as net/http gives it to a Handler.
func pkgReq(t testing.TB, method, target string) *http.Request {
	t.Helper()
	u, err := url.ParseRequestURI(target)
	if err != nil {
		t.Fatalf("request target %q: %v", target, err)
	}
	return &http.Request{Method: method, URL: u, Header: http.Header{}, Body: http.NoBody, Host: "guest"}
}

// pkgGet serves a GET for target.
func pkgGet(t testing.TB, h http.Handler, target string) *serveResult {
	t.Helper()
	return serve(t, h, pkgReq(t, http.MethodGet, target))
}

// cacheNames returns the sorted names of the files in dir, or nil when the directory does not exist.
func cacheNames(t testing.TB, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		t.Fatalf("read cache dir: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

// countSuffix counts the names that end with suffix.
func countSuffix(names []string, suffix string) int {
	n := 0
	for _, name := range names {
		if strings.HasSuffix(name, suffix) {
			n++
		}
	}
	return n
}

// newRecorder returns an httptest.ResponseRecorder, for the tests that call a function with a ResponseWriter.
func newRecorder() *httptest.ResponseRecorder { return httptest.NewRecorder() }

func mustURL(target string) *url.URL {
	u, err := url.ParseRequestURI(target)
	if err != nil {
		panic(err)
	}
	return u
}

// waitFor polls cond every few milliseconds until it holds, and fails the test after ten seconds.
func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// deadlineSoon is a read deadline a short time ahead.
func deadlineSoon() time.Time { return time.Now().Add(50 * time.Millisecond) }
