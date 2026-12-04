package egress

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests of pkgproxy.go: the request to the registry, the redirect rule of Requirement 25 and the metadata path of
// Requirement 26.

// TestPkgUpstreamRequest shows Requirements 23.7, 24.2 and 24.3: the registry gets a GET for the path that the Handler
// built, on the host of the route, and of the guest's headers only Accept.
func TestPkgUpstreamRequest(t *testing.T) {
	rig := newPkgRig(t)
	guest := map[string]string{
		"Authorization": "Bearer guest-secret", "Cookie": "session=guest", "Proxy-Authorization": "Basic Zw==", "X-Custom": "guest-custom",
		"Range": "bytes=0-1", "If-None-Match": `"abc"`, "Referer": "https://guest.example/", "X-Forwarded-For": "6.6.6.6",
		"Accept-Encoding": "gzip", "User-Agent": "guest-agent", "Origin": "https://guest.example", "Content-Type": "text/x-guest",
	}
	for _, accept := range []string{"", "application/vnd.npm.install-v1+json", "application/json, text/plain;q=0.5"} {
		h, handler := rig.fresh(t)
		req := pkgReq(t, "GET", "/pkg/npm/left-pad")
		for k, v := range guest {
			req.Header.Set(k, v)
		}
		if accept != "" {
			req.Header.Set("Accept", accept)
		}
		if res := serve(t, handler, req); res.Code != 200 {
			t.Fatalf("status %d", res.Code)
		}
		got, _ := rig.Mock.Last()
		if got.Method != "GET" || got.Path != "/left-pad" || got.Host != testHostNPM || !got.TLS {
			t.Errorf("registry saw %s %s on %q (tls %v)", got.Method, got.Path, got.Host, got.TLS)
		}
		if got.Header.Get("Accept") != accept {
			t.Errorf("Accept %q, want %q", got.Header.Get("Accept"), accept)
		}
		for name, vals := range got.Header {
			switch name {
			case "Accept", "Accept-Encoding", "User-Agent":
			default:
				t.Errorf("header %s reached the registry: %q", name, vals)
			}
			for _, v := range vals {
				if strings.Contains(v, "guest") || v == "gzip" {
					t.Errorf("a guest value reached the registry in %s: %q", name, v)
				}
			}
		}
		if got.Header.Get("Accept-Encoding") != "identity" {
			t.Errorf("Accept-Encoding %q, want identity", got.Header.Get("Accept-Encoding"))
		}
		if h.Secrets.Count() != 0 {
			t.Errorf("secret calls %d, want 0", h.Secrets.Count())
		}
	}
}

// TestPkgUpstreamPath shows that the upstream path is the path of the route's Upstream followed by the matched segments, with
// or without a trailing slash on the Upstream, and that the escaped form that the registry sees is the one that the
// Handler built.
func TestPkgUpstreamPath(t *testing.T) {
	rig := newPkgRig(t)
	for _, up := range []string{"https://registry.npm.test.example/", "https://registry.npm.test.example", "https://registry.npm.test.example/base/v2/", "https://registry.npm.test.example/base/v2"} {
		permit := mustPermit(t, strings.Replace(testPermitTOML, `upstream = "https://registry.npm.test.example/"`, `upstream = "`+up+`"`, 1))
		base := strings.TrimSuffix(strings.TrimPrefix(up, "https://registry.npm.test.example"), "/")
		for target, want := range map[string]string{
			"/pkg/npm/left-pad":                      base + "/left-pad",
			"/pkg/npm/@scope%2fname":                 base + "/@scope/name",
			"/pkg/npm/a~b+c@d._e-f":                  base + "/a~b+c@d._e-f",
			"/pkg/npm/@s/n/-/n-1.0.0.tgz":            base + "/@s/n/-/n-1.0.0.tgz",
			"/pkg/npm/left-pad/-/left-pad-1.0.0.tgz": base + "/left-pad/-/left-pad-1.0.0.tgz",
		} {
			_, handler := rig.freshPermit(t, permit)
			if res := pkgGet(t, handler, target); res.Code != 200 {
				t.Fatalf("%s %s: status %d", up, target, res.Code)
			}
			got, _ := rig.Mock.Last()
			if got.Path != want || got.EscapedPath != want || got.RawQuery != "" {
				t.Errorf("%s %s: registry saw %q (escaped %q, query %q), want %q", up, target, got.Path, got.EscapedPath, got.RawQuery, want)
			}
		}
	}
}

// TestPkgRedirectOfOtherKinds shows Requirement 24.4: a redirect status from the registry of any kind except gh-zip and
// gh-codeload gives 502, with one Deny_Event, no Location for the guest and no second request.
func TestPkgRedirectOfOtherKinds(t *testing.T) {
	rig := newPkgRig(t)
	targets := []string{
		"/pkg/npm/left-pad", "/pkg/npm/left-pad/-/a.tgz", "/pkg/pypi/simple/", "/pkg/files-pypi/packages/a", "/pkg/packagist/packages.json",
	}
	for _, status := range []int{301, 302, 303, 307, 308} {
		for _, target := range targets {
			h, handler := rig.fresh(t)
			rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "https://codeload.github.com/o/r/zip/v1")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "redirect body")
			})
			res := pkgGet(t, handler, target)
			if res.Code != 502 || res.Header().Get("Location") != "" || res.Body.Len() != 0 {
				t.Errorf("%d %s: status %d, Location %q, body %q", status, target, res.Code, res.Header().Get("Location"), res.Body.String())
			}
			if ev := oneDeny(t, h, componentPkg, hostOfKind[kindOfTarget(target)]); ev.Detail != reasonPkgRedirect {
				t.Errorf("%d %s: event %+v", status, target, ev)
			}
			if rig.Mock.Count() != 1 {
				t.Errorf("%d %s: %d registry requests, want 1", status, target, rig.Mock.Count())
			}
		}
	}
	// 300, 304, 305, 306 and 310 are not redirect statuses of the list: they are relayed as any other status.
	for _, status := range []int{300, 304, 305, 306, 310} {
		h, handler := rig.fresh(t)
		rig.Mock.Respond(status, "")
		res := pkgGet(t, handler, "/pkg/npm/left-pad")
		if res.Code != status || h.Events.Len() != 0 {
			t.Errorf("status %d: answered %d with events %+v", status, res.Code, h.Events.Events())
		}
	}
}

func kindOfTarget(target string) pkgKind {
	return pkgKind(strings.SplitN(strings.TrimPrefix(target, "/pkg/"), "/", 2)[0])
}

// TestPkgTransportFailures shows Requirement 24.5: a failed transport, a refused address and an untrusted certificate each
// give 502 and one Deny_Event, and no registry byte reaches the guest.
func TestPkgTransportFailures(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t)
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})
	for _, target := range []string{"/pkg/npm/left-pad", "/pkg/files-pypi/packages/a"} {
		h.Events.Reset()
		res := pkgGet(t, handler, target)
		if res.Code != 502 || res.Body.Len() != 0 {
			t.Errorf("%s: status %d, body %q", target, res.Code, res.Body.String())
		}
		if ev := oneDeny(t, h, componentPkg, hostOfKind[kindOfTarget(target)]); ev.Detail != reasonPkgUpstream {
			t.Errorf("%s: event %+v", target, ev)
		}
	}
}

// TestPkgRefusedAddress shows that the registry is dialed through the Dial_Seam: a route whose host resolves to the loopback
// interface gives 502 with the non-public reason and no connection.
func TestPkgRefusedAddress(t *testing.T) {
	doc := strings.Replace(testPermitTOML, `upstream = "https://registry.npm.test.example/"`, `upstream = "https://localhost/"`, 1)
	h := newEgressTestConfig(t, mustPermit(t, doc), withPkgProxy(true))
	mock := newTLSMockUpstream(t, "localhost")
	res := pkgGet(t, h.Handler(), "/pkg/npm/left-pad")
	if res.Code != 502 {
		t.Fatalf("status %d, want 502", res.Code)
	}
	if ev := oneDeny(t, h, componentPkg, "localhost"); ev.Detail != reasonPkgNonPublicIP {
		t.Errorf("event %+v", ev)
	}
	if mock.Conns() != 0 {
		t.Errorf("the loopback listener saw %d connections", mock.Conns())
	}
}

// TestPkgUntrustedCertificate shows Requirement 7.5 for the registry: a certificate from an authority that the Handler does
// not trust gives 502 and no request reaches the handler of the registry.
func TestPkgUntrustedCertificate(t *testing.T) {
	mock := newTLSMockUpstreamWithCA(t, newTestCA(t), testHostNPM)
	useDial(t, map[string]string{testHostNPM + ":443": mock.Addr()})
	h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
	res := pkgGet(t, h.Handler(), "/pkg/npm/left-pad")
	if res.Code != 502 {
		t.Fatalf("status %d, want 502", res.Code)
	}
	if ev := oneDeny(t, h, componentPkg, testHostNPM); ev.Detail != reasonPkgUpstream {
		t.Errorf("event %+v", ev)
	}
	if mock.Count() != 0 {
		t.Errorf("%d requests reached the registry over an untrusted certificate", mock.Count())
	}
}

// TestPkgOtherStatusesAreRelayed shows Requirement 24.6: any other status is relayed with its body, for a metadata path and
// for an artifact path, with no event.
func TestPkgOtherStatusesAreRelayed(t *testing.T) {
	rig := newPkgRig(t)
	for _, target := range []string{"/pkg/npm/left-pad", "/pkg/files-pypi/packages/a"} {
		for _, status := range []int{200, 201, 204, 400, 401, 403, 404, 410, 429, 500, 502, 503} {
			h, handler := rig.fresh(t)
			body := "registry says " + http.StatusText(status)
			if status == 204 {
				body = ""
			}
			rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, body)
			})
			res := pkgGet(t, handler, target)
			if res.Code != status || res.Body.String() != body || h.Events.Len() != 0 {
				t.Errorf("%s %d: status %d, body %q, events %+v", target, status, res.Code, res.Body.String(), h.Events.Events())
			}
		}
	}
}

// TestPkgRelayedHeaders shows that only a short list of registry headers reaches the guest.
func TestPkgRelayedHeaders(t *testing.T) {
	rig := newPkgRig(t)
	for _, target := range []string{"/pkg/npm/left-pad", "/pkg/files-pypi/packages/a"} {
		_, handler := rig.fresh(t)
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/x-test")
			w.Header().Set("Cache-Control", "max-age=60")
			w.Header().Set("Set-Cookie", "session=registry")
			w.Header().Set("X-Registry-Secret", "registry-internal")
			w.Header().Set("Location", "https://elsewhere.example/")
			w.Header().Set("Server", "registry")
			w.Header().Set("Link", "<https://registry.example>; rel=next")
			_, _ = io.WriteString(w, "body")
		})
		res := pkgGet(t, handler, target)
		if res.Header().Get("Content-Type") != "application/x-test" || res.Header().Get("Cache-Control") != "max-age=60" {
			t.Errorf("%s: headers %v", target, res.Header())
		}
		for _, name := range []string{"Set-Cookie", "X-Registry-Secret", "Location", "Server", "Link"} {
			if v := res.Header().Get(name); v != "" {
				t.Errorf("%s: header %s reached the guest: %q", target, name, v)
			}
		}
	}
}

// codeloadOf routes a request of the registry mock to a script by the host that the Handler asked for.
type hostScript map[string]http.HandlerFunc

func (s hostScript) serve(w http.ResponseWriter, r *http.Request) {
	host := asciiLower(strings.TrimSuffix(r.Host, ":443"))
	if h, ok := s[host]; ok {
		h(w, r)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

// TestPkgGitHubRedirects shows Requirement 25: the Location of a gh-zip or gh-codeload registry is followed only when every
// condition of criterion 1 holds, as a GET with no guest header, and every refused redirect gives 502 with no Location,
// no connection to the target and a Deny_Event that names the host and not the query.
func TestPkgGitHubRedirects(t *testing.T) {
	rig := newPkgRig(t)
	const zip = "ZIP-BYTES"
	type row struct {
		name     string
		kind     string // the request kind, gh-zip or gh-codeload
		location string
		follow   bool
		target   string // the host that the event names for a refusal
	}
	zipTarget := "/pkg/gh-zip/repos/o/r/zipball/v1"
	codeTarget := "/pkg/gh-codeload/o/r/zip/v1"
	rows := []row{
		{"absolute", "gh-zip", "https://codeload.github.com/o/r/legacy.zip/refs/heads/main", true, ""},
		{"absolute with a query", "gh-zip", "https://codeload.github.com/o/r/legacy.zip/refs/heads/main?token=SECRETQ", true, ""},
		{"absolute with a fragment", "gh-zip", "https://codeload.github.com/o/r/zip/v1#frag", true, ""},
		{"explicit port 443", "gh-zip", "https://codeload.github.com:443/o/r/zip/v1", true, ""},
		{"uppercase host", "gh-zip", "https://CODELOAD.GITHUB.COM/o/r/zip/v1", true, ""},
		{"mixed case host", "gh-zip", "https://CodeLoad.GitHub.com/o/r/zip/v1", true, ""},
		{"uppercase scheme", "gh-zip", "HTTPS://codeload.github.com/o/r/zip/v1", true, ""},
		{"relative reference on the codeload host", "gh-codeload", "/o/r/legacy.zip/x", true, ""},
		{"relative path on the codeload host", "gh-codeload", "legacy.zip/x", true, ""},
		{"protocol relative to the codeload host", "gh-codeload", "//codeload.github.com/o/r/zip/v2", true, ""},
		{"relative reference on the api host", "gh-zip", "/o/r/zip/v1", false, "api.github.com"},
		{"http scheme", "gh-zip", "http://codeload.github.com/o/r/zip/v1", false, "codeload.github.com"},
		{"another host", "gh-zip", "https://evil.example/o/r/zip/v1?token=SECRETQ", false, "evil.example"},
		{"look-alike suffix", "gh-zip", "https://codeload.github.com.example/o/r/zip/v1", false, "codeload.github.com.example"},
		{"look-alike prefix", "gh-zip", "https://xcodeload.github.com/o/r/zip/v1", false, "xcodeload.github.com"},
		{"userinfo with the host as the name", "gh-zip", "https://codeload.github.com@evil.example/o/r/zip/v1", false, "evil.example"},
		{"userinfo with a password", "gh-zip", "https://user:SECRETPW@codeload.github.com/o/r/zip/v1", false, "codeload.github.com"},
		{"port 8443", "gh-zip", "https://codeload.github.com:8443/o/r/zip/v1", false, "codeload.github.com:8443"},
		{"port 80", "gh-zip", "https://codeload.github.com:80/o/r/zip/v1", false, "codeload.github.com:80"},
		{"empty port", "gh-zip", "https://codeload.github.com:/o/r/zip/v1", true, ""},
		{"IPv4 literal", "gh-zip", "https://140.82.112.9/o/r/zip/v1", false, "140.82.112.9"},
		{"IPv6 literal", "gh-zip", "https://[2606:50c0::1]/o/r/zip/v1", false, "[2606:50c0::1]"},
		{"trailing dot host", "gh-zip", "https://codeload.github.com./o/r/zip/v1", false, "codeload.github.com."},
		{"path with another verb", "gh-zip", "https://codeload.github.com/o/r/tarball/v1", false, "codeload.github.com"},
		{"path without a ref", "gh-zip", "https://codeload.github.com/o/r/zip", false, "codeload.github.com"},
		{"root path", "gh-zip", "https://codeload.github.com/", false, "codeload.github.com"},
		{"no path", "gh-zip", "https://codeload.github.com", false, "codeload.github.com"},
		{"dot segment in the path", "gh-zip", "https://codeload.github.com/o/r/zip/../x", false, "codeload.github.com"},
		{"encoded dot segment", "gh-zip", "https://codeload.github.com/o/r/zip/%2e%2e/x", false, "codeload.github.com"},
		{"a ref with a space", "gh-zip", "https://codeload.github.com/o/r/zip/a%20b", false, "codeload.github.com"},
		{"empty Location", "gh-zip", "", false, "api.github.com"},
		{"unparsable Location", "gh-zip", "https://codeload.github.com/o/r/zip/%zz", false, "api.github.com"},
		{"scheme only", "gh-zip", "https:", false, "api.github.com"},
		{"another scheme", "gh-zip", "ftp://codeload.github.com/o/r/zip/v1", false, "codeload.github.com"},
		{"javascript scheme", "gh-zip", "javascript:alert(1)", false, ""},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			h, handler := rig.fresh(t)
			target := zipTarget
			if tc.kind == "gh-codeload" {
				target = codeTarget
			}
			startHost := map[string]string{"gh-zip": testHostGitHubAPI, "gh-codeload": testHostGitHubCodeload}[tc.kind]
			rig.Mock.SetHandler(hostScript{
				startHost: func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Location", tc.location)
					w.WriteHeader(http.StatusFound)
					_, _ = io.WriteString(w, "found")
				},
				testHostGitHubCodeload: func(w http.ResponseWriter, r *http.Request) {
					if tc.kind == "gh-codeload" && r.URL.Path == "/o/r/zip/v1" {
						// The first request of a gh-codeload row: the redirect comes from the codeload host itself.
						w.Header().Set("Location", tc.location)
						w.WriteHeader(http.StatusFound)
						return
					}
					w.Header().Set("Content-Type", "application/zip")
					_, _ = io.WriteString(w, zip)
				},
			}.serve)
			req := pkgReq(t, "GET", target)
			req.Header.Set("Accept", "application/zip")
			req.Header.Set("Authorization", "Bearer guest")
			req.Header.Set("Cookie", "a=b")
			res := serve(t, handler, req)
			reqs := rig.Mock.Requests()

			if tc.follow {
				if res.Code != 200 || res.Body.String() != zip || h.Events.Len() != 0 || len(reqs) != 2 {
					t.Fatalf("status %d, body %q, events %+v, registry requests %d; want 200, the body, none, 2", res.Code, res.Body.String(), h.Events.Events(), len(reqs))
				}
				hop := reqs[1]
				if hop.Method != "GET" || hop.Host != testHostGitHubCodeload || !hop.TLS {
					t.Errorf("hop: %s on %q", hop.Method, hop.Host)
				}
				for name := range hop.Header {
					if name != "Accept-Encoding" && name != "User-Agent" {
						t.Errorf("hop carried the header %s", name)
					}
				}
				if strings.Contains(tc.location, "token=") && hop.RawQuery != "token=SECRETQ" {
					t.Errorf("hop query %q; the query of an allowed redirect is kept", hop.RawQuery)
				}
				return
			}
			if res.Code != 502 || res.Header().Get("Location") != "" || res.Body.Len() != 0 {
				t.Fatalf("status %d, Location %q, body %q; want 502 without either", res.Code, res.Header().Get("Location"), res.Body.String())
			}
			if len(reqs) != 1 {
				t.Errorf("%d registry requests, want 1: the redirect was followed", len(reqs))
			}
			evs := h.Events.Events()
			wantDetail := reasonPkgRedirect
			if tc.name == "unparsable Location" {
				wantDetail = reasonPkgUpstream // net/http refuses a Location that does not parse before the Handler sees it
			}
			if len(evs) != 1 || evs[0].Component != componentPkg || evs[0].Detail != wantDetail {
				t.Fatalf("events %+v", evs)
			}
			if tc.target != "" && evs[0].Target != tc.target {
				t.Errorf("event target %q, want %q", evs[0].Target, tc.target)
			}
			for _, leak := range []string{"SECRETQ", "SECRETPW", "token=", "?", "@"} {
				if strings.Contains(evs[0].Target+evs[0].Detail, leak) {
					t.Errorf("event %+v holds %q", evs[0], leak)
				}
			}
		})
	}
}

// TestPkgGitHubRedirectChain shows the hop limit: two redirects are followed and a third is refused. Every hop is a GET.
func TestPkgGitHubRedirectChain(t *testing.T) {
	rig := newPkgRig(t)
	chain := func(redirects int) (*egressHarness, *serveResult, []recordedRequest) {
		h, handler := rig.fresh(t)
		var mu sync.Mutex
		served := 0
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			served++
			n := served
			mu.Unlock()
			if n <= redirects {
				w.Header().Set("Location", "https://codeload.github.com/o/r/zip/hop"+string(rune('0'+n)))
				w.WriteHeader(http.StatusMovedPermanently)
				return
			}
			_, _ = io.WriteString(w, "FINAL")
		})
		res := serve(t, handler, pkgReq(t, "GET", "/pkg/gh-zip/repos/o/r/zipball/v1"))
		return h, res, rig.Mock.Requests()
	}
	for redirects, wantFollow := range map[int]bool{0: true, 1: true, 2: true, 3: false, 4: false} {
		h, res, reqs := chain(redirects)
		if wantFollow {
			if res.Code != 200 || res.Body.String() != "FINAL" || len(reqs) != redirects+1 || h.Events.Len() != 0 {
				t.Errorf("%d redirects: status %d body %q requests %d events %+v", redirects, res.Code, res.Body.String(), len(reqs), h.Events.Events())
			}
			continue
		}
		if res.Code != 502 || len(reqs) != 3 || h.Events.Len() != 1 {
			t.Errorf("%d redirects: status %d, requests %d, events %+v; want 502, 3 requests (two hops followed), one event", redirects, res.Code, len(reqs), h.Events.Events())
		}
	}
}

// TestPkgGitHubRedirectNeedsARoute shows that the Permit must hold a route for codeload.github.com: without one, no
// redirect is followed.
func TestPkgGitHubRedirectNeedsARoute(t *testing.T) {
	rig := newPkgRig(t)
	doc := strings.Replace(testPermitTOML, `upstream = "https://codeload.github.com/"`, `upstream = "https://codeload2.github.test.example/"`, 1)
	h, handler := rig.freshPermit(t, mustPermit(t, doc))
	rig.Mock.SetHandler(hostScript{testHostGitHubAPI: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://codeload.github.com/o/r/zip/v1")
		w.WriteHeader(302)
	}}.serve)
	res := pkgGet(t, handler, "/pkg/gh-zip/repos/o/r/zipball/v1")
	if res.Code != 502 || rig.Mock.Count() != 1 {
		t.Errorf("status %d, registry requests %d; want 502 and 1", res.Code, rig.Mock.Count())
	}
	if ev := oneDeny(t, h, componentPkg, "codeload.github.com"); ev.Detail != reasonPkgRedirect {
		t.Errorf("event %+v", ev)
	}
}

// TestPkgGitHubHeadFollowsWithGet shows that a HEAD that meets a redirect is followed with a GET, as every hop is.
func TestPkgGitHubHeadFollowsWithGet(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t)
	rig.Mock.SetHandler(hostScript{
		testHostGitHubAPI: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://codeload.github.com/o/r/zip/v1")
			w.WriteHeader(302)
		},
		testHostGitHubCodeload: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/zip")
			_, _ = io.WriteString(w, "ZIPZIP")
		},
	}.serve)
	res := serve(t, handler, pkgReq(t, "HEAD", "/pkg/gh-zip/repos/o/r/zipball/v1"))
	reqs := rig.Mock.Requests()
	if res.Code != 200 || res.Body.Len() != 0 || len(reqs) != 2 || reqs[0].Method != "HEAD" || reqs[1].Method != "GET" || h.Events.Len() != 0 {
		t.Errorf("status %d, body %q, requests %v, events %+v", res.Code, res.Body.String(), len(reqs), h.Events.Events())
	}
}

// metaBody is a registry document with links of both forms.
const metaBody = `{"versions":{"1.0.0":{"dist":{"tarball":"https://registry.npm.test.example/left-pad/-/left-pad-1.0.0.tgz?x=1#h","other":"https:\/\/registry.npm.test.example\/e"}}}}`

// TestPkgMetadata shows Requirement 26.3 to 26.6: the body is rewritten, Content-Length is the new length, the four
// headers that describe the old body are gone, a HEAD has no body and no Content-Length, and nothing is cached.
func TestPkgMetadata(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgCache(1<<20))
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Content-MD5", "abc")
		w.Header().Set("Digest", "sha-256=abc")
		_, _ = io.WriteString(w, metaBody)
	})
	want := strings.ReplaceAll(strings.ReplaceAll(metaBody, "https://registry.npm.test.example/", "http://127.0.0.1:8080/pkg/npm/"), `https:\/\/registry.npm.test.example\/`, `http:\/\/127.0.0.1:8080\/pkg\/npm\/`)

	res := pkgGet(t, handler, "/pkg/npm/left-pad")
	if res.Code != 200 || res.Body.String() != want {
		t.Fatalf("status %d, body %q\nwant %q", res.Code, res.Body.String(), want)
	}
	if res.Header().Get("Content-Length") != itoa(len(want)) || res.Header().Get("Content-Type") != "application/json" {
		t.Errorf("headers %v", res.Header())
	}
	for _, name := range []string{"Content-Encoding", "ETag", "Content-MD5", "Digest"} {
		if v := res.Header().Get(name); v != "" {
			t.Errorf("%s was kept: %q", name, v)
		}
	}

	head := serve(t, handler, pkgReq(t, "HEAD", "/pkg/npm/left-pad"))
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != "" {
		t.Errorf("HEAD: status %d, body %q, Content-Length %q", head.Code, head.Body.String(), head.Header().Get("Content-Length"))
	}
	if got, _ := rig.Mock.Last(); got.Method != "HEAD" {
		t.Errorf("registry method %q, want HEAD", got.Method)
	}
	if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
		t.Errorf("the cache directory holds %v; metadata is not stored", names)
	}
	// A second request goes to the registry again.
	before := rig.Mock.Count()
	pkgGet(t, handler, "/pkg/npm/left-pad")
	if rig.Mock.Count() != before+1 {
		t.Errorf("a metadata request did not reach the registry")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

// TestPkgMetadataSizeCap shows Requirement 26.2: a body of exactly the cap is delivered, and one byte more gives 502 and
// no body byte. The cap is lowered for the test.
func TestPkgMetadataSizeCap(t *testing.T) {
	withLimit(t, &maxPkgMetaBytes, 100)
	rig := newPkgRig(t)
	for _, tc := range []struct {
		size int
		ok   bool
	}{{0, true}, {99, true}, {100, true}, {101, false}, {5000, false}} {
		h, handler := rig.fresh(t, withPkgCache(1<<20))
		body := strings.Repeat("m", tc.size)
		rig.Mock.Respond(200, body)
		res := pkgGet(t, handler, "/pkg/pypi/simple/")
		if tc.ok {
			if res.Code != 200 || res.Body.String() != body || h.Events.Len() != 0 {
				t.Errorf("size %d: status %d, body length %d, events %+v", tc.size, res.Code, res.Body.Len(), h.Events.Events())
			}
			continue
		}
		if res.Code != 502 || res.Body.Len() != 0 || res.Header().Get("Content-Length") != "" {
			t.Errorf("size %d: status %d, body length %d", tc.size, res.Code, res.Body.Len())
		}
		if ev := oneDeny(t, h, componentPkg, testHostPyPI); ev.Detail != reasonPkgMetaTooBig {
			t.Errorf("size %d: event %+v", tc.size, ev)
		}
		if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
			t.Errorf("size %d: the cache directory holds %v", tc.size, names)
		}
	}
	// The cap is on the bytes of the registry, and the rewritten body may be longer than the cap.
	_, handler := rig.fresh(t)
	rig.Mock.Respond(200, "https://pypi.test.example/"+strings.Repeat("a", 60))
	if res := pkgGet(t, handler, "/pkg/pypi/simple/"); res.Code != 200 || !strings.HasPrefix(res.Body.String(), "http://127.0.0.1:8080/pkg/pypi/") {
		t.Errorf("a body within the cap that grows when rewritten: status %d body %q", res.Code, res.Body.String())
	}
}

// TestPkgMetadataSlots shows Requirement 26.1: with the slots lowered to 2, two metadata operations run at once and the
// others wait; a guest that leaves while it waits never reaches the registry; every waiting request is served once a
// slot frees.
func TestPkgMetadataSlots(t *testing.T) {
	withLimit(t, &pkgMetaSlots, 2)
	rig := newPkgRig(t)
	_, handler := rig.fresh(t)
	release := make(chan struct{})
	var mu sync.Mutex
	inFlight, maxInFlight := 0, 0
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inFlight++
		maxInFlight = max(maxInFlight, inFlight)
		mu.Unlock()
		defer func() { mu.Lock(); inFlight--; mu.Unlock() }()
		<-release
		_, _ = io.WriteString(w, "meta")
	})

	codes := make(chan int, 8)
	for i := 0; i < 4; i++ {
		go func() { codes <- httpCode(handler, "/pkg/npm/p"+strconv.Itoa(i), context.Background()) }()
	}
	waitFor(t, "two requests at the registry", func() bool { return rig.Mock.Count() == 2 })

	ctx, leave := context.WithCancel(context.Background())
	gone := make(chan int, 1)
	go func() { gone <- httpCode(handler, "/pkg/npm/leaver", ctx) }()
	time.Sleep(150 * time.Millisecond)
	if rig.Mock.Count() != 2 {
		t.Fatalf("%d requests reached the registry while the slots were taken, want 2", rig.Mock.Count())
	}
	leave()
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("a request that waits for a slot did not return when its guest left")
	}

	close(release)
	for i := 0; i < 4; i++ {
		select {
		case c := <-codes:
			if c != 200 {
				t.Errorf("a waiting request ended with %d", c)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("a waiting request was never served")
		}
	}
	for _, r := range rig.Mock.Requests() {
		if r.Path == "/leaver" {
			t.Error("the request of the guest that left reached the registry")
		}
	}
	if maxInFlight > 2 {
		t.Errorf("%d metadata operations ran at once, want at most 2", maxInFlight)
	}
	if rig.Mock.Count() != 4 {
		t.Errorf("%d registry requests, want 4", rig.Mock.Count())
	}
}

// httpCode runs one GET of target through handler under ctx and returns the status.
func httpCode(handler http.Handler, target string, ctx context.Context) int {
	req := (&http.Request{Method: "GET", Header: http.Header{}, Body: http.NoBody, Host: "guest"}).WithContext(ctx)
	req.URL = mustURL(target)
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	return res.Code
}
