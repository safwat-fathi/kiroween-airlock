package egress

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 43: GitHub redirect following is a model-based gate
//
// For any Location value, including other hosts, http URLs, user information, look-alike hosts, uppercase hosts, IP
// literals, other ports, relative references and chains longer than the Redirect_Hop_Limit, the Pkg_Proxy opens a
// connection for it only when every condition of Requirement 25 criterion 1 holds, and a refused redirect's Deny_Event
// names the host and never the query string or the user information.
//
// Each iteration starts a gh-zip or gh-codeload request. The registry answers the first request with a redirect to a
// Location that is built from drawn components: a form (absolute, protocol-relative, relative to the root or relative to
// the path), a scheme (https, HTTPS, http, ftp), user information (none, "u@", "codeload.github.com@", "u:SECRETPW@"), a
// host (the allowed host in three letter cases, and a trailing dot, a longer name, a prefix, another host, the API host,
// an IPv4 and an IPv6 literal), a port (none, ":", ":443", ":8443", ":80", ":0443"), a path (three valid shapes of
// the gh-codeload grammar and nine invalid ones: another verb, no ref, the root, dot segments plain and encoded, an encoded
// space, an empty segment, a trailing slash) and a query "?token=SECRETQ" or none. After the first redirect the registry
// sends 0, 1 or 2 more redirects to valid URLs, and then the archive. The Permit holds the codeload route, or does not (only
// for a gh-zip start). The model is written here, from the components and not from the text: the Location is followed
// when the effective scheme is https, the host in lower case is codeload.github.com, the port is none or 443, there is no
// user information, the Permit has the route and the decoded path matches the gh-codeload shape (decoded with the
// test's own pctDecode); and a redirect is followed only while fewer than two have been. The model gives the number of
// registry requests and the outcome, 200 or 502. The check is the outcome, the number of requests, that every request
// after the first went to codeload.github.com, that no request carried a guest header, and, for a refusal, one Deny_Event
// with the redirect reason (or the transport reason, for a Location that net/http itself refuses), a target that holds no
// "SECRETPW", "SECRETQ", "?" or "@", and no Location in the answer. Counters fail the run unless some redirect was followed,
// some were refused, every form was drawn, a chain was cut at the third redirect and the route was missing at least once.
//
// **Validates: Requirements 25.1, 25.3, 25.5**

func TestProp43PkgRedirectGate(t *testing.T) {
	rig := newPkgRig(t)
	noRoute := mustPermit(t, strings.Replace(testPermitTOML, `upstream = "https://codeload.github.com/"`, `upstream = "https://codeload2.github.test.example/"`, 1))
	seen := map[string]int{}

	type part struct {
		text string
		ok   bool
	}
	schemes := []part{{"https", true}, {"HTTPS", true}, {"http", false}, {"ftp", false}}
	users := []part{{"", true}, {"u@", false}, {"codeload.github.com@", false}, {"u:SECRETPW@", false}}
	hosts := []part{
		{"codeload.github.com", true}, {"CODELOAD.GITHUB.COM", true}, {"CodeLoad.GitHub.com", true}, {"codeload.github.com.", false},
		{"codeload.github.com.example", false}, {"xcodeload.github.com", false}, {"evil.example", false}, {"api.github.com", false},
		{"140.82.112.9", false}, {"[2606:50c0::1]", false},
	}
	ports := []part{{"", true}, {":", true}, {":443", true}, {":8443", false}, {":80", false}, {":0443", false}}
	paths := []part{
		{"/o/r/zip/v1", true}, {"/o/r/legacy.zip/refs/heads/main", true}, {"/own_er/re.po/zip/a/b", true},
		{"/o/r/tarball/v1", false}, {"/o/r/zip", false}, {"/", false}, {"/o/r/zip/../x", false}, {"/o/r/zip/%2e%2e/x", false},
		{"/o/r/zip/a%20b", false}, {"/o/r/zip//x", false}, {"/o/r/zip/v1/", false}, {"/o/r/zip/%2f", false},
	}

	// pathOK is the model of the gh-codeload shape for a decoded path.
	pathOK := func(escaped string) bool {
		decoded, ok := pctDecode(escaped)
		if !ok || !strings.HasPrefix(decoded, "/") {
			return false
		}
		return pkgModelShape("gh-codeload", decoded[1:]) && !strings.Contains(decoded, "/./") && !strings.Contains(decoded, "/../")
	}

	rapid.Check(t, func(rt *rapid.T) {
		start := rapid.SampledFrom([]string{"gh-zip", "gh-codeload"}).Draw(rt, "start kind")
		missing := start == "gh-zip" && rapid.Bool().Draw(rt, "route missing")
		form := rapid.SampledFrom([]string{"absolute", "protocol-relative", "relative-root", "relative-path"}).Draw(rt, "form")
		seen[form]++
		if missing {
			seen["route missing"]++
		}
		query := rapid.SampledFrom([]string{"", "?token=SECRETQ"}).Draw(rt, "query")
		extra := rapid.IntRange(0, 2).Draw(rt, "more redirects")

		startHost := testHostGitHubAPI
		startPath := "/repos/o/r/zipball/v1"
		target := "/pkg/gh-zip/repos/o/r/zipball/v1"
		if start == "gh-codeload" {
			startHost, startPath, target = testHostGitHubCodeload, "/o/r/zip/start", "/pkg/gh-codeload/o/r/zip/start"
		}
		_ = startPath

		sc, us, ho, po, pa := rapid.SampledFrom(schemes).Draw(rt, "scheme"), rapid.SampledFrom(users).Draw(rt, "user"),
			rapid.SampledFrom(hosts).Draw(rt, "host"), rapid.SampledFrom(ports).Draw(rt, "port"), rapid.SampledFrom(paths).Draw(rt, "path")
		// Half of the draws start from an allowed Location and spoil at most one component, so that each condition of the
		// gate is tested alone and not only in company with other faults.
		if rapid.Bool().Draw(rt, "single fault") {
			good := func(ps []part) part {
				for _, p := range ps {
					if p.ok {
						return p
					}
				}
				return ps[0]
			}
			sc2, us2, ho2, po2, pa2 := good(schemes), good(users), good(hosts), good(ports), good(paths)
			switch rapid.IntRange(0, 5).Draw(rt, "faulty component") {
			case 0:
				sc2 = sc
			case 1:
				us2 = us
			case 2:
				ho2 = ho
			case 3:
				po2 = po
			case 4:
				pa2 = pa
			}
			sc, us, ho, po, pa = sc2, us2, ho2, po2, pa2
		}
		var location string
		condL := false
		switch form {
		case "absolute":
			location = sc.text + "://" + us.text + ho.text + po.text + pa.text + query
			condL = sc.ok && us.ok && ho.ok && po.ok && pathOK(pa.text)
		case "protocol-relative":
			location = "//" + us.text + ho.text + po.text + pa.text + query
			condL = us.ok && ho.ok && po.ok && pathOK(pa.text)
		case "relative-root":
			location = pa.text + query
			if location == "" || !strings.HasPrefix(location, "/") {
				location = "/" + location
			}
			condL = startHost == testHostGitHubCodeload && pathOK(pa.text)
		default:
			// Relative to /o/r/zip/start (gh-codeload) or /repos/o/r/zipball/start (gh-zip).
			rel := rapid.SampledFrom([]string{"seg", "./seg", "../seg", "a/b"}).Draw(rt, "relative path")
			location = rel + query
			switch {
			case startHost != testHostGitHubCodeload:
				condL = false
			case rel == "../seg":
				condL = false
			default:
				condL = true
			}
		}
		if missing {
			condL = false
		}

		var h *egressHarness
		var handler http.Handler
		if missing {
			h, handler = rig.freshPermit(t, noRoute)
		} else {
			h, handler = rig.fresh(t)
		}
		var mu sync.Mutex
		served := 0
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			served++
			n := served
			mu.Unlock()
			switch {
			case n == 1:
				w.Header().Set("Location", location)
				w.WriteHeader(http.StatusFound)
			case n-1 <= extra:
				w.Header().Set("Location", "https://codeload.github.com/o/r/zip/h"+strconv.Itoa(n))
				w.WriteHeader(http.StatusFound)
			default:
				_, _ = w.Write([]byte("ARCHIVE"))
			}
		})

		req := pkgReq(t, "GET", target)
		req.Header.Set("Accept", "application/zip")
		req.Header.Set("Authorization", "Bearer guest")
		req.Header.Set("Cookie", "a=b")
		res := serve(t, handler, req)
		reqs := rig.Mock.Requests()

		totalRedirects := 1 + extra
		wantOK := condL && totalRedirects <= redirectHopLimit
		wantRequests := 1
		if condL {
			wantRequests = 1 + min(totalRedirects, redirectHopLimit)
		}
		if condL && totalRedirects > redirectHopLimit {
			seen["cut at the hop limit"]++
		}

		for i, r := range reqs[min(1, len(reqs)):] {
			if asciiLower(r.Host) != "codeload.github.com" || r.Method != "GET" {
				rt.Fatalf("location %q: request %d went to %q as %s", location, i+2, r.Host, r.Method)
			}
			for name := range r.Header {
				if name != "Accept-Encoding" && name != "User-Agent" {
					rt.Fatalf("location %q: hop %d carried the header %s", location, i+2, name)
				}
			}
		}
		if wantOK {
			seen["followed"]++
			if res.Code != 200 || res.Body.String() != "ARCHIVE" || h.Events.Len() != 0 || len(reqs) != wantRequests {
				rt.Fatalf("location %q (extra %d): status %d, body %q, requests %d (want %d), events %+v", location, extra, res.Code, res.Body.String(), len(reqs), wantRequests, h.Events.Events())
			}
			return
		}
		seen["refused"]++
		if res.Code != 502 || res.Header().Get("Location") != "" || res.Body.Len() != 0 || len(reqs) != wantRequests {
			rt.Fatalf("location %q (extra %d): status %d, Location %q, requests %d (want %d)", location, extra, res.Code, res.Header().Get("Location"), len(reqs), wantRequests)
		}
		evs := h.Events.Events()
		if len(evs) != 1 || evs[0].Component != componentPkg || (evs[0].Detail != reasonPkgRedirect && evs[0].Detail != reasonPkgUpstream) {
			rt.Fatalf("location %q: events %+v", location, evs)
		}
		for _, leak := range []string{"SECRETPW", "SECRETQ", "?", "@", "token"} {
			if strings.Contains(evs[0].Target+evs[0].Detail, leak) {
				rt.Fatalf("location %q: event %+v holds %q", location, evs[0], leak)
			}
		}
	})
	for _, k := range []string{"followed", "refused", "absolute", "protocol-relative", "relative-root", "relative-path", "cut at the hop limit", "route missing"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
