package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"airlock/internal/policy"
	"pgregory.net/rapid"
)

// Feature: egress, Property 12: Host/port admission classifier
//
// For any host string (IP_Literal forms, github.com and its subdomains, ASCII case variants of a configured
// Registry_Host or Connect_Host, and ordinary host names) and port, a CONNECT or plain-HTTP request is admitted if
// and only if the port is the fixed port of the scheme (443 or 80), the host is not an IP_Literal, the host is not a
// Banned_GitHub_Host, the host is a Connect_Host of the configured phase, and the host is not a Registry_Host while
// the Pkg_Proxy is active.
//
// The test drives both branches through the Handler (three configurations, each built once) and counts the calls of
// the dial seam. "Admitted" is read from what the Handler did: a request that was admitted dials the upstream once,
// and a request that was refused answers 403 with one Deny_Event and dials nothing. The model is written in the test
// from fixed lists and from the kind that the generator gave each host, so it shares no code with admitHost. A
// second check hands the classifier a synthetic list that holds the generated host, so that an IP literal or a
// GitHub name that no parsed Permit can list is tested as listed.
//
// The permit is connectRegistryPermit, in which registry.npm.test.example is both a Registry_Host and a general
// Connect_Host. Three things keep the property from passing for the wrong reason: counters fail the run when no
// request was admitted, when a refusal of each kind was never drawn, or when no case variant of a listed host was
// admitted; and a fixed table runs first.
//
// **Validates: Requirements 8.4, 8.5, 8.6, 8.7, 8.9, 10.1, 10.2, 10.3**

// p12Kind is the kind that the generator gives a host. The model reads it, and never classifies the text itself.
type p12Kind string

const (
	p12Connect  p12Kind = "connect"  // a name in the Connect_Host list of at least one phase
	p12Registry p12Kind = "registry" // a Registry_Host
	p12GitHub   p12Kind = "github"   // github.com or a name under it
	p12IP       p12Kind = "ip"       // an IP_Literal in some form
	p12Other    p12Kind = "other"    // an ordinary name that no list holds
)

// p12Conf is one Handler configuration of the property.
type p12Conf struct {
	name      string
	phase     policy.Phase
	pkgProxy  bool
	handler   http.Handler
	events    *eventLog
	connect   []string // the model's own Connect_Host list for the phase
	pkgActive bool
}

// p12 lists, written out from testPermitTOML and connectRegistryPermit.
var (
	// The first four are drawn as registry hosts. The last two are GitHub names and are drawn as such.
	p12RegistryHosts = []string{
		testHostNPM, testHostPyPI, testHostPyPIFiles, testHostPackagist, testHostGitHubAPI, testHostGitHubCodeload,
	}
	p12ConnectBase = []string{testHostConnect, testHostInstallOnly, testHostAgentOnly, testHostNPM}
	p12GitHubBase  = []string{"github.com", "api.github.com", "x.y.github.com", "codeload.github.com", "a.github.com"}
	p12IPBase      = []string{
		"1.2.3.4", "127.0.0.1", "0x7f.1", "0177.0.0.1", "2130706433", "1.2.3", "127.1", "[::1]", "::1",
		"[2001:db8::1]", "host.123", "1.2.3.4.5", "0x7f.0.0.1", "fe80::1%eth0",
	}
)

func p12Confs(t *testing.T) []*p12Conf {
	t.Helper()
	permit := connectRegistryPermit(t)
	defs := []struct {
		name     string
		phase    policy.Phase
		pkgProxy bool
		connect  []string
	}{
		{"pkg:install, proxy on", policy.PkgInstall, true, []string{testHostConnect, testHostInstallOnly, testHostNPM}},
		{"pkg:install, proxy off", policy.PkgInstall, false, []string{testHostConnect, testHostInstallOnly, testHostNPM}},
		{"agent:code, proxy on", policy.AgentCode, true, []string{testHostConnect, testHostAgentOnly, testHostNPM}},
	}
	out := make([]*p12Conf, 0, len(defs))
	for _, d := range defs {
		h := newEgressTestConfig(t, permit, withPhase(d.phase), withPkgProxy(d.pkgProxy))
		out = append(out, &p12Conf{
			name: d.name, phase: d.phase, pkgProxy: d.pkgProxy, handler: h.Handler(), events: h.Events,
			connect: d.connect, pkgActive: d.pkgProxy && d.phase == policy.PkgInstall,
		})
	}
	return out
}

// p12Model says whether a request for host (any ASCII case) on a port that is right for its scheme is admitted. kind
// is the generator's label for the host.
func p12Model(c *p12Conf, host string, kind p12Kind, portOK bool) bool {
	if !portOK || kind == p12IP || kind == p12GitHub {
		return false
	}
	lower := lowerASCII(host)
	listed := false
	for _, h := range c.connect {
		if h == lower {
			listed = true
		}
	}
	if !listed {
		return false
	}
	if c.pkgActive {
		for _, h := range p12RegistryHosts {
			if h == lower {
				return false
			}
		}
	}
	return true
}

// p12Request is one generated request: the same host and port sent as CONNECT and as plain HTTP.
type p12Request struct {
	host string
	kind p12Kind
	// connectPort and plainPort are the port text; plainHasColon says whether the plain URL carries a colon.
	connectPort string
	plainPort   string
	plainColon  bool
	scheme      string
}

func (r p12Request) connectOK() bool { return r.connectPort == "443" }
func (r p12Request) plainOK() bool {
	return r.scheme == "http" && (!r.plainColon || r.plainPort == "80")
}

func p12Gen() *rapid.Generator[p12Request] {
	label := rapid.StringMatching(`[a-z0-9]{1,8}`)
	return rapid.Custom(func(t *rapid.T) p12Request {
		var r p12Request
		switch rapid.IntRange(0, 5).Draw(t, "kind") {
		case 0:
			r.host, r.kind = rapid.SampledFrom(p12ConnectBase).Draw(t, "connect host"), p12Connect
		case 1:
			r.host, r.kind = rapid.SampledFrom(p12RegistryHosts[:4]).Draw(t, "registry host"), p12Registry
		case 2:
			r.host, r.kind = rapid.SampledFrom(p12GitHubBase).Draw(t, "github host"), p12GitHub
		case 3:
			r.host, r.kind = rapid.SampledFrom(p12IPBase).Draw(t, "ip literal"), p12IP
		case 4:
			r.host, r.kind = label.Draw(t, "label")+"."+label.Draw(t, "label 2")+".example", p12Other
		default:
			// A name that is listed, with one label added in front or taken off, so that it is not listed.
			r.host, r.kind = label.Draw(t, "label")+"."+rapid.SampledFrom(p12ConnectBase).Draw(t, "base"), p12Other
		}
		if r.kind == p12Connect || r.kind == p12Registry || r.kind == p12GitHub {
			r.host = caseVariant(t, r.host, "host")
		}
		r.connectPort = rapid.SampledFrom([]string{"443", "443", "443", "80", "8443", "0443", "4430", "", "abc", "443 "}).Draw(t, "connect port")
		r.plainPort = rapid.SampledFrom([]string{"80", "80", "80", "8080", "443", "080", "", "0", "800"}).Draw(t, "plain port")
		r.plainColon = rapid.Bool().Draw(t, "plain colon")
		r.scheme = rapid.SampledFrom([]string{"http", "http", "http", "https", "ftp", ""}).Draw(t, "scheme")
		return r
	})
}

func p12ConnectRequest(r p12Request) *http.Request {
	target := r.host + ":" + r.connectPort
	return &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: target}, Host: target, Header: http.Header{}}
}

func p12PlainRequest(r p12Request) *http.Request {
	hostport := r.host
	if r.plainColon {
		hostport += ":" + r.plainPort
	}
	return &http.Request{Method: http.MethodGet, URL: &url.URL{Scheme: r.scheme, Host: hostport, Path: "/"}, Host: hostport, Header: http.Header{}}
}

// p12Coverage counts what the run reached.
type p12Coverage struct {
	admitted, refusedByKind map[string]int
	caseAdmitted            int
}

func (c *p12Coverage) require(t *testing.T) {
	t.Helper()
	for _, key := range []string{"connect", "plain"} {
		if c.admitted[key] == 0 {
			vacuous(t, "vacuous run: no %s request was admitted", key)
		}
	}
	for _, kind := range []p12Kind{p12Registry, p12GitHub, p12IP, p12Other, p12Connect} {
		if c.refusedByKind[string(kind)] == 0 {
			vacuous(t, "vacuous run: no request for a %q host was refused", kind)
		}
	}
	if c.caseAdmitted == 0 {
		vacuous(t, "vacuous run: no ASCII case variant of a listed host was admitted")
	}
}

func TestProp12HostPortAdmissionClassifier(t *testing.T) {
	confs := p12Confs(t)

	mock := newMockUpstream(t)
	// The mock closes each connection after its reply, so that every admitted plain request dials and the dial count
	// is a request count.
	mock.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = w.Write([]byte("ok"))
	})
	routes := map[string]string{}
	for _, h := range append(append([]string{}, p12ConnectBase...), p12RegistryHosts...) {
		routes[h] = mock.Addr()
	}
	rec := useDial(t, routes)

	cov := &p12Coverage{admitted: map[string]int{}, refusedByKind: map[string]int{}}

	check := func(rt interface {
		Helper()
		Fatalf(string, ...any)
		Errorf(string, ...any)
	}, c *p12Conf, r p12Request) {
		rt.Helper()
		for _, branch := range []string{"connect", "plain"} {
			req, portOK, component := p12ConnectRequest(r), r.connectOK(), componentConnect
			if branch == "plain" {
				req, portOK, component = p12PlainRequest(r), r.plainOK(), componentHTTP
			}
			want := p12Model(c, r.host, r.kind, portOK)

			c.events.Reset()
			before := rec.Count()
			res := httptest.NewRecorder()
			c.handler.ServeHTTP(res, req)
			dials := rec.Count() - before
			evs := c.events.Events()

			if want {
				cov.admitted[branch]++
				if lowerASCII(r.host) != r.host {
					cov.caseAdmitted++
				}
				if dials != 1 || res.Code == http.StatusForbidden {
					rt.Fatalf("%s: %s %q (kind %s) should be admitted: %d dials, status %d, events %+v",
						c.name, branch, r.host, r.kind, dials, res.Code, evs)
				}
				// A CONNECT through a recorder cannot be hijacked, so its one event and its 500 are the no-hijack
				// answer. A plain request is relayed and emits nothing.
				switch branch {
				case "connect":
					if res.Code != http.StatusInternalServerError || len(evs) != 1 || evs[0].Detail != reasonConnectNoHijacker {
						rt.Fatalf("%s: admitted CONNECT %q: status %d, events %+v", c.name, r.host, res.Code, evs)
					}
				default:
					if res.Code != http.StatusOK || len(evs) != 0 {
						rt.Fatalf("%s: admitted plain request %q: status %d, events %+v", c.name, r.host, res.Code, evs)
					}
				}
			} else {
				cov.refusedByKind[string(r.kind)]++
				if dials != 0 || res.Code != http.StatusForbidden {
					rt.Fatalf("%s: %s %q (kind %s, port ok %v) should be refused: %d dials, status %d",
						c.name, branch, r.host, r.kind, portOK, dials, res.Code)
				}
				if len(evs) != 1 || evs[0].Component != component || evs[0].Decision != decisionDeny {
					rt.Fatalf("%s: refused %s %q: events %+v, want one deny event of component %q", c.name, branch, r.host, evs, component)
				}
			}
		}

		// The classifier on a list that holds the host, so that IP literals and GitHub names are tested as listed.
		want := r.kind != p12IP && r.kind != p12GitHub
		sets := hostSets{connect: []string{lowerASCII(r.host)}}
		if got, _ := admitHost(r.host, sets); got != want {
			rt.Fatalf("admitHost(%q) with the host listed = %v, want %v (kind %s)", r.host, got, want, r.kind)
		}
		if r.kind == p12Registry {
			sets.registry, sets.pkgActive = []string{lowerASCII(r.host)}, true
			if got, _ := admitHost(r.host, sets); got {
				rt.Fatalf("admitHost(%q) was admitted while it is a Registry_Host and the package proxy is active", r.host)
			}
		}
	}

	// The fixed table. It runs on every run, with hand-written answers, so the named rows of Requirement 8.9 are always
	// covered and the model is checked against what the Handler really does.
	fixed := []struct {
		host        string
		kind        p12Kind
		wantInstall bool // pkg:install with the proxy on
		wantOff     bool // pkg:install with the proxy off
	}{
		{"tunnel.test.example", p12Connect, true, true},
		{"TUNNEL.Test.EXAMPLE", p12Connect, true, true},
		{"registry.npm.test.example", p12Registry, false, true},
		{"REGISTRY.NPM.TEST.EXAMPLE", p12Registry, false, true},
		{"github.com", p12GitHub, false, false},
		{"GitHub.COM", p12GitHub, false, false},
		{"127.0.0.1", p12IP, false, false},
		{"agent.test.example", p12Connect, false, false},
		{"unknown.test.example", p12Other, false, false},
	}
	for _, row := range fixed {
		r := p12Request{host: row.host, kind: row.kind, connectPort: "443", plainPort: "80", plainColon: false, scheme: "http"}
		for i, c := range confs[:2] {
			want := []bool{row.wantInstall, row.wantOff}[i]
			if got := p12Model(c, row.host, row.kind, true); got != want {
				t.Fatalf("model %s %q = %v, want %v", c.name, row.host, got, want)
			}
			check(t, c, r)
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		r := p12Gen().Draw(rt, "request")
		for _, c := range confs {
			check(rt, c, r)
		}
	})
	cov.require(t)

	// The control for the whole property: a request that meets every condition reaches the upstream, so a Handler that
	// refused everything would not pass.
	if rec.Count() == 0 || mock.Count() == 0 {
		t.Fatalf("no request reached the upstream: dials %d, requests %d", rec.Count(), mock.Count())
	}
	if strings.Contains(strings.Join(rec.Addrs(), " "), "github.com") {
		t.Fatalf("a GitHub host was dialed: %v", rec.Addrs())
	}
}
