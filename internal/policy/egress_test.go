package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// egunitDoc is a permit exercising every read-only getter: general and per-phase Connect_Hosts (mirror.example.com
// is listed in both, and proxy.example.com twice in the general list), two registries with several routes (one
// upstream with a port), two providers, agents and two MCP servers. Every value is distinct so an order or field
// mix-up shows.
const egunitDoc = `
package_outputs = ["node_modules", "vendor", "bower_components"]

[egress]
connect_hosts = ["proxy.example.com", "mirror.example.com", "proxy.example.com"]
agents = ["opencode", "claude", "aider"]

[[egress.registries]]
name = "zeta"
credential = "env:AIRLOCK_ZETA"

  [[egress.registries.routes]]
  prefix = "/pkg/zeta/"
  upstream = "https://zeta.example.com:8443/simple/"

  [[egress.registries.routes]]
  prefix = "/pkg/zeta-files/"
  upstream = "https://files.zeta.example.com/"

[[egress.registries]]
name = "alpha"

  [[egress.registries.routes]]
  prefix = "/pkg/alpha/"
  upstream = "https://alpha.example.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/alpha-api/"
  upstream = "https://api.github.com/"

  [[egress.registries.routes]]
  prefix = "/pkg/alpha-dist/"
  upstream = "https://codeload.github.com/"

[[egress.providers]]
name = "openai"
prefix = "/provider/openai/"
upstream = "https://api.openai.example.com:9443/v1/"
auth_header = "authorization"
auth_scheme = "Bearer"
credential = "env:AIRLOCK_OPENAI"

[[egress.providers]]
name = "anthropic"
prefix = "/provider/anthropic/"
upstream = "https://api.anthropic.com/"
auth_header = "x-api-key"
credential = "keychain:airlock-anthropic"

[[mcp]]
name = "docs"
url = "https://mcp.example.com/docs?v=1"
tools = ["search", "fetch"]
credential = "env:AIRLOCK_DOCS_MCP"

[[mcp]]
name = "empty"
url = "https://mcp2.example.com/"
tools = []

[phases."pkg:install"]
connect_hosts = ["mirror.example.com", "pkg.example.com"]

[phases."agent:code"]
connect_hosts = ["agent.example.com", "proxy.example.com"]
`

var (
	egunitWantPkgOut = []string{"node_modules", "vendor", "bower_components"}
	egunitWantHosts  = map[Phase][]string{
		PkgInstall: {"proxy.example.com", "mirror.example.com", "pkg.example.com"},
		AgentCode:  {"proxy.example.com", "mirror.example.com", "agent.example.com"},
	}
	egunitWantRegistryRoutes = []RegistryRoute{
		{Registry: "zeta", Prefix: "/pkg/zeta/", Upstream: "https://zeta.example.com:8443/simple/",
			Host: "zeta.example.com", Credential: "env:AIRLOCK_ZETA"},
		{Registry: "zeta", Prefix: "/pkg/zeta-files/", Upstream: "https://files.zeta.example.com/",
			Host: "files.zeta.example.com", Credential: "env:AIRLOCK_ZETA"},
		{Registry: "alpha", Prefix: "/pkg/alpha/", Upstream: "https://alpha.example.org/", Host: "alpha.example.org"},
		{Registry: "alpha", Prefix: "/pkg/alpha-api/", Upstream: "https://api.github.com/", Host: "api.github.com"},
		{Registry: "alpha", Prefix: "/pkg/alpha-dist/", Upstream: "https://codeload.github.com/",
			Host: "codeload.github.com"},
	}
	egunitWantProviderRoutes = []ProviderRoute{
		{Provider: "openai", Prefix: "/provider/openai/", Upstream: "https://api.openai.example.com:9443/v1/",
			Host: "api.openai.example.com", AuthHeader: "authorization", AuthScheme: "Bearer",
			Credential: "env:AIRLOCK_OPENAI"},
		{Provider: "anthropic", Prefix: "/provider/anthropic/", Upstream: "https://api.anthropic.com/",
			Host: "api.anthropic.com", AuthHeader: "x-api-key", Credential: "keychain:airlock-anthropic"},
	}
	egunitWantMCP = []MCPServer{
		{Name: "docs", URL: "https://mcp.example.com/docs?v=1", Tools: []string{"search", "fetch"},
			Credential: "env:AIRLOCK_DOCS_MCP"},
		{Name: "empty", URL: "https://mcp2.example.com/"},
	}
	egunitWantAgents = []string{"opencode", "claude", "aider"}
)

// egunitInvalidPhases are Phase values outside the two valid phases, including the zero Phase.
var egunitInvalidPhases = []Phase{PhaseInvalid, Phase(99), Phase(-1), AgentCode + 1}

func egunitParse(t *testing.T, doc []byte) Permit {
	t.Helper()
	p, err := Parse(doc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

// egunitMCPEqual compares MCP server lists field by field; a nil and an empty tool list are equal.
func egunitMCPEqual(a, b []MCPServer) bool {
	return slices.EqualFunc(a, b, MCPServer.equal)
}

// egunitCheckAll asserts that every getter on p returns exactly the egunitWant* values, as non-nil lists.
func egunitCheckAll(t *testing.T, p Permit) {
	t.Helper()
	if got := p.PackageOutputNames(); !slices.Equal(got, egunitWantPkgOut) {
		t.Errorf("PackageOutputNames() = %q, want %q", got, egunitWantPkgOut)
	}
	for _, ph := range []Phase{PkgInstall, AgentCode} {
		got, err := p.ConnectHosts(ph)
		if err != nil {
			t.Errorf("ConnectHosts(%v) error: %v", ph, err)
		}
		if !slices.Equal(got, egunitWantHosts[ph]) {
			t.Errorf("ConnectHosts(%v) = %q, want %q", ph, got, egunitWantHosts[ph])
		}
	}
	if got := p.RegistryRoutes(); !slices.Equal(got, egunitWantRegistryRoutes) {
		t.Errorf("RegistryRoutes() =\n  %+v\nwant\n  %+v", got, egunitWantRegistryRoutes)
	}
	if got := p.ProviderRoutes(); !slices.Equal(got, egunitWantProviderRoutes) {
		t.Errorf("ProviderRoutes() =\n  %+v\nwant\n  %+v", got, egunitWantProviderRoutes)
	}
	if got := p.MCPServers(); !egunitMCPEqual(got, egunitWantMCP) {
		t.Errorf("MCPServers() =\n  %+v\nwant\n  %+v", got, egunitWantMCP)
	}
	if got := p.Agents(); !slices.Equal(got, egunitWantAgents) {
		t.Errorf("Agents() = %q, want %q", got, egunitWantAgents)
	}
}

// TestEgunitGetters checks every getter's fields and document order on a parsed document: Connect_Hosts are the
// general hosts then the phase's own, deduplicated with the first occurrence kept; each registry route names its
// owning registry and carries that registry's credential; route hosts omit any port.
//
// Validates: Requirements 24.1, 24.2, 24.4, 24.5, 24.6, 24.7
func TestEgunitGetters(t *testing.T) {
	egunitCheckAll(t, egunitParse(t, []byte(egunitDoc)))
}

// TestEgunitConnectHostsNoPhaseTable checks that a phase with no table of its own gets just the general hosts.
//
// Validates: Requirement 24.2
func TestEgunitConnectHostsNoPhaseTable(t *testing.T) {
	p := egunitParse(t, []byte("[egress]\nconnect_hosts = [\"b.example.com\", \"a.example.com\"]\n"+
		"[phases.\"pkg:install\"]\nconnect_hosts = [\"a.example.com\", \"c.example.com\"]\n"))
	tests := []struct {
		ph   Phase
		want []string
	}{
		{PkgInstall, []string{"b.example.com", "a.example.com", "c.example.com"}},
		{AgentCode, []string{"b.example.com", "a.example.com"}},
	}
	for _, tt := range tests {
		got, err := p.ConnectHosts(tt.ph)
		if err != nil || !slices.Equal(got, tt.want) {
			t.Errorf("ConnectHosts(%v) = %q, %v; want %q, nil", tt.ph, got, err, tt.want)
		}
	}
}

// TestEgunitConnectHostsInvalidPhase checks that every invalid Phase, the zero Phase included, gives an empty
// non-nil list and ErrUnknownPhase, on a permit with hosts and on the Zero_Permit.
//
// Validates: Requirement 24.3
func TestEgunitConnectHostsInvalidPhase(t *testing.T) {
	for _, p := range []Permit{egunitParse(t, []byte(egunitDoc)), {}} {
		for _, ph := range egunitInvalidPhases {
			got, err := p.ConnectHosts(ph)
			if !errors.Is(err, ErrUnknownPhase) {
				t.Errorf("ConnectHosts(Phase(%d)) error = %v, want ErrUnknownPhase", int(ph), err)
			}
			if got == nil || len(got) != 0 {
				t.Errorf("ConnectHosts(Phase(%d)) = %#v, want an empty non-nil list", int(ph), got)
			}
		}
	}
}

// TestEgunitZeroPermit checks that the Zero_Permit, and the Permit an empty document parses to, return empty
// non-nil lists from every getter and a nil error from ConnectHosts for both valid phases.
//
// Validates: Requirement 24.8
func TestEgunitZeroPermit(t *testing.T) {
	for name, p := range map[string]Permit{"zero value": {}, "empty document": egunitParse(t, nil)} {
		check := func(getter string, isNil bool, n int) {
			if isNil || n != 0 {
				t.Errorf("%s: %s returned nil=%v len=%d, want an empty non-nil list", name, getter, isNil, n)
			}
		}
		pkg := p.PackageOutputNames()
		check("PackageOutputNames", pkg == nil, len(pkg))
		rr := p.RegistryRoutes()
		check("RegistryRoutes", rr == nil, len(rr))
		pr := p.ProviderRoutes()
		check("ProviderRoutes", pr == nil, len(pr))
		mcp := p.MCPServers()
		check("MCPServers", mcp == nil, len(mcp))
		ag := p.Agents()
		check("Agents", ag == nil, len(ag))
		for _, ph := range []Phase{PkgInstall, AgentCode} {
			hosts, err := p.ConnectHosts(ph)
			if err != nil {
				t.Errorf("%s: ConnectHosts(%v) error: %v", name, ph, err)
			}
			check("ConnectHosts", hosts == nil, len(hosts))
		}
	}
}

// TestEgunitDefaultPermit checks the read-only surface of the embedded default permit exactly: its package outputs,
// no Connect_Hosts, the npm, pypi and packagist routes (with the two GitHub archive hosts only as packagist
// upstreams), the anthropic provider, no MCP servers, and the claude and opencode agents.
//
// Validates: Requirements 24.1, 24.2, 24.4, 24.5, 24.6, 24.7
func TestEgunitDefaultPermit(t *testing.T) {
	p := egunitParse(t, DefaultPermitBytes())
	if got, want := p.PackageOutputNames(), []string{"node_modules", "vendor"}; !slices.Equal(got, want) {
		t.Errorf("PackageOutputNames() = %q, want %q", got, want)
	}
	for _, ph := range []Phase{PkgInstall, AgentCode} {
		if got, err := p.ConnectHosts(ph); err != nil || got == nil || len(got) != 0 {
			t.Errorf("ConnectHosts(%v) = %#v, %v; want an empty non-nil list, nil", ph, got, err)
		}
	}
	wantRoutes := []RegistryRoute{
		{Registry: "npm", Prefix: "/pkg/npm/", Upstream: "https://registry.npmjs.org/", Host: "registry.npmjs.org"},
		{Registry: "pypi", Prefix: "/pkg/pypi/", Upstream: "https://pypi.org/", Host: "pypi.org"},
		{Registry: "pypi", Prefix: "/pkg/pypi-files/", Upstream: "https://files.pythonhosted.org/",
			Host: "files.pythonhosted.org"},
		{Registry: "packagist", Prefix: "/pkg/packagist/", Upstream: "https://repo.packagist.org/",
			Host: "repo.packagist.org"},
		{Registry: "packagist", Prefix: "/pkg/packagist-dist/", Upstream: "https://codeload.github.com/",
			Host: "codeload.github.com"},
		{Registry: "packagist", Prefix: "/pkg/packagist-api/", Upstream: "https://api.github.com/",
			Host: "api.github.com"},
	}
	if got := p.RegistryRoutes(); !slices.Equal(got, wantRoutes) {
		t.Errorf("RegistryRoutes() =\n  %+v\nwant\n  %+v", got, wantRoutes)
	}
	wantProviders := []ProviderRoute{{
		Provider: "anthropic", Prefix: "/provider/anthropic/", Upstream: "https://api.anthropic.com/",
		Host: "api.anthropic.com", AuthHeader: "x-api-key", AuthScheme: "", Credential: "keychain:airlock-anthropic",
	}}
	if got := p.ProviderRoutes(); !slices.Equal(got, wantProviders) {
		t.Errorf("ProviderRoutes() =\n  %+v\nwant\n  %+v", got, wantProviders)
	}
	if got := p.MCPServers(); got == nil || len(got) != 0 {
		t.Errorf("MCPServers() = %#v, want an empty non-nil list", got)
	}
	if got, want := p.Agents(), []string{"claude", "opencode"}; !slices.Equal(got, want) {
		t.Errorf("Agents() = %q, want %q", got, want)
	}
}

// TestEgunitRouteHostHasNoPort checks that no returned route Host carries a port or any URL text beyond the host,
// on the test document (which has upstreams with ports) and on the default permit.
//
// Validates: Requirements 24.4, 24.5
func TestEgunitRouteHostHasNoPort(t *testing.T) {
	for _, doc := range [][]byte{[]byte(egunitDoc), DefaultPermitBytes()} {
		p := egunitParse(t, doc)
		var hosts []string
		for _, r := range p.RegistryRoutes() {
			hosts = append(hosts, r.Host)
		}
		for _, r := range p.ProviderRoutes() {
			hosts = append(hosts, r.Host)
		}
		for _, h := range hosts {
			if h == "" || strings.ContainsAny(h, ":/?#@[]") {
				t.Errorf("route Host %q is empty or holds more than a host name", h)
			}
		}
	}
}

// TestEgunitMutationIsolation changes every element of every returned list, including each MCP server's nested
// Tools, then checks that later calls on the same Permit return the original values.
//
// Validates: Requirement 24.9
func TestEgunitMutationIsolation(t *testing.T) {
	p := egunitParse(t, []byte(egunitDoc))

	pkg := p.PackageOutputNames()
	for i := range pkg {
		pkg[i] = "mutated"
	}
	for _, ph := range []Phase{PkgInstall, AgentCode} {
		hosts, err := p.ConnectHosts(ph)
		if err != nil {
			t.Fatalf("ConnectHosts(%v): %v", ph, err)
		}
		for i := range hosts {
			hosts[i] = "evil.example.com"
		}
	}
	rr := p.RegistryRoutes()
	for i := range rr {
		rr[i].Registry, rr[i].Prefix, rr[i].Upstream = "x", "/pkg/x/", "https://evil.example.com/"
		rr[i].Host, rr[i].Credential = "evil.example.com", "env:AIRLOCK_EVIL"
	}
	pr := p.ProviderRoutes()
	for i := range pr {
		pr[i].Provider, pr[i].Prefix, pr[i].Upstream = "x", "/x/", "https://evil.example.com/"
		pr[i].Host, pr[i].AuthHeader, pr[i].AuthScheme = "evil.example.com", "x", "X"
		pr[i].Credential = "env:AIRLOCK_EVIL"
	}
	mcp := p.MCPServers()
	for i := range mcp {
		for j := range mcp[i].Tools {
			mcp[i].Tools[j] = "rm-rf"
		}
		// Appending within spare capacity must not reach the Permit either.
		mcp[i].Tools = append(mcp[i].Tools[:0], "injected")
		mcp[i].Name, mcp[i].URL, mcp[i].Credential = "x", "https://evil.example.com/", "env:AIRLOCK_EVIL"
	}
	ag := p.Agents()
	for i := range ag {
		ag[i] = "evil"
	}

	egunitCheckAll(t, p)

	// A Tools slice from one call is not shared with the Tools slice from another call.
	a, b := p.MCPServers(), p.MCPServers()
	a[0].Tools[0] = "changed"
	if b[0].Tools[0] != "search" {
		t.Errorf("two MCPServers() calls share Tools memory: second call sees %q", b[0].Tools[0])
	}
}

// TestEgunitPermitEqualGivesEqualResults checks that two Permits parsed from the same bytes are Permit_Equal and
// return equal values from every getter.
//
// Validates: Requirement 24.11
func TestEgunitPermitEqualGivesEqualResults(t *testing.T) {
	for _, doc := range [][]byte{[]byte(egunitDoc), DefaultPermitBytes(), nil} {
		p, q := egunitParse(t, doc), egunitParse(t, doc)
		if !p.Equal(q) {
			t.Fatalf("two parses of the same document are not Permit_Equal")
		}
		if !slices.Equal(p.PackageOutputNames(), q.PackageOutputNames()) ||
			!slices.Equal(p.RegistryRoutes(), q.RegistryRoutes()) ||
			!slices.Equal(p.ProviderRoutes(), q.ProviderRoutes()) ||
			!egunitMCPEqual(p.MCPServers(), q.MCPServers()) ||
			!slices.Equal(p.Agents(), q.Agents()) {
			t.Errorf("Permit_Equal Permits return different getter results")
		}
		for _, ph := range append([]Phase{PkgInstall, AgentCode}, egunitInvalidPhases...) {
			ph1, err1 := p.ConnectHosts(ph)
			ph2, err2 := q.ConnectHosts(ph)
			if !slices.Equal(ph1, ph2) || (err1 == nil) != (err2 == nil) {
				t.Errorf("ConnectHosts(Phase(%d)) differs between Permit_Equal Permits", int(ph))
			}
		}
	}
}
