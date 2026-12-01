package policy

import "slices"

// Permit is a parsed, validated permit. Its fields are unexported and never change after Parse or Narrow builds it;
// every accessor returns fresh copies. The zero value is the Zero_Permit: no rules, no egress, default limits.
//
// Every list is kept in document order (D-15). Compare Permits with Equal, not ==.
type Permit struct {
	phases     map[Phase]phaseRules // only PkgInstall and AgentCode are ever keys
	pkgOut     []string             // canonical package-output names, deduped
	connect    []string             // general Connect_Hosts, both phases
	registries []registry           // names unique
	providers  []ProviderRoute      // one route per provider; names unique
	agents     []string             // Agent_Names; unique
	mcp        []MCPServer          // names unique
}

// phaseRules holds what one [phases."<name>"] table defines.
type phaseRules struct {
	writable     []pattern     // Writable_Patterns
	deny         []pattern     // Deny_Patterns
	canaries     []pattern     // Canary_Patterns
	canaryAction *CanaryAction // nil: unset, the phase default applies
	connect      []string      // per-phase Connect_Hosts
	limits       partialLimits // only the keys present in the document
}

// registry is one [[egress.registries]] entry. It owns its routes, so dropping the entry drops its routes and their
// hosts (D-39).
type registry struct {
	name       string
	credential string          // Credential_Reference or ""
	routes     []RegistryRoute // at least one; each has Registry == name and Credential == credential
}

// Limits are the per-phase numeric limits. Ranges and defaults are in limitTable.
type Limits struct {
	WriteBudgetBytes int64 // bytes the phase may write; enforced by quota
	SessionSeconds   int64 // wall-clock session length; enforced by cmd/airlock
}

// MCPServer is one allowlisted remote MCP server.
type MCPServer struct {
	Name       string
	URL        string   // https URL as written
	Tools      []string // allowlisted tool names, compared exactly
	Credential string   // Credential_Reference, or "" for none
}

// RegistryRoute is one GET/HEAD-only route under /pkg/ to a registry upstream.
type RegistryRoute struct {
	Registry   string // owning registry entry name
	Prefix     string // starts with "/pkg/", ends with "/"
	Upstream   string // https URL as written
	Host       string // host of Upstream
	Credential string // the owning registry's Credential_Reference, or ""
}

// ProviderRoute is one Factotum route to a model provider.
type ProviderRoute struct {
	Provider   string
	Prefix     string // starts and ends with "/", not under /pkg/ or /mcp/
	Upstream   string // https base URL as written
	Host       string // host of Upstream
	AuthHeader string // lowercase header name, for example "x-api-key" or "authorization"
	AuthScheme string // "" or for example "Bearer"
	Credential string // Credential_Reference, required
}

// Equal reports whether p and q are Permit_Equal: every field holds the same value, including Limits, MCP tool
// allowlists and Credential_References. Lists compare element by element in order (D-15); the phase map compares by
// key set and by value per key. A nil list equals an empty one. Patterns compare by their canonical source text,
// from which the compiled form is derived.
func (p Permit) Equal(q Permit) bool {
	if len(p.phases) != len(q.phases) {
		return false
	}
	for ph, pr := range p.phases {
		qr, ok := q.phases[ph]
		if !ok || !pr.equal(qr) {
			return false
		}
	}
	return slices.Equal(p.pkgOut, q.pkgOut) &&
		slices.Equal(p.connect, q.connect) &&
		slices.EqualFunc(p.registries, q.registries, registry.equal) &&
		slices.Equal(p.providers, q.providers) &&
		slices.Equal(p.agents, q.agents) &&
		slices.EqualFunc(p.mcp, q.mcp, MCPServer.equal)
}

func (r phaseRules) equal(s phaseRules) bool {
	return patternsEqual(r.writable, s.writable) &&
		patternsEqual(r.deny, s.deny) &&
		patternsEqual(r.canaries, s.canaries) &&
		canaryActionEqual(r.canaryAction, s.canaryAction) &&
		slices.Equal(r.connect, s.connect) &&
		r.limits.equal(s.limits)
}

func patternsEqual(a, b []pattern) bool {
	return slices.EqualFunc(a, b, func(x, y pattern) bool { return x.src == y.src })
}

func canaryActionEqual(a, b *CanaryAction) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (r registry) equal(s registry) bool {
	return r.name == s.name && r.credential == s.credential && slices.Equal(r.routes, s.routes)
}

func (m MCPServer) equal(n MCPServer) bool {
	return m.Name == n.Name && m.URL == n.URL && m.Credential == n.Credential && slices.Equal(m.Tools, n.Tools)
}

// clone returns a deep copy of p that shares no mutable memory with it: changing any slice, map or pointer target
// of the copy leaves p unchanged. Compiled pattern internals are shared, because nothing modifies a pattern after
// compilePattern returns it. The copy is Equal to p.
func (p Permit) clone() Permit {
	c := Permit{
		pkgOut:     slices.Clone(p.pkgOut),
		connect:    slices.Clone(p.connect),
		providers:  slices.Clone(p.providers),
		agents:     slices.Clone(p.agents),
		registries: cloneEach(p.registries, registry.clone),
		mcp:        cloneEach(p.mcp, MCPServer.clone),
	}
	if p.phases != nil {
		c.phases = make(map[Phase]phaseRules, len(p.phases))
		for ph, r := range p.phases {
			c.phases[ph] = r.clone()
		}
	}
	return c
}

func (r phaseRules) clone() phaseRules {
	c := phaseRules{
		writable: slices.Clone(r.writable),
		deny:     slices.Clone(r.deny),
		canaries: slices.Clone(r.canaries),
		connect:  slices.Clone(r.connect),
		limits:   r.limits,
	}
	if r.canaryAction != nil {
		a := *r.canaryAction
		c.canaryAction = &a
	}
	return c
}

func (r registry) clone() registry {
	return registry{name: r.name, credential: r.credential, routes: slices.Clone(r.routes)}
}

func (m MCPServer) clone() MCPServer {
	m.Tools = slices.Clone(m.Tools)
	return m
}

// cloneEach returns a new slice holding f applied to each element of s, or nil for a nil s.
func cloneEach[T any](s []T, f func(T) T) []T {
	if s == nil {
		return nil
	}
	out := make([]T, len(s))
	for i, v := range s {
		out[i] = f(v)
	}
	return out
}
