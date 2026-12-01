package policy

import "fmt"

// The read-only Permit surface for journal, egress and cmd/airlock (Requirement 24). Every getter returns a freshly
// allocated result in document order that shares no memory with p, so a caller that changes it cannot change what
// later calls return. The Zero_Permit gives empty, non-nil lists. Credential_References are returned only as their
// reference strings; nothing here resolves one, reads a Keychain item or reads the environment.

// PackageOutputNames returns the Canonical_Form of every package-output name in document order, each at most once
// (Requirement 24.1). Parse stores them canonical and deduplicated; deduplicating again keeps the contract if that
// ever stops holding.
func (p Permit) PackageOutputNames() []string {
	return appendUnique(make([]string, 0, len(p.pkgOut)), nil, p.pkgOut)
}

// ConnectHosts returns the Connect_Hosts phase ph may reach: the general hosts followed by that phase's own hosts,
// in document order, each host at most once with its first occurrence kept (Requirement 24.2). Hosts are stored in
// their validated lowercase form, so byte comparison is the right equality. An invalid phase, including PhaseInvalid
// and any out-of-range value, returns an empty list and an error wrapping ErrUnknownPhase (Requirement 24.3).
func (p Permit) ConnectHosts(ph Phase) ([]string, error) {
	if !ph.valid() {
		return []string{}, fmt.Errorf("%w: connect hosts requested for phase value %d", ErrUnknownPhase, int(ph))
	}
	perPhase := p.phases[ph].connect // a missing phase table reads as no per-phase hosts
	seen := make(map[string]struct{}, len(p.connect)+len(perPhase))
	out := make([]string, 0, len(p.connect)+len(perPhase))
	out = appendUnique(out, seen, p.connect)
	out = appendUnique(out, seen, perPhase)
	return out, nil
}

// RegistryRoutes returns one value per Registry_Route: each registry's routes in order, registries in document
// order (Requirement 24.4). Every value names its owning registry and carries that registry's Credential_Reference
// or "".
func (p Permit) RegistryRoutes() []RegistryRoute {
	n := 0
	for _, r := range p.registries {
		n += len(r.routes)
	}
	out := make([]RegistryRoute, 0, n)
	for _, r := range p.registries {
		out = append(out, r.routes...)
	}
	return out
}

// ProviderRoutes returns one route per provider in document order (Requirement 24.5).
func (p Permit) ProviderRoutes() []ProviderRoute {
	return append(make([]ProviderRoute, 0, len(p.providers)), p.providers...)
}

// MCPServers returns every MCP server configuration in document order, each with its own copy of the tool
// allowlist (Requirement 24.6).
func (p Permit) MCPServers() []MCPServer {
	out := make([]MCPServer, 0, len(p.mcp))
	for _, m := range p.mcp {
		out = append(out, m.clone())
	}
	return out
}

// Agents returns the Agent_Names in document order (Requirement 24.7).
func (p Permit) Agents() []string {
	return append(make([]string, 0, len(p.agents)), p.agents...)
}

// appendUnique appends each element of src not already in seen to dst, recording it in seen, and returns dst. A nil
// seen starts a fresh set.
func appendUnique(dst []string, seen map[string]struct{}, src []string) []string {
	if seen == nil {
		seen = make(map[string]struct{}, len(src))
	}
	for _, s := range src {
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		dst = append(dst, s)
	}
	return dst
}

// Compile-time guard: RegistryRoutes and ProviderRoutes copy these values by assignment, which is a deep copy only
// while every field is a plain value. Adding a slice or map field makes the types incomparable and breaks the build
// here, so the getters get revisited.
var (
	_ = RegistryRoute{} == RegistryRoute{}
	_ = ProviderRoute{} == ProviderRoute{}
)
