package policy

import "testing"

func mustPatterns(t *testing.T, srcs ...string) []pattern {
	t.Helper()
	out := make([]pattern, 0, len(srcs))
	for _, s := range srcs {
		p, err := compilePattern(s)
		if err != nil {
			t.Fatalf("compilePattern(%q): %v", s, err)
		}
		out = append(out, p)
	}
	return out
}

// samplePermit builds a Permit that sets every field, so Equal and clone are exercised on all of them.
func samplePermit(t *testing.T) Permit {
	t.Helper()
	alert := CanaryAlert
	var pkgLimits partialLimits
	pkgLimits.set(limitWriteBudgetBytes, 0)
	pkgLimits.set(limitSessionSeconds, 60)
	return Permit{
		phases: map[Phase]phaseRules{
			PkgInstall: {
				writable: mustPatterns(t, "node_modules/**", "package.json"),
				deny:     mustPatterns(t, "src/**"),
				canaries: mustPatterns(t, ".env", "**/.env.*"),
				connect:  []string{"a.example.com"},
				limits:   pkgLimits,
			},
			AgentCode: {
				writable:     mustPatterns(t, "**"),
				canaryAction: &alert,
			},
		},
		pkgOut:  []string{"node_modules", "vendor"},
		connect: []string{"b.example.com"},
		registries: []registry{{
			name:       "npm",
			credential: "env:AIRLOCK_NPM",
			routes: []RegistryRoute{{
				Registry: "npm", Prefix: "/pkg/npm/", Upstream: "https://registry.npmjs.org/",
				Host: "registry.npmjs.org", Credential: "env:AIRLOCK_NPM",
			}},
		}},
		providers: []ProviderRoute{{
			Provider: "anthropic", Prefix: "/provider/anthropic/", Upstream: "https://api.anthropic.com/",
			Host: "api.anthropic.com", AuthHeader: "x-api-key", Credential: "keychain:airlock-anthropic",
		}},
		agents: []string{"claude", "opencode"},
		mcp:    []MCPServer{{Name: "docs", URL: "https://mcp.example.com/", Tools: []string{"search", "fetch"}}},
	}
}

func TestPermitEqual(t *testing.T) {
	if !(Permit{}).Equal(Permit{}) {
		t.Fatal("zero Permits are not Equal")
	}
	if !(Permit{phases: map[Phase]phaseRules{}, agents: []string{}}).Equal(Permit{}) {
		t.Fatal("empty map and lists are not Equal to nil ones")
	}
	base := samplePermit(t)
	if !base.Equal(samplePermit(t)) {
		t.Fatal("two identically built Permits are not Equal")
	}

	kill := CanaryKill
	mutations := []struct {
		name string
		mut  func(p *Permit)
	}{
		{"writable pattern", func(p *Permit) {
			r := p.phases[PkgInstall]
			r.writable = mustPatterns(t, "node_modules/**")
			p.phases[PkgInstall] = r
		}},
		{"deny pattern text", func(p *Permit) {
			r := p.phases[PkgInstall]
			r.deny = mustPatterns(t, "lib/**")
			p.phases[PkgInstall] = r
		}},
		{"canary order", func(p *Permit) {
			r := p.phases[PkgInstall]
			r.canaries = mustPatterns(t, "**/.env.*", ".env")
			p.phases[PkgInstall] = r
		}},
		{"canary action set", func(p *Permit) { r := p.phases[PkgInstall]; r.canaryAction = &kill; p.phases[PkgInstall] = r }},
		{"canary action value", func(p *Permit) { r := p.phases[AgentCode]; r.canaryAction = &kill; p.phases[AgentCode] = r }},
		{"phase connect", func(p *Permit) { r := p.phases[PkgInstall]; r.connect = nil; p.phases[PkgInstall] = r }},
		{"limit present zero vs missing", func(p *Permit) {
			r := p.phases[PkgInstall]
			r.limits.present[limitWriteBudgetBytes] = false
			p.phases[PkgInstall] = r
		}},
		{"limit value", func(p *Permit) {
			r := p.phases[PkgInstall]
			r.limits.set(limitSessionSeconds, 61)
			p.phases[PkgInstall] = r
		}},
		{"phase key set", func(p *Permit) { delete(p.phases, AgentCode) }},
		{"phase moved to other key", func(p *Permit) { p.phases[PkgInstall], p.phases[AgentCode] = p.phases[AgentCode], p.phases[PkgInstall] }},
		{"package outputs order", func(p *Permit) { p.pkgOut = []string{"vendor", "node_modules"} }},
		{"general connect", func(p *Permit) { p.connect = []string{"c.example.com"} }},
		{"registry credential", func(p *Permit) { p.registries[0].credential = "" }},
		{"registry route", func(p *Permit) { p.registries[0].routes[0].Prefix = "/pkg/npm2/" }},
		{"provider scheme", func(p *Permit) { p.providers[0].AuthScheme = "Bearer" }},
		{"agents", func(p *Permit) { p.agents = p.agents[:1] }},
		{"mcp tools order", func(p *Permit) { p.mcp[0].Tools = []string{"fetch", "search"} }},
		{"mcp credential", func(p *Permit) { p.mcp[0].Credential = "env:AIRLOCK_DOCS" }},
	}
	for _, tc := range mutations {
		t.Run(tc.name, func(t *testing.T) {
			q := samplePermit(t)
			tc.mut(&q)
			if base.Equal(q) || q.Equal(base) {
				t.Fatalf("Permits differing in %s compare Equal", tc.name)
			}
		})
	}
}

func TestPermitCloneIsDeep(t *testing.T) {
	orig := samplePermit(t)
	c := orig.clone()
	if !c.Equal(orig) {
		t.Fatal("clone is not Equal to the original")
	}
	if !(Permit{}).clone().Equal(Permit{}) {
		t.Fatal("clone of the zero Permit is not Equal to it")
	}

	// Mutate every mutable part of the clone in place; the original must not change.
	r := c.phases[PkgInstall]
	r.writable[0] = mustPatterns(t, "x")[0]
	r.connect[0] = "evil.example.com"
	c.phases[PkgInstall] = r
	*c.phases[AgentCode].canaryAction = CanaryKill
	delete(c.phases, AgentCode)
	c.pkgOut[0] = "x"
	c.connect[0] = "evil.example.com"
	c.registries[0].routes[0].Upstream = "https://evil.example.com/"
	c.providers[0].Credential = "env:AIRLOCK_EVIL"
	c.agents[0] = "x"
	c.mcp[0].Tools[0] = "x"

	if !orig.Equal(samplePermit(t)) {
		t.Fatal("mutating the clone changed the original")
	}
}

func TestLimitTable(t *testing.T) {
	want := map[string][4]int64{ // min, max, pkg:install default, agent:code default
		"write_budget_bytes": {0, 17179869184, 2147483648, 4294967296},
		"session_seconds":    {1, 86400, 1800, 7200},
	}
	if len(limitTable) != len(want) {
		t.Fatalf("limitTable has %d rows, want %d", len(limitTable), len(want))
	}
	for f := range limitTable {
		s := &limitTable[f]
		w, ok := want[s.key]
		if !ok {
			t.Fatalf("unexpected limit key %q", s.key)
		}
		if s.min != w[0] || s.max != w[1] || s.defPkgInstall != w[2] || s.defAgentCode != w[3] {
			t.Fatalf("%s = {%d..%d, %d, %d}, want {%d..%d, %d, %d}", s.key,
				s.min, s.max, s.defPkgInstall, s.defAgentCode, w[0], w[1], w[2], w[3])
		}
		for _, ph := range []Phase{PkgInstall, AgentCode} {
			d, ok := s.defaultFor(ph)
			if !ok || !s.inRange(d) {
				t.Fatalf("%s default for phase %d = %d, %v; want in range", s.key, ph, d, ok)
			}
		}
		if _, ok := s.defaultFor(PhaseInvalid); ok {
			t.Fatalf("%s has a default for PhaseInvalid", s.key)
		}
		if s.inRange(s.min-1) || s.inRange(s.max+1) || !s.inRange(s.min) || !s.inRange(s.max) {
			t.Fatalf("%s inRange boundaries wrong", s.key)
		}
		if got, ok := limitFieldByKey(s.key); !ok || got != limitField(f) {
			t.Fatalf("limitFieldByKey(%q) = %d, %v", s.key, got, ok)
		}
		var l Limits
		*limitsField(&l, limitField(f)) = 7
		if l.WriteBudgetBytes+l.SessionSeconds != 7 {
			t.Fatalf("limitsField(%s) does not address exactly one Limits field", s.key)
		}
	}
	for _, k := range []string{"", "cpus", "mem_mib", "vm_memory_mib", "Session_Seconds"} {
		if _, ok := limitFieldByKey(k); ok {
			t.Fatalf("limitFieldByKey(%q) found a field", k)
		}
	}
}
