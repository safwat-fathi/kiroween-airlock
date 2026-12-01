package policy

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 23 asks every Permit getter the same questions, overwrites everything it returned, and asks again.
//
// A propdfcResults value holds the result of every getter for one Permit: CanaryContent, PackageOutputNames,
// RegistryRoutes, ProviderRoutes, MCPServers, Agents, one MCPServer lookup per server name plus two names that
// match no server, and, for each of the two valid phases and four invalid ones, ExactCanaries, ConnectHosts and
// LimitsFor. propdfcCheck takes two of them (a, b) from one Permit, saves a deep copy of a as the expected value,
// overwrites a, and requires b (taken before the overwrite) and a fresh one (taken after) to equal the saved copy.
// The saved copy is made with test code only, so a broken production clone cannot weaken the baseline.
//
// Overwriting reaches every slice element up to the slice's capacity, so a getter that returns a sub-slice of
// the Permit's own storage is caught even when the caller only appends, and every string-bearing struct field,
// each MCPServer's nested Tools, both Limits fields and every byte of CanaryContent.

// propdfcCanaryContent is Requirement 7.7 written out, so a change to the production constant is caught too.
const propdfcCanaryContent = "# placeholder\n"

// propdfcPhases are the phases every getter is asked about: the two valid phases first, then values that are not.
var propdfcPhases = []Phase{PkgInstall, AgentCode, PhaseInvalid, Phase(-1), Phase(3), Phase(math.MaxInt)}

// propdfcValid is the number of valid phases at the front of propdfcPhases.
const propdfcValid = 2

// propdfcMissName is a server name no generated Permit holds (generated names are lower-case letters, digits and '-').
const propdfcMissName = "PROPDFC no such server"

type propdfcPhaseResult struct {
	exact      []string
	connect    []string
	connectErr error
	limits     Limits
	limitsErr  error
}

type propdfcLookup struct {
	name string
	cfg  MCPServer
	ok   bool
}

type propdfcResults struct {
	canary    []byte
	pkgOut    []string
	registry  []RegistryRoute
	providers []ProviderRoute
	mcps      []MCPServer
	agents    []string
	phases    []propdfcPhaseResult // one per propdfcPhases
	lookups   []propdfcLookup      // one per lookup name
}

// propdfcLookupNames lists the MCPServer lookups: every server of p in document order, then "" and a name no
// generated Permit holds.
func propdfcLookupNames(p Permit) []string {
	var names []string
	for _, m := range p.MCPServers() {
		names = append(names, m.Name)
	}
	return append(names, "", propdfcMissName)
}

// propdfcCollect calls every getter on p. Each call allocates its own result, so the value shares nothing with p
// unless a getter is broken.
func propdfcCollect(p Permit, names []string) propdfcResults {
	r := propdfcResults{
		canary:    CanaryContent(),
		pkgOut:    p.PackageOutputNames(),
		registry:  p.RegistryRoutes(),
		providers: p.ProviderRoutes(),
		mcps:      p.MCPServers(),
		agents:    p.Agents(),
	}
	for _, ph := range propdfcPhases {
		var pr propdfcPhaseResult
		pr.exact = p.ExactCanaries(ph)
		pr.connect, pr.connectErr = p.ConnectHosts(ph)
		pr.limits, pr.limitsErr = p.LimitsFor(ph)
		r.phases = append(r.phases, pr)
	}
	for _, n := range names {
		cfg, ok := p.MCPServer(n)
		r.lookups = append(r.lookups, propdfcLookup{name: n, cfg: cfg, ok: ok})
	}
	return r
}

func propdfcCloneMCP(m MCPServer) MCPServer {
	m.Tools = slices.Clone(m.Tools)
	return m
}

// clone returns a deep copy of r made with test code only.
func (r propdfcResults) clone() propdfcResults {
	c := propdfcResults{
		canary:    bytes.Clone(r.canary),
		pkgOut:    slices.Clone(r.pkgOut),
		registry:  slices.Clone(r.registry), // plain-value structs: a shallow copy is deep
		providers: slices.Clone(r.providers),
		agents:    slices.Clone(r.agents),
	}
	for _, m := range r.mcps {
		c.mcps = append(c.mcps, propdfcCloneMCP(m))
	}
	for _, pr := range r.phases {
		pr.exact = slices.Clone(pr.exact)
		pr.connect = slices.Clone(pr.connect)
		c.phases = append(c.phases, pr)
	}
	for _, l := range r.lookups {
		l.cfg = propdfcCloneMCP(l.cfg)
		c.lookups = append(c.lookups, l)
	}
	return c
}

// propdfcMark overwrites every element of s, up to its capacity, with a distinctive string.
func propdfcMark(s []string, tag string) {
	full := s[:cap(s)]
	for i := range full {
		full[i] = fmt.Sprintf("propdfc-%s-%d", tag, i)
	}
}

// propdfcMarkMCP overwrites m's strings and every element of its Tools, up to the Tools capacity.
func propdfcMarkMCP(m *MCPServer, tag string) {
	propdfcMark(m.Tools, tag+"-tool")
	m.Name, m.URL, m.Credential = "propdfc-"+tag+"-name", "propdfc-"+tag+"-url", "propdfc-"+tag+"-credential"
}

// mutate overwrites everything r holds.
func (r *propdfcResults) mutate() {
	canary := r.canary[:cap(r.canary)]
	for i := range canary {
		canary[i] = 'X'
	}
	propdfcMark(r.pkgOut, "pkgOut")
	propdfcMark(r.agents, "agent")
	routes := r.registry[:cap(r.registry)]
	for i := range routes {
		tag := fmt.Sprintf("registry%d", i)
		routes[i] = RegistryRoute{Registry: tag + "-name", Prefix: tag + "-prefix", Upstream: tag + "-upstream",
			Host: tag + "-host", Credential: tag + "-credential"}
	}
	providers := r.providers[:cap(r.providers)]
	for i := range providers {
		tag := fmt.Sprintf("provider%d", i)
		providers[i] = ProviderRoute{Provider: tag + "-name", Prefix: tag + "-prefix", Upstream: tag + "-upstream",
			Host: tag + "-host", AuthHeader: tag + "-header", AuthScheme: tag + "-scheme", Credential: tag + "-credential"}
	}
	mcps := r.mcps[:cap(r.mcps)]
	for i := range mcps {
		propdfcMarkMCP(&mcps[i], fmt.Sprintf("mcp%d", i))
	}
	for i := range r.phases {
		pr := &r.phases[i]
		propdfcMark(pr.exact, "exact")
		propdfcMark(pr.connect, "connect")
		pr.limits = Limits{WriteBudgetBytes: -1, SessionSeconds: -1}
	}
	for i := range r.lookups {
		propdfcMarkMCP(&r.lookups[i].cfg, fmt.Sprintf("lookup%d", i))
	}
}

func propdfcMCPEqual(a, b MCPServer) bool {
	return a.Name == b.Name && a.URL == b.URL && a.Credential == b.Credential && slices.Equal(a.Tools, b.Tools)
}

// propdfcErrClass reports whether a and b agree on whether the call failed and, if so, on it wrapping ErrUnknownPhase.
func propdfcErrClass(a, b error) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return errors.Is(a, ErrUnknownPhase) == errors.Is(b, ErrUnknownPhase)
}

// diff returns "" when r holds the same values as want, else a description of the first getter that differs.
func (r propdfcResults) diff(want propdfcResults) string {
	switch {
	case !bytes.Equal(r.canary, want.canary):
		return fmt.Sprintf("CanaryContent = %q, want %q", r.canary, want.canary)
	case !slices.Equal(r.pkgOut, want.pkgOut):
		return fmt.Sprintf("PackageOutputNames = %q, want %q", r.pkgOut, want.pkgOut)
	case !slices.Equal(r.registry, want.registry):
		return fmt.Sprintf("RegistryRoutes = %+v, want %+v", r.registry, want.registry)
	case !slices.Equal(r.providers, want.providers):
		return fmt.Sprintf("ProviderRoutes = %+v, want %+v", r.providers, want.providers)
	case !slices.EqualFunc(r.mcps, want.mcps, propdfcMCPEqual):
		return fmt.Sprintf("MCPServers = %+v, want %+v", r.mcps, want.mcps)
	case !slices.Equal(r.agents, want.agents):
		return fmt.Sprintf("Agents = %q, want %q", r.agents, want.agents)
	case len(r.phases) != len(want.phases) || len(r.lookups) != len(want.lookups):
		return fmt.Sprintf("%d phase results and %d lookups, want %d and %d",
			len(r.phases), len(r.lookups), len(want.phases), len(want.lookups))
	}
	for i, a := range r.phases {
		b, ph := want.phases[i], int(propdfcPhases[i])
		switch {
		case !slices.Equal(a.exact, b.exact):
			return fmt.Sprintf("ExactCanaries(%d) = %q, want %q", ph, a.exact, b.exact)
		case !slices.Equal(a.connect, b.connect) || !propdfcErrClass(a.connectErr, b.connectErr):
			return fmt.Sprintf("ConnectHosts(%d) = %q, %v; want %q, %v", ph, a.connect, a.connectErr, b.connect, b.connectErr)
		case a.limits != b.limits || !propdfcErrClass(a.limitsErr, b.limitsErr):
			return fmt.Sprintf("LimitsFor(%d) = %+v, %v; want %+v, %v", ph, a.limits, a.limitsErr, b.limits, b.limitsErr)
		}
	}
	for i, a := range r.lookups {
		if b := want.lookups[i]; a.name != b.name || a.ok != b.ok || !propdfcMCPEqual(a.cfg, b.cfg) {
			return fmt.Sprintf("MCPServer(%q) = %+v, %v; want %+v, %v", a.name, a.cfg, a.ok, b.cfg, b.ok)
		}
	}
	return ""
}

// shape returns "" when r has the documented form for any Permit, else a description of what is wrong: the decoy
// bytes, no error for a valid phase, ErrUnknownPhase with empty lists and the zero Limits for an invalid one, and
// MCPServer(name) agreeing with MCPServers.
func (r propdfcResults) shape() string {
	if string(r.canary) != propdfcCanaryContent {
		return fmt.Sprintf("CanaryContent = %q, want %q", r.canary, propdfcCanaryContent)
	}
	for i, pr := range r.phases {
		ph := int(propdfcPhases[i])
		if i < propdfcValid {
			if pr.connectErr != nil || pr.limitsErr != nil {
				return fmt.Sprintf("valid phase %d: ConnectHosts error %v, LimitsFor error %v; want none", ph, pr.connectErr, pr.limitsErr)
			}
			continue
		}
		if !errors.Is(pr.connectErr, ErrUnknownPhase) || len(pr.connect) != 0 {
			return fmt.Sprintf("invalid phase %d: ConnectHosts = %q, %v; want an empty list and ErrUnknownPhase", ph, pr.connect, pr.connectErr)
		}
		if !errors.Is(pr.limitsErr, ErrUnknownPhase) || pr.limits != (Limits{}) {
			return fmt.Sprintf("invalid phase %d: LimitsFor = %+v, %v; want the zero Limits and ErrUnknownPhase", ph, pr.limits, pr.limitsErr)
		}
		if len(pr.exact) != 0 {
			return fmt.Sprintf("invalid phase %d: ExactCanaries = %q, want an empty list", ph, pr.exact)
		}
	}
	for i, l := range r.lookups {
		if i < len(r.mcps) {
			if !l.ok || !propdfcMCPEqual(l.cfg, r.mcps[i]) {
				return fmt.Sprintf("MCPServer(%q) = %+v, %v; MCPServers lists %+v", l.name, l.cfg, l.ok, r.mcps[i])
			}
		} else if l.ok || !propdfcMCPEqual(l.cfg, MCPServer{}) {
			return fmt.Sprintf("MCPServer(%q) = %+v, %v; want the zero MCPServer and false", l.name, l.cfg, l.ok)
		}
	}
	return ""
}

// elements counts every list element r holds, to show that the Zero_Permit gives empty lists.
func (r propdfcResults) elements() int {
	n := len(r.pkgOut) + len(r.registry) + len(r.providers) + len(r.mcps) + len(r.agents)
	for _, pr := range r.phases {
		n += len(pr.exact) + len(pr.connect)
	}
	for _, l := range r.lookups {
		if l.ok {
			n++
		}
	}
	return n
}

// propdfcCounter names one thing a run must reach.
type propdfcCounter int

// The valid-phase counters come in pairs ordered PkgInstall, AgentCode, so a pair's second counter is the first plus
// the phase index.
const (
	propdfcCanary         propdfcCounter = iota // CanaryContent overwritten
	propdfcPkgOut                               // PackageOutputNames, non-empty
	propdfcConnect                              // ConnectHosts for pkg:install, non-empty
	_                                           // ... and for agent:code
	propdfcExact                                // ExactCanaries for pkg:install, non-empty
	_                                           // ... and for agent:code
	propdfcLimits                               // LimitsFor for pkg:install
	_                                           // ... and for agent:code
	propdfcRegistry                             // RegistryRoutes, non-empty
	propdfcProviders                            // ProviderRoutes, non-empty
	propdfcMCPs                                 // MCPServers, non-empty
	propdfcMCPTools                             // MCPServers with a server whose Tools is non-empty
	propdfcLookupFound                          // MCPServer found a server
	propdfcLookupTools                          // MCPServer found a server with non-empty Tools
	propdfcLookupMiss                           // MCPServer found no server
	propdfcAgents                               // Agents, non-empty
	propdfcInvalidConnect                       // ConnectHosts for an invalid phase
	propdfcInvalidExact                         // ExactCanaries for an invalid phase
	propdfcInvalidLimits                        // LimitsFor for an invalid phase
	propdfcParsedTwice                          // a Permit compared with a second Parse of its document
	propdfcRoundTripped                         // a Permit compared with Parse(Print(p))
	propdfcZero                                 // the Zero_Permit

	numPropdfcCounters
)

var propdfcCounterNames = [numPropdfcCounters]string{
	propdfcCanary:         "CanaryContent overwritten",
	propdfcPkgOut:         "PackageOutputNames with a non-empty result",
	propdfcConnect:        "ConnectHosts(pkg:install) with a non-empty result",
	propdfcConnect + 1:    "ConnectHosts(agent:code) with a non-empty result",
	propdfcExact:          "ExactCanaries(pkg:install) with a non-empty result",
	propdfcExact + 1:      "ExactCanaries(agent:code) with a non-empty result",
	propdfcLimits:         "LimitsFor(pkg:install)",
	propdfcLimits + 1:     "LimitsFor(agent:code)",
	propdfcRegistry:       "RegistryRoutes with a non-empty result",
	propdfcProviders:      "ProviderRoutes with a non-empty result",
	propdfcMCPs:           "MCPServers with a non-empty result",
	propdfcMCPTools:       "MCPServers with a non-empty nested Tools",
	propdfcLookupFound:    "MCPServer that found a server",
	propdfcLookupTools:    "MCPServer that found a server with non-empty Tools",
	propdfcLookupMiss:     "MCPServer that found no server",
	propdfcAgents:         "Agents with a non-empty result",
	propdfcInvalidConnect: "ConnectHosts for an invalid phase",
	propdfcInvalidExact:   "ExactCanaries for an invalid phase",
	propdfcInvalidLimits:  "LimitsFor for an invalid phase",
	propdfcParsedTwice:    "Permit compared with a second Parse of its document",
	propdfcRoundTripped:   "Permit compared with Parse(Print(p))",
	propdfcZero:           "Zero_Permit",
}

type propdfcCounts [numPropdfcCounters]int

func (c *propdfcCounts) hit(k propdfcCounter) { c[k]++ }

// count records what r reached before it is overwritten.
func (r propdfcResults) count(c *propdfcCounts) {
	c.hit(propdfcCanary)
	for _, cond := range []struct {
		n int
		k propdfcCounter
	}{
		{len(r.pkgOut), propdfcPkgOut}, {len(r.registry), propdfcRegistry}, {len(r.providers), propdfcProviders},
		{len(r.mcps), propdfcMCPs}, {len(r.agents), propdfcAgents},
	} {
		if cond.n > 0 {
			c.hit(cond.k)
		}
	}
	for _, m := range r.mcps {
		if len(m.Tools) > 0 {
			c.hit(propdfcMCPTools)
		}
	}
	for i, pr := range r.phases {
		if i < propdfcValid {
			c.hit(propdfcLimits + propdfcCounter(i))
			if len(pr.connect) > 0 {
				c.hit(propdfcConnect + propdfcCounter(i))
			}
			if len(pr.exact) > 0 {
				c.hit(propdfcExact + propdfcCounter(i))
			}
			continue
		}
		c.hit(propdfcInvalidConnect)
		c.hit(propdfcInvalidExact)
		c.hit(propdfcInvalidLimits)
	}
	for _, l := range r.lookups {
		switch {
		case !l.ok:
			c.hit(propdfcLookupMiss)
		case len(l.cfg.Tools) > 0:
			c.hit(propdfcLookupFound)
			c.hit(propdfcLookupTools)
		default:
			c.hit(propdfcLookupFound)
		}
	}
}

// require logs the counts and fails t for each counter that stayed at zero.
func (c *propdfcCounts) require(t *testing.T) {
	t.Helper()
	parts := make([]string, 0, numPropdfcCounters)
	for k, n := range c {
		parts = append(parts, fmt.Sprintf("%s: %d", propdfcCounterNames[k], n))
	}
	t.Logf("reached: %s", strings.Join(parts, "; "))
	for k, n := range c {
		if n == 0 {
			t.Errorf("no generated case reached: %s", propdfcCounterNames[k])
		}
	}
}

// propdfcPeer is a Permit that must be Permit_Equal to the one under test.
type propdfcPeer struct {
	what string
	p    Permit
	hit  propdfcCounter
}

// propdfcCheck runs Property 23 on p, whose printed form is printed, against peers, Permits that are Permit_Equal
// to it and were built without sharing memory with p. pristine is one more such Permit that no getter is ever
// called on, so `Equal` against it still tells a getter that changed p from one that changed p and its peers alike.
// fatalf reports the first failure and does not return.
func propdfcCheck(fatalf func(format string, args ...any), p, pristine Permit, printed []byte, peers []propdfcPeer, c *propdfcCounts) {
	if !p.Equal(pristine) {
		fatalf("the Permit under test is not Permit_Equal to its pristine copy before any getter ran")
	}
	for _, peer := range peers {
		if !p.Equal(peer.p) {
			fatalf("%s is not Permit_Equal to the Permit under test before any getter ran", peer.what)
		}
	}
	names := propdfcLookupNames(p)
	a, b := propdfcCollect(p, names), propdfcCollect(p, names)
	if msg := a.shape(); msg != "" {
		fatalf("getter results are malformed: %s", msg)
	}
	want := a.clone()
	if msg := b.diff(want); msg != "" {
		fatalf("two calls on one Permit differ: %s", msg)
	}
	for _, peer := range peers {
		if msg := propdfcCollect(peer.p, names).diff(want); msg != "" {
			fatalf("%s, which is Permit_Equal, gives different getter results: %s", peer.what, msg)
		}
	}
	a.count(c)

	a.mutate()
	if msg := b.diff(want); msg != "" {
		fatalf("a result obtained before another result was overwritten changed: %s", msg)
	}
	if msg := propdfcCollect(p, names).diff(want); msg != "" {
		fatalf("a getter called after an earlier result was overwritten returned a different value: %s", msg)
	}
	if !p.Equal(pristine) {
		fatalf("after calling getters and overwriting their results, the Permit is no longer Permit_Equal to a copy no getter touched")
	}
	for _, peer := range peers {
		if !p.Equal(peer.p) {
			fatalf("after overwriting getter results, the Permit is no longer Permit_Equal to %s", peer.what)
		}
		if msg := propdfcCollect(peer.p, names).diff(propdfcCollect(p, names)); msg != "" {
			fatalf("after overwriting getter results, %s and the Permit give different getter results: %s", peer.what, msg)
		}
		c.hit(peer.hit)
	}
	after, err := Print(p)
	if err != nil {
		fatalf("Print after overwriting getter results = %v; want nil error", err)
	}
	if !bytes.Equal(after, printed) {
		fatalf("Print changed after overwriting getter results\n--- before ---\n%s--- after ---\n%s--- end ---", printed, after)
	}
}

// Feature: policy-and-capfs, Property 23: Returned values are defensive copies. For any Permit, mutating a value
// returned by CanaryContent, ExactCanaries, MCPServer/its Tools, LimitsFor, PackageOutputNames, ConnectHosts,
// RegistryRoutes, ProviderRoutes, MCPServers (and each Tools slice) or Agents does not change the value returned by
// any later call on the same Permit, and Permit_Equal Permits return equal values from every getter.
//
// The Permits are generated documents parsed twice (the second parse is the independent copy that `Permit.Equal`
// is checked against), their Parse(Print(p)) and the Zero_Permit. Every getter is asked about both valid phases and
// four invalid ones. The run fails if any getter, either phase, a nested Tools slice, an MCPServer hit and miss, an
// invalid phase, or any of the Permit_Equal comparisons was never reached.
//
// **Validates: Requirements 7.8, 12.7, 13.6, 24.9, 24.11**
func TestPropDefensiveCopies(t *testing.T) {
	var c propdfcCounts
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		fatalf := func(format string, args ...any) {
			rt.Fatalf("%s\n--- document (%d bytes) ---\n%s--- end ---", fmt.Sprintf(format, args...), len(g.Doc), g.Doc)
		}
		p := gpMustParse(rt, g.Doc)
		again := gpMustParse(rt, g.Doc)
		printed, err := Print(p)
		if err != nil {
			fatalf("Print = %v; want nil error", err)
		}
		reparsed := gpMustParse(rt, printed)
		pristine := gpMustParse(rt, g.Doc)
		propdfcCheck(fatalf, p, pristine, printed, []propdfcPeer{
			{"a second Parse of the same document", again, propdfcParsedTwice},
			{"Parse(Print(p))", reparsed, propdfcRoundTripped},
		}, &c)
	})

	// The Zero_Permit: its getters give empty lists, and overwriting them changes nothing.
	zero := Permit{}
	printed, err := Print(zero)
	if err != nil {
		t.Fatalf("Print(Zero_Permit) = %v; want nil error", err)
	}
	empty, err := Parse(printed)
	if err != nil {
		t.Fatalf("Parse(Print(Zero_Permit)) = %v; want nil error", err)
	}
	if n := propdfcCollect(zero, propdfcLookupNames(zero)).elements(); n != 0 {
		t.Fatalf("the Zero_Permit's getters hold %d list elements; want 0", n)
	}
	propdfcCheck(t.Fatalf, zero, Permit{}, printed, []propdfcPeer{
		{"another Zero_Permit", Permit{}, propdfcZero},
		{"Parse(Print(Zero_Permit))", empty, propdfcZero},
	}, &c)

	c.require(t)
}
