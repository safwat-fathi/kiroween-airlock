package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 25 draws a base Permit and an airlock.toml document that Narrow accepts, narrows, and asks the base and the
// narrowed Permit the same questions about everything airlock.toml cannot select. The expectation is Requirement 14.9
// and 14.6 restated here, and does not come from narrow.go: the narrowed answer to each question below equals the
// base's.
//
// The base comes from genPermitDocAny and gaTopUp (several registries, agents and providers), then gets the entries
// airlock.toml cannot select added to each phase and to the document with probability 3/4 each (propnpvTopUp): path
// patterns of all three kinds, an exact and a wildcard canary, a Canary_Action other than the phase default, a
// per-phase Connect_Host that is not a general one, limits other than the defaults, a package-output name, a general
// Connect_Host and MCP servers with tools and credentials. Without it, each of these would be missing from a document
// often enough that a run could pass by chance without comparing it.
//
// Questions asked of every accepted document (the selectable categories, registries, providers and Agent_Names, are
// left out of the getter comparison and are covered by Property 24):
//
//   - every getter of the egress, MCP, limits and canary surface through propdfcCollect/diff: PackageOutputNames,
//     MCPServers (name, URL, tools and credential), MCPServer lookups, ExactCanaries, ConnectHosts and LimitsFor for
//     both valid Phases and four invalid ones;
//   - the Writable, Deny and Canary pattern lists of both Phases, and CanaryAction for all six Phases;
//   - Permit_Equal over everything but registries, providers and Agent_Names, which also covers the set of phase tables
//     and which limits a document sets;
//   - Decide on both Deciders for one read-class and one write-class Op, the undefined Ops and the invalid Phases, on a
//     .git path, a .airlock path and a canary-shaped path in both valid Phases, and on one instance of a drawn
//     Writable, Deny and Canary pattern of each phase (in that phase) and a case or normalization variant of one of
//     these. The verdicts are identical, so selecting registries, agents or providers does not change a path verdict;
//   - CheckSymlink for a link outside and a link inside a package-output tree and targets with and without "..";
//   - MCPToolAllowed for every server and tool name of the base, the empty name, "*" and names no server has.
//
// An airlock.toml with no keys (Requirement 14.6) is narrowed on every check as well: a generated empty, whitespace or
// comment-only document, and any accepted document that lists no category. For it, every getter including the
// selectable ones gives the base result, and the Permits are Permit_Equal in both directions. Decide is asked about
// the rule instances only for the generated document, and about every path for an accepted one.
//
// A run that never reached one of these cases fails (Requirements 21.10, 22.7); see propnpvCounts.require. Each of the
// non-selectable aspects must have been compared on a document that dropped a registry, provider or Agent_Name too,
// so a Narrow that rebuilds the Permit only when it drops something is caught.

// propnpvDefaultAction is the Canary_Action of a valid phase whose table sets none (Requirement 7.3, 7.4), indexed
// like propdfcPhases.
var propnpvDefaultAction = [propdfcValid]CanaryAction{CanaryKill, CanaryAlert}

// propnpvOtherAction is the canary_action value that is not the phase default, indexed like gpPhaseNames.
var propnpvOtherAction = [propdfcValid]string{"alert", "kill"}

// propnpvPhaseAspect is one thing of a phase that airlock.toml cannot select.
type propnpvPhaseAspect int

const (
	propnpvWritable   propnpvPhaseAspect = iota // a non-empty list of Writable_Patterns
	propnpvDeny                                 // a non-empty list of Deny_Patterns
	propnpvCanaries                             // a non-empty list of Canary_Patterns
	propnpvExact                                // a non-empty ExactCanaries result
	propnpvAction                               // a CanaryAction other than the phase default
	propnpvConnect                              // a non-empty ConnectHosts result
	propnpvPhaseHosts                           // a per-phase Connect_Host that is not a general one
	propnpvLimits                               // a LimitsFor result other than the phase default

	numPropnpvPhaseAspects
)

var propnpvPhaseAspectNames = [numPropnpvPhaseAspects]string{
	propnpvWritable:   "Writable_Patterns",
	propnpvDeny:       "Deny_Patterns",
	propnpvCanaries:   "Canary_Patterns",
	propnpvExact:      "ExactCanaries",
	propnpvAction:     "CanaryAction other than the default",
	propnpvConnect:    "ConnectHosts",
	propnpvPhaseHosts: "per-phase Connect_Hosts",
	propnpvLimits:     "Limits other than the defaults",
}

// propnpvGlobalAspect is one thing of the whole Permit that airlock.toml cannot select.
type propnpvGlobalAspect int

const (
	propnpvPkgOut        propnpvGlobalAspect = iota // a package-output name
	propnpvGeneralHosts                             // a general Connect_Host
	propnpvMCP                                      // an MCP server
	propnpvMCPTools                                 // an MCP server with a non-empty tool allowlist
	propnpvMCPCredential                            // an MCP server with a Credential_Reference

	numPropnpvGlobalAspects
)

var propnpvGlobalAspectNames = [numPropnpvGlobalAspects]string{
	propnpvPkgOut:        "package-output names",
	propnpvGeneralHosts:  "general Connect_Hosts",
	propnpvMCP:           "MCP servers",
	propnpvMCPTools:      "MCP tool allowlists",
	propnpvMCPCredential: "MCP credentials",
}

// propnpvAspects records which aspects a base Permit has, so a comparison can be counted when it is made.
type propnpvAspects struct {
	phase  [propdfcValid][numPropnpvPhaseAspects]bool
	global [numPropnpvGlobalAspects]bool
}

// propnpvRules returns the canonical source text of the Writable, Deny and Canary patterns of phase ph, in order.
func propnpvRules(p Permit, ph Phase) (writable, deny, canaries []string) {
	r := p.phases[ph] // a missing phase table reads as no rules
	return patternSources(r.writable), patternSources(r.deny), patternSources(r.canaries)
}

// propnpvAspectsOf reads the aspects of base from its getter results res and from the model m it was parsed from.
func propnpvAspectsOf(base Permit, m gpDoc, res propdfcResults) propnpvAspects {
	var a propnpvAspects
	for pi, ph := range propdfcPhases[:propdfcValid] {
		w, d, c := propnpvRules(base, ph)
		pr := res.phases[pi]
		var def Limits
		def.WriteBudgetBytes, _ = limitTable[limitWriteBudgetBytes].defaultFor(ph)
		def.SessionSeconds, _ = limitTable[limitSessionSeconds].defaultFor(ph)
		var perPhase []string
		if i := slices.IndexFunc(m.Phases, func(p gpPhase) bool { return p.Name == gpPhaseNames[pi] }); i >= 0 {
			perPhase = m.Phases[i].ConnectHosts
		}
		a.phase[pi] = [numPropnpvPhaseAspects]bool{
			propnpvWritable:   len(w) > 0,
			propnpvDeny:       len(d) > 0,
			propnpvCanaries:   len(c) > 0,
			propnpvExact:      len(pr.exact) > 0,
			propnpvAction:     base.CanaryAction(ph) != propnpvDefaultAction[pi],
			propnpvConnect:    len(pr.connect) > 0,
			propnpvPhaseHosts: slices.ContainsFunc(perPhase, func(h string) bool { return !slices.Contains(m.ConnectHosts, h) }),
			propnpvLimits:     pr.limits != def,
		}
	}
	a.global = [numPropnpvGlobalAspects]bool{
		propnpvPkgOut:        len(res.pkgOut) > 0,
		propnpvGeneralHosts:  len(m.ConnectHosts) > 0,
		propnpvMCP:           len(res.mcps) > 0,
		propnpvMCPTools:      slices.ContainsFunc(res.mcps, func(s MCPServer) bool { return len(s.Tools) > 0 }),
		propnpvMCPCredential: slices.ContainsFunc(res.mcps, func(s MCPServer) bool { return s.Credential != "" }),
	}
	return a
}

// propnpvPathTag says why a path is asked about.
type propnpvPathTag int

const (
	propnpvTagGit         propnpvPathTag = iota // covered by .git
	propnpvTagAirlock                           // covered by .airlock
	propnpvTagCanaryShape                       // ends in .env or .env.<suffix>
	propnpvTagWritable                          // an instance of a Writable_Pattern of the base
	propnpvTagDeny                              // an instance of a Deny_Pattern of the base
	propnpvTagCanary                            // an instance of a Canary_Pattern of the base
	propnpvTagVariant                           // a case or normalization variant of another path

	numPropnpvPathTags
)

var propnpvPathTagNames = [numPropnpvPathTags]string{
	".git", ".airlock", "canary-shaped", "Writable_Pattern instance", "Deny_Pattern instance",
	"Canary_Pattern instance", "variant",
}

type propnpvPath struct {
	path  string
	tag   propnpvPathTag
	phase Phase // the one valid phase the path is asked in; PhaseInvalid: both
}

// propnpvPaths draws the paths asked of every Decider: one path of each of the git, airlock and canary-shaped shapes,
// asked in both phases; one instance of a drawn Writable, Deny and Canary pattern of each phase of the model m, asked
// in the phase whose rules it instantiates; and a case or normalization variant of one of these, asked where its
// source is. There are at most 10, and a path is canonicalized once per valid phase and Op, which dominates the cost
// of a Decide call and so of the check.
func propnpvPaths(rt *rapid.T, m gpDoc) []propnpvPath {
	paths := []propnpvPath{
		{genGitPath().Draw(rt, "gitPath"), propnpvTagGit, PhaseInvalid},
		{genAirlockPath().Draw(rt, "airlockPath"), propnpvTagAirlock, PhaseInvalid},
		{genCanaryPath().Draw(rt, "canaryPath"), propnpvTagCanaryShape, PhaseInvalid},
	}
	for _, ph := range m.Phases {
		id := propdfcPhases[slices.Index(gpPhaseNames, ph.Name)]
		for _, kind := range []struct {
			list []string
			tag  propnpvPathTag
		}{{ph.Writable, propnpvTagWritable}, {ph.Deny, propnpvTagDeny}, {ph.Canaries, propnpvTagCanary}} {
			if len(kind.list) > 0 {
				pat := rapid.SampledFrom(kind.list).Draw(rt, "pattern")
				paths = append(paths, propnpvPath{propladInstantiate(rt, pat), kind.tag, id})
			}
		}
	}
	src := paths[rapid.IntRange(0, len(paths)-1).Draw(rt, "variantOf")]
	return append(paths, propnpvPath{variantOf(src.path).Draw(rt, "variant"), propnpvTagVariant, src.phase})
}

// propnpvInstance reports whether tag marks an instance of a pattern of the base's own rules.
func propnpvInstance(tag propnpvPathTag) bool {
	switch tag {
	case propnpvTagWritable, propnpvTagDeny, propnpvTagCanary:
		return true
	default:
		return false
	}
}

// propnpvQuery is one Decide call. live is true for a valid Phase and a defined Op, the calls whose answers the
// ladder decides; the others are denied before any rule is read.
type propnpvQuery struct {
	ph   Phase
	op   Op
	path string
	tag  propnpvPathTag
	live bool
}

func propnpvAnswers(d *Decider, qs []propnpvQuery) []Verdict {
	out := make([]Verdict, len(qs))
	for i, q := range qs {
		out[i] = d.Decide(q.ph, q.op, q.path)
	}
	return out
}

// propnpvLink is one CheckSymlink call.
type propnpvLink struct{ link, target string }

// propnpvTargets are symlink targets that are accepted anywhere, accepted only inside a package-output tree, or
// rejected. Canonicalizing the link and the target components dominates the cost of a CheckSymlink call, so the list
// is short.
var propnpvTargets = []string{"x", "../x", "../../x", "/abs"}

// propnpvLinks returns, for a directory that is no package-output tree and for the tree of one drawn package-output
// name of p, a link one level below the directory with every target.
func propnpvLinks(rt *rapid.T, p Permit) []propnpvLink {
	roots := []string{"plain"}
	if outs := p.PackageOutputNames(); len(outs) > 0 {
		roots = append(roots, rapid.SampledFrom(outs).Draw(rt, "linkOutput"))
	}
	var out []propnpvLink
	for _, root := range roots {
		for _, target := range propnpvTargets {
			out = append(out, propnpvLink{root + "/a/link", target})
		}
	}
	return out
}

// propnpvSymlink returns the CheckSymlink verdict of p for l as text: "<nil>" or the error message, which names
// reasons only and never the paths.
func propnpvSymlink(p Permit, l propnpvLink) string {
	return fmt.Sprint(p.CheckSymlink(l.link, l.target))
}

// propnpvProbe is one MCPToolAllowed call.
type propnpvProbe struct{ server, tool string }

// propnpvProbes returns every server name of p, the empty name and one no server has, against every tool of every
// server, the empty tool, "*" and a tool no server lists.
func propnpvProbes(p Permit) []propnpvProbe {
	servers := propdfcLookupNames(p)
	tools := []string{"", "*", "gp-not-a-tool"}
	for _, s := range p.MCPServers() {
		tools = append(tools, s.Tools...)
	}
	var out []propnpvProbe
	for _, s := range servers {
		for _, tool := range tools {
			out = append(out, propnpvProbe{s, tool})
		}
	}
	return out
}

// propnpvMasked returns p without the categories airlock.toml selects. It shares slices with p, and nothing writes
// through them.
func propnpvMasked(p Permit) Permit {
	p.registries, p.providers, p.agents = nil, nil, nil
	return p
}

// propnpvView is everything the base Permit answers for one check, taken once and compared with each narrowed Permit.
type propnpvView struct {
	p        Permit
	names    []string // the MCPServer lookup names
	res      propdfcResults
	aspects  propnpvAspects
	paths    []propnpvPath
	queries  []propnpvQuery
	verdicts []Verdict
	links    []propnpvLink
	linkRes  []string
	probes   []propnpvProbe
	probeRes []bool
}

// propnpvCounts is what a run reached.
type propnpvCounts struct {
	checks   int // base Permits drawn
	accepted int // documents Narrow accepted
	nonEmpty int // ... that list at least one category (Requirement 21.10)
	keyless  int // documents with no keys that Narrow accepted, compared with the base in every getter (Requirement 14.6)

	dropped    [numGACategories]int // accepted documents after which the narrowed Permit had fewer entries in the category
	anyDropped int

	// Aspects compared on every accepted document, and on those that dropped an entry.
	phase         [propdfcValid][numPropnpvPhaseAspects]int
	phaseDropped  [propdfcValid][numPropnpvPhaseAspects]int
	global        [numPropnpvGlobalAspects]int
	globalDropped [numPropnpvGlobalAspects]int

	pathsOf [numPropnpvPathTags]int // paths per tag, counted once per check
	verdict [3]int                  // base verdicts of live queries
	// writeAllowed: a write-class Op the base allows. canaryServed: a read-class Op the base answers with the decoy.
	// denyRead: a read-class Op on an instance of a Deny_Pattern that the base denies.
	writeAllowed, canaryServed, denyRead int

	symAccepted, symRejected int // CheckSymlink calls the base accepts and rejects
	symDotDot                int // ... accepted with a ".." component in the target
	mcpProbes, mcpAllowed    int // MCPToolAllowed calls, and those the base answers true

	// Selectable entries of the base compared in a keyless run: registry routes, provider routes and Agent_Names.
	selRegistry, selProvider, selAgents int
}

// addAspects counts the aspects of one accepted document, and again as dropped if it dropped an entry.
func (c *propnpvCounts) addAspects(a propnpvAspects, dropped bool) {
	for pi := range propdfcValid {
		for asp, ok := range a.phase[pi] {
			if ok {
				c.phase[pi][asp]++
				if dropped {
					c.phaseDropped[pi][asp]++
				}
			}
		}
	}
	for asp, ok := range a.global {
		if ok {
			c.global[asp]++
			if dropped {
				c.globalDropped[asp]++
			}
		}
	}
}

// count records the questions of one check once.
func (v *propnpvView) count(c *propnpvCounts) {
	for _, p := range v.paths {
		c.pathsOf[p.tag]++
	}
	for i, q := range v.queries {
		if !q.live {
			continue
		}
		got := v.verdicts[i]
		c.verdict[got]++
		read := slices.Contains(propladReadOps, q.op)
		switch {
		case got == Allow && slices.Contains(propladWriteOps, q.op):
			c.writeAllowed++
		case got == Canary && read:
			c.canaryServed++
		case got == Deny && read && q.tag == propnpvTagDeny:
			c.denyRead++
		}
	}
	for i, l := range v.links {
		switch {
		case v.linkRes[i] != "<nil>":
			c.symRejected++
		case slices.Contains(strings.Split(l.target, "/"), ".."):
			c.symAccepted++
			c.symDotDot++
		default:
			c.symAccepted++
		}
	}
	for _, allowed := range v.probeRes {
		c.mcpProbes++
		if allowed {
			c.mcpAllowed++
		}
	}
}

// require fails t for every case the run did not reach.
func (c *propnpvCounts) require(t testing.TB) {
	t.Helper()
	need := func(n int, what string) {
		t.Helper()
		if n == 0 {
			t.Errorf("the run reached no %s", what)
		}
	}
	need(c.nonEmpty, "non-empty airlock.toml that Narrow accepted (Requirement 21.10)")
	need(c.keyless, "airlock.toml with no keys that Narrow accepted (Requirement 14.6)")
	for cat := range numGACategories {
		need(c.dropped[cat], fmt.Sprintf("accepted airlock.toml after which the narrowed Permit had fewer %v than the base", cat))
	}
	need(c.anyDropped, "accepted airlock.toml that dropped a registry, provider or agent")
	for pi := range propdfcValid {
		name := propbipPhaseName(propdfcPhases[pi])
		for asp := range numPropnpvPhaseAspects {
			need(c.phase[pi][asp], fmt.Sprintf("%s comparison of %s", name, propnpvPhaseAspectNames[asp]))
			need(c.phaseDropped[pi][asp], fmt.Sprintf("%s comparison of %s in a document that dropped an entry", name, propnpvPhaseAspectNames[asp]))
		}
	}
	for asp := range numPropnpvGlobalAspects {
		need(c.global[asp], fmt.Sprintf("comparison of %s", propnpvGlobalAspectNames[asp]))
		need(c.globalDropped[asp], fmt.Sprintf("comparison of %s in a document that dropped an entry", propnpvGlobalAspectNames[asp]))
	}
	for tag := range numPropnpvPathTags {
		need(c.pathsOf[tag], fmt.Sprintf("Decide comparison on a %s path", propnpvPathTagNames[tag]))
	}
	for _, v := range []Verdict{Deny, Allow, Canary} {
		need(c.verdict[v], fmt.Sprintf("Decide comparison where the base answers %s", propladVerdictName(v)))
	}
	need(c.writeAllowed, "Decide comparison where the base allows a write-class Op")
	need(c.canaryServed, "Decide comparison where the base serves the decoy to a read-class Op")
	need(c.denyRead, "Decide comparison where the base denies a read-class Op on an instance of a Deny_Pattern")
	need(c.symAccepted, "CheckSymlink comparison that the base accepts")
	need(c.symRejected, "CheckSymlink comparison that the base rejects")
	need(c.symDotDot, "CheckSymlink comparison that the base accepts with a \"..\" component")
	need(c.mcpAllowed, "MCPToolAllowed comparison that the base allows")
	need(c.selRegistry, "registry route compared in a document with no keys")
	need(c.selProvider, "provider route compared in a document with no keys")
	need(c.selAgents, "Agent_Name compared in a document with no keys")
}

func (c *propnpvCounts) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d base Permits; accepted %d (non-empty %d); documents with no keys compared %d; dropped registries %d, agents %d, providers %d, any %d",
		c.checks, c.accepted, c.nonEmpty, c.keyless, c.dropped[gaRegistries], c.dropped[gaAgents], c.dropped[gaProviders], c.anyDropped)
	for pi := range propdfcValid {
		fmt.Fprintf(&b, "\n  %s (all, and with a dropped entry):", propbipPhaseName(propdfcPhases[pi]))
		for asp := range numPropnpvPhaseAspects {
			fmt.Fprintf(&b, " %s %d/%d;", propnpvPhaseAspectNames[asp], c.phase[pi][asp], c.phaseDropped[pi][asp])
		}
	}
	b.WriteString("\n  whole Permit (all, and with a dropped entry):")
	for asp := range numPropnpvGlobalAspects {
		fmt.Fprintf(&b, " %s %d/%d;", propnpvGlobalAspectNames[asp], c.global[asp], c.globalDropped[asp])
	}
	fmt.Fprintf(&b, "\n  Decide: base Deny %d, Allow %d, Canary %d; write allowed %d, decoy served %d, read of a Deny_Pattern instance denied %d; paths:",
		c.verdict[Deny], c.verdict[Allow], c.verdict[Canary], c.writeAllowed, c.canaryServed, c.denyRead)
	for tag := range numPropnpvPathTags {
		fmt.Fprintf(&b, " %s %d;", propnpvPathTagNames[tag], c.pathsOf[tag])
	}
	fmt.Fprintf(&b, "\n  CheckSymlink: accepted %d (with \"..\" %d), rejected %d; MCPToolAllowed: %d probes, %d allowed",
		c.symAccepted, c.symDotDot, c.symRejected, c.mcpProbes, c.mcpAllowed)
	fmt.Fprintf(&b, "\n  no-keys runs compared registry routes %d, provider routes %d, agents %d", c.selRegistry, c.selProvider, c.selAgents)
	return b.String()
}

// Base Permits.

// propnpvOften reports true with probability 3/4.
func propnpvOften(rt *rapid.T, label string) bool {
	return rapid.Bool().Draw(rt, label) || rapid.Bool().Draw(rt, label+"?")
}

// propnpvAdd returns list with v appended unless it is there already.
func propnpvAdd(list []string, v string) []string {
	if slices.Contains(list, v) {
		return list
	}
	return append(gpNonNil(list), v)
}

// propnpvTopUp adds to m, with probability 3/4 each, the entries airlock.toml cannot select. A phase table the model
// lacks is added with probability 3/4.
func propnpvTopUp(rt *rapid.T, m *gpDoc) {
	if propnpvOften(rt, "generalHost?") {
		m.ConnectHosts = propnpvAdd(m.ConnectHosts, gpDrawHost(rt))
	}
	if propnpvOften(rt, "packageOutput?") {
		m.PackageOutputs = propnpvAdd(m.PackageOutputs, rapid.SampledFrom(gpPackageOutputPool).Draw(rt, "packageOutput"))
	}
	if propnpvOften(rt, "mcp?") {
		for range rapid.IntRange(1, 2).Draw(rt, "mcpAdded") {
			m.MCP = append(m.MCP, gpMCP{
				Name:       gaNewName(rt, gpEntryNames(m.MCP, func(s gpMCP) string { return s.Name })),
				URL:        gpDrawURL(rt, gpDrawHost(rt), true),
				Tools:      rapid.SliceOfNDistinct(rapid.SampledFrom(gpToolPool), 1, 3, rapid.ID[string]).Draw(rt, "mcpTools"),
				Credential: gpDrawOptCredential(rt),
			})
		}
	}
	for pi, name := range gpPhaseNames {
		i := slices.IndexFunc(m.Phases, func(p gpPhase) bool { return p.Name == name })
		if i < 0 {
			if !propnpvOften(rt, name+" table?") {
				continue
			}
			m.Phases = append(m.Phases, gpPhase{Name: name})
			i = len(m.Phases) - 1
		}
		ph := &m.Phases[i]
		if propnpvOften(rt, "writable?") {
			ph.Writable = propnpvAdd(ph.Writable, rapid.SampledFrom(gpWritablePool).Draw(rt, "writable"))
		}
		if propnpvOften(rt, "deny?") {
			ph.Deny = propnpvAdd(ph.Deny, rapid.SampledFrom(gpDenyPool).Draw(rt, "deny"))
		}
		if propnpvOften(rt, "exactCanary?") {
			ph.Canaries = propnpvAdd(ph.Canaries, rapid.SampledFrom(gpExactCanaryPool).Draw(rt, "exactCanary"))
		}
		if rapid.Bool().Draw(rt, "wildCanary?") {
			ph.Canaries = propnpvAdd(ph.Canaries, rapid.SampledFrom(gpWildCanaryPool).Draw(rt, "wildCanary"))
		}
		if propnpvOften(rt, "action?") {
			ph.CanaryAction = gpPtr(propnpvOtherAction[pi])
		}
		if propnpvOften(rt, "phaseHost?") {
			if h := gpDrawHost(rt); !slices.Contains(m.ConnectHosts, h) {
				ph.ConnectHosts = propnpvAdd(ph.ConnectHosts, h)
			}
		}
		if propnpvOften(rt, "limits?") {
			var l gpLimits
			for f := range numLimitFields {
				def, _ := limitTable[f].defaultFor(propdfcPhases[pi])
				v := gpDrawLimit(rt, f)
				if v == def {
					v = def + 1
				}
				l[f] = gpPtr(v)
			}
			ph.Limits = &l
		}
	}
}

// propnpvDrawBase draws a base Permit like genAirlockBase does and adds what airlock.toml cannot select.
func propnpvDrawBase(rt *rapid.T) gaBase {
	m := genPermitDocAny().Draw(rt, "permit").Model.clone()
	gaTopUp(rt, &m)
	propnpvTopUp(rt, &m)
	g := gpBuild(m)
	return gaBase{Doc: g.Doc, Model: g.Model, Permit: gpMustParse(rt, g.Doc)}
}

// propnpvKeylessDoc draws an airlock.toml document with no keys: empty, whitespace only, or comments.
func propnpvKeylessDoc(rt *rapid.T) []byte {
	var shapes gaShapeSet
	return gaRender(rt, gaDrawStyle(rt, &shapes), nil, nil)
}

// The check.

// propnpvCase is one base Permit and the document being narrowed against it.
type propnpvCase struct {
	propnnwCase
	c *propnpvCounts
}

// newView asks the base Permit every question of the check once.
func (k *propnpvCase) newView(b gaBase) *propnpvView {
	rt := k.rt
	v := &propnpvView{p: b.Permit, names: propdfcLookupNames(b.Permit)}
	v.res = propdfcCollect(b.Permit, v.names)
	v.aspects = propnpvAspectsOf(b.Permit, b.Model, v.res)

	// One Op of each of the read and write classes, like propnnwDrawOps; the third, Link or Mknod, is denied whatever
	// the rules are, so asking it too would only cost canonicalizing.
	defined := propnnwDrawOps(rt)[:2]
	ops := slices.Concat(defined, propnnwBadOps)
	v.paths = propnpvPaths(rt, b.Model)
	for _, p := range v.paths {
		for pi, ph := range propdfcPhases {
			if pi < propdfcValid && p.phase != PhaseInvalid && p.phase != ph {
				continue
			}
			for oi, op := range ops {
				v.queries = append(v.queries, propnpvQuery{ph: ph, op: op, path: p.path, tag: p.tag, live: pi < propdfcValid && oi < len(defined)})
			}
		}
	}
	d, err := b.Permit.Decider()
	if err != nil {
		k.fatalf("Decider of the base Permit: %v", err)
	}
	v.verdicts = propnpvAnswers(d, v.queries)

	v.links = propnpvLinks(rt, b.Permit)
	for _, l := range v.links {
		v.linkRes = append(v.linkRes, propnpvSymlink(b.Permit, l))
	}
	v.probes = propnpvProbes(b.Permit)
	for _, pr := range v.probes {
		v.probeRes = append(v.probeRes, b.Permit.MCPToolAllowed(pr.server, pr.tool))
	}
	return v
}

// narrow narrows the base with the document k.doc and fails on an error.
func (k *propnpvCase) narrow() Permit {
	n, err := Narrow(k.base.Permit, k.doc)
	if err != nil {
		k.fatalf("Narrow rejected a %s document: %v", k.kind, err)
	}
	return n
}

// compare requires everything airlock.toml cannot select to be the base's in the narrowed Permit n and, for a
// document with no keys, everything else too. With instancesOnly, Decide is asked only about the instances of the
// base's own patterns, which halves the cost of the second narrowing of a check.
func (k *propnpvCase) compare(v *propnpvView, n Permit, keyless, instancesOnly bool) {
	// Every getter but the selectable ones.
	rn := propdfcCollect(n, v.names)
	masked := rn
	masked.registry, masked.providers, masked.agents = v.res.registry, v.res.providers, v.res.agents
	if msg := masked.diff(v.res); msg != "" {
		k.fatalf("the narrowed Permit differs from the base in what airlock.toml cannot select (Requirement 14.9): %s", msg)
	}

	// Path rules and canary actions.
	for _, ph := range propdfcPhases[:propdfcValid] {
		bw, bd, bc := propnpvRules(v.p, ph)
		nw, nd, nc := propnpvRules(n, ph)
		for _, r := range []struct {
			what      string
			got, want []string
		}{{"Writable_Patterns", nw, bw}, {"Deny_Patterns", nd, bd}, {"Canary_Patterns", nc, bc}} {
			if !slices.Equal(r.got, r.want) {
				k.fatalf("%s of phase %d: the narrowed Permit has %q; the base has %q (Requirement 14.9)", r.what, int(ph), r.got, r.want)
			}
		}
	}
	for _, ph := range propdfcPhases {
		if got, want := n.CanaryAction(ph), v.p.CanaryAction(ph); got != want {
			k.fatalf("CanaryAction(phase %d) = %d on the narrowed Permit; the base gives %d (Requirement 14.9)", int(ph), int(got), int(want))
		}
	}
	if !propnpvMasked(n).Equal(propnpvMasked(v.p)) {
		k.fatalf("the narrowed Permit is not Permit_Equal to the base once registries, providers and Agent_Names are left out (Requirement 14.9)")
	}

	// Verdicts on both Deciders.
	nd, err := n.Decider()
	if err != nil {
		k.fatalf("Decider of the narrowed Permit: %v", err)
	}
	for i, q := range v.queries {
		if instancesOnly && !propnpvInstance(q.tag) {
			continue
		}
		if got := nd.Decide(q.ph, q.op, q.path); got != v.verdicts[i] {
			k.fatalf("Decide(phase %d, %s, %q) = %s on the narrowed Permit; the base gives %s (%s path; Requirement 14.9)",
				int(q.ph), propnnwOpName(q.op), q.path, propladVerdictName(got), propladVerdictName(v.verdicts[i]), propnpvPathTagNames[q.tag])
		}
	}

	// Symlink targets and MCP tools.
	for i, l := range v.links {
		if got := propnpvSymlink(n, l); got != v.linkRes[i] {
			k.fatalf("CheckSymlink(%q, %q) = %s on the narrowed Permit; the base gives %s (Requirement 14.9)", l.link, l.target, got, v.linkRes[i])
		}
	}
	for i, pr := range v.probes {
		if got := n.MCPToolAllowed(pr.server, pr.tool); got != v.probeRes[i] {
			k.fatalf("MCPToolAllowed(%q, %q) = %v on the narrowed Permit; the base gives %v (Requirement 14.9)", pr.server, pr.tool, got, v.probeRes[i])
		}
	}

	if !keyless {
		return
	}
	// A document with no keys: every getter, the selectable ones too, and Permit_Equal (Requirement 14.6).
	if msg := rn.diff(v.res); msg != "" {
		k.fatalf("an airlock.toml with no keys changed what the Permit answers (Requirement 14.6): %s", msg)
	}
	if !n.Equal(v.p) || !v.p.Equal(n) {
		k.fatalf("an airlock.toml with no keys gave a Permit that is not Permit_Equal to the base (Requirement 14.6)")
	}
	k.c.selRegistry += len(v.res.registry)
	k.c.selProvider += len(v.res.providers)
	k.c.selAgents += len(v.res.agents)
}

// Feature: policy-and-capfs, Property 25: Narrowing preserves non-selectable policy. For any base Permit and accepted
// Airlock_Toml, the narrowed Permit's Limits, per-Phase path rules, Canary_Patterns, package-output names, per-Phase
// Canary_Action, Connect_Hosts and MCP servers equal the base Permit's, and an empty Airlock_Toml yields a Permit for
// which every Decider, Symlink_Checker, MCP, Limits and egress query gives the base result.
//
// Each check draws a base Permit with the entries airlock.toml cannot select (propnpvTopUp), asks it the questions
// listed at the top of this file, narrows it with an accepted document and with a document that has no keys, and
// requires the same answers. The run fails if it never accepted a non-empty document (Requirement 21.10) or one with
// no keys; never dropped a registry, a provider or an agent; never compared a phase's path patterns, ExactCanaries,
// non-default CanaryAction, ConnectHosts, per-phase Connect_Hosts or non-default limits, or the package-output
// names, general Connect_Hosts, MCP servers, tool allowlists or MCP credentials, either at all or in a document that
// dropped an entry; or never saw a Decide verdict of each kind, a path of each kind, a symlink accepted with "..", a
// symlink rejected or an MCP tool allowed (Requirement 22.7).
//
// **Validates: Requirements 14.9, 14.6**
func TestPropNarrowPreserves(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	var c propnpvCounts
	rapid.Check(t, func(rt *rapid.T) {
		b := propnpvDrawBase(rt)
		c.checks++
		k := &propnpvCase{propnnwCase: propnnwCase{rt: rt, base: b, kind: "(none yet)"}, c: &c}
		v := k.newView(b)
		v.count(&c)

		// An accepted document.
		a := genAirlockAccepted(b.Permit).Draw(rt, "accepted")
		k.kind, k.doc = "accepted", a.Doc
		n := k.narrow()
		noKeys := !slices.Contains(a.Sel.Present[:], true)
		k.compare(v, n, noKeys, false)
		c.accepted++
		if noKeys {
			c.keyless++
		} else {
			c.nonEmpty++
		}
		dropped := smallerThanBase(b.Permit, n)
		for cat := range numGACategories {
			if len(gaBaseNames(n, cat)) < len(gaBaseNames(b.Permit, cat)) {
				c.dropped[cat]++
			}
		}
		if dropped {
			c.anyDropped++
		}
		c.addAspects(v.aspects, dropped)

		// A document with no keys.
		k.kind, k.doc = "keyless", propnpvKeylessDoc(rt)
		k.compare(v, k.narrow(), true, true)
		c.keyless++
	})
	if t.Failed() {
		return
	}
	t.Logf("%s", c.summary())
	c.require(t)
}
