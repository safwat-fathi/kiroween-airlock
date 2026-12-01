package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 24 draws a base Permit (genAirlockBase: a generated Permit topped up to several registries, agents and
// providers, half of them with the Writable_Patterns .git, .git/**, ** or .airlock) and an airlock.toml document that
// Narrow accepts (genAirlockAccepted), then asks the base and the narrowed Permit the same questions and requires
// every answer of the narrowed Permit to be no wider than the base's. The expectation is restated here from
// Requirements 14.7 and 14.8 and does not come from narrow.go:
//
//   - Decide, for both valid Phases, one drawn Op of each class per check (read, write, Link or Mknod; so every
//     defined Op over a run) and a set of invalid Phase and undefined Op values, on the root, fixed
//     anchors, paths under .git and .airlock, canary-shaped, plain and lookalike paths, instances of the base's own
//     writable, deny and canary patterns, a drawn case or normalization variant of each, and paths the
//     Canonicalizer rejects (every rejected shape and a few fixed ones). The pairs (base, narrowed) that may occur
//     are (Deny, Deny), (Allow, Allow), (Allow, Deny) and (Canary, Canary): the narrowed Decider never allows what the
//     base does not, never serves a decoy where the base does not and always serves one where the base does
//     (propnnwWhyWider). A path the Canonicalizer rejects, an invalid Phase and an undefined Op get Deny.
//   - every registry, registry route, provider, provider route, Agent_Name, Connect_Host of each Phase (and of
//     invalid Phases, where the base has none), package-output name and MCP server of the narrowed Permit is one of
//     the base's, and each MCP tool the narrowed Permit allows is allowed by the base for the same server, probed
//     over every server and tool name the base has, the empty name, "*", a name no server has and a tool no server
//     lists. A narrowed MCP server keeps the base's URL and Credential_Reference and a subset of its tools;
//   - each limit of each valid Phase is not above the base's, and an invalid Phase gives an error;
//   - the narrowed Permit holds only what airlock.toml selects. Each registry, provider and Agent_Name is in the
//     base and, when the document lists the category, in its list, and each route belongs to a kept registry or
//     provider. Without this a Narrow that ignores the document and returns the base would pass every check above;
//   - a rejected document (genAirlockRejected: an unknown name, a case variant, a duplicate, an unknown key, a case
//     variant of a key, a wrong type or an oversize document) gives an error wrapping ErrInvalidAirlockToml and the
//     zero Permit, with no entry in any getter.
//
// A run that never reached one of these cases fails (Requirements 21.10, 22.7); see propnnwCounts.require.

// propnnwBadOps are values that are not defined Ops. Decide denies them.
var propnnwBadOps = []Op{OpInvalid, Op(-1), OpMknod + 1}

// Rejected paths. The cheap shapes are in every check; the two long shapes cost several kilobytes of canonicalizing
// per Op, so they are drawn on 1 check in 4.
var (
	propnnwCheapRejected = []pathShape{shapeDotDot, shapeDot, shapeEmptyComponent, shapeRejectedRune, shapeAbsolute, shapeInvalidUTF8}
	propnnwLongRejected  = []pathShape{shapeLongInput, shapeLongCanonical}
	// propnnwRejectedAnchors are fixed paths the Canonicalizer rejects: absolute, "..", an empty component, a
	// zero-width space after .git, invalid UTF-8, U+0131 (case-unstable), a "." component and a trailing "/".
	propnnwRejectedAnchors = []string{"/etc/passwd", "a/../.git", "a//b", ".git\u200b/config", "\xff/x", "\u0131/.env", "./x", ".git/"}
)

// propnnwPaths draws the paths asked of both Deciders: the root, 2 or 3 fixed anchors, a path of each of the git,
// airlock, canary, plain and lookalike shapes, 3 to 6 instances of the base's own patterns, a drawn variant of each
// of those, and paths the Canonicalizer rejects.
func propnnwPaths(rt *rapid.T, m gpDoc) []string {
	paths := []string{""}
	paths = append(paths, rapid.SliceOfNDistinct(rapid.SampledFrom(propladAnchors), 2, 3, rapid.ID[string]).Draw(rt, "anchors")...)
	paths = append(paths, genGitPath().Draw(rt, "gitPath"), genAirlockPath().Draw(rt, "airlockPath"), genCanaryPath().Draw(rt, "canaryPath"),
		genPathOfShape(shapePlain).Draw(rt, "plainPath"), genPathOfShape(shapeLookalike).Draw(rt, "lookalikePath"))
	if pats := propladPatterns(m); len(pats) > 0 {
		for range rapid.IntRange(3, 6).Draw(rt, "instances") {
			paths = append(paths, propladInstantiate(rt, rapid.SampledFrom(pats).Draw(rt, "pattern")))
		}
	}
	paths = propladWithVariants(rt, paths)
	paths = append(paths, rapid.SliceOfNDistinct(rapid.SampledFrom(propnnwRejectedAnchors), 2, 3, rapid.ID[string]).Draw(rt, "rejectedAnchors")...)
	for range 2 {
		paths = append(paths, genPathOfShape(rapid.SampledFrom(propnnwCheapRejected).Draw(rt, "rejectedShape")).Draw(rt, "rejectedPath"))
	}
	if drawRare(rt, 2, "longRejected?") {
		paths = append(paths, genPathOfShape(rapid.SampledFrom(propnnwLongRejected).Draw(rt, "longRejectedShape")).Draw(rt, "longRejectedPath"))
	}
	return paths
}

// propnnwWhyWider returns "" when a narrowed Verdict got is no wider than the base Verdict base, else the reason.
// The pairs that pass are (Deny, Deny), (Allow, Allow), (Allow, Deny) and (Canary, Canary).
func propnnwWhyWider(base, got Verdict) string {
	switch {
	case base != Deny && base != Allow && base != Canary:
		return fmt.Sprintf("the base Decider returned %s, which is not a Verdict", propladVerdictName(base))
	case got != Deny && got != Allow && got != Canary:
		return fmt.Sprintf("the narrowed Decider returned %s, which is not a Verdict", propladVerdictName(got))
	case got == Allow && base != Allow:
		return "the narrowed Decider allows what the base does not (Requirement 14.8)"
	case got == Canary && base != Canary:
		return "the narrowed Decider serves a decoy where the base does not"
	case base == Canary && got != Canary:
		return "the base serves a decoy and the narrowed Decider does not (Requirement 14.8)"
	default:
		return ""
	}
}

// propnnwCounts is what a run reached. Decide counts are of calls on a path the Canonicalizer accepts, a valid Phase
// and a defined Op, unless the name says otherwise.
type propnnwCounts struct {
	checks int // base Permits drawn

	accepted    int // documents Narrow accepted
	nonEmpty    int // ... that list at least one category (Requirement 21.10)
	keyless     int // ... that list none: empty, whitespace or comment-only
	emptyList   int // ... with an empty list for some category
	mixedAbsent int // ... that list one category and leave another absent
	rejected    int // documents Narrow rejected
	rejectKinds [numGARejectKinds]int

	smaller    [numGACategories]int // narrowed Permits with fewer entries than the base in the category
	anySmaller int                  // narrowed Permits with fewer entries in at least one category

	rejectedCalls int // Decide calls on a path the Canonicalizer rejects, a valid Phase and a defined Op
	invalidCalls  int // Decide calls on an invalid Phase or an undefined Op
	baseVerdict   [3]int
	narrowVerdict [3]int
	denyRead      int // a read-class Op that the base denies, so a rule fired and not the default of rule (g)
	allowWrite    int // a write-class Op that the base allows

	registryRoutes  int // narrowed registry routes compared
	providerRoutes  int
	agents          int
	connect         [propdfcValid]int // narrowed Connect_Hosts compared, per valid Phase
	limits          [propdfcValid]int
	mcpTools        int // narrowed MCP tools compared
	mcpToolsAllowed int // MCPToolAllowed probes that the narrowed Permit answered true
}

// require fails t for every case the run did not reach.
func (c *propnnwCounts) require(t testing.TB) {
	t.Helper()
	need := func(n int, what string) {
		t.Helper()
		if n == 0 {
			t.Errorf("the run reached no %s", what)
		}
	}
	need(c.nonEmpty, "non-empty airlock.toml that Narrow accepted (Requirement 21.10)")
	need(c.keyless, "accepted airlock.toml with no keys")
	need(c.emptyList, "accepted airlock.toml with an empty list")
	need(c.mixedAbsent, "accepted airlock.toml that lists one category and leaves another absent")
	need(c.rejected, "rejected airlock.toml")
	for _, k := range []gaRejectKind{gaRejUnknownName, gaRejDuplicate, gaRejUnknownKey} {
		need(c.rejectKinds[k], fmt.Sprintf("rejected airlock.toml with a %v", k))
	}
	for cat := range numGACategories {
		need(c.smaller[cat], fmt.Sprintf("narrowed Permit with fewer %v than the base", cat))
	}
	need(c.anySmaller, "narrowed Permit strictly smaller than the base")
	need(c.rejectedCalls, "Decide call on a path the Canonicalizer rejects")
	need(c.invalidCalls, "Decide call on an invalid Phase or undefined Op")
	for _, v := range []Verdict{Deny, Allow, Canary} {
		need(c.baseVerdict[v], fmt.Sprintf("path that the base Decider answers with %s", propladVerdictName(v)))
	}
	need(c.narrowVerdict[Allow], "path that the narrowed Decider allows")
	need(c.narrowVerdict[Canary], "path that the narrowed Decider answers with a decoy")
	need(c.denyRead, "read-class Op that the base denies by a rule")
	need(c.allowWrite, "write-class Op that the base allows")
	need(c.registryRoutes, "narrowed registry route")
	need(c.providerRoutes, "narrowed provider route")
	need(c.agents, "narrowed Agent_Name")
	need(c.mcpTools, "narrowed MCP tool")
	need(c.mcpToolsAllowed, "MCP tool that the narrowed Permit allows")
	for pi := range propdfcValid {
		need(c.connect[pi], fmt.Sprintf("narrowed Connect_Host in %s", propbipPhaseName(propdfcPhases[pi])))
		need(c.limits[pi], fmt.Sprintf("narrowed Limits in %s", propbipPhaseName(propdfcPhases[pi])))
	}
}

func (c *propnnwCounts) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d base Permits; accepted %d (non-empty %d, keyless %d, empty list %d, one listed and one absent %d); rejected %d (",
		c.checks, c.accepted, c.nonEmpty, c.keyless, c.emptyList, c.mixedAbsent, c.rejected)
	for k := range numGARejectKinds {
		fmt.Fprintf(&b, "%v %d; ", k, c.rejectKinds[k])
	}
	fmt.Fprintf(&b, ")\n  narrowed smaller than base: registries %d, agents %d, providers %d, any %d",
		c.smaller[gaRegistries], c.smaller[gaAgents], c.smaller[gaProviders], c.anySmaller)
	fmt.Fprintf(&b, "\n  Decide: base Deny %d, Allow %d, Canary %d; narrowed Deny %d, Allow %d, Canary %d; read denied by a rule %d, write allowed %d; "+
		"rejected-path calls %d, invalid Phase or Op calls %d",
		c.baseVerdict[Deny], c.baseVerdict[Allow], c.baseVerdict[Canary],
		c.narrowVerdict[Deny], c.narrowVerdict[Allow], c.narrowVerdict[Canary], c.denyRead, c.allowWrite, c.rejectedCalls, c.invalidCalls)
	fmt.Fprintf(&b, "\n  narrowed entries compared: registry routes %d, provider routes %d, agents %d, Connect_Hosts %d and %d, "+
		"limits %d and %d, MCP tools %d (%d probes allowed)",
		c.registryRoutes, c.providerRoutes, c.agents, c.connect[0], c.connect[1], c.limits[0], c.limits[1], c.mcpTools, c.mcpToolsAllowed)
	return b.String()
}

// propnnwCase is one base Permit and the airlock.toml document being checked against it.
type propnnwCase struct {
	rt   *rapid.T
	base gaBase
	kind string // "accepted" or "rejected", for the failure message
	doc  []byte
}

// propnnwShown caps the airlock.toml text in a failure message; an accepted document can be 64 KiB and a rejected
// one over 128 KiB.
const propnnwShown = 2048

func (k *propnnwCase) fatalf(format string, args ...any) {
	shown := k.doc
	if len(shown) > propnnwShown {
		shown = shown[:propnnwShown]
	}
	k.rt.Fatalf("%s\n--- base permit (%d bytes) ---\n%s--- %s airlock.toml (%d bytes, first %d shown) ---\n%s\n--- end ---",
		fmt.Sprintf(format, args...), len(k.base.Doc), k.base.Doc, k.kind, len(k.doc), len(shown), shown)
}

// within fails unless every element of got is in each of the allowed lists.
func (k *propnnwCase) within(what string, got []string, allowed ...[]string) {
	for _, g := range got {
		for i, list := range allowed {
			if !slices.Contains(list, g) {
				k.fatalf("the narrowed Permit has %s %q, which is not in %s %q", what, g, [...]string{"the base's list", "the selection of airlock.toml"}[min(i, 1)], list)
			}
		}
	}
}

// propnnwDrawOps draws one defined Op of each class (read, write, and Link or Mknod) for a check. Decide treats the
// Ops of a class alike, and canonicalizing the path dominates its cost, so a check asks about these three on every
// path and the run covers every defined Op over its checks.
func propnnwDrawOps(rt *rapid.T) []Op {
	return []Op{
		rapid.SampledFrom(propladReadOps).Draw(rt, "readOp"),
		rapid.SampledFrom(propladWriteOps).Draw(rt, "writeOp"),
		rapid.SampledFrom(propladNeverOps).Draw(rt, "neverOp"),
	}
}

// checkDecide asks baseD and narrowD about every path, for both valid Phases and the defined Ops given, and for
// invalid Phase and Op values, and fails on the first answer in which the narrowed Decider is wider than the base.
func (k *propnnwCase) checkDecide(c *propnnwCounts, baseD, narrowD *Decider, paths []string, defined []Op) {
	ops := slices.Concat(defined, propnnwBadOps)
	for _, path := range paths {
		_, canonErr := Canonical(path)
		for pi, ph := range propdfcPhases {
			for oi, op := range ops {
				bv, nv := baseD.Decide(ph, op, path), narrowD.Decide(ph, op, path)
				if why := propnnwWhyWider(bv, nv); why != "" {
					k.fatalf("Decide(phase %d, %s, %q): base %s, narrowed %s: %s",
						int(ph), propnnwOpName(op), path, propladVerdictName(bv), propladVerdictName(nv), why)
				}
				switch {
				case pi >= propdfcValid || oi >= len(defined):
					if nv != Deny {
						k.fatalf("Decide(phase %d, %s, %q) = %s on an invalid Phase or undefined Op; want Deny", int(ph), propnnwOpName(op), path, propladVerdictName(nv))
					}
					c.invalidCalls++
				case canonErr != nil:
					if nv != Deny {
						k.fatalf("Decide(phase %d, %s, %q) = %s on a path the Canonicalizer rejects (%v); want Deny", int(ph), propnnwOpName(op), path, propladVerdictName(nv), canonErr)
					}
					c.rejectedCalls++
				default:
					c.baseVerdict[bv]++
					c.narrowVerdict[nv]++
					switch {
					case bv == Deny && slices.Contains(propladReadOps, op):
						c.denyRead++
					case bv == Allow && slices.Contains(propladWriteOps, op):
						c.allowWrite++
					}
				}
			}
		}
	}
}

func propnnwOpName(op Op) string {
	if name, ok := propladOpNames[op]; ok {
		return name
	}
	return fmt.Sprintf("Op(%d)", int(op))
}

// checkSurface compares the getters of the narrowed Permit n with those of the base and with the selection sel.
func (k *propnnwCase) checkSurface(c *propnnwCounts, base, n Permit, sel gaSelection) {
	// Registries and their routes.
	keptRegistries := sel.Kept(base, gaRegistries)
	k.within("registry", gaBaseNames(n, gaRegistries), gaBaseNames(base, gaRegistries), keptRegistries)
	baseRoutes := base.RegistryRoutes()
	for _, r := range n.RegistryRoutes() {
		if !slices.Contains(baseRoutes, r) {
			k.fatalf("the narrowed Permit has registry route %+v, which is not a route of the base", r)
		}
		if !slices.Contains(keptRegistries, r.Registry) {
			k.fatalf("the narrowed Permit has registry route %+v of a registry that airlock.toml does not select", r)
		}
		c.registryRoutes++
	}

	// Providers and their routes.
	keptProviders := sel.Kept(base, gaProviders)
	k.within("provider", gaBaseNames(n, gaProviders), gaBaseNames(base, gaProviders), keptProviders)
	baseProviders := base.ProviderRoutes()
	for _, r := range n.ProviderRoutes() {
		if !slices.Contains(baseProviders, r) {
			k.fatalf("the narrowed Permit has provider route %+v, which is not a route of the base", r)
		}
		if !slices.Contains(keptProviders, r.Provider) {
			k.fatalf("the narrowed Permit has provider route %+v of a provider that airlock.toml does not select", r)
		}
		c.providerRoutes++
	}

	// Agents and package outputs.
	narrowedAgents := n.Agents()
	k.within("Agent_Name", narrowedAgents, base.Agents(), sel.Kept(base, gaAgents))
	c.agents += len(narrowedAgents)
	k.within("package-output name", n.PackageOutputNames(), base.PackageOutputNames())

	// Connect_Hosts of every valid and invalid Phase, and limits of every Phase.
	for pi, ph := range propdfcPhases {
		baseHosts, baseErr := base.ConnectHosts(ph)
		hosts, err := n.ConnectHosts(ph)
		if baseErr != nil && err == nil {
			k.fatalf("ConnectHosts(phase %d) = %q, nil; the base returns an error", int(ph), hosts)
		}
		k.within(fmt.Sprintf("Connect_Host of phase %d", int(ph)), hosts, baseHosts)
		baseLimits, baseLimitsErr := base.LimitsFor(ph)
		limits, limitsErr := n.LimitsFor(ph)
		if baseLimitsErr != nil && limitsErr == nil {
			k.fatalf("LimitsFor(phase %d) = %+v, nil; the base returns an error", int(ph), limits)
		}
		if limits.WriteBudgetBytes > baseLimits.WriteBudgetBytes || limits.SessionSeconds > baseLimits.SessionSeconds {
			k.fatalf("LimitsFor(phase %d) = %+v is above the base's %+v", int(ph), limits, baseLimits)
		}
		if pi < propdfcValid {
			c.connect[pi] += len(hosts)
			c.limits[pi]++
		}
	}

	k.checkMCP(c, base, n)
}

// checkMCP requires every MCP server of n to be a server of base with the same URL and Credential_Reference and a
// subset of its tools, and every (server, tool) that n allows to be allowed by base. The probes are every server name
// of base, the empty name and one no server has, against every tool of every server of base, the empty tool, "*" and
// a tool no server lists, so a tool allowed by another server is probed too.
func (k *propnnwCase) checkMCP(c *propnnwCounts, base, n Permit) {
	baseServers := base.MCPServers()
	var tools []string
	servers := []string{"", propdfcMissName}
	for _, s := range baseServers {
		servers = append(servers, s.Name)
		tools = append(tools, s.Tools...)
	}
	tools = append(tools, "", "*", "gp-not-a-tool")

	for _, ns := range n.MCPServers() {
		bs, ok := base.MCPServer(ns.Name)
		if !ok {
			k.fatalf("the narrowed Permit has MCP server %q, which the base does not", ns.Name)
		}
		if ns.URL != bs.URL || ns.Credential != bs.Credential {
			k.fatalf("the narrowed Permit has MCP server %+v, which differs from the base's %+v in URL or credential", ns, bs)
		}
		k.within(fmt.Sprintf("tool of MCP server %q", ns.Name), ns.Tools, bs.Tools)
		c.mcpTools += len(ns.Tools)
	}
	for _, server := range servers {
		for _, tool := range tools {
			if !n.MCPToolAllowed(server, tool) {
				continue
			}
			if !base.MCPToolAllowed(server, tool) {
				k.fatalf("the narrowed Permit allows tool %q of MCP server %q, which the base does not", tool, server)
			}
			c.mcpToolsAllowed++
		}
	}
}

// requireZero fails unless p is the Zero_Permit, checked with Equal and, so that a broken Equal cannot hide a widened
// Permit, through every getter and the phase table.
func (k *propnnwCase) requireZero(p Permit) {
	var left []string
	add := func(what string, n int) {
		if n != 0 {
			left = append(left, fmt.Sprintf("%d %s", n, what))
		}
	}
	add("registry routes", len(p.RegistryRoutes()))
	add("provider routes", len(p.ProviderRoutes()))
	add("agents", len(p.Agents()))
	add("MCP servers", len(p.MCPServers()))
	add("package outputs", len(p.PackageOutputNames()))
	add("phase tables", len(p.phases))
	for _, ph := range propdfcPhases[:propdfcValid] {
		hosts, err := p.ConnectHosts(ph)
		if err != nil {
			k.fatalf("ConnectHosts(phase %d) on a Narrow error result: %v", int(ph), err)
		}
		add(fmt.Sprintf("Connect_Hosts of phase %d", int(ph)), len(hosts))
		add(fmt.Sprintf("exact canaries of phase %d", int(ph)), len(p.ExactCanaries(ph)))
	}
	if len(left) > 0 || !p.Equal(Permit{}) {
		k.fatalf("a rejected airlock.toml returned a Permit that is not the Zero_Permit (left over: %s; Equal to the Zero_Permit: %v)",
			strings.Join(left, ", "), p.Equal(Permit{}))
	}
}

// Feature: policy-and-capfs, Property 24: Narrowing never widens. For any base Permit and any Airlock_Toml the
// Narrower accepts, the narrowed Permit's Connect_Hosts, registries, Registry_Routes, providers, Provider_Routes,
// Agent_Names, MCP servers and each server's tool allowlist are each a subset of the base's, the narrowed Decider
// returns Allow only where the base Decider returns Allow (over all Phases, Ops and paths, including paths the
// Canonicalizer rejects), and returns Canary wherever the base returns Canary.
//
// Each check draws a base Permit and an accepted document, narrows, and asks both Permits the questions listed at
// the top of this file. It then draws a rejected document and requires an error wrapping ErrInvalidAirlockToml and
// the Zero_Permit. The run fails if it never accepted a non-empty document (Requirement 21.10), a keyless one, an
// empty list or a mix of a listed and an absent category; never rejected a document, or never rejected an unknown
// name, a duplicate or an unknown key; never narrowed a Permit to fewer registries, agents or providers; never asked
// Decide about a rejected path or an invalid Phase or Op; or never saw the base answer Deny, Allow or Canary, allow a
// write, or deny a read by a rule (Requirement 22.7).
//
// **Validates: Requirements 14.7, 14.8, 21.1, 21.10**
func TestPropNarrowNoWiden(t *testing.T) {
	var c propnnwCounts
	var seen gpFeatureCounts
	rapid.Check(t, func(rt *rapid.T) {
		b := genAirlockBase().Draw(rt, "base")
		seen.add(b.Model.features())
		c.checks++
		k := &propnnwCase{rt: rt, base: b}

		// An accepted document.
		a := genAirlockAccepted(b.Permit).Draw(rt, "accepted")
		k.kind, k.doc = "accepted", a.Doc
		n, err := Narrow(b.Permit, a.Doc)
		if err != nil {
			k.fatalf("Narrow rejected a generated document: %v", err)
		}
		baseD, err := b.Permit.Decider()
		if err != nil {
			k.fatalf("Decider of the base Permit: %v", err)
		}
		narrowD, err := n.Decider()
		if err != nil {
			k.fatalf("Decider of the narrowed Permit: %v", err)
		}
		k.checkDecide(&c, baseD, narrowD, propnnwPaths(rt, b.Model), propnnwDrawOps(rt))
		k.checkSurface(&c, b.Permit, n, a.Sel)

		c.accepted++
		listed, absent, empty := 0, 0, false
		for cat := range numGACategories {
			switch a.Kinds[cat] {
			case gaSelAbsent:
				absent++
			case gaSelEmpty:
				listed++
				empty = true
			default:
				listed++
			}
			if len(gaBaseNames(n, cat)) < len(gaBaseNames(b.Permit, cat)) {
				c.smaller[cat]++
			}
		}
		switch {
		case listed == 0:
			c.keyless++
		case absent > 0:
			c.nonEmpty++
			c.mixedAbsent++
		default:
			c.nonEmpty++
		}
		if empty {
			c.emptyList++
		}
		if smallerThanBase(b.Permit, n) {
			c.anySmaller++
		}

		// A rejected document.
		r := genAirlockRejected(b.Permit).Draw(rt, "rejected")
		k.kind, k.doc = "rejected", r.Doc
		bad, err := Narrow(b.Permit, r.Doc)
		if !errors.Is(err, ErrInvalidAirlockToml) {
			k.fatalf("%v: Narrow = %v; want an error wrapping ErrInvalidAirlockToml", r.Kind, err)
		}
		k.requireZero(bad)
		c.rejected++
		c.rejectKinds[r.Kind]++
	})
	if t.Failed() {
		return
	}
	t.Logf("%s", c.summary())
	c.require(t)
	// Requirement 21.1: the base Permits must have included each Writable_Pattern that covers a built-in protection.
	seen.requireReached(t, gpProtectFeatures...)
}

// smallerThanBase reports whether n has fewer registries, agents or providers than base.
func smallerThanBase(base, n Permit) bool {
	for cat := range numGACategories {
		if len(gaBaseNames(n, cat)) < len(gaBaseNames(base, cat)) {
			return true
		}
	}
	return false
}

// TestPropNarrowNoWidenOrder pins the order propnnwWhyWider applies, so a change to it cannot make Property 24 pass
// on a wider answer: only (Deny, Deny), (Allow, Allow), (Allow, Deny) and (Canary, Canary) are accepted.
func TestPropNarrowNoWidenOrder(t *testing.T) {
	ok := map[[2]Verdict]bool{{Deny, Deny}: true, {Allow, Allow}: true, {Allow, Deny}: true, {Canary, Canary}: true}
	for _, base := range []Verdict{Deny, Allow, Canary, Verdict(3), Verdict(-1)} {
		for _, got := range []Verdict{Deny, Allow, Canary, Verdict(3), Verdict(-1)} {
			if why := propnnwWhyWider(base, got); (why == "") != ok[[2]Verdict{base, got}] {
				t.Errorf("propnnwWhyWider(%s, %s) = %q; accepted pairs are (Deny, Deny), (Allow, Allow), (Allow, Deny), (Canary, Canary)",
					propladVerdictName(base), propladVerdictName(got), why)
			}
		}
	}
}
