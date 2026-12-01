package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// Property 27 draws a base Permit (genAirlockBase, as Properties 24 and 26 do), two accepted airlock.toml documents
// and a rejected one, narrows the base with each, and requires the base to answer exactly what it answered before the
// first call. The expectation is Requirement 14.11 restated here, and does not come from narrow.go: Narrow leaves its
// base equal to a deep copy taken before the call, whether it returns an error or not, and later changes to the
// returned Permit do not change the base.
//
// Before any call, test code takes three independent records of the base (propnnmCase.freeze):
//
//   - snapshot: a second Parse of the document the base was parsed from. The base is never compared with a Permit that
//     any call has changed: the snapshot is narrowed only to make the expected results below, and is required to be
//     Equal to the base, which no call has touched yet, right after each such narrowing;
//   - the printed bytes of the base, the getter results of propdfcCollect (deep-copied by test code, so that a getter
//     returning the Permit's own storage cannot move the record along with the Permit), the source text of every
//     Writable, Deny and Canary pattern and the CanaryAction of each phase;
//   - the Decide verdict of a Decider built from the base, for the paths of propnpvPaths (git, airlock, canary-shaped,
//     instances of the base's own patterns, and a case or normalization variant), each in one valid Phase (the one
//     whose rules it instantiates, else a drawn one), with the Op whose verdict a change to the rule behind the path
//     would move (propnnmOpFor). The compiled form of a pattern is compared by neither Equal nor the printed form,
//     so this is the record that sees a change to it.
//
// The printed bytes are those of render, which Print returns unchanged once it has re-parsed them. Print's re-parse
// and Equal check (Requirement 4) cost as much as a Parse of the whole document and are not what Requirement 14.11 is
// about, so this property does not pay for them after each call; Property 26 makes the same choice.
//
// After a call the base must be Equal to the snapshot in both directions. A full recheck (propnnmCase.requireFull) asks
// the base every question of the second and third record again, with a Decider built after the call, and requires the
// recorded answers. It runs after the first accepted narrowing and after the overwrite below; an Equal-only recheck
// runs after every other call, so a failure names the call that changed the base.
//
// Sequence per check:
//
//  1. Narrow the base with the first accepted document. The result is Permit_Equal to a narrowing of the snapshot, a
//     fresh Parse of the base's document, and the base is unchanged.
//  2. Narrow the base with a rejected document (genAirlockRejected). It returns an error wrapping ErrInvalidAirlockToml,
//     and the base is unchanged.
//  3. Narrow the base with a second accepted document, which often selects different entries. The result equals a
//     narrowing of the snapshot, not a blend with the first result, and the first result still equals its own. The
//     base is unchanged.
//  4. Overwrite everything both results hold (propnnmCase.scribble): every value their getters return, which are
//     copies, and then what each Permit holds itself through its unexported fields: every element of each list up to
//     the capacity of its slice, every registry route, every nested MCP Tools slice, every pattern, every
//     Canary_Action and limit, and the phase map. A result that shares a slice, map or pointer target with the base
//     writes through to it. The base is unchanged.
//
// A run that never reached one of the cases below fails (Requirements 21.10, 22.7); see propnnmCounts.require. Each
// category must have lost an entry in an accepted document, or a Narrow that shares only that category's storage and
// filters it in place would pass.

// propnnmRuleKinds name the three pattern lists propnpvRules returns.
var propnnmRuleKinds = [3]string{"Writable_Patterns", "Deny_Patterns", "Canary_Patterns"}

// propnnmAnswers is everything the base Permit answers for the check, other than Equal.
type propnnmAnswers struct {
	printed  []byte
	res      propdfcResults
	rules    [propdfcValid][3][]string // per valid Phase, in propnnmRuleKinds order
	actions  []CanaryAction            // per phase of propdfcPhases
	verdicts []Verdict                 // per query of propnnmFrozen
}

// propnnmFrozen is what the base Permit was and answered before any Narrow call.
type propnnmFrozen struct {
	snapshot Permit // an independent Parse of the base's document
	names    []string
	queries  []propnpvQuery
	want     propnnmAnswers
}

// ask puts every question of the check to p, with a Decider built from p now.
func (f *propnnmFrozen) ask(p Permit) (propnnmAnswers, error) {
	var a propnnmAnswers
	var err error
	if a.printed, err = render(p); err != nil {
		return a, fmt.Errorf("render: %w", err)
	}
	d, err := p.Decider()
	if err != nil {
		return a, fmt.Errorf("Decider: %w", err)
	}
	a.res = propdfcCollect(p, f.names)
	for pi, ph := range propdfcPhases[:propdfcValid] {
		w, dn, c := propnpvRules(p, ph)
		a.rules[pi] = [3][]string{w, dn, c}
	}
	for _, ph := range propdfcPhases {
		a.actions = append(a.actions, p.CanaryAction(ph))
	}
	a.verdicts = propnpvAnswers(d, f.queries)
	return a, nil
}

// diff returns "" when a holds the recorded answers, else a description of the first one that differs.
func (f *propnnmFrozen) diff(a propnnmAnswers) string {
	want := f.want
	if !bytes.Equal(a.printed, want.printed) {
		return fmt.Sprintf("the printed form changed\n--- before (first %d bytes) ---\n%s\n--- after (first %d bytes) ---\n%s",
			propnnwShown, want.printed[:min(len(want.printed), propnnwShown)], propnnwShown, a.printed[:min(len(a.printed), propnnwShown)])
	}
	if msg := a.res.diff(want.res); msg != "" {
		return "a getter changed: " + msg
	}
	for pi := range propdfcValid {
		for k, kind := range propnnmRuleKinds {
			if !slices.Equal(a.rules[pi][k], want.rules[pi][k]) {
				return fmt.Sprintf("%s of phase %d are %q; they were %q", kind, int(propdfcPhases[pi]), a.rules[pi][k], want.rules[pi][k])
			}
		}
	}
	for i, ph := range propdfcPhases {
		if a.actions[i] != want.actions[i] {
			return fmt.Sprintf("CanaryAction(phase %d) = %d; it was %d", int(ph), int(a.actions[i]), int(want.actions[i]))
		}
	}
	for i, q := range f.queries {
		if a.verdicts[i] != want.verdicts[i] {
			return fmt.Sprintf("Decide(phase %d, %s, %q) = %s; it was %s (%s path)", int(q.ph), propnnwOpName(q.op), q.path,
				propladVerdictName(a.verdicts[i]), propladVerdictName(want.verdicts[i]), propnpvPathTagNames[q.tag])
		}
	}
	return ""
}

// propnnmCounts is what a run reached.
type propnnmCounts struct {
	checks   int // base Permits drawn
	accepted int // accepted documents Narrow was given
	rejected int // rejected documents Narrow was given and refused

	dropped     [numGACategories]int // accepted documents after which the result had fewer entries in the category
	anyDropped  int
	pairsDiffer int // checks whose two accepted documents gave results that are not Permit_Equal

	overwritten int // results whose getter results and unexported storage were overwritten
	// What the overwritten results held, so that the overwrite reached it.
	tools, registryRoutes, providerRoutes, agents, patterns, actions int

	fullChecks, verdicts int // full rechecks of the base, and the Decide answers compared in them
	allowed, canaries    int // recorded Decide answers that were Allow and Canary
}

// addAccepted records that an accepted document narrowed base to n.
func (c *propnnmCounts) addAccepted(base, n Permit) {
	c.accepted++
	for cat := range numGACategories {
		if len(gaBaseNames(n, cat)) < len(gaBaseNames(base, cat)) {
			c.dropped[cat]++
		}
	}
	if smallerThanBase(base, n) {
		c.anyDropped++
	}
}

// addOverwritten records what the result n held when its storage was overwritten.
func (c *propnnmCounts) addOverwritten(n Permit) {
	c.overwritten++
	for _, f := range []struct {
		ok bool
		n  *int
	}{
		{slices.ContainsFunc(n.mcp, func(m MCPServer) bool { return len(m.Tools) > 0 }), &c.tools},
		{slices.ContainsFunc(n.registries, func(r registry) bool { return len(r.routes) > 0 }), &c.registryRoutes},
		{len(n.providers) > 0, &c.providerRoutes},
		{len(n.agents) > 0, &c.agents},
		{propnnmAnyPatterns(n), &c.patterns},
		{propnnmAnyAction(n), &c.actions},
	} {
		if f.ok {
			*f.n++
		}
	}
}

func propnnmAnyPatterns(p Permit) bool {
	for _, r := range p.phases {
		if len(r.writable)+len(r.deny)+len(r.canaries) > 0 {
			return true
		}
	}
	return false
}

func propnnmAnyAction(p Permit) bool {
	for _, r := range p.phases {
		if r.canaryAction != nil {
			return true
		}
	}
	return false
}

// require fails t for every case the run did not reach.
func (c *propnnmCounts) require(t testing.TB) {
	t.Helper()
	need := func(n int, what string) {
		t.Helper()
		if n == 0 {
			t.Errorf("the run reached no %s", what)
		}
	}
	need(c.accepted, "accepted airlock.toml")
	need(c.rejected, "rejected airlock.toml")
	for cat := range numGACategories {
		need(c.dropped[cat], fmt.Sprintf("accepted airlock.toml after which the result had fewer %v than the base", cat))
	}
	need(c.anyDropped, "accepted airlock.toml after which the result was smaller than the base")
	need(c.pairsDiffer, "pair of accepted documents whose results differ")
	need(c.overwritten, "result whose getter results and storage were overwritten")
	need(c.tools, "overwritten result with a non-empty MCP tool allowlist")
	need(c.registryRoutes, "overwritten result with a registry route")
	need(c.providerRoutes, "overwritten result with a provider route")
	need(c.agents, "overwritten result with an Agent_Name")
	need(c.patterns, "overwritten result with a path pattern")
	need(c.actions, "overwritten result with a Canary_Action set")
	need(c.verdicts, "Decide comparison of the base after a call")
	need(c.allowed, "recorded Decide answer of Allow")
	need(c.canaries, "recorded Decide answer of Canary")
}

func (c *propnnmCounts) summary() string {
	return fmt.Sprintf("%d base Permits; accepted documents %d (result with fewer registries %d, agents %d, providers %d, any %d; "+
		"%d pairs with different results); rejected documents %d; overwritten results %d (with MCP tools %d, registry routes %d, "+
		"provider routes %d, agents %d, patterns %d, Canary_Action %d); %d full rechecks with %d Decide answers compared (recorded: %d Allow, %d Canary)",
		c.checks, c.accepted, c.dropped[gaRegistries], c.dropped[gaAgents], c.dropped[gaProviders], c.anyDropped, c.pairsDiffer,
		c.rejected, c.overwritten, c.tools, c.registryRoutes, c.providerRoutes, c.agents, c.patterns, c.actions,
		c.fullChecks, c.verdicts, c.allowed, c.canaries)
}

// propnnmCase is one base Permit and what it answered before the first call.
type propnnmCase struct {
	propnnwCase
	c  *propnnmCounts
	fz *propnnmFrozen
}

// propnnmOpFor returns the Op of ops (read, write, Link or Mknod) that a path of the given tag is asked with: the one
// whose verdict a change to the rule behind the path would move. Removing a Writable_Pattern turns a write to one of its
// instances from Allow to Deny, so those are asked with a write. Removing a Deny_Pattern turns a read of an instance
// from Deny to Allow, and removing a Canary_Pattern turns a read from the decoy to Allow, so the rest are asked with a
// read. The git and airlock paths are asked with a write, which both protections deny.
func propnnmOpFor(tag propnpvPathTag, ops []Op) Op {
	switch tag {
	case propnpvTagWritable, propnpvTagGit, propnpvTagAirlock:
		return ops[1]
	default:
		return ops[0]
	}
}

// freeze records the base's answers before any call, and the Decide queries they are made to.
func (k *propnnmCase) freeze() {
	b := k.base
	f := &propnnmFrozen{snapshot: gpMustParse(k.rt, b.Doc), names: propdfcLookupNames(b.Permit)}
	ops := propnnwDrawOps(k.rt)
	for _, p := range propnpvPaths(k.rt, b.Model) {
		ph := p.phase
		if ph == PhaseInvalid {
			ph = rapid.SampledFrom(propdfcPhases[:propdfcValid]).Draw(k.rt, "phase")
		}
		f.queries = append(f.queries, propnpvQuery{ph: ph, op: propnnmOpFor(p.tag, ops), path: p.path, tag: p.tag, live: true})
	}
	want, err := f.ask(b.Permit)
	if err != nil {
		k.fatalf("the base Permit cannot be asked before the first call: %v", err)
	}
	want.res = want.res.clone()
	f.want = want
	k.fz = f
	if !b.Permit.Equal(f.snapshot) || !f.snapshot.Equal(b.Permit) {
		k.fatalf("a second Parse of the base's document is not Permit_Equal to the base before any call")
	}
	for _, v := range want.verdicts {
		switch v {
		case Allow:
			k.c.allowed++
		case Canary:
			k.c.canaries++
		}
	}
}

// requireUnchanged fails unless the base is still Permit_Equal to the snapshot, in both directions. stage says which
// call has just returned.
func (k *propnnmCase) requireUnchanged(stage string) {
	base, snap := k.base.Permit, k.fz.snapshot
	if !base.Equal(snap) || !snap.Equal(base) {
		k.fatalf("the base Permit is not Permit_Equal to the copy taken before the call, %s (Requirement 14.11; Equal %v, reversed %v)",
			stage, base.Equal(snap), snap.Equal(base))
	}
}

// requireFull is requireUnchanged and then every other question of the check, put to the base again.
func (k *propnnmCase) requireFull(stage string) {
	k.requireUnchanged(stage)
	got, err := k.fz.ask(k.base.Permit)
	if err != nil {
		k.fatalf("the base Permit cannot be asked, %s (Requirement 14.11): %v", stage, err)
	}
	if msg := k.fz.diff(got); msg != "" {
		k.fatalf("the base Permit answers differently, %s (Requirement 14.11): %s", stage, msg)
	}
	k.c.fullChecks++
	k.c.verdicts += len(k.fz.queries)
}

// propnnmExpected is what a narrowing must give: the result of narrowing the snapshot, and what its getters return.
type propnnmExpected struct {
	p   Permit
	res propdfcResults
}

// expect narrows the snapshot, a fresh Parse of the base's document, with the accepted document doc. No call has
// touched the base yet, so it is the reference for the snapshot: Narrow must leave its argument Equal to it.
func (k *propnnmCase) expect(kind string, doc []byte) propnnmExpected {
	k.kind, k.doc = kind, doc
	n, err := Narrow(k.fz.snapshot, doc)
	if err != nil {
		k.fatalf("Narrow rejected a generated document given a fresh Parse of the base: %v", err)
	}
	if snap, base := k.fz.snapshot, k.base.Permit; !snap.Equal(base) || !base.Equal(snap) {
		k.fatalf("Narrow changed the Permit it was given, a fresh Parse of the base's document, which is no longer Permit_Equal to the base (Requirement 14.11)")
	}
	return propnnmExpected{n, propdfcCollect(n, k.fz.names)}
}

// narrow narrows the base with the accepted document doc.
func (k *propnnmCase) narrow(kind string, doc []byte) Permit {
	k.kind, k.doc = kind, doc
	n, err := Narrow(k.base.Permit, doc)
	if err != nil {
		k.fatalf("Narrow rejected a generated document: %v", err)
	}
	return n
}

// requireSame fails unless got is Permit_Equal to the expected result in both directions and returns the same
// getter results, which do not depend on Equal. what names got.
func (k *propnnmCase) requireSame(what string, got Permit, want propnnmExpected) {
	if !got.Equal(want.p) || !want.p.Equal(got) {
		k.fatalf("%s is not Permit_Equal to a narrowing of a fresh Parse of the base (Requirement 14.11; Equal %v, reversed %v)\n--- got (printed) ---\n%s\n--- want (printed) ---\n%s",
			what, got.Equal(want.p), want.p.Equal(got), propnidShown(got), propnidShown(want.p))
	}
	if msg := propdfcCollect(got, k.fz.names).diff(want.res); msg != "" {
		k.fatalf("%s gives different getter results from a narrowing of a fresh Parse of the base (Requirement 14.11): %s", what, msg)
	}
}

// scribble overwrites what the result n gives out and holds, and counts what it held.
func (k *propnnmCase) scribble(n Permit) {
	k.c.addOverwritten(n)
	r := propdfcCollect(n, k.fz.names)
	r.mutate()
	propnnmScribble(n)
}

// propnnmScribble overwrites, through p's unexported fields, everything p holds that can be shared with another
// Permit: each element of every list up to the capacity of its slice, the routes of each registry and the Tools of
// each MCP server (through propdfcResults.mutate, which does that for the same types in a getter result), each
// pattern as a whole, each Canary_Action through its pointer, each phase's limits and the phase map. A Permit built
// by clone shares nothing, so p is then garbage and the Permit it was narrowed from is untouched. A pattern's
// compiled components are shared by design (Permit.clone) and are replaced, never written into.
func propnnmScribble(p Permit) {
	flat := propdfcResults{pkgOut: p.pkgOut, agents: p.agents, providers: p.providers, mcps: p.mcp}
	flat.mutate()
	propdfcMark(p.connect, "connect")
	regs := p.registries[:cap(p.registries)]
	for i := range regs {
		routes := propdfcResults{registry: regs[i].routes}
		routes.mutate()
		regs[i].name, regs[i].credential = fmt.Sprintf("propnnm-registry%d", i), "propnnm-credential"
	}
	for ph, r := range p.phases {
		for _, list := range [][]pattern{r.writable, r.deny, r.canaries} {
			full := list[:cap(list)]
			for i := range full {
				full[i] = pattern{src: fmt.Sprintf("propnnm-pattern%d", i)}
			}
		}
		propdfcMark(r.connect, "phase-connect")
		if r.canaryAction != nil {
			*r.canaryAction = CanaryAction(-1)
		}
		for f := range r.limits.present {
			r.limits.present[f] = !r.limits.present[f]
			r.limits.val[f] = -1
		}
		p.phases[ph] = r
	}
	if p.phases != nil {
		for ph := range p.phases {
			delete(p.phases, ph)
		}
		p.phases[Phase(-42)] = phaseRules{}
	}
}

// Feature: policy-and-capfs, Property 27: Narrowing does not mutate the base. For any base Permit and Airlock_Toml,
// the Narrower leaves the base Permit equal to a deep copy taken before the call (whether it returns an error or not),
// and later changes to the returned Permit do not change the base.
//
// Each check draws a base Permit, two accepted documents and a rejected one, records the base's answers
// (propnnmCase.freeze), narrows the base with each document, and overwrites everything the two results hold. After each
// call the base must be Permit_Equal to an independent Parse of its document, and after the first accepted narrowing and
// after the overwrite its printed bytes, getter results, path rules, Canary_Actions and Decide verdicts must be the
// recorded ones. The results must equal narrowings of that Parse. The run fails if it never accepted or rejected a
// document; never narrowed to fewer registries, agents or providers; never saw two accepted documents with different
// results; never overwrote a result that held an MCP tool allowlist, a registry route, a provider route, an
// Agent_Name, a path pattern or a Canary_Action; or never recorded an Allow or a decoy verdict (Requirement 22.7).
//
// **Validates: Requirements 14.11**
func TestPropNarrowNoMutation(t *testing.T) {
	var c propnnmCounts
	rapid.Check(t, func(rt *rapid.T) {
		b := genAirlockBase().Draw(rt, "base")
		a1 := genAirlockAccepted(b.Permit).Draw(rt, "accepted")
		a2 := genAirlockAccepted(b.Permit).Draw(rt, "acceptedAgain")
		rej := genAirlockRejected(b.Permit).Draw(rt, "rejected")
		c.checks++
		k := &propnnmCase{propnnwCase: propnnwCase{rt: rt, base: b, kind: "(none yet)"}, c: &c}
		k.freeze()

		// What each narrowing must give, made without the base and in the opposite order to the calls below, so that a
		// Narrow whose result depends on the call before it does not agree with itself.
		want2 := k.expect("second accepted", a2.Doc)
		want1 := k.expect("first accepted", a1.Doc)
		c.addAccepted(k.fz.snapshot, want1.p)
		c.addAccepted(k.fz.snapshot, want2.p)
		if !want1.p.Equal(want2.p) {
			c.pairsDiffer++
		}

		// 1. The first accepted document.
		n1 := k.narrow("first accepted", a1.Doc)
		k.requireSame("the result of the first accepted document", n1, want1)
		k.requireFull("after Narrow with the first accepted document")

		// 2. A rejected document.
		k.kind, k.doc = "rejected", rej.Doc
		if _, err := Narrow(b.Permit, rej.Doc); !errors.Is(err, ErrInvalidAirlockToml) {
			k.fatalf("%v: Narrow = %v; want an error wrapping ErrInvalidAirlockToml", rej.Kind, err)
		}
		c.rejected++
		k.requireUnchanged("after Narrow rejected a document")

		// 3. The second accepted document, narrowed after the first and the rejected one.
		n2 := k.narrow("second accepted", a2.Doc)
		k.requireSame("the result of the second accepted document", n2, want2)
		k.requireSame("the result of the first accepted document, after the second narrowing", n1, want1)
		k.requireUnchanged("after Narrow with the second accepted document")

		// 4. Overwrite everything both results hold.
		k.scribble(n1)
		k.scribble(n2)
		k.requireFull("after overwriting everything the two results hold")
	})
	if t.Failed() {
		return
	}
	t.Logf("%s", c.summary())
	c.require(t)
}
