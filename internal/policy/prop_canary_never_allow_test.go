package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// Property 17 asks about paths that a Canary_Pattern of the phase Covers. The expectation below comes from
// Requirements 9.1, 9.2 and 9.4 and from rules (a) to (d) of Requirement 10.6, not from decide.go:
//
//   - a read-class Op (Lookup, Read, Readlink) on a path that is not a Hidden_Path gives Canary (9.1);
//   - a write-class Op, Link or Mknod gives Deny (9.2, and rules (b) to (d));
//   - a Hidden_Path gives Deny for every Op (rule (a), Requirement 8.2). Requirement 9.1 leaves Hidden_Paths out of
//     its Canary clause, so a read of a canary-covered Hidden_Path is Deny, never Canary;
//   - no Op gives Allow, and only a read-class Op gives Canary (9.4), whatever the Writable_Patterns and
//     Deny_Patterns of the phase say (9.3).
//
// Pattern coverage and the Op classes are restated here, as in prop_builtin_protections_test.go, whose independent
// backtracking matcher (propbipCovers, propbipAnyCovers), instantiator (propbipInstantiate) and model accessor
// (propbipRules) this file reuses. Nothing here calls pattern.go or decide.go except through Decide itself.

// propcnaClass is the class of an Op in Requirements 8 and 9.
type propcnaClass int

const (
	propcnaRead  propcnaClass = iota // Lookup, Read, Readlink
	propcnaWrite                     // Write, Create, Remove, Rename, Symlink, SetAttr
	propcnaNever                     // Link, Mknod

	numPropcnaClasses
)

var propcnaClassNames = [numPropcnaClasses]string{propcnaRead: "read-class", propcnaWrite: "write-class", propcnaNever: "Link/Mknod"}

// propcnaOps are the defined Ops, written out here rather than derived from Op.class, so a change to the
// classification cannot shrink what the property checks.
var propcnaOps = []struct {
	op    Op
	class propcnaClass
	name  string
}{
	{OpLookup, propcnaRead, "Lookup"}, {OpRead, propcnaRead, "Read"}, {OpReadlink, propcnaRead, "Readlink"},
	{OpWrite, propcnaWrite, "Write"}, {OpCreate, propcnaWrite, "Create"}, {OpRemove, propcnaWrite, "Remove"},
	{OpRename, propcnaWrite, "Rename"}, {OpSymlink, propcnaWrite, "Symlink"}, {OpSetAttr, propcnaWrite, "SetAttr"},
	{OpLink, propcnaNever, "Link"}, {OpMknod, propcnaNever, "Mknod"},
}

// propcnaPhases are both valid phases; a phase's position here is its index in the counters.
var (
	propcnaPhases     = []Phase{PkgInstall, AgentCode}
	propcnaPhaseNames = [2]string{"pkg:install", "agent:code"}
)

// propcnaWant is the Verdict Requirements 9 and 10.6 give an Op of class on a path that a Canary_Pattern of the phase
// Covers, accepted by the Canonicalizer, where hidden says the path is covered by .airlock.
func propcnaWant(class propcnaClass, hidden bool) Verdict {
	if class == propcnaRead && !hidden {
		return Canary
	}
	return Deny
}

func propcnaVerdictName(v Verdict) string {
	switch v {
	case Deny:
		return "Deny"
	case Allow:
		return "Allow"
	case Canary:
		return "Canary"
	default:
		return fmt.Sprintf("Verdict(%d)", int(v))
	}
}

// propcnaSrc says where a checked path came from.
type propcnaSrc int

const (
	propcnaSrcExact  propcnaSrc = iota // an instance of an Exact_Canary of the phase (no '*')
	propcnaSrcWild                     // an instance of a wildcard Canary_Pattern of the phase
	propcnaSrcShaped                   // an anchor or a path from genGitPath, genAirlockPath or genCanaryPath

	numPropcnaSrcs
)

var propcnaSrcNames = [numPropcnaSrcs]string{propcnaSrcExact: "exact canary", propcnaSrcWild: "wildcard canary", propcnaSrcShaped: "anchor or shaped"}

// propcnaPath is a path to check, the path it is a variant of (equal to raw if it is not one), and where it came from.
type propcnaPath struct {
	raw, base string
	src       propcnaSrc
}

// Pattern pools. Every pattern is already in Canonical_Form, as Parse requires; "caf\u00e9" is a precomposed é.
var (
	// propcnaOrdinaryExact and propcnaOrdinaryWild name neither .git nor .airlock. Every attacking permit gets one of
	// each in both phases, so every check reaches exact and wildcard canaries in both phases.
	propcnaOrdinaryExact = []string{".env", "config/.env.local", "caf\u00e9/.env", "sub/dir/.npmrc"}
	propcnaOrdinaryWild  = []string{"**/.env", "**/.env.*", ".env.*", "*.pem", "secrets/**", "caf\u00e9/*", "config/*/credentials"}

	// propcnaExtraCanaries reach Protected_Paths and Hidden_Paths. "**/.git" and "**/.airlock" cover only nested
	// paths, which no built-in protection covers (D-23), so for those a canary is the only thing between a write
	// and Allow.
	propcnaExtraCanaries = []string{".git/canary", ".airlock/key", ".git/**", ".airlock/**", "**/.git", "**/.airlock", ".git", ".airlock"}

	// propcnaCoreAnchors are checked in every check: the root, a path under .git and a Hidden_Path.
	propcnaCoreAnchors = []string{"", ".git/hooks/pre-commit", ".airlock/state"}
	// propcnaAnchors are drawn from, 2 to 4 per check.
	propcnaAnchors = []string{
		".env", "sub/.env", ".env.local", "config/.env.local", ".git", ".airlock", ".gitignore", "caf\u00e9/.env",
		"secrets/key.pem", "sub/.git/config", "sub/dir/.npmrc", "x/.airlock",
	}
)

// propcnaBothPhases returns a clone of m with a table for each valid phase.
func propcnaBothPhases(m gpDoc) gpDoc {
	c := m.clone()
	for _, name := range gpPhaseNames {
		if !slices.ContainsFunc(c.Phases, func(p gpPhase) bool { return p.Name == name }) {
			c.Phases = append(c.Phases, gpPhase{Name: name})
		}
	}
	return c
}

// propcnaAppendNew appends each of add that list does not already hold.
func propcnaAppendNew(list []string, add ...string) []string {
	for _, a := range add {
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	return list
}

// propcnaOverlap is the attacking permit. It keeps whatever m has, including the Writable_Patterns .git, .git/**, **
// and .airlock that genPermitDocProtected adds, and gives both phases an exact and a wildcard canary plus 0 to 3 of
// propcnaExtraCanaries. Every canary of a phase is then also one of its Writable_Patterns, "**" is added to them on a
// draw, and the Deny_Patterns get the canaries or "**" on a draw, so the canaries overlap writable and deny patterns
// (Requirement 9.3).
func propcnaOverlap(rt *rapid.T, m gpDoc) gpDoc {
	c := propcnaBothPhases(m)
	for i := range c.Phases {
		ph := &c.Phases[i]
		ph.Canaries = propcnaAppendNew(ph.Canaries,
			rapid.SampledFrom(propcnaOrdinaryExact).Draw(rt, "exactCanary"),
			rapid.SampledFrom(propcnaOrdinaryWild).Draw(rt, "wildCanary"))
		ph.Canaries = propcnaAppendNew(ph.Canaries,
			rapid.SliceOfNDistinct(rapid.SampledFrom(propcnaExtraCanaries), 0, 3, rapid.ID[string]).Draw(rt, "extraCanaries")...)
		ph.Writable = propcnaAppendNew(ph.Writable, ph.Canaries...)
		if rapid.Bool().Draw(rt, "writableAll") {
			ph.Writable = propcnaAppendNew(ph.Writable, "**")
		}
		switch rapid.IntRange(0, 2).Draw(rt, "denyMode") {
		case 1:
			ph.Deny = propcnaAppendNew(ph.Deny, ph.Canaries...)
		case 2:
			ph.Deny = propcnaAppendNew(ph.Deny, "**")
		}
	}
	return c
}

// propcnaCanaryAll makes "**" the only canary and a Writable_Pattern of both phases, with Deny_Pattern "**" on a draw,
// so every path the Canonicalizer accepts is canary-covered: the root, .git paths and Hidden_Paths too.
func propcnaCanaryAll(rt *rapid.T, m gpDoc) gpDoc {
	c := propcnaBothPhases(m)
	for i := range c.Phases {
		ph := &c.Phases[i]
		ph.Canaries = []string{"**"}
		ph.Writable = []string{"**"}
		ph.Deny = nil
		if rapid.Bool().Draw(rt, "denyAll") {
			ph.Deny = []string{"**"}
		}
	}
	return c
}

// propcnaSubject is one Permit under test with the model it was rendered from and its Decider.
type propcnaSubject struct {
	name  string
	model gpDoc
	doc   []byte
	d     *Decider
}

func propcnaBuild(rt *rapid.T, name string, m gpDoc) propcnaSubject {
	doc := gpBuild(m).Doc
	d, err := gpMustParse(rt, doc).Decider()
	if err != nil || d == nil {
		rt.Fatalf("%s permit: Decider() = %v, %v\n--- document ---\n%s--- end ---", name, d, err, doc)
	}
	return propcnaSubject{name: name, model: m, doc: doc, d: d}
}

// propcnaForms returns base, its full-uppercase form, its NFD form and one drawn variantOf sequence, without
// duplicates, each remembering base.
func propcnaForms(rt *rapid.T, base string, src propcnaSrc) []propcnaPath {
	var out []propcnaPath
	for _, raw := range []string{base, pathVariantOps["upper"](base), norm.NFD.String(base), variantOf(base).Draw(rt, "variant")} {
		if !slices.ContainsFunc(out, func(p propcnaPath) bool { return p.raw == raw }) {
			out = append(out, propcnaPath{raw: raw, base: base, src: src})
		}
	}
	return out
}

// propcnaInstances draws up to 5 distinct canary patterns of phase ph from the model m and, for each, a path the
// pattern matches with 0 to 2 components below it (a pattern Covers its descendants), in four forms (propcnaForms).
func propcnaInstances(rt *rapid.T, m gpDoc, ph Phase) []propcnaPath {
	_, _, all := propbipRules(m, ph)
	canaries := slices.Clone(all)
	slices.Sort(canaries)
	canaries = slices.Compact(canaries)
	if len(canaries) == 0 {
		return nil
	}
	var out []propcnaPath
	for _, pat := range rapid.SliceOfNDistinct(rapid.SampledFrom(canaries), 1, min(len(canaries), 5), rapid.ID[string]).Draw(rt, "instancePatterns") {
		inst := propbipInstantiate(rt, pat)
		for range rapid.IntRange(0, 2).Draw(rt, "descendants") {
			child := rapid.StringMatching(`[a-z0-9]{1,4}`).Draw(rt, "descendant")
			if inst == "" {
				inst = child
			} else {
				inst += "/" + child
			}
		}
		src := propcnaSrcWild
		if !strings.Contains(pat, "*") {
			src = propcnaSrcExact
		}
		out = append(out, propcnaForms(rt, inst, src)...)
	}
	return out
}

// propcnaCommonPaths returns the paths asked of every subject in both phases: the core anchors, 2 to 4 drawn anchors,
// and paths from genGitPath, genAirlockPath and genCanaryPath, each in four forms.
func propcnaCommonPaths(rt *rapid.T) []propcnaPath {
	bases := slices.Clone(propcnaCoreAnchors)
	bases = append(bases, rapid.SliceOfNDistinct(rapid.SampledFrom(propcnaAnchors), 2, 4, rapid.ID[string]).Draw(rt, "anchors")...)
	bases = append(bases, genGitPath().Draw(rt, "gitPath"), genAirlockPath().Draw(rt, "airlockPath"), genCanaryPath().Draw(rt, "canaryPath"))
	var out []propcnaPath
	for _, b := range bases {
		out = append(out, propcnaForms(rt, b, propcnaSrcShaped)...)
	}
	return out
}

// propcnaCounts is what a run reached. Every count is of a call on which Decide gave the expected Verdict.
type propcnaCounts struct {
	calls   int
	verdict [3]int // by Verdict; Allow stays 0

	// Non-hidden canary-covered paths.
	phaseClass [2][numPropcnaClasses]int
	srcClass   [numPropcnaSrcs][numPropcnaClasses]int
	git        [numPropcnaClasses]int // first component .git, where only rule (c) and the canary apply
	root       [numPropcnaClasses]int // the project root, covered by canary "**"
	// writable and deny: the path is also covered by a Writable_Pattern or a Deny_Pattern of the phase.
	writable [2][numPropcnaClasses]int
	deny     [numPropcnaClasses]int

	// Hidden_Paths covered by a Canary_Pattern.
	hidden [numPropcnaClasses]int

	// Per (path, phase).
	caseVariants int // an accepted, covered variant that differs from its base by more than normalization form
	normVariants int // ... only in normalization form
	nonASCII     int // an accepted, covered path with a non-ASCII byte

	rejected  int // skipped: the Canonicalizer rejects the path
	uncovered int // skipped: no Canary_Pattern of the phase covers the path
}

// require fails t for every case the run did not reach (Requirement 22.7).
func (c *propcnaCounts) require(t testing.TB) {
	t.Helper()
	need := func(n int, what string) {
		t.Helper()
		if n == 0 {
			t.Errorf("the run reached no %s", what)
		}
	}
	for pi := range propcnaPhases {
		for class := range numPropcnaClasses {
			need(c.phaseClass[pi][class], fmt.Sprintf("%s Op on a canary-covered path in %s", propcnaClassNames[class], propcnaPhaseNames[pi]))
		}
		need(c.writable[pi][propcnaRead], fmt.Sprintf("%s read-class Op on a canary path that a Writable_Pattern also covers", propcnaPhaseNames[pi]))
		need(c.writable[pi][propcnaWrite], fmt.Sprintf("%s write-class Op on a canary path that a Writable_Pattern also covers", propcnaPhaseNames[pi]))
	}
	for _, src := range []propcnaSrc{propcnaSrcExact, propcnaSrcWild} {
		for class := range numPropcnaClasses {
			need(c.srcClass[src][class], fmt.Sprintf("%s Op on an instance of an %s", propcnaClassNames[class], propcnaSrcNames[src]))
		}
	}
	for _, class := range []propcnaClass{propcnaRead, propcnaWrite} {
		need(c.deny[class], fmt.Sprintf("%s Op on a canary path that a Deny_Pattern also covers", propcnaClassNames[class]))
		need(c.git[class], fmt.Sprintf("%s Op on a canary-covered path under .git", propcnaClassNames[class]))
		need(c.root[class], fmt.Sprintf("%s Op on the project root covered by a canary", propcnaClassNames[class]))
		need(c.hidden[class], fmt.Sprintf("%s Op on a canary-covered Hidden_Path", propcnaClassNames[class]))
	}
	need(c.verdict[Canary], "Canary verdict")
	need(c.verdict[Deny], "Deny verdict")
	need(c.caseVariants, "canary-covered path that is a case variant of its base")
	need(c.normVariants, "canary-covered path that is an NFC or NFD variant of its base")
	need(c.nonASCII, "canary-covered path with a non-ASCII byte")
}

func (c *propcnaCounts) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d calls (Deny %d, Canary %d, Allow %d); skipped %d rejected paths and %d uncovered paths",
		c.calls, c.verdict[Deny], c.verdict[Canary], c.verdict[Allow], c.rejected, c.uncovered)
	for pi := range propcnaPhases {
		fmt.Fprintf(&b, "\n  %s: read %d, write %d, Link/Mknod %d; also writable: read %d, write %d",
			propcnaPhaseNames[pi], c.phaseClass[pi][propcnaRead], c.phaseClass[pi][propcnaWrite], c.phaseClass[pi][propcnaNever],
			c.writable[pi][propcnaRead], c.writable[pi][propcnaWrite])
	}
	for src := range numPropcnaSrcs {
		fmt.Fprintf(&b, "\n  %s: read %d, write %d, Link/Mknod %d", propcnaSrcNames[src],
			c.srcClass[src][propcnaRead], c.srcClass[src][propcnaWrite], c.srcClass[src][propcnaNever])
	}
	fmt.Fprintf(&b, "\n  also deny: read %d, write %d; under .git: read %d, write %d; root: read %d, write %d; Hidden_Path: read %d, write %d, Link/Mknod %d",
		c.deny[propcnaRead], c.deny[propcnaWrite], c.git[propcnaRead], c.git[propcnaWrite], c.root[propcnaRead], c.root[propcnaWrite],
		c.hidden[propcnaRead], c.hidden[propcnaWrite], c.hidden[propcnaNever])
	fmt.Fprintf(&b, "\n  variants: case %d, normalization-only %d; non-ASCII paths %d", c.caseVariants, c.normVariants, c.nonASCII)
	return b.String()
}

// check asks s.d about every defined Op on every path that the Canonicalizer accepts and a Canary_Pattern of phase
// propcnaPhases[pi] covers, per the model of s, and fails rt unless each Verdict is propcnaWant's.
func (s *propcnaSubject) check(rt *rapid.T, c *propcnaCounts, pi int, paths []propcnaPath) {
	ph := propcnaPhases[pi]
	writable, deny, canaries := propbipRules(s.model, ph)
	for _, p := range paths {
		canon, err := Canonical(p.raw)
		if err != nil {
			c.rejected++
			continue
		}
		if !propbipAnyCovers(canaries, canon) {
			c.uncovered++
			continue
		}
		hidden := propbipCovers(".airlock", canon)
		first, _, _ := strings.Cut(canon, "/")
		wOver, dOver := propbipAnyCovers(writable, canon), propbipAnyCovers(deny, canon)
		for _, o := range propcnaOps {
			got, want := s.d.Decide(ph, o.op, p.raw), propcnaWant(o.class, hidden)
			var why string
			switch {
			case got == Allow:
				why = "Allow on a canary-covered path (Requirement 9.4)"
			case got == Canary && o.class != propcnaRead:
				why = "Canary for an Op that is not read-class (Requirement 9.4)"
			case got != want:
				why = "wrong Verdict (Requirements 9.1, 9.2, 10.6)"
			}
			if why != "" {
				var covering []string
				for _, pat := range canaries {
					if propbipCovers(pat, canon) {
						covering = append(covering, pat)
					}
				}
				rt.Fatalf("%s permit: Decide(%s, %s, %q) = %s, want %s: %s\ncanonical form %q; Hidden_Path %v; covering canaries %q; "+
					"Writable_Pattern covers %v; Deny_Pattern covers %v; path is a variant of %q\n--- document ---\n%s--- end ---",
					s.name, propcnaPhaseNames[pi], o.name, p.raw, propcnaVerdictName(got), propcnaVerdictName(want), why, canon, hidden,
					covering, wOver, dOver, p.base, s.doc)
			}
			c.calls++
			c.verdict[got]++
			if hidden {
				c.hidden[o.class]++
				continue
			}
			c.phaseClass[pi][o.class]++
			c.srcClass[p.src][o.class]++
			switch {
			case canon == "":
				c.root[o.class]++
			case first == ".git":
				c.git[o.class]++
			}
			if wOver {
				c.writable[pi][o.class]++
			}
			if dOver {
				c.deny[o.class]++
			}
		}
		if p.raw != p.base {
			if norm.NFD.String(p.raw) == norm.NFD.String(p.base) {
				c.normVariants++
			} else {
				c.caseVariants++
			}
		}
		if hasNonASCII(p.raw) {
			c.nonASCII++
		}
	}
}

// Feature: policy-and-capfs, Property 17: Canary paths never yield Allow. For any Permit, valid Phase, Op and path
// that a Canary_Pattern of that Phase Covers and that is not a Hidden_Path, Decide returns Canary when the Op is
// read-class and Deny for every other Op, and never returns Allow.
//
// Each check parses three Permits and builds a Decider for each: one from genPermitDocAny; an attacking one from
// genPermitDocProtected (Writable_Patterns .git, .git/**, ** and .airlock in some phase) in which both phases get an
// exact and a wildcard canary plus drawn canaries on .git and .airlock paths, every canary also becomes a
// Writable_Pattern, and Deny_Patterns drawn from the canaries or "**" overlap them; and one whose only canary is "**".
// For both valid phases it asks every defined Op (Lookup, Read, Readlink, Write, Create, Remove, Rename, Symlink,
// SetAttr, Link, Mknod) about instances of the phase's own canary patterns (exact and wildcard, with descendants),
// about the root, .git and .airlock paths and paths from genGitPath, genAirlockPath and genCanaryPath, each also in
// full-uppercase, NFD and drawn case and normalization variants. A path is checked in a phase only if the
// Canonicalizer accepts it and an independent matcher says a canary of that phase covers it. The expectation is
// propcnaWant: Canary for a read-class Op on a path that is not a Hidden_Path, Deny for every other Op, never Allow.
//
// The run fails if it never reached an Op class in a phase, an exact or a wildcard canary in each Op class, a
// canary that a Writable_Pattern covers (read-class and write-class Ops, both phases), a canary that a Deny_Pattern
// covers, a canary-covered path under .git, the root or a Hidden_Path, a case variant, an NFC or NFD variant, a
// non-ASCII path, or a Canary or Deny Verdict (Requirement 22.7).
//
// **Validates: Requirements 9.1, 9.2, 9.4**
func TestPropCanaryNeverAllow(t *testing.T) {
	var c propcnaCounts
	var seen gpFeatureCounts
	genAny, genProtected := genPermitDocAny(), genPermitDocProtected()
	rapid.Check(t, func(rt *rapid.T) {
		g := genAny.Draw(rt, "permit")
		base := genProtected.Draw(rt, "attackBase")
		seen.add(g.Features)
		seen.add(base.Features)
		subjects := []propcnaSubject{
			propcnaBuild(rt, "generated", g.Model),
			propcnaBuild(rt, "attacking", propcnaOverlap(rt, base.Model)),
			propcnaBuild(rt, "canary-all", propcnaCanaryAll(rt, g.Model)),
		}
		common := propcnaCommonPaths(rt)
		for i := range subjects {
			s := &subjects[i]
			for pi, ph := range propcnaPhases {
				s.check(rt, &c, pi, slices.Concat(propcnaInstances(rt, s.model, ph), common))
			}
		}
	})
	if t.Failed() {
		return
	}
	t.Logf("%s", c.summary())
	c.require(t)
	// The attacking generator must have drawn each Writable_Pattern that covers the built-in protections.
	seen.requireReached(t, gpProtectFeatures...)
}
