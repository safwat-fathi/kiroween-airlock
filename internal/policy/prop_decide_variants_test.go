package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// Property 18 compares Decide on a path with Decide on its variants: the path after a chain of full uppercase, full
// lowercase, full titlecase, NFC and NFD (variantOf). The expectation comes from Requirements 10.10, 9.6 and 21.1 and
// from rule 10.5, not from decide.go:
//
//   - if the Canonicalizer accepts both the path and the variant, every valid Phase and every defined Op gets the same
//     Verdict for both (10.10; 9.6 for canary-covered paths, 21.1(a) for Deny);
//   - if the Canonicalizer rejects one of them but not the other, the rejected one gets Deny (10.5) and nothing else
//     is asserted: the requirements let a variant be rejected where its base is not (for example NFD makes a
//     255-byte component longer than 255 bytes) and the other way round (U+0131 is rejected, its uppercase is not).
//     The reasons for a rejection are never compared;
//   - if the Canonicalizer rejects both, both get Deny (10.5).
//
// A rejected side counts only as that: the property asserts nothing about what the accepted side gets.
//
// Equal Verdicts prove little when every Verdict is Deny, or when no pattern depends on the spelling of the path.
// The permits therefore carry patterns made from the paths under test: each subject Permit gets patterns taken from
// the Canonical_Form of the drawn paths (whole, a leading run of components, or with wildcards) in a drawn list of a
// drawn phase. A variant that were canonicalized differently would then match a different rule. Two subject Permits
// are drawn for every check (one from genPermitDocAny, one from genPermitDocProtected plus the attack patterns of
// Property 14, which includes Writable_Patterns .git, .git/**, ** and .airlock), and one fixed Permit is built from
// the anchors below so that the scripts of Requirement 5.11 and every kind of rejection are reached on every run.

// How many drawn variantOf chains each path is compared with. The anchors run on every check and several are
// hundreds of bytes long once NFD expands them, so they get fewer.
const (
	propdvVariantsPerBase   = 3
	propdvVariantsPerAnchor = 2
)

// The pattern lists of a phase table.
const (
	propdvWritable = iota
	propdvDeny
	propdvCanaries
	numPropdvLists
)

// propdvBothPhases is the phase index in propdvAdd that stands for both phase tables. It is one past the last index
// of gpPhaseNames, which lists the two valid phases.
const propdvBothPhases = 2

// propdvAnchors are paths asked of the fixed Permit on every check, each with drawn variants. Spellings are written
// with escapes where an editor could normalize them.
var propdvAnchors = []string{
	// Built-in protections in other spellings.
	".git/hooks/pre-commit", ".Git/Config", ".GIT", ".airlock/state", ".AIRLOCK/Journal", ".airloc\u212A/key",
	// Canary shapes.
	".env", "config/.Env.Local", "sub/.ENV",
	// Latin with accents, precomposed and decomposed, and expanding mappings.
	"caf\u00e9/\u00c9crit", "cafe\u0301/e\u0301crit", "Stra\u00dfe/\u01c5", "\u00c5ngstr\u00f6m/\u212b",
	// Greek: polytonic capital, tonos, a final sigma, and a dialytika with tonos that expands when uppercased.
	"\u1f48\u03b4\u03c5\u03c3\u03c3\u03b5\u03cd\u03c2/\u0386", "\u03a3\u03af\u03c3\u03c5\u03c6\u03bf\u03c2/\u0390",
	// Cherokee, upper and lower case.
	"\u13a0\u13e3\u13f0", "\uab70\uabb3\u13f8/\u13a0",
	// Turkic: dotted capital I, a combining dot above, and dotless i (rejected), alone and before a canary name.
	"\u0130stanbul/x", "I\u0307/i\u0307", "\u0131", "\u0131x/.env",
	// Iota-subscript Greek is rejected; its uppercase is not.
	"\u1fbc\u0342", "\u03b1\u0345/x",
	// A 254-byte and a 255-byte component of é: accepted, but NFD makes them longer than 255 bytes.
	strings.Repeat("\u00e9", 127), strings.Repeat("\u00e9", 127) + "x",
}

// propdvSide says what the Canonicalizer did with a path and with its variant.
type propdvSide int

const (
	propdvBothAccepted propdvSide = iota
	propdvBaseRejected
	propdvVariantRejected
	propdvBothRejected

	numPropdvSides
)

var propdvSideNames = [numPropdvSides]string{
	propdvBothAccepted:    "both accepted",
	propdvBaseRejected:    "only the path rejected",
	propdvVariantRejected: "only the variant rejected",
	propdvBothRejected:    "both rejected",
}

func propdvSideOf(baseErr, variantErr error) propdvSide {
	switch {
	case baseErr == nil && variantErr == nil:
		return propdvBothAccepted
	case baseErr != nil && variantErr == nil:
		return propdvBaseRejected
	case baseErr == nil:
		return propdvVariantRejected
	default:
		return propdvBothRejected
	}
}

// propdvCase is a path and its drawn variants.
type propdvCase struct {
	base     string
	variants []string
}

func propdvDrawCase(rt *rapid.T, base string, variants int) propdvCase {
	pc := propdvCase{base: base}
	for range variants {
		pc.variants = append(pc.variants, variantOf(base).Draw(rt, "variant"))
	}
	return pc
}

// propdvCounts is what a run reached. Comparison counts are of a (phase, Op) pair for a path and a variant that the
// Canonicalizer accepts and Decide gave the same Verdict for. Path counts are of a path and one of its variants.
type propdvCounts struct {
	compared int
	verdict  [3]int // by Verdict
	phase    [2]int // by position in propladPhases
	nonASCII [3]int // by Verdict, for a non-ASCII path
	// denyRead: a read-class Op got Deny. Reads are Allow unless rule (a) or (e) applies, so this is a rule firing and
	// not the default of rule (h).
	denyRead int
	// allowWrite: a write-class Op got Allow, which only a Writable_Pattern gives.
	allowWrite int
	// spelled: the path or the variant spells the first component of the path's Canonical_Form in another way, and
	// the Canonical_Form starts with .git (write-class Ops) or .airlock (every Op).
	spelled [2]int

	sides        [numPropdvSides]int
	caseVariants int // accepted pair that differs by more than normalization form
	normVariants int // accepted pair that differs only in normalization form
	nonASCIIPair int // accepted pair with a non-ASCII path and a different variant
	scripts      [numProp2Classes]int
}

// require fails t for every case the run did not reach (Requirements 21.10 and 22.7).
func (c *propdvCounts) require(t testing.TB) {
	t.Helper()
	need := func(n int, what string) {
		t.Helper()
		if n == 0 {
			t.Errorf("the run reached no %s", what)
		}
	}
	for _, v := range []Verdict{Deny, Allow, Canary} {
		cite := ""
		if v == Deny {
			cite = " (Requirement 21.10)"
		}
		need(c.verdict[v], fmt.Sprintf("path that gets %s with an accepted variant%s", propladVerdictName(v), cite))
		need(c.nonASCII[v], fmt.Sprintf("non-ASCII path that gets %s with an accepted variant", propladVerdictName(v)))
	}
	for pi, ph := range propladPhases {
		need(c.phase[pi], fmt.Sprintf("comparison in phase %s", propbipPhaseName(ph)))
	}
	need(c.denyRead, "read-class Op that gets Deny from a rule (a) or (e), not from the default")
	need(c.allowWrite, "write-class Op that gets Allow")
	need(c.spelled[0], "write-class Op on a .git path that one side spells another way")
	need(c.spelled[1], "Op on a .airlock path that one side spells another way")
	for _, s := range []propdvSide{propdvBaseRejected, propdvVariantRejected, propdvBothRejected} {
		need(c.sides[s], fmt.Sprintf("path and variant with %s by the Canonicalizer", propdvSideNames[s]))
	}
	need(c.caseVariants, "accepted path with an accepted variant that differs by more than normalization form")
	need(c.normVariants, "accepted path with an accepted variant that differs only in NFC or NFD form")
	need(c.nonASCIIPair, "non-ASCII path compared with an accepted, different variant")
	for _, class := range []prop2Class{prop2Greek, prop2Cherokee, prop2Turkic} {
		need(c.scripts[class], fmt.Sprintf("%s path compared with an accepted, different variant", prop2ClassNames[class]))
	}
}

func (c *propdvCounts) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d comparisons of accepted paths (Deny %d, Allow %d, Canary %d); phases: pkg:install %d, agent:code %d",
		c.compared, c.verdict[Deny], c.verdict[Allow], c.verdict[Canary], c.phase[0], c.phase[1])
	fmt.Fprintf(&b, "\n  non-ASCII: Deny %d, Allow %d, Canary %d; read Deny %d, write Allow %d; spelled .git %d, .airlock %d",
		c.nonASCII[Deny], c.nonASCII[Allow], c.nonASCII[Canary], c.denyRead, c.allowWrite, c.spelled[0], c.spelled[1])
	fmt.Fprintf(&b, "\n  pairs by Canonicalizer result:")
	for s := range numPropdvSides {
		fmt.Fprintf(&b, " %s %d;", propdvSideNames[s], c.sides[s])
	}
	fmt.Fprintf(&b, "\n  accepted pairs: case %d, normalization-only %d, non-ASCII %d (Greek %d, Cherokee %d, Turkic %d)",
		c.caseVariants, c.normVariants, c.nonASCIIPair,
		c.scripts[prop2Greek], c.scripts[prop2Cherokee], c.scripts[prop2Turkic])
	return b.String()
}

// propdvSubject is one Permit under test with the model it was rendered from and its Decider.
type propdvSubject struct {
	name  string
	model gpDoc
	doc   []byte
	d     *Decider
}

func propdvBuild(t gpFatalfer, name string, m gpDoc) propdvSubject {
	doc := gpBuild(m).Doc
	d, err := gpMustParse(t, doc).Decider()
	if err != nil || d == nil {
		t.Fatalf("%s permit: Decider() = %v, %v\n--- document ---\n%s--- end ---", name, d, err, doc)
	}
	return propdvSubject{name: name, model: m, doc: doc, d: d}
}

// decideAll returns Decide for every valid Phase and defined Op on path, phase-major in propladPhases and
// propladOps order.
func (s *propdvSubject) decideAll(path string) []Verdict {
	out := make([]Verdict, 0, len(propladPhases)*len(propladOps))
	for _, ph := range propladPhases {
		for _, op := range propladOps {
			out = append(out, s.d.Decide(ph, op, path))
		}
	}
	return out
}

func propdvCanonDesc(canon string, err error) string {
	if err != nil {
		return "rejected by the Canonicalizer"
	}
	return fmt.Sprintf("canonical form %q", canon)
}

// check compares s.d on pc.base with s.d on each variant, for every valid Phase and defined Op, and fails rt on the
// first difference.
func (s *propdvSubject) check(rt *rapid.T, c *propdvCounts, pc propdvCase) {
	variants := slices.DeleteFunc(slices.Clone(pc.variants), func(v string) bool { return v == pc.base })
	if len(variants) == 0 {
		return
	}
	baseCanon, baseErr := Canonical(pc.base)
	baseVerdicts := s.decideAll(pc.base)
	baseFirst, _, _ := strings.Cut(pc.base, "/")
	canonFirst, _, _ := strings.Cut(baseCanon, "/")
	protected := -1 // 0: the Canonical_Form starts with .git, 1: with .airlock; restated, not taken from decide.go
	switch canonFirst {
	case ".git":
		protected = 0
	case ".airlock":
		protected = 1
	}

	for _, v := range variants {
		vCanon, vErr := Canonical(v)
		side := propdvSideOf(baseErr, vErr)
		vVerdicts := s.decideAll(v)
		vFirst, _, _ := strings.Cut(v, "/")
		spelled := baseErr == nil && (vFirst != canonFirst || baseFirst != canonFirst)
		c.sides[side]++

		for i, bv := range baseVerdicts {
			vv := vVerdicts[i]
			pi, oi := i/len(propladOps), i%len(propladOps)
			ph, op := propladPhases[pi], propladOps[oi]
			var why string
			switch {
			case bv < Deny || bv > Canary || vv < Deny || vv > Canary:
				why = "a Verdict is not Deny, Allow or Canary (Requirement 10.1)"
			case side == propdvBothAccepted && bv != vv:
				why = "the Canonicalizer accepts both paths, but the Verdicts differ (Requirement 10.10)"
			case side != propdvBothAccepted && baseErr != nil && bv != Deny:
				why = "the Canonicalizer rejects the path, but it does not get Deny (Requirement 10.5)"
			case side != propdvBothAccepted && vErr != nil && vv != Deny:
				why = "the Canonicalizer rejects the variant, but it does not get Deny (Requirement 10.5)"
			}
			if why != "" {
				rt.Fatalf("%s permit: Decide(%s, %s, ...): %s\n  path    %q: %s; Verdict %s\n  variant %q: %s; Verdict %s\n"+
					"--- document ---\n%s--- end ---",
					s.name, propbipPhaseName(ph), propladOpNames[op], why,
					pc.base, propdvCanonDesc(baseCanon, baseErr), propladVerdictName(bv),
					v, propdvCanonDesc(vCanon, vErr), propladVerdictName(vv), s.doc)
			}
			if side != propdvBothAccepted {
				continue
			}
			c.compared++
			c.verdict[bv]++
			c.phase[pi]++
			if hasNonASCII(pc.base) {
				c.nonASCII[bv]++
			}
			class := propbipClassOf(op)
			switch {
			case class == propbipClassRead && bv == Deny:
				c.denyRead++
			case class == propbipClassWrite && bv == Allow:
				c.allowWrite++
			}
			if spelled && protected >= 0 && (protected == 1 || class == propbipClassWrite) {
				c.spelled[protected]++
			}
		}

		if side != propdvBothAccepted {
			continue
		}
		if norm.NFD.String(v) == norm.NFD.String(pc.base) {
			c.normVariants++
		} else {
			c.caseVariants++
		}
		if hasNonASCII(pc.base) {
			c.nonASCIIPair++
			for class, has := range prop2Classes(pc.base) {
				if has {
					c.scripts[class]++
				}
			}
		}
	}
}

// propdvAdd adds src to the pattern list of the phase table or tables named by which: an index into gpPhaseNames, or
// propdvBothPhases for both. The tables must exist.
func propdvAdd(m *gpDoc, which, list int, src string) {
	for i := range m.Phases {
		ph := &m.Phases[i]
		if which != propdvBothPhases && ph.Name != gpPhaseNames[which] {
			continue
		}
		switch list {
		case propdvWritable:
			ph.Writable = propcnaAppendNew(ph.Writable, src)
		case propdvDeny:
			ph.Deny = propcnaAppendNew(ph.Deny, src)
		case propdvCanaries:
			ph.Canaries = propcnaAppendNew(ph.Canaries, src)
		default:
			panic(fmt.Sprintf("propdvAdd: invalid list %d", list))
		}
	}
}

// propdvPatternFor draws a pattern from the Canonical_Form canon of a path: canon itself, a leading run of its
// components (a pattern Covers its descendants), or canon with wildcards.
func propdvPatternFor(rt *rapid.T, canon string) string {
	comps := strings.Split(canon, "/")
	switch rapid.IntRange(0, 2).Draw(rt, "aimKind") {
	case 1:
		return strings.Join(comps[:rapid.IntRange(1, len(comps)).Draw(rt, "aimPrefix")], "/")
	case 2:
		return gpWildcard(rt, canon)
	default:
		return canon
	}
}

// propdvAim returns a copy of m, with a table for both phases, in which 3 to 6 patterns made from the Canonical_Form
// of drawn paths of bases are added to a drawn list of a drawn phase (or of both). A path the Canonicalizer rejects
// and the root give no pattern.
func propdvAim(rt *rapid.T, m gpDoc, bases []string) gpDoc {
	c := propcnaBothPhases(m)
	for range rapid.IntRange(3, 6).Draw(rt, "aimed") {
		canon, err := Canonical(rapid.SampledFrom(bases).Draw(rt, "aimBase"))
		if err != nil || canon == "" {
			continue
		}
		src := propdvPatternFor(rt, canon)
		which := rapid.IntRange(0, propdvBothPhases).Draw(rt, "aimPhase")
		list := rapid.IntRange(0, numPropdvLists-1).Draw(rt, "aimList")
		if _, err := compilePattern(src); err != nil {
			continue // a bound of Requirement 6 or 3.8 that the generator did not keep; not what is tested here
		}
		propdvAdd(&c, which, list, src)
	}
	return c
}

// propdvFixtureModel is the fixed Permit. The Canonical_Form of every anchor that the Canonicalizer accepts is a
// pattern: in the list i%3 of pkg:install and in the list (i+1)%3 of agent:code, with i the index of the anchor, so
// every anchor lands in two different lists. agent:code can write anywhere, and both phases have the wildcard
// canaries of the default permit.
func propdvFixtureModel() gpDoc {
	m := propcnaBothPhases(gpDoc{})
	for i, anchor := range propdvAnchors {
		canon, err := Canonical(anchor)
		if err != nil || canon == "" {
			continue
		}
		propdvAdd(&m, 0, i%numPropdvLists, canon)
		propdvAdd(&m, 1, (i+1)%numPropdvLists, canon)
	}
	propdvAdd(&m, 1, propdvWritable, "**")
	propdvAdd(&m, propdvBothPhases, propdvCanaries, "**/.env")
	propdvAdd(&m, propdvBothPhases, propdvCanaries, "**/.env.*")
	return m
}

// propdvDrawBases draws the paths asked of the random subjects: a path under .git, under .airlock, a canary-shaped
// path, a plain path, a lookalike path (a near-limit one on 1 check in 4, since those run to 4,096 bytes and cost
// far more than the rest together), two paths with Greek, Cherokee or Turkic letters, and a path of any shape,
// including shapes the Canonicalizer rejects.
func propdvDrawBases(rt *rapid.T) []string {
	exotic := genProp2ExoticPath()
	other := shapeLookalike
	if drawRare(rt, 2, "nearLimit?") {
		other = shapeNearLimit
	}
	return []string{
		genGitPath().Draw(rt, "gitPath"),
		genAirlockPath().Draw(rt, "airlockPath"),
		genCanaryPath().Draw(rt, "canaryPath"),
		genPathOfShape(shapePlain).Draw(rt, "plainPath"),
		genPathOfShape(other).Draw(rt, "otherPath"),
		exotic.Draw(rt, "exoticPath"),
		exotic.Draw(rt, "exoticPath"),
		genAnyPath().Draw(rt, "anyPath"),
	}
}

// propdvInstanceCases draws 3 instances of the patterns of s, each with drawn variants. A pattern Covers its
// descendants, so an instance reaches the rule the pattern belongs to.
func propdvInstanceCases(rt *rapid.T, s *propdvSubject) []propdvCase {
	pats := propladPatterns(s.model)
	if len(pats) == 0 {
		return nil
	}
	var out []propdvCase
	for range 3 {
		inst := propladInstantiate(rt, rapid.SampledFrom(pats).Draw(rt, "pattern"))
		out = append(out, propdvDrawCase(rt, inst, propdvVariantsPerBase))
	}
	return out
}

// Feature: policy-and-capfs, Property 18: Decide verdict is invariant under case and normalization. For any Permit,
// Phase, Op and Canonicalizer-accepted path, Decide returns the same Verdict for every variant of the path that
// differs only in letter case or in Unicode normalization form (NFC or NFD) and that the Canonicalizer accepts; a
// path or variant that the Canonicalizer rejects gets Deny.
//
// Each check draws a Permit from genPermitDocAny and an attacking Permit (genPermitDocProtected plus the drawn
// patterns of Property 14, so some phase has Writable_Patterns such as .git, .git/**, ** or .airlock). Both get 3 to 6
// patterns made from the Canonical_Form of the drawn paths. It asks every valid Phase and every defined Op about paths
// under .git and .airlock, canary-shaped paths, plain, lookalike and near-limit paths, paths with Greek, Cherokee and
// Turkic letters, paths of every shape, instances of the Permit's own patterns, and 3 variantOf chains of each (2 for
// an anchor). A fixed Permit built from the anchors of propdvAnchors gets the same treatment on every check.
//
// The run fails if it never compared a path that gets Deny (Requirement 21.10), Allow or Canary with an accepted
// variant, in either phase, for a non-ASCII path, or for a Greek, Cherokee or Turkic path; if it never compared a
// case variant or a normalization-only variant; never saw a read denied by a rule, a write allowed, or a .git or
// .airlock path in another spelling; or never saw the Canonicalizer reject only the path, only the variant or both.
//
// **Validates: Requirements 10.10, 9.6, 21.1, 21.10**
func TestPropDecideVariants(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	fixture := propdvBuild(t, "fixed", propdvFixtureModel())

	var c propdvCounts
	var seen gpFeatureCounts
	genAny, genProtected := genPermitDocAny(), genPermitDocProtected()
	rapid.Check(t, func(rt *rapid.T) {
		g := genAny.Draw(rt, "permit")
		base := genProtected.Draw(rt, "attackBase")
		seen.add(g.Features)
		seen.add(base.Features)

		bases := propdvDrawBases(rt)
		common := make([]propdvCase, len(bases))
		for i, b := range bases {
			common[i] = propdvDrawCase(rt, b, propdvVariantsPerBase)
		}
		subjects := []propdvSubject{
			propdvBuild(rt, "generated", propdvAim(rt, g.Model, bases)),
			propdvBuild(rt, "attacking", propdvAim(rt, propladAttack(rt, base.Model), bases)),
		}
		for i := range subjects {
			s := &subjects[i]
			for _, pc := range slices.Concat(common, propdvInstanceCases(rt, s)) {
				s.check(rt, &c, pc)
			}
		}
		for _, anchor := range propdvAnchors {
			fixture.check(rt, &c, propdvDrawCase(rt, anchor, propdvVariantsPerAnchor))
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
