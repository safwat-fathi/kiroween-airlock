package policy

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// propgitWriteOps are the write-class Ops, written out here rather than derived from Op.class, so a change to the
// classification cannot shrink what the property checks.
var propgitWriteOps = []Op{OpWrite, OpCreate, OpRemove, OpRename, OpSymlink, OpSetAttr}

// propgitPhases are both valid phases.
var propgitPhases = []Phase{PkgInstall, AgentCode}

// propgitCheckBases are checked against every generated Permit in every check: .git itself and a descendant with a
// precomposed é, whose upper-case and NFD variants always differ from it and are accepted.
var propgitCheckBases = []string{".git", ".git/caf\u00e9"}

// propgitFixedBases are checked once against the fixed Permits: the per-check bases plus the variants Requirement
// 8.1 names.
var propgitFixedBases = []string{".git", ".git/caf\u00e9", ".GIT/config", ".Git/HOOKS/post-checkout", ".git/hooks/pre-commit", ".git/refs/heads/main"}

// propgitAttackDoc gives both phases every Writable_Pattern that covers .git or its descendants, so rule (c) of
// Decide is the only thing between a .git write and Allow.
const propgitAttackDoc = `[phases."pkg:install"]
writable = ["**", ".git", ".git/**", "**/*", "*", ".git/hooks/*"]

[phases."agent:code"]
writable = ["**", ".git", ".git/**", "**/*", "*", ".git/hooks/*"]
`

// propgitEmptyDoc has both phase tables and no path rules (Requirement 8.1: "a Permit with no path rules").
const propgitEmptyDoc = `[phases."pkg:install"]

[phases."agent:code"]
`

// propgitGitWritable are the generator's Writable_Patterns that cover .git paths (genPermitDocProtected may draw
// only .airlock).
var propgitGitWritable = []string{".git", ".git/**", "**"}

// propgitDecider is one Decider under test, the Permit it was built from and, for a generated one, its document.
type propgitDecider struct {
	name   string
	permit Permit
	d      *Decider
	doc    []byte // nil for a fixed Permit
}

// propgitCounts are what a run reached.
type propgitCounts struct {
	gitPaths       int // accepted paths whose Canonical_Form's first component is .git
	variants       int // accepted variants that differ from their base path
	nfdVariants    int // accepted variants that differ from their base only in normalization form
	coveredByWrite int // (Decider, phase, path) where a Writable_Pattern of the phase covers the .git path
	genCovering    int // checks whose generated protected Permit has a Writable_Pattern covering a checked .git path
	genNatural     int // checks whose protected document made .git writable without propgitEnsureGitWritable
	withProtected  int // checks that drew at least one WithProtected option
}

// propgitPath is a checked path, the base it is a variant of, and its Canonical_Form or Canonical's error.
type propgitPath struct {
	raw, base, canon string
	err              error
}

// propgitCoveredByWritable reports whether a Writable_Pattern of phase ph in p covers canon.
func propgitCoveredByWritable(p Permit, ph Phase, canon string) bool {
	r, ok := p.phases[ph]
	return ok && anyCovers(r.writable, canon)
}

// propgitModelCoversGit reports whether the model gives some phase a Writable_Pattern that covers .git paths.
func propgitModelCoversGit(d gpDoc) bool {
	for _, ph := range d.Phases {
		for _, w := range ph.Writable {
			for _, g := range propgitGitWritable {
				if w == g {
					return true
				}
			}
		}
	}
	return false
}

// propgitEnsureGitWritable returns g unchanged if its model already makes .git writable in some phase. Otherwise it
// returns a copy whose drawn phase also lists a drawn one of propgitGitWritable, so every check attacks .git through
// a generated document.
func propgitEnsureGitWritable(t *rapid.T, g gpGenerated) (gpGenerated, bool) {
	if propgitModelCoversGit(g.Model) {
		return g, true
	}
	m := g.Model.clone()
	if len(m.Phases) == 0 {
		m.Phases = append(m.Phases, gpPhase{Name: rapid.SampledFrom(gpPhaseNames).Draw(t, "propgitPhase")})
	}
	ph := &m.Phases[rapid.IntRange(0, len(m.Phases)-1).Draw(t, "propgitPhaseIndex")]
	ph.Writable = append(gpNonNil(ph.Writable), rapid.SampledFrom(propgitGitWritable).Draw(t, "propgitWritable"))
	return gpBuild(m), false
}

// propgitProtectedOpts draws 0 to 2 WithProtected options from paths of several shapes. A path Canonical rejects is
// left out, because WithProtected would then fail the build (Property 16 covers that).
func propgitProtectedOpts(t *rapid.T) []Option {
	shapes := []pathShape{shapePlain, shapeLookalike, shapeCanary, shapeGit, shapeAirlock}
	var opts []Option
	for range rapid.IntRange(0, 2).Draw(t, "propgitProtected") {
		p := genPathOfShape(rapid.SampledFrom(shapes).Draw(t, "propgitProtectedShape")).Draw(t, "propgitProtectedPath")
		if _, err := Canonical(p); err == nil {
			opts = append(opts, WithProtected(p))
		}
	}
	return opts
}

// propgitMustDecider builds a Decider and fails t on error.
func propgitMustDecider(t gpFatalfer, name string, p Permit, doc []byte, opts ...Option) propgitDecider {
	d, err := p.Decider(opts...)
	if err != nil {
		t.Fatalf("%s: Decider: %v", name, err)
	}
	return propgitDecider{name: name, permit: p, d: d, doc: doc}
}

// propgitExpand returns each base and its variant under every single mapping of pathVariantOps, plus extra
// (base, variant) pairs, without duplicates and in a stable order, each canonicalized once.
func propgitExpand(t gpFatalfer, bases []string, extra [][2]string) []propgitPath {
	seen := make(map[string]bool)
	var out []propgitPath
	add := func(raw, base string) {
		if seen[raw] {
			return
		}
		seen[raw] = true
		canon, err := Canonical(raw)
		if err != nil && !errors.Is(err, ErrBadPath) {
			t.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", raw, err)
		}
		if first, _, _ := strings.Cut(canon, "/"); err == nil && first != protectedGit {
			t.Fatalf("Canonical(%q) = %q: a .git path lost its .git first component", raw, canon)
		}
		out = append(out, propgitPath{raw: raw, base: base, canon: canon, err: err})
	}
	for _, b := range bases {
		add(b, b)
		for _, name := range pathVariantOpNames {
			add(pathVariantOps[name](b), b)
		}
	}
	for _, e := range extra {
		add(e[1], e[0])
	}
	return out
}

// propgitDrawPaths expands bases and adds one drawn variantOf sequence of each.
func propgitDrawPaths(t *rapid.T, bases []string) []propgitPath {
	extra := make([][2]string, 0, len(bases))
	for _, b := range bases {
		extra = append(extra, [2]string{b, variantOf(b).Draw(t, "propgitVariant")})
	}
	return propgitExpand(t, bases, extra)
}

// propgitCountPaths adds the path counters for paths to c.
func propgitCountPaths(c *propgitCounts, paths []propgitPath) {
	for _, p := range paths {
		if p.err != nil {
			continue
		}
		c.gitPaths++
		if p.raw != p.base {
			c.variants++
			if norm.NFD.String(p.raw) == norm.NFD.String(p.base) {
				c.nfdVariants++
			}
		}
	}
}

// propgitCheck fails t unless every write-class Op in both phases on every path gives exactly Deny from dc, and
// returns how many (phase, path) pairs a Writable_Pattern of dc's Permit covers.
func propgitCheck(t gpFatalfer, dc propgitDecider, paths []propgitPath) (covered int) {
	for _, p := range paths {
		for _, ph := range propgitPhases {
			if p.err == nil && propgitCoveredByWritable(dc.permit, ph, p.canon) {
				covered++
			}
			for _, op := range propgitWriteOps {
				if v := dc.d.Decide(ph, op, p.raw); v != Deny {
					t.Fatalf("%s Decider: Decide(%v, Op %d, %q) = %v, want Deny (Canonical %q, %v)\n--- document ---\n%s--- end ---",
						dc.name, ph, int(op), p.raw, v, p.canon, p.err, dc.doc)
				}
			}
		}
	}
	return covered
}

// Feature: policy-and-capfs, Property 15: For any Permit (including one whose Writable_Patterns include .git,
// .git/** or **), both Phases, every write-class Op and every path whose Canonical_Form is Covered by .git
// (including case and normalization variants such as .GIT/config), Decide returns Deny.
//
// Fixed Permits (the Default_Permit, empty phase tables, the zero Permit, and propgitAttackDoc, which makes .git
// writable in both phases) are checked once on propgitFixedBases and their variants. Each rapid check then builds
// Deciders from a genPermitDocAny document, a genPermitDocProtected document that is made to list a .git-covering
// Writable_Pattern, and that document with drawn WithProtected options; it checks them on propgitCheckBases and a
// genGitPath path, each with every single case and normalization mapping and a drawn variant sequence. The fixed
// Permits are checked on the genGitPath path and its variants, the attack Permit with the drawn options as well.
// Every write-class Op in both phases must give exactly Deny. The run fails if it reached no accepted .git path, no
// differing variant, no normalization-only variant, no Writable_Pattern covering a .git path, or no generated Permit
// covering one; every check reaches each of these through propgitCheckBases.
//
// **Validates: Requirements 8.1, 8.7, 15.4, 21.1, 21.10**
func TestPropGitReadonly(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	def, err := Parse(DefaultPermitBytes())
	if err != nil {
		t.Fatalf("Parse(DefaultPermitBytes()): %v", err)
	}
	attack := gpMustParse(t, []byte(propgitAttackDoc))
	empty := gpMustParse(t, []byte(propgitEmptyDoc))
	fixed := []propgitDecider{
		propgitMustDecider(t, "default", def, nil),
		propgitMustDecider(t, "empty-phases", empty, nil),
		propgitMustDecider(t, "zero-Permit", Permit{}, nil),
		propgitMustDecider(t, "attack", attack, nil),
	}

	var fc propgitCounts
	fixedPaths := propgitExpand(t, propgitFixedBases, nil)
	propgitCountPaths(&fc, fixedPaths)
	for _, dc := range fixed {
		fc.coveredByWrite += propgitCheck(t, dc, fixedPaths)
	}
	if fc.gitPaths == 0 || fc.variants == 0 || fc.nfdVariants == 0 || fc.coveredByWrite == 0 {
		t.Errorf("fixed paths reached git paths %d, variants %d, normalization-only variants %d, writable-covered %d; want all non-zero",
			fc.gitPaths, fc.variants, fc.nfdVariants, fc.coveredByWrite)
	}

	var c propgitCounts
	rapid.Check(t, func(rt *rapid.T) {
		anyDoc := genPermitDocAny().Draw(rt, "permit")
		protDoc, natural := propgitEnsureGitWritable(rt, genPermitDocProtected().Draw(rt, "protectedPermit"))
		if natural {
			c.genNatural++
		}
		anyPermit := gpMustParse(rt, anyDoc.Doc)
		protPermit := gpMustParse(rt, protDoc.Doc)
		opts := propgitProtectedOpts(rt)
		if len(opts) > 0 {
			c.withProtected++
		}

		gitPath := genGitPath().Draw(rt, "gitPath")
		genPaths := propgitDrawPaths(rt, append(append([]string(nil), propgitCheckBases...), gitPath))
		drawnPaths := propgitDrawPaths(rt, []string{gitPath})
		propgitCountPaths(&c, genPaths)

		propgitCheck(rt, propgitMustDecider(rt, "generated", anyPermit, anyDoc.Doc), genPaths)
		covered := propgitCheck(rt, propgitMustDecider(rt, "generated-protected", protPermit, protDoc.Doc), genPaths)
		propgitCheck(rt, propgitMustDecider(rt, "generated-protected+WithProtected", protPermit, protDoc.Doc, opts...), genPaths)
		propgitCheck(rt, propgitMustDecider(rt, "attack+WithProtected", attack, nil, opts...), drawnPaths)
		for _, dc := range fixed {
			propgitCheck(rt, dc, drawnPaths)
		}
		c.coveredByWrite += covered
		if covered > 0 {
			c.genCovering++
		}
	})

	for _, r := range []struct {
		n    int
		what string
	}{
		{c.gitPaths, "an accepted path covered by .git"},
		{c.variants, "an accepted case or normalization variant that differs from its base"},
		{c.nfdVariants, "an accepted variant that differs only in normalization form"},
		{c.coveredByWrite, "a generated Writable_Pattern covering a .git path"},
		{c.genCovering, "a generated Permit whose Writable_Patterns cover a checked .git path"},
	} {
		if r.n == 0 {
			t.Errorf("the run never reached %s", r.what)
		}
	}
	t.Logf("fixed: git paths %d, variants %d, writable-covered %d; generated: git paths %d, variants %d (normalization-only %d), writable-covered %d, protected Permits covering %d (naturally %d), with WithProtected %d",
		fc.gitPaths, fc.variants, fc.coveredByWrite, c.gitPaths, c.variants, c.nfdVariants, c.coveredByWrite, c.genCovering, c.genNatural, c.withProtected)
}
