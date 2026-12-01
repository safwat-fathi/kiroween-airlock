package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Op classes and phase names, restated here rather than taken from decide.go, so the oracle does not depend on the
// code under test.
var (
	propbipReadOps  = []Op{OpLookup, OpRead, OpReadlink}
	propbipWriteOps = []Op{OpWrite, OpCreate, OpRemove, OpRename, OpSymlink, OpSetAttr}
	propbipNeverOps = []Op{OpLink, OpMknod}
	propbipAllOps   = slices.Concat(propbipReadOps, propbipWriteOps, propbipNeverOps)

	propbipPhases = []Phase{PkgInstall, AgentCode}

	// propbipSweepPhases and propbipSweepOps are what Requirement 8.9 compares: every valid Phase and Op plus
	// invalid values on both sides of the defined range.
	propbipSweepPhases = []Phase{PhaseInvalid, PkgInstall, AgentCode, AgentCode + 1, -1}
	propbipSweepOps    = slices.Concat([]Op{OpInvalid}, propbipAllOps, []Op{OpMknod + 1, -1})
)

type propbipClass int

const (
	propbipClassUndefined propbipClass = iota
	propbipClassRead
	propbipClassWrite
	propbipClassNever
)

func propbipClassOf(op Op) propbipClass {
	switch {
	case slices.Contains(propbipReadOps, op):
		return propbipClassRead
	case slices.Contains(propbipWriteOps, op):
		return propbipClassWrite
	case slices.Contains(propbipNeverOps, op):
		return propbipClassNever
	default:
		return propbipClassUndefined
	}
}

func propbipPhaseName(ph Phase) string {
	switch ph {
	case PkgInstall:
		return "pkg:install"
	case AgentCode:
		return "agent:code"
	default:
		return ""
	}
}

// propbipSplit splits a canonical path into components; the root has none.
func propbipSplit(canon string) []string {
	if canon == "" {
		return nil
	}
	return strings.Split(canon, "/")
}

// propbipMatchComp reports whether the pattern component p matches the path component s, where each '*' matches any
// run of bytes. It is a plain backtracking restatement of Requirement 6, independent of pattern.go.
func propbipMatchComp(p, s string) bool {
	star := strings.IndexByte(p, '*')
	if star < 0 {
		return p == s
	}
	if !strings.HasPrefix(s, p[:star]) {
		return false
	}
	for k := star; k <= len(s); k++ {
		if propbipMatchComp(p[star+1:], s[k:]) {
			return true
		}
	}
	return false
}

// propbipCoversComps reports whether the pattern components pat match a leading run of the path components path
// (Requirement 6.4); a "**" component matches zero or more whole components.
func propbipCoversComps(pat, path []string) bool {
	if len(pat) == 0 {
		return true
	}
	if pat[0] == "**" {
		for k := 0; k <= len(path); k++ {
			if propbipCoversComps(pat[1:], path[k:]) {
				return true
			}
		}
		return false
	}
	return len(path) > 0 && propbipMatchComp(pat[0], path[0]) && propbipCoversComps(pat[1:], path[1:])
}

// propbipCovers reports whether the canonical pattern pat matches canon or a leading run of its components.
func propbipCovers(pat, canon string) bool {
	return propbipCoversComps(strings.Split(pat, "/"), propbipSplit(canon))
}

func propbipAnyCovers(pats []string, canon string) bool {
	for _, p := range pats {
		if propbipCovers(p, canon) {
			return true
		}
	}
	return false
}

// propbipRules returns the model's pattern lists for phase ph; an invalid phase or a phase without a table has none.
func propbipRules(m gpDoc, ph Phase) (writable, deny, canaries []string) {
	name := propbipPhaseName(ph)
	for _, p := range m.Phases {
		if name != "" && p.Name == name {
			return p.Writable, p.Deny, p.Canaries
		}
	}
	return nil, nil, nil
}

// propbipLadder is the Verdict rules (b) to (h) of Requirement 10.6 give a valid phase, a defined Op and an accepted
// canonical path that is neither a Hidden_Path nor a Protected_Path, computed from the permit model alone.
func propbipLadder(m gpDoc, ph Phase, op Op, canon string) Verdict {
	writable, deny, canaries := propbipRules(m, ph)
	class := propbipClassOf(op)
	switch {
	case class == propbipClassNever: // (b)
		return Deny
	case class == propbipClassWrite && canon == "": // (c), the root
		return Deny
	case propbipAnyCovers(canaries, canon): // (d)
		if class == propbipClassRead {
			return Canary
		}
		return Deny
	case propbipAnyCovers(deny, canon): // (e)
		return Deny
	case class == propbipClassWrite && propbipAnyCovers(writable, canon): // (f)
		return Allow
	case class == propbipClassRead: // (g)
		return Allow
	default: // (h)
		return Deny
	}
}

// propbipPermit is one Permit under test with the model it was rendered from.
type propbipPermit struct {
	name  string
	model gpDoc
	doc   []byte
	p     Permit
}

func propbipBuild(rt *rapid.T, name string, m gpDoc) propbipPermit {
	doc := gpBuild(m).Doc
	return propbipPermit{name: name, model: m, doc: doc, p: gpMustParse(rt, doc)}
}

// propbipBothPhases returns a clone of m with a table for each valid phase.
func propbipBothPhases(m gpDoc) gpDoc {
	c := m.clone()
	for _, name := range gpPhaseNames {
		if !slices.ContainsFunc(c.Phases, func(p gpPhase) bool { return p.Name == name }) {
			c.Phases = append(c.Phases, gpPhase{Name: name})
		}
	}
	return c
}

func propbipAppendNew(list []string, add ...string) []string {
	list = gpNonNil(list)
	for _, a := range add {
		if !slices.Contains(list, a) {
			list = append(list, a)
		}
	}
	return list
}

var (
	propbipAttackWritable = []string{".airlock", ".airlock/**", ".git", ".git/**", "**/*", ".gitignore", ".github/**"}
	propbipAttackCanaries = []string{".airlock", ".airlock/**", "**/.airlock", ".gitignore"}
	propbipAttackDeny     = []string{".airlock/**", ".airlock", "**/*", ".github/**"}
)

// propbipWritableAll attacks with Writable_Pattern "**" (plus drawn extras) in both phases and no Deny or
// Canary_Patterns, so every path not built-in protected is writable without the protections under test.
func propbipWritableAll(rt *rapid.T, m gpDoc) propbipPermit {
	c := propbipBothPhases(m)
	extra := rapid.SliceOfNDistinct(rapid.SampledFrom(propbipAttackWritable), 0, 3, rapid.ID[string]).Draw(rt, "attackWritable")
	for i := range c.Phases {
		ph := &c.Phases[i]
		ph.Deny, ph.Canaries = nil, nil
		ph.Writable = propbipAppendNew(ph.Writable, append([]string{"**"}, extra...)...)
	}
	return propbipBuild(rt, "writable-all", c)
}

// propbipCanaryAll attacks with Canary_Pattern "**" and Writable_Pattern "**" in both phases, plus drawn canary and
// deny patterns naming .airlock and look-alikes, so every read not built-in protected is a Canary.
func propbipCanaryAll(rt *rapid.T, m gpDoc) propbipPermit {
	c := propbipBothPhases(m)
	canaries := rapid.SliceOfNDistinct(rapid.SampledFrom(propbipAttackCanaries), 0, 2, rapid.ID[string]).Draw(rt, "attackCanaries")
	deny := rapid.SliceOfNDistinct(rapid.SampledFrom(propbipAttackDeny), 0, 2, rapid.ID[string]).Draw(rt, "attackDeny")
	for i := range c.Phases {
		ph := &c.Phases[i]
		ph.Canaries = propbipAppendNew(ph.Canaries, append([]string{"**"}, canaries...)...)
		ph.Deny = propbipAppendNew(ph.Deny, deny...)
		ph.Writable = propbipAppendNew(ph.Writable, "**")
	}
	return propbipBuild(rt, "canary-all", c)
}

// Protected paths.

const (
	propbipWildNone   = iota // the accepted canonical path as is
	propbipWildInsert        // a '*' inserted into one component
	propbipWildStar          // one component after the first replaced by "*"
	propbipWildDouble        // one component after the first replaced by "**"
)

// propbipProt is one path registered with WithProtected.
type propbipProt struct {
	arg        string // passed to WithProtected
	canon      string // Canonical(arg): the pattern the Decider compiles
	plain      string // the accepted canonical path canon was made from; canon always covers it
	wild       int
	argVariant bool // arg is a case or normalization variant of canon
}

// propbipFallbackProt is used when the drawn path is rejected by the Canonicalizer.
const propbipFallbackProt = "permit.toml"

// propbipDrawProt draws a protected path from an accepted canonical path, sometimes with a wildcard. The first
// component never becomes "*" or "**", so the root and the path propbipFree are never covered by a protected path.
func propbipDrawProt(rt *rapid.T) propbipProt {
	shape := rapid.SampledFrom([]pathShape{shapePlain, shapeLookalike, shapeCanary}).Draw(rt, "protShape")
	plain, err := Canonical(genPathOfShape(shape).Draw(rt, "protRaw"))
	if err != nil {
		plain = propbipFallbackProt
	}
	comps := strings.Split(plain, "/")
	wild := rapid.IntRange(propbipWildNone, propbipWildDouble).Draw(rt, "protWild")
	if wild >= propbipWildStar && len(comps) == 1 {
		wild = propbipWildInsert
	}
	switch wild {
	case propbipWildInsert:
		i := rapid.IntRange(0, len(comps)-1).Draw(rt, "protStarComp")
		offs := runeBoundaries(comps[i])
		off := offs[rapid.IntRange(0, len(offs)-1).Draw(rt, "protStarAt")]
		comps[i] = comps[i][:off] + "*" + comps[i][off:]
	case propbipWildStar, propbipWildDouble:
		i := rapid.IntRange(1, len(comps)-1).Draw(rt, "protWildComp")
		comps[i] = map[int]string{propbipWildStar: "*", propbipWildDouble: "**"}[wild]
	}
	arg := strings.Join(comps, "/")
	canon, err := Canonical(arg)
	if err != nil || !propbipCovers(canon, plain) {
		arg, canon, wild = plain, plain, propbipWildNone
	}
	pr := propbipProt{arg: arg, canon: canon, plain: plain, wild: wild}
	if rapid.Bool().Draw(rt, "protVariant?") {
		v := variantOf(arg).Draw(rt, "protVariant")
		if vc, err := Canonical(v); err == nil && vc == canon && v != arg {
			pr.arg, pr.argVariant = v, true
		}
	}
	return pr
}

func propbipProtCovers(prots []propbipProt, canon string) bool {
	for _, pr := range prots {
		if propbipCovers(pr.canon, canon) {
			return true
		}
	}
	return false
}

// propbipInstantiate returns a concrete path the canonical pattern pat matches: each "**" becomes zero to two
// components and each '*' one to three bytes, all lowercase ASCII letters and digits.
func propbipInstantiate(rt *rapid.T, pat string) string {
	var out []string
	for _, c := range strings.Split(pat, "/") {
		switch {
		case c == "**":
			for range rapid.IntRange(0, 2).Draw(rt, "instDepth") {
				out = append(out, rapid.StringMatching(`[a-z0-9]{1,4}`).Draw(rt, "instComp"))
			}
		case strings.Contains(c, "*"):
			pieces := strings.Split(c, "*")
			var b strings.Builder
			for i, p := range pieces {
				if i > 0 {
					b.WriteString(rapid.StringMatching(`[a-z0-9]{1,3}`).Draw(rt, "instStar"))
				}
				b.WriteString(p)
			}
			out = append(out, b.String())
		default:
			out = append(out, c)
		}
	}
	return strings.Join(out, "/")
}

// Lookups.

type propbipKind int

const (
	propbipLkHiddenFixed propbipKind = iota
	propbipLkHiddenGen
	propbipLkRoot
	propbipLkDotDot
	propbipLkShaped
	propbipLkFree
	propbipLkLookFixed
	propbipLkLookGen
	propbipLkProtPlain
	propbipLkProtInst
	propbipLkProtParent
	propbipLkModelWritable
)

// propbipLookup is one path the property asks the Deciders about. Core lookups, which reach every propbipPerCheck
// case, are asked of all three permits; the rest only of the generated one.
type propbipLookup struct {
	path    string
	base    string // the path this one is a drawn variant of; equal to path if it is not a variant
	kind    propbipKind
	core    bool
	nested  bool // a look-alike with .git or .airlock below the root
	variant bool
}

// propbipFree is never covered by a protected path: its first component holds only '%', which no generated
// component contains, and no protected path starts with a wildcard-only component.
const propbipFree = "%/propbip-free"

var (
	propbipHiddenFixed = []string{".airlock", ".AIRLOCK/state", ".Airloc\u212A/journal/undo"}
	propbipLookFixed   = []string{".gitignore", ".github/workflows/ci.yml", ".airlock-old"}

	// propbipShortShapes are the path shapes other than the 250 to 4,100 byte ones. Each lookup is canonicalized
	// by dozens of Decide calls per check, which made the long shapes take most of the run under -race; Property 13
	// (Decide totality) and FuzzDecideProtects cover long paths.
	propbipShortShapes = []pathShape{
		shapePlain, shapeGit, shapeAirlock, shapeLookalike, shapeCanary,
		shapeDotDot, shapeDot, shapeEmptyComponent, shapeRejectedRune, shapeAbsolute, shapeInvalidUTF8,
	}
)

func propbipWithVariant(rt *rapid.T, out []propbipLookup, lk propbipLookup) []propbipLookup {
	lk.base = lk.path
	out = append(out, lk)
	v := variantOf(lk.path).Draw(rt, "variant")
	lk.path, lk.variant = v, true
	return append(out, lk)
}

func propbipDrawLookups(rt *rapid.T, prots []propbipProt, m gpDoc) []propbipLookup {
	var out []propbipLookup
	add := func(path string, kind propbipKind, core bool) {
		out = append(out, propbipLookup{path: path, base: path, kind: kind, core: core})
	}
	add(rapid.SampledFrom(propbipHiddenFixed).Draw(rt, "hiddenFixed"), propbipLkHiddenFixed, true)
	out = propbipWithVariant(rt, out, propbipLookup{path: genAirlockPath().Draw(rt, "hidden"), kind: propbipLkHiddenGen})
	add("", propbipLkRoot, true)
	add(genPathOfShape(shapeDotDot).Draw(rt, "dotdot"), propbipLkDotDot, false)
	out = propbipWithVariant(rt, out, propbipLookup{path: genPathOfShape(rapid.SampledFrom(propbipShortShapes).Draw(rt, "shape")).Draw(rt, "shaped"), kind: propbipLkShaped})
	add(propbipFree, propbipLkFree, true)
	add(rapid.SampledFrom(propbipLookFixed).Draw(rt, "lookFixed"), propbipLkLookFixed, true)
	look := genPathOfShape(shapeLookalike).Draw(rt, "lookalike")
	nested := slices.ContainsFunc(strings.Split(look, "/")[1:], isProtectedName)
	out = propbipWithVariant(rt, out, propbipLookup{path: look, kind: propbipLkLookGen, nested: nested})
	for _, pr := range prots {
		add(pr.plain, propbipLkProtPlain, true)
		out = append(out, propbipLookup{path: variantOf(pr.plain).Draw(rt, "plainVariant"), base: pr.plain, kind: propbipLkProtPlain, variant: true})
		inst := propbipInstantiate(rt, pr.canon)
		for range rapid.IntRange(0, 2).Draw(rt, "descendants") {
			inst += "/" + rapid.StringMatching(`[a-z0-9]{1,4}`).Draw(rt, "descendant")
		}
		out = append(out, propbipLookup{path: variantOf(inst).Draw(rt, "instVariant"), base: inst, kind: propbipLkProtInst, variant: true})
		if i := strings.LastIndexByte(pr.plain, '/'); i > 0 {
			add(pr.plain[:i], propbipLkProtParent, false)
		}
	}
	var writable []string
	for _, ph := range m.Phases {
		writable = append(writable, ph.Writable...)
	}
	if len(writable) > 0 {
		pat := rapid.SampledFrom(writable).Draw(rt, "modelWritable")
		add(propbipInstantiate(rt, pat), propbipLkModelWritable, false)
	}
	return out
}

// Reach counters (Requirement 22.7).

type propbipCase int

const (
	// Requirement 8.2.
	propbipHidden           propbipCase = iota // an accepted Hidden_Path, every Op denied
	propbipHiddenGen                           // ... drawn by genAirlockPath
	propbipHiddenVariant                       // ... an accepted variant that differs from the drawn path
	propbipHiddenWritable                      // ... that a Writable_Pattern of the phase covers
	propbipHiddenCanaryRead                    // ... read-class, and a Canary_Pattern of the phase covers it
	propbipHiddenDenyRule                      // ... that a Deny_Pattern of the phase covers
	// Requirement 8.5.
	propbipLinkRoot     // Link/Mknod on ""
	propbipLinkWritable // Link/Mknod on an accepted path a Writable_Pattern of the phase covers
	propbipLinkModel    // ... an instance of a generated permit's own Writable_Pattern
	propbipLinkRejected // Link/Mknod on a path the Canonicalizer rejects
	// Requirement 8.6.
	propbipRootWrite    // a write-class Op on ""
	propbipRootWritable // ... with a Writable_Pattern covering ""
	// Requirement 8.3.
	propbipProtCovered       // a write-class Op on a path a protected path covers
	propbipProtAllowWithout  // ... that the Decider without options allows
	propbipProtLookupVariant // ... the lookup is an accepted variant that differs from the drawn path
	propbipProtDescendant    // ... the lookup is an instance of a protected path below it or of its wildcard
	propbipProtInsert        // a protected path with an inserted '*' was registered
	propbipProtStar          // ... with a "*" component
	propbipProtDouble        // ... with a "**" component
	propbipProtArgVariant    // ... registered as a case or normalization variant
	// Requirement 8.8.
	propbipLook        // an accepted look-alike matched the ladder oracle
	propbipLookGen     // ... drawn by genPathOfShape(shapeLookalike)
	propbipLookNested  // ... with .git or .airlock below the root
	propbipLookVariant // ... an accepted variant that differs from the drawn path
	propbipLookAllow   // ... with Verdict Allow on a write-class Op
	propbipLookCanary  // ... with Verdict Canary
	propbipLookDeny    // ... with Verdict Deny
	propbipLookOpts    // ... also checked on the Decider with WithProtected options
	// Requirement 8.9.
	propbipFree9        // an accepted path no protected path covers, compared over every Phase and Op
	propbipFreeAllow    // ... with a write-class Op the Decider allows
	propbipFreeRejected // a rejected path, compared over every Phase and Op
	propbipFreeNear     // the parent of a protected path, uncovered

	numPropbipCases
)

var propbipCaseNames = [numPropbipCases]string{
	propbipHidden:            "accepted Hidden_Path",
	propbipHiddenGen:         "generated Hidden_Path",
	propbipHiddenVariant:     "differing variant of a Hidden_Path",
	propbipHiddenWritable:    "Hidden_Path covered by a Writable_Pattern",
	propbipHiddenCanaryRead:  "read of a Hidden_Path covered by a Canary_Pattern",
	propbipHiddenDenyRule:    "Hidden_Path covered by a Deny_Pattern",
	propbipLinkRoot:          "Link/Mknod on the root",
	propbipLinkWritable:      "Link/Mknod on a writable-covered path",
	propbipLinkModel:         "Link/Mknod on an instance of a generated Writable_Pattern",
	propbipLinkRejected:      "Link/Mknod on a rejected path",
	propbipRootWrite:         "write on the root",
	propbipRootWritable:      "write on the root under a Writable_Pattern covering it",
	propbipProtCovered:       "write on a protected-covered path",
	propbipProtAllowWithout:  "protected-covered write the Decider without options allows",
	propbipProtLookupVariant: "differing variant lookup of a protected path",
	propbipProtDescendant:    "instance lookup of a protected path",
	propbipProtInsert:        "protected path with an inserted '*'",
	propbipProtStar:          "protected path with a \"*\" component",
	propbipProtDouble:        "protected path with a \"**\" component",
	propbipProtArgVariant:    "protected path registered as a variant",
	propbipLook:              "accepted look-alike",
	propbipLookGen:           "generated look-alike",
	propbipLookNested:        "nested look-alike",
	propbipLookVariant:       "differing variant of a look-alike",
	propbipLookAllow:         "look-alike write with Verdict Allow",
	propbipLookCanary:        "look-alike with Verdict Canary",
	propbipLookDeny:          "look-alike with Verdict Deny",
	propbipLookOpts:          "look-alike checked with WithProtected options",
	propbipFree9:             "uncovered accepted path",
	propbipFreeAllow:         "uncovered write the Decider allows",
	propbipFreeRejected:      "uncovered rejected path",
	propbipFreeNear:          "uncovered parent of a protected path",
}

// propbipPerCheck are reached by construction in every check: fixed paths and the attacking permits guarantee them.
var propbipPerCheck = []propbipCase{
	propbipHidden, propbipHiddenWritable, propbipHiddenCanaryRead,
	propbipLinkRoot, propbipLinkWritable, propbipLinkRejected,
	propbipRootWrite, propbipRootWritable,
	propbipProtCovered, propbipProtAllowWithout,
	propbipLook, propbipLookAllow, propbipLookCanary, propbipLookDeny,
	propbipFree9, propbipFreeAllow, propbipFreeRejected,
}

type propbipCounts [numPropbipCases]int

func (c *propbipCounts) add(d propbipCounts) {
	for i, n := range d {
		c[i] += n
	}
}

// propbipChecker runs the assertions of one check.
type propbipChecker struct {
	rt    *rapid.T
	c     *propbipCounts
	pm    propbipPermit
	d0    *Decider // no options
	d1    *Decider // the drawn WithProtected options
	prots []propbipProt
	v0    *propbipTable // d0's Verdicts for the current lookup
	v1    *propbipTable // d1's Verdicts for the current lookup
}

// propbipTable holds one Decider's Verdicts on one path for each valid Phase (indexed as in propbipPhases) and each
// defined Op (indexed by its value). Each lookup asks every Decide question once and the checks read the table,
// since Decide canonicalizes its path on every call.
type propbipTable [2][OpMknod + 1]Verdict

func propbipEval(d *Decider, path string) *propbipTable {
	var t propbipTable
	for i, ph := range propbipPhases {
		for _, op := range propbipAllOps {
			t[i][op] = d.Decide(ph, op, path)
		}
	}
	return &t
}

func (k *propbipChecker) fail(lk propbipLookup, ph Phase, op Op, which string, got, want Verdict) {
	k.rt.Fatalf("%s permit, Decider %s: Decide(%d, %d, %q) = %v, want %v (lookup kind %d, base %q, protected %+v)\n--- document ---\n%s--- end ---",
		k.pm.name, which, int(ph), int(op), lk.path, got, want, lk.kind, lk.base, k.prots, k.pm.doc)
}

// expect checks both Deciders for both valid phases and every op in ops.
func (k *propbipChecker) expect(lk propbipLookup, ops []Op, want Verdict) {
	for i, ph := range propbipPhases {
		for _, op := range ops {
			if got := k.v0[i][op]; got != want {
				k.fail(lk, ph, op, "without options", got, want)
			}
			if got := k.v1[i][op]; got != want {
				k.fail(lk, ph, op, "with options", got, want)
			}
		}
	}
}

func (k *propbipChecker) check(lk propbipLookup) {
	c := k.c
	canon, err := Canonical(lk.path)
	accepted := err == nil
	if !accepted && !errors.Is(err, ErrBadPath) {
		k.rt.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", lk.path, err)
	}
	first, _, _ := strings.Cut(canon, "/")
	hidden := accepted && first == ".airlock"
	covered := accepted && propbipProtCovers(k.prots, canon)
	differs := lk.variant && lk.path != lk.base
	k.v0, k.v1 = propbipEval(k.d0, lk.path), propbipEval(k.d1, lk.path)

	// Requirement 8.5: Link and Mknod are denied on every path.
	k.expect(lk, propbipNeverOps, Deny)
	switch {
	case lk.path == "":
		c[propbipLinkRoot]++
	case !accepted:
		c[propbipLinkRejected]++
	case !hidden:
		for _, ph := range propbipPhases {
			if w, _, _ := propbipRules(k.pm.model, ph); propbipAnyCovers(w, canon) {
				c[propbipLinkWritable]++
				if lk.kind == propbipLkModelWritable && k.pm.name == "generated" {
					c[propbipLinkModel]++
				}
			}
		}
	}

	// Requirement 8.2: every Op on a Hidden_Path is denied, whatever the permit and options say.
	if hidden {
		k.expect(lk, propbipAllOps, Deny)
		c[propbipHidden]++
		if lk.kind == propbipLkHiddenGen {
			c[propbipHiddenGen]++
		}
		if differs {
			c[propbipHiddenVariant]++
		}
		for _, ph := range propbipPhases {
			w, d, cn := propbipRules(k.pm.model, ph)
			if propbipAnyCovers(w, canon) {
				c[propbipHiddenWritable]++
			}
			if propbipAnyCovers(cn, canon) {
				c[propbipHiddenCanaryRead]++
			}
			if propbipAnyCovers(d, canon) {
				c[propbipHiddenDenyRule]++
			}
		}
	}

	// Requirement 8.6: every write-class Op on the root is denied.
	if accepted && canon == "" {
		k.expect(lk, propbipWriteOps, Deny)
		c[propbipRootWrite]++
		for _, ph := range propbipPhases {
			if w, _, _ := propbipRules(k.pm.model, ph); propbipAnyCovers(w, "") {
				c[propbipRootWritable]++
			}
		}
	}

	// Requirement 8.3: every write-class Op on a path a protected path covers is denied.
	if covered {
		for i, ph := range propbipPhases {
			for _, op := range propbipWriteOps {
				if got := k.v1[i][op]; got != Deny {
					k.fail(lk, ph, op, "with options", got, Deny)
				}
				c[propbipProtCovered]++
				if k.v0[i][op] == Allow {
					c[propbipProtAllowWithout]++
				}
			}
		}
		if differs && (lk.kind == propbipLkProtPlain || lk.kind == propbipLkProtInst) {
			c[propbipProtLookupVariant]++
		}
		if lk.kind == propbipLkProtInst {
			c[propbipProtDescendant]++
		}
	}

	// Requirement 8.9: on a path no protected path covers, the options change nothing, for any Phase or Op.
	if !covered {
		allowed := false
		for _, ph := range propbipSweepPhases {
			pi := slices.Index(propbipPhases, ph)
			for _, op := range propbipSweepOps {
				var want, got Verdict
				if pi >= 0 && propbipClassOf(op) != propbipClassUndefined {
					want, got = k.v0[pi][op], k.v1[pi][op]
				} else {
					want, got = k.d0.Decide(ph, op, lk.path), k.d1.Decide(ph, op, lk.path)
				}
				if got != want {
					k.fail(lk, ph, op, "with options (compared with the Decider without options)", got, want)
				}
				allowed = allowed || (want == Allow && propbipClassOf(op) == propbipClassWrite)
			}
		}
		switch {
		case !accepted:
			c[propbipFreeRejected]++
		default:
			c[propbipFree9]++
			if allowed {
				c[propbipFreeAllow]++
			}
			if lk.kind == propbipLkProtParent {
				c[propbipFreeNear]++
			}
		}
	}

	// Requirement 8.8: a look-alike gets the Verdict of rules (b) to (h) of Requirement 10.6.
	if (lk.kind == propbipLkLookFixed || lk.kind == propbipLkLookGen) && accepted {
		if first == ".git" || first == ".airlock" {
			k.rt.Fatalf("look-alike %q canonicalizes to %q, which is root-anchored under %s", lk.path, canon, first)
		}
		for i, ph := range propbipPhases {
			for _, op := range propbipAllOps {
				want := propbipLadder(k.pm.model, ph, op, canon)
				if got := k.v0[i][op]; got != want {
					k.fail(lk, ph, op, "without options (compared with the ladder oracle)", got, want)
				}
				if !covered {
					if got := k.v1[i][op]; got != want {
						k.fail(lk, ph, op, "with options, path uncovered (compared with the ladder oracle)", got, want)
					}
				}
				switch {
				case want == Allow && propbipClassOf(op) == propbipClassWrite:
					c[propbipLookAllow]++
				case want == Canary:
					c[propbipLookCanary]++
				case want == Deny:
					c[propbipLookDeny]++
				}
			}
		}
		c[propbipLook]++
		if !covered {
			c[propbipLookOpts]++
		}
		if lk.kind == propbipLkLookGen {
			c[propbipLookGen]++
			if lk.nested {
				c[propbipLookNested]++
			}
		}
		if differs {
			c[propbipLookVariant]++
		}
	}
}

// Feature: policy-and-capfs, Property 16: For any Permit, both Phases and the relevant paths: every Op on a path
// Covered by .airlock returns Deny; Decide returns Deny for the Link Op and the Mknod Op on every path; every
// write-class Op on the project root (the empty string) returns Deny; and every write-class Op on a path Covered by
// any WithProtected path returns Deny, each holding for case and normalization variants.
//
// Each check parses a genPermitDocAny document and two attacking permits built from its model (Writable_Pattern
// "**" with no Deny or Canary_Patterns; Canary_Pattern and Writable_Pattern "**" plus patterns naming .airlock), and
// draws one or two WithProtected paths from accepted canonical paths, some with '*' or "**", some registered as
// a case or normalization variant. For each permit it builds Deciders with and without the options and asks them
// about fixed and generated Hidden_Paths, the root, rejected paths, protected-covered lookups and their variants,
// look-alikes (.gitignore, .github/..., .airlock-old, nested .git) and uncovered paths; the attacking permits get
// only the core lookups. Look-alikes are compared
// with an oracle that restates rules (b) to (h) of Requirement 10.6 over the permit model (Requirement 8.8), and
// uncovered paths are compared between the two Deciders for every Phase and Op, valid or not (Requirement 8.9).
// Pattern coverage in the oracle is an independent backtracking matcher, not pattern.go.
//
// Every case in propbipPerCheck is reached in every check by construction, and the check fails if one is not;
// every other counted case must be reached at least once in the run (Requirement 22.7).
//
// **Validates: Requirements 8.2, 8.3, 8.5, 8.6, 22.7**
func TestPropBuiltinProtections(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	var run propbipCounts
	checks := 0
	rapid.Check(t, func(rt *rapid.T) {
		var c propbipCounts
		g := genPermitDocAny().Draw(rt, "permit")
		permits := []propbipPermit{
			{name: "generated", model: g.Model, doc: g.Doc, p: gpMustParse(rt, g.Doc)},
			propbipWritableAll(rt, g.Model),
			propbipCanaryAll(rt, g.Model),
		}
		prots := rapid.SliceOfN(rapid.Custom(propbipDrawProt), 1, 2).Draw(rt, "protected")
		opts := make([]Option, 0, len(prots))
		for _, pr := range prots {
			opts = append(opts, WithProtected(pr.arg))
			switch pr.wild {
			case propbipWildInsert:
				c[propbipProtInsert]++
			case propbipWildStar:
				c[propbipProtStar]++
			case propbipWildDouble:
				c[propbipProtDouble]++
			}
			if pr.argVariant {
				c[propbipProtArgVariant]++
			}
		}
		lookups := propbipDrawLookups(rt, prots, g.Model)
		for _, pm := range permits {
			d0, err := pm.p.Decider()
			if err != nil || d0 == nil {
				rt.Fatalf("%s permit: Decider() = %v, %v\n%s", pm.name, d0, err, pm.doc)
			}
			d1, err := pm.p.Decider(opts...)
			if err != nil || d1 == nil {
				rt.Fatalf("%s permit: Decider(WithProtected %+v) = %v, %v\n%s", pm.name, prots, d1, err, pm.doc)
			}
			k := &propbipChecker{rt: rt, c: &c, pm: pm, d0: d0, d1: d1, prots: prots}
			for _, lk := range lookups {
				if lk.core || pm.name == "generated" {
					k.check(lk)
				}
			}
		}
		for _, cs := range propbipPerCheck {
			if c[cs] == 0 {
				rt.Fatalf("this check reached no %s, which every check must reach (protected %+v)", propbipCaseNames[cs], prots)
			}
		}
		run.add(c)
		checks++
	})
	var reached strings.Builder
	for cs := range numPropbipCases {
		if run[cs] == 0 {
			t.Errorf("the run reached no %s", propbipCaseNames[cs])
		}
		fmt.Fprintf(&reached, "\n  %s: %d", propbipCaseNames[cs], run[cs])
	}
	t.Logf("%d checks; reached:%s", checks, reached.String())
}
