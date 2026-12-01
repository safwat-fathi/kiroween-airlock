package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 20 generator and oracle. The generator builds every well-formed component from canonical units, so it
// knows each component's Canonical_Form without calling Canonical. The oracle restates Requirement 11 from the
// definitions of Collapsed_Target, Lexical_Resolution, Outermost_Package_Output_Tree and Component_Descendant, using
// joined strings and a string-prefix test on "tree/" where symlink.go compares component slices.

// propsymComp is one generated component: the spelling put in the path and the Canonical_Form it was built from.
// The target tokens "." and ".." are their own spelling and form.
type propsymComp struct{ raw, canon string }

// propsymLink is a generated link path. When valid is false a corruption made raw a path Canonical rejects (or the
// project root), and comps no longer describes raw.
type propsymLink struct {
	raw   string
	comps []propsymComp
	valid bool
}

// propsymTarget is a generated symlink target. When valid is false a corruption made raw a target Requirement 11.1
// rejects whatever toks says.
type propsymTarget struct {
	raw   string
	toks  []propsymComp
	valid bool
}

// propsymCase is one generated input: package-output names (Canonical_Form, as Parse stores them), link and target.
type propsymCase struct {
	pkgOut []string
	link   propsymLink
	target propsymTarget
}

// propsymPkgOutSets are the package-output lists a case draws from. The empty list makes every ".." target fail.
var propsymPkgOutSets = [][]string{
	{"node_modules", "vendor"},
	{"node_modules"},
	{"vendor", "p\u00e2quets"},
	{"node_modules", "vendor", "p\u00e2quets"},
	{},
}

// propsymTreeNames are the Canonical_Forms of names that are package outputs in some propsymPkgOutSets entry.
var propsymTreeNames = []string{"node_modules", "vendor", "p\u00e2quets"}

// propsymNearMatches contain or resemble a tree name but are never a listed name (Requirement 11.6, 11.10).
var propsymNearMatches = []string{
	"node_modules2", "my_node_modules", "node_module", "node-modules", "node_modules ", "nodemodules",
	"vendors", "_vendor", "vendor.bak", "paquets", "p\u00e2quet", "node_modules.",
}

// propsymPlainUnits are the canonical units of ordinary components. "ss" may be spelled ß or ẞ.
var propsymPlainUnits = append(splitRunes("abcdefghijklmnopqrstuvwxyz0123456789-_.@+~"), "\u00e9", "\u00e2", "ss")

// propsymSpell returns a spelling of canon (built from propsymPlainUnits and the name lists) that Canonical maps back
// to canon: each ASCII letter in either case ("k" also as U+212A KELVIN SIGN), "é" and "â" precomposed or decomposed
// in either case. No spelling starts with a combining mark, so NFC never joins it to the previous unit.
func propsymSpell(t *rapid.T, canon string) string {
	var b strings.Builder
	for _, r := range canon {
		switch {
		case r == 'k':
			b.WriteString(rapid.SampledFrom([]string{"k", "K", "\u212a"}).Draw(t, "spellK"))
		case r >= 'a' && r <= 'z':
			if rapid.Bool().Draw(t, "upper") {
				r += 'A' - 'a'
			}
			b.WriteRune(r)
		case r == '\u00e9':
			b.WriteString(rapid.SampledFrom([]string{"\u00e9", "\u00c9", "e\u0301", "E\u0301"}).Draw(t, "spellE"))
		case r == '\u00e2':
			b.WriteString(rapid.SampledFrom([]string{"\u00e2", "\u00c2", "a\u0302", "A\u0302"}).Draw(t, "spellA"))
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// propsymDrawPlain draws an ordinary component of 1 to 8 canonical units, never "." or "..".
func propsymDrawPlain(t *rapid.T) propsymComp {
	var raw, canon strings.Builder
	for range rapid.IntRange(1, 8).Draw(t, "units") {
		u := rapid.SampledFrom(propsymPlainUnits).Draw(t, "unit")
		canon.WriteString(u)
		if u == "ss" && rapid.Bool().Draw(t, "sharpS") {
			raw.WriteString(rapid.SampledFrom([]string{"\u00df", "\u1e9e"}).Draw(t, "spellSS"))
		} else {
			raw.WriteString(propsymSpell(t, u))
		}
	}
	c := propsymComp{raw.String(), canon.String()}
	if c.canon == "." || c.canon == ".." {
		c = propsymComp{"x" + c.raw, "x" + c.canon}
	}
	return c
}

// propsymDrawNamed draws a spelling of a name from names.
func propsymDrawNamed(t *rapid.T, names []string, label string) propsymComp {
	n := rapid.SampledFrom(names).Draw(t, label)
	return propsymComp{propsymSpell(t, n), n}
}

// propsymDrawLinkComp draws one link-path component: often a tree name, else an ordinary component or a near-match.
func propsymDrawLinkComp(t *rapid.T) propsymComp {
	switch k := rapid.IntRange(0, 9).Draw(t, "linkCompKind"); {
	case k < 4:
		return propsymDrawNamed(t, propsymTreeNames, "tree")
	case k < 7:
		return propsymDrawPlain(t)
	default:
		return propsymDrawNamed(t, propsymNearMatches, "near")
	}
}

func propsymRaws(cs []propsymComp) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.raw
	}
	return out
}

func propsymCanons(cs []propsymComp) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.canon
	}
	return out
}

// propsymInsertAt inserts ins into s at a drawn rune boundary.
func propsymInsertAt(t *rapid.T, s, ins string) string {
	offs := runeBoundaries(s)
	off := offs[rapid.IntRange(0, len(offs)-1).Draw(t, "insertAt")]
	return s[:off] + ins + s[off:]
}

// propsymCorruptLink replaces l.raw with a link path Canonical rejects, or the project root.
func propsymCorruptLink(t *rapid.T, l propsymLink) propsymLink {
	raws := propsymRaws(l.comps)
	switch rapid.IntRange(0, 7).Draw(t, "linkCorruption") {
	case 0:
		l.raw = ""
	case 1:
		l.raw = "/" + l.raw
	case 2: // "a//b" or a trailing "/"
		l.raw = strings.Join(slices.Insert(raws, rapid.IntRange(1, len(raws)).Draw(t, "at"), ""), "/")
	case 3:
		dot := rapid.SampledFrom([]string{".", ".."}).Draw(t, "dot")
		l.raw = strings.Join(slices.Insert(raws, rapid.IntRange(0, len(raws)).Draw(t, "at"), dot), "/")
	case 4:
		l.raw = propsymInsertAt(t, l.raw, "\x00")
	case 5:
		l.raw = propsymInsertAt(t, l.raw, "\u200b")
	case 6:
		l.raw = propsymInsertAt(t, l.raw, "\u0131")
	default:
		l.raw = propsymInsertAt(t, l.raw, "\xff")
	}
	l.valid = false
	return l
}

// propsymCorruptTarget replaces tg.raw with a target Requirement 11.1 rejects.
func propsymCorruptTarget(t *rapid.T, tg propsymTarget) propsymTarget {
	switch rapid.IntRange(0, 9).Draw(t, "targetCorruption") {
	case 0:
		tg.raw = ""
	case 1:
		tg.raw = "/" + tg.raw
	case 2:
		tg.raw += "/"
	case 3:
		var slashes []int
		for i := range len(tg.raw) {
			if tg.raw[i] == '/' {
				slashes = append(slashes, i)
			}
		}
		if len(slashes) == 0 {
			tg.raw += "//x"
		} else {
			i := slashes[rapid.IntRange(0, len(slashes)-1).Draw(t, "slash")]
			tg.raw = tg.raw[:i] + "/" + tg.raw[i:]
		}
	case 4:
		tg.raw = propsymInsertAt(t, tg.raw, "\x00")
	case 5:
		tg.raw = propsymInsertAt(t, tg.raw, "\u200b")
	case 6:
		tg.raw = propsymInsertAt(t, tg.raw, "\xff")
	case 7:
		tg.raw = propsymInsertAt(t, tg.raw, "\u0131")
	case 8: // 4,096 bytes, one over the limit, and otherwise a ".." run
		tg.raw = strings.Repeat("../", 1365) + "."
	default: // a 256-byte component
		tg.raw = strings.TrimPrefix(tg.raw+"/"+strings.Repeat("a", 256), "/")
	}
	tg.valid = false
	return tg
}

// propsymOutermost returns the length of the shortest prefix of parent whose last component is in pkgOut, or 0.
func propsymOutermost(parent, pkgOut []string) int {
	for i := range parent {
		if slices.Contains(pkgOut, parent[i]) {
			return i + 1
		}
	}
	return 0
}

// propsymDrawTarget draws a target of 0 to 2 leading "." components, a run of ".." components and 0 to 3 more
// components ("." and ".." among them). The ".." run is sometimes sized to land just inside, on, or just outside the
// outermost tree (or the root when there is none), so near-escapes and exact escapes are common.
func propsymDrawTarget(t *rapid.T, parent, pkgOut []string) propsymTarget {
	dot := propsymComp{".", "."}
	dotdot := propsymComp{"..", ".."}
	var toks []propsymComp
	for range rapid.IntRange(0, 2).Draw(t, "leadingDots") {
		toks = append(toks, dot)
	}
	var up int
	switch rapid.IntRange(0, 3).Draw(t, "upMode") {
	case 0:
		up = rapid.IntRange(0, len(parent)+1).Draw(t, "up")
	case 1:
		edge := len(parent) // ".." count that reaches the root
		if n := propsymOutermost(parent, pkgOut); n > 0 {
			edge = len(parent) - n // ".." count that reaches the tree itself
		}
		up = max(0, edge+rapid.IntRange(-1, 1).Draw(t, "edgeOffset"))
	case 2: // reach the root, or climb one above it
		up = len(parent) + rapid.IntRange(0, 1).Draw(t, "rootOffset")
	}
	for range up {
		toks = append(toks, dotdot)
		if rapid.IntRange(0, 5).Draw(t, "dotInRun") == 5 {
			toks = append(toks, dot)
		}
	}
	for range rapid.IntRange(0, 3).Draw(t, "tail") {
		switch k := rapid.IntRange(0, 5).Draw(t, "tailKind"); {
		case k < 3:
			toks = append(toks, propsymDrawPlain(t))
		case k == 3:
			toks = append(toks, propsymDrawNamed(t, propsymTreeNames, "tree"))
		case k == 4:
			toks = append(toks, dot)
		default:
			toks = append(toks, dotdot)
		}
	}
	if len(toks) == 0 { // the empty target comes from propsymCorruptTarget instead
		toks = append(toks, propsymDrawPlain(t))
	}
	return propsymTarget{raw: strings.Join(propsymRaws(toks), "/"), toks: toks, valid: true}
}

// genPropsymCase generates a Property 20 input.
func genPropsymCase() *rapid.Generator[propsymCase] {
	return rapid.Custom(func(t *rapid.T) propsymCase {
		pkgOut := slices.Clone(rapid.SampledFrom(propsymPkgOutSets).Draw(t, "pkgOut"))
		comps := make([]propsymComp, rapid.IntRange(1, 7).Draw(t, "linkDepth"))
		for i := range comps {
			comps[i] = propsymDrawLinkComp(t)
		}
		link := propsymLink{raw: strings.Join(propsymRaws(comps), "/"), comps: comps, valid: true}
		target := propsymDrawTarget(t, propsymCanons(comps[:len(comps)-1]), pkgOut)
		if rapid.IntRange(0, 9).Draw(t, "corruptLink?") == 9 {
			link = propsymCorruptLink(t, link)
		}
		if rapid.IntRange(0, 5).Draw(t, "corruptTarget?") == 5 {
			target = propsymCorruptTarget(t, target)
		}
		return propsymCase{pkgOut: pkgOut, link: link, target: target}
	})
}

// propsymVerdict is the oracle's decision.
type propsymVerdict int

const (
	propsymAccept        propsymVerdict = iota
	propsymRejectInvalid                // Requirement 11.1 or 11.2: malformed target or link path, or the root
	propsymRejectNoTree                 // Requirement 11.4, 11.10: ".." without an Outermost_Package_Output_Tree
	propsymRejectClimb                  // Requirement 11.5: resolution climbs above the project root
	propsymRejectLeave                  // Requirement 11.5, 11.11, 11.12: resolution leaves the tree
)

var propsymVerdictNames = [...]string{"accept", "reject-invalid", "reject-no-tree", "reject-climb", "reject-leave-tree"}

func (v propsymVerdict) String() string { return propsymVerdictNames[v] }

// propsymResult is the oracle's analysis of one case. The resolution fields are set only when the verdict is not
// propsymRejectInvalid.
type propsymResult struct {
	verdict           propsymVerdict
	hasDot, hasDotDot bool
	resolved          string // Lexical_Resolution of the target ("." dropped as it is met) against the parent
	climbed           bool
	collapsed         string // Lexical_Resolution of the Collapsed_Target against the parent
	collapsedClimbed  bool
	treeLen           int    // components in the Outermost_Package_Output_Tree, 0 when there is none
	tree              string // the Outermost_Package_Output_Tree, joined
	nested            bool   // the parent has more than one package-output component
}

// propsymResolve is Lexical_Resolution: it walks toks left to right from parent, dropping ".", and letting ".."
// remove the last component. It reports true if a ".." found nothing to remove.
func propsymResolve(parent, toks []string) (string, bool) {
	stack := slices.Clone(parent)
	for _, c := range toks {
		switch c {
		case ".":
		case "..":
			if len(stack) == 0 {
				return "", true
			}
			stack = stack[:len(stack)-1]
		default:
			stack = append(stack, c)
		}
	}
	return strings.Join(stack, "/"), false
}

// propsymOracle decides a case from Requirement 11 alone.
func propsymOracle(c propsymCase) propsymResult {
	var r propsymResult
	if !c.link.valid || len(c.link.comps) == 0 || !c.target.valid || len(c.target.toks) == 0 {
		r.verdict = propsymRejectInvalid
		return r
	}
	toks := propsymCanons(c.target.toks)
	var collapsed []string
	for _, s := range toks {
		switch s {
		case ".":
			r.hasDot = true
			continue
		case "..":
			r.hasDotDot = true
		}
		collapsed = append(collapsed, s)
	}
	if len(collapsed) == 0 { // "." or "./."
		r.verdict = propsymRejectInvalid
		return r
	}
	parent := propsymCanons(c.link.comps[:len(c.link.comps)-1])
	for i := range parent {
		if !slices.Contains(c.pkgOut, parent[i]) {
			continue
		}
		if r.treeLen == 0 {
			r.treeLen, r.tree = i+1, strings.Join(parent[:i+1], "/")
		} else {
			r.nested = true
		}
	}
	r.resolved, r.climbed = propsymResolve(parent, toks)
	r.collapsed, r.collapsedClimbed = propsymResolve(parent, collapsed)
	switch {
	case !r.hasDotDot:
		r.verdict = propsymAccept
	case r.treeLen == 0:
		r.verdict = propsymRejectNoTree
	case r.climbed:
		r.verdict = propsymRejectClimb
	case r.resolved != r.tree && !strings.HasPrefix(r.resolved, r.tree+"/"):
		r.verdict = propsymRejectLeave
	default:
		r.verdict = propsymAccept
	}
	return r
}

// propsymCounts counts what the generator reached, so the property fails when a branch was never exercised
// (Requirements 21.10, 22.7).
type propsymCounts struct {
	verdicts         [len(propsymVerdictNames)]int
	acceptedDotDot   int // accepted with a ".." component (Requirement 21.10)
	acceptedPlain    int // accepted without a ".." component
	acceptedDot      int // accepted with a "." component
	acceptedOnTree   int // accepted, ".." resolving to the tree itself
	acceptedVariant  int // accepted ".." target whose tree component is spelled differently from its canonical form
	nestedDotDot     int // ".." target under nested package-output trees, any verdict
	nearMatchNoTree  int // rejected for no tree while a near-match component was in the parent
	rejectedLinkOnly int // well-formed target rejected only because the link path is malformed
}

func (n *propsymCounts) add(c propsymCase, r propsymResult) {
	n.verdicts[r.verdict]++
	switch r.verdict {
	case propsymAccept:
		switch {
		case r.hasDotDot:
			n.acceptedDotDot++
			if r.resolved == r.tree {
				n.acceptedOnTree++
			}
			if tc := c.link.comps[r.treeLen-1]; tc.raw != tc.canon {
				n.acceptedVariant++
			}
		default:
			n.acceptedPlain++
		}
		if r.hasDot {
			n.acceptedDot++
		}
	case propsymRejectNoTree:
		for _, lc := range c.link.comps[:len(c.link.comps)-1] {
			if slices.Contains(propsymNearMatches, lc.canon) {
				n.nearMatchNoTree++
				break
			}
		}
	case propsymRejectInvalid:
		if !c.link.valid && c.target.valid {
			n.rejectedLinkOnly++
		}
	}
	if r.hasDotDot && r.nested {
		n.nestedDotDot++
	}
}

// propsymCasesPerCheck is the number of cases each rapid check draws.
const propsymCasesPerCheck = 8

// propsymCheckCase runs CheckSymlink on c, checks containment for an accepted case and exact agreement with the
// oracle, and counts the case.
func propsymCheckCase(rt *rapid.T, c propsymCase, n *propsymCounts) {
	p := Permit{pkgOut: c.pkgOut}
	err := p.CheckSymlink(c.link.raw, c.target.raw)
	r := propsymOracle(c)

	// Identical inputs give the identical result, also from a separately built Permit (Requirement 11.9).
	if again := (Permit{pkgOut: slices.Clone(c.pkgOut)}).CheckSymlink(c.link.raw, c.target.raw); (again == nil) != (err == nil) {
		rt.Fatalf("CheckSymlink(%q, %q) gave %v, then %v", c.link.raw, c.target.raw, err, again)
	}
	if err != nil && !errors.Is(err, errBadSymlink) {
		rt.Fatalf("CheckSymlink(%q, %q) error %v does not wrap errBadSymlink", c.link.raw, c.target.raw, err)
	}

	if err == nil { // the containment property proper (Requirement 11.7)
		switch {
		case r.verdict == propsymRejectInvalid:
			rt.Fatalf("CheckSymlink(%q, %q) accepted a malformed link path or target", c.link.raw, c.target.raw)
		case r.climbed:
			rt.Fatalf("CheckSymlink(%q, %q) accepted a target that climbs above the project root", c.link.raw, c.target.raw)
		case r.resolved != r.collapsed || r.collapsedClimbed:
			rt.Fatalf("CheckSymlink(%q, %q): resolution %q differs from the Collapsed_Target's %q",
				c.link.raw, c.target.raw, r.resolved, r.collapsed)
		case r.hasDotDot && r.treeLen == 0:
			rt.Fatalf("CheckSymlink(%q, %q) accepted a \"..\" target with no package-output tree (names %q)",
				c.link.raw, c.target.raw, c.pkgOut)
		case r.hasDotDot && r.resolved != r.tree && !strings.HasPrefix(r.resolved, r.tree+"/"):
			rt.Fatalf("CheckSymlink(%q, %q) accepted resolution %q outside the outermost tree %q",
				c.link.raw, c.target.raw, r.resolved, r.tree)
		}
	}
	if (err == nil) != (r.verdict == propsymAccept) {
		rt.Fatalf("CheckSymlink(%q, %q) with package outputs %q returned %v; oracle says %v (resolution %q, tree %q)",
			c.link.raw, c.target.raw, c.pkgOut, err, r.verdict, r.resolved, r.tree)
	}
	n.add(c, r)
}

// Feature: policy-and-capfs, Property 20: For any link path and target the Symlink_Checker accepts, including
// targets with `.` components, the Lexical_Resolution of the target against the link path's parent directory lies
// inside the project root and equals the Lexical_Resolution of its Collapsed_Target, and when the target has a `..`
// component that resolution equals the link path's Outermost_Package_Output_Tree or is a Component_Descendant of it;
// the accept/reject decision uses only the link path, target and package-output names and is identical for
// identical inputs regardless of filesystem state.
//
// The generator spells every component it builds in drawn case and normalization forms and knows its
// Canonical_Form, so the oracle also predicts every rejection, and the test requires exact agreement with it.
//
// **Validates: Requirements 11.7, 11.1, 11.5, 11.9, 11.12, 21.1, 21.10**
func TestPropSymlinkContainment(t *testing.T) {
	var n propsymCounts
	gen := genPropsymCase()
	rapid.Check(t, func(rt *rapid.T) {
		// Several cases per check, so that the rarer branches are reached on the default 100 checks too.
		for range propsymCasesPerCheck {
			propsymCheckCase(rt, gen.Draw(rt, "case"), &n)
		}
	})
	if t.Failed() {
		return
	}

	t.Logf("verdicts %v %v; accepted: with .. %d (on the tree %d, variant tree spelling %d), without .. %d, with . %d; "+
		"nested-tree .. %d, near-match no-tree %d, link-only rejections %d",
		propsymVerdictNames, n.verdicts, n.acceptedDotDot, n.acceptedOnTree, n.acceptedVariant, n.acceptedPlain,
		n.acceptedDot, n.nestedDotDot, n.nearMatchNoTree, n.rejectedLinkOnly)
	for _, want := range []struct {
		name string
		got  int
	}{
		{"accepted target with a \"..\" component", n.acceptedDotDot},
		{"accepted target without a \"..\" component", n.acceptedPlain},
		{"accepted target with a \".\" component", n.acceptedDot},
		{"accepted \"..\" target resolving to the tree itself", n.acceptedOnTree},
		{"accepted \"..\" target under a case or NFD spelling of the tree name", n.acceptedVariant},
		{"\"..\" target under nested package-output trees", n.nestedDotDot},
		{"rejected \"..\" target with no package-output tree", n.verdicts[propsymRejectNoTree]},
		{"rejected \"..\" target with only a near-match ancestor", n.nearMatchNoTree},
		{"rejected target climbing above the root", n.verdicts[propsymRejectClimb]},
		{"rejected target leaving the outermost tree", n.verdicts[propsymRejectLeave]},
		{"rejected malformed target or link path", n.verdicts[propsymRejectInvalid]},
		{"rejected well-formed target under a malformed link path", n.rejectedLinkOnly},
	} {
		if want.got == 0 {
			t.Errorf("no generated case was a %s", want.name)
		}
	}
}

// TestPropsymOracleExamples checks the Property 20 oracle against the examples of Requirement 11, so a wrong oracle
// cannot agree with a wrong CheckSymlink.
func TestPropsymOracleExamples(t *testing.T) {
	split := func(s string) []propsymComp {
		var cs []propsymComp
		for _, x := range strings.Split(s, "/") {
			cs = append(cs, propsymComp{x, x})
		}
		return cs
	}
	nm := []string{"node_modules"}
	for _, tc := range []struct {
		pkgOut       []string
		link, target string
		want         propsymVerdict
	}{
		{nm, "node_modules/a/l", "../b", propsymAccept},
		{nm, "node_modules/a/l", "..", propsymAccept},
		{nm, "node_modules/a/l", "../../src/x", propsymRejectLeave},
		{nm, "node_modules/a/l", "../../../x", propsymRejectClimb},
		{nm, "node_modules/a/l", "./bin/cli.js", propsymAccept},
		{nm, "node_modules/a/l", ".", propsymRejectInvalid},
		{nm, "node_modules/a/l", "./.", propsymRejectInvalid},
		{nm, "node_modules2/a/l", "../b", propsymRejectNoTree},
		{nm, "my_node_modules/a/l", "../b", propsymRejectNoTree},
		{nm, "my_node_modules/node_modules/a/l", "../../b", propsymRejectLeave},
		{nm, "node_modules/a/node_modules/b/l", "../../../c", propsymAccept},
		{nm, "node_modules/@scope/pkg", "../../packages/pkg", propsymRejectLeave},
		{nm, "node_modules", "../x", propsymRejectNoTree}, // the link itself is not its own tree
		{nil, "node_modules/a/l", "../b", propsymRejectNoTree},
		{nil, "src/l", "x/y", propsymAccept},
	} {
		c := propsymCase{
			pkgOut: tc.pkgOut,
			link:   propsymLink{raw: tc.link, comps: split(tc.link), valid: true},
			target: propsymTarget{raw: tc.target, toks: split(tc.target), valid: true},
		}
		if got := propsymOracle(c).verdict; got != tc.want {
			t.Errorf("oracle(%q, %q, %q) = %v, want %v", tc.pkgOut, tc.link, tc.target, got, tc.want)
		}
	}
}
