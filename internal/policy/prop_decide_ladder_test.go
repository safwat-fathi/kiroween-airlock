package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// The reference evaluator below restates rules (a) to (h) of Requirement 10.6 from the requirement text. It shares
// nothing with decide.go except the policy package's own primitives: Canonical, compilePattern and pattern.covers.
// Every rule is a row that says when it applies and what Verdict it gives; the evaluator lists every rule that applies
// and takes the first in the requirement's order. decide.go uses a different shape (one early-return ladder), so a
// slip in either shows as a disagreement.

// propladRule is one rule of Requirement 10.6, in the order the requirement lists them.
type propladRule int

const (
	propladHidden    propladRule = iota // (a)
	propladNever                        // (b)
	propladProtected                    // (c)
	propladCanary                       // (d)
	propladDeny                         // (e)
	propladWritable                     // (f)
	propladRead                         // (g)
	propladOtherwise                    // (h)

	numPropladRules
)

var propladRuleNames = [numPropladRules]string{
	propladHidden:    "(a) Hidden_Path",
	propladNever:     "(b) Link or Mknod",
	propladProtected: "(c) write on a Protected_Path or the root",
	propladCanary:    "(d) Canary_Pattern",
	propladDeny:      "(e) Deny_Pattern",
	propladWritable:  "(f) write under a Writable_Pattern",
	propladRead:      "(g) read-class",
	propladOtherwise: "(h) otherwise",
}

// propladReachable lists the Verdicts each rule can give, so the run can require every (rule, Verdict) pair. Rule (d)
// gives Canary to a read-class Op and Deny to a write-class one.
var propladReachable = [numPropladRules][]Verdict{
	propladHidden:    {Deny},
	propladNever:     {Deny},
	propladProtected: {Deny},
	propladCanary:    {Canary, Deny},
	propladDeny:      {Deny},
	propladWritable:  {Allow},
	propladRead:      {Allow},
	propladOtherwise: {Deny},
}

// propladPairs are the overlaps that make the order of the ladder observable: the winner and a later rule that
// applies too and would have given a different Verdict. They are Requirement 8.7 ((a) and (c) over a pattern that
// covers the path), 9.3 ((d) over (e) and (f)) and 10.11 ((e) over (f)). Pairs of rules that both give Deny, such as
// (c) over (d) or (a) over (e), cannot be told apart by any Verdict and are not listed.
var propladPairs = []struct{ win, other propladRule }{
	{propladHidden, propladCanary},
	{propladHidden, propladWritable},
	{propladProtected, propladWritable},
	{propladCanary, propladDeny},
	{propladCanary, propladWritable},
	{propladDeny, propladWritable},
}

// The Op classes of Requirements 8 and 9, written out here rather than taken from decide.go.
var (
	propladReadOps  = []Op{OpLookup, OpRead, OpReadlink}
	propladWriteOps = []Op{OpWrite, OpCreate, OpRemove, OpRename, OpSymlink, OpSetAttr}
	propladNeverOps = []Op{OpLink, OpMknod}
	propladOps      = slices.Concat(propladReadOps, propladWriteOps, propladNeverOps)
	propladPhases   = []Phase{PkgInstall, AgentCode}
)

var propladOpNames = map[Op]string{
	OpLookup: "Lookup", OpRead: "Read", OpReadlink: "Readlink",
	OpWrite: "Write", OpCreate: "Create", OpRemove: "Remove", OpRename: "Rename", OpSymlink: "Symlink", OpSetAttr: "SetAttr",
	OpLink: "Link", OpMknod: "Mknod",
}

func propladVerdictName(v Verdict) string {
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

// propladLists are the pattern lists of one phase.
type propladLists struct{ writable, deny, canaries []pattern }

// propladRef is the reference evaluator for one permit model and one set of WithProtected paths.
type propladRef struct {
	phases    map[Phase]propladLists
	git       pattern   // Protected_Path: covers every path whose first component is .git
	airlock   pattern   // Hidden_Path: covers every path whose first component is .airlock
	protected []pattern // the WithProtected paths, as patterns
}

func propladCompile(t gpFatalfer, src string) pattern {
	p, err := compilePattern(src)
	if err != nil {
		t.Fatalf("reference evaluator: compilePattern(%q): %v", src, err)
	}
	return p
}

func propladCompileAll(t gpFatalfer, srcs []string) []pattern {
	out := make([]pattern, len(srcs))
	for i, s := range srcs {
		out[i] = propladCompile(t, s)
	}
	return out
}

// newPropladRef builds the evaluator from the pattern strings of the model m, not from a parsed Permit, so a parser
// that dropped or altered a pattern shows as a disagreement too.
func newPropladRef(t gpFatalfer, m gpDoc, protectedArgs []string) *propladRef {
	r := &propladRef{
		phases:  map[Phase]propladLists{},
		git:     propladCompile(t, ".git"),
		airlock: propladCompile(t, ".airlock"),
	}
	for _, p := range m.Phases {
		var ph Phase
		switch p.Name {
		case "pkg:install":
			ph = PkgInstall
		case "agent:code":
			ph = AgentCode
		default:
			t.Fatalf("reference evaluator: the model has the phase %q", p.Name)
		}
		r.phases[ph] = propladLists{
			writable: propladCompileAll(t, p.Writable),
			deny:     propladCompileAll(t, p.Deny),
			canaries: propladCompileAll(t, p.Canaries),
		}
	}
	for _, arg := range protectedArgs {
		canon, err := Canonical(arg)
		if err != nil {
			t.Fatalf("reference evaluator: WithProtected path %q: %v", arg, err)
		}
		r.protected = append(r.protected, propladCompile(t, canon))
	}
	return r
}

func propladCovers(pats []pattern, canon string) bool {
	for i := range pats {
		if pats[i].covers(canon) {
			return true
		}
	}
	return false
}

// propladOutcome is the reference's answer for one (phase, Op, path).
type propladOutcome struct {
	verdict Verdict
	rule    propladRule              // the first rule that applies
	applies [numPropladRules]bool    // every rule that applies, wherever it stands in the order
	gives   [numPropladRules]Verdict // the Verdict each rule gives for this Op
	// otherWritable: the Op is write-class and a Writable_Pattern of the other phase covers the path.
	otherWritable bool
	// viaOption: a WithProtected path covers the path and neither .git nor the root does.
	viaOption bool
}

// eval applies Requirement 10.6 to a valid phase, a defined Op and the Canonical_Form canon of an accepted path.
func (r *propladRef) eval(ph Phase, op Op, canon string) propladOutcome {
	rules := r.phases[ph]
	read := slices.Contains(propladReadOps, op)
	write := slices.Contains(propladWriteOps, op)
	never := slices.Contains(propladNeverOps, op)
	optionCovers := propladCovers(r.protected, canon)

	var o propladOutcome
	o.applies = [numPropladRules]bool{
		propladHidden:    r.airlock.covers(canon),
		propladNever:     never,
		propladProtected: write && (canon == "" || r.git.covers(canon) || optionCovers),
		propladCanary:    propladCovers(rules.canaries, canon),
		propladDeny:      propladCovers(rules.deny, canon),
		propladWritable:  write && propladCovers(rules.writable, canon),
		propladRead:      read,
		propladOtherwise: true,
	}
	o.gives = [numPropladRules]Verdict{
		propladHidden:    Deny,
		propladNever:     Deny,
		propladProtected: Deny,
		propladCanary:    Deny,
		propladDeny:      Deny,
		propladWritable:  Allow,
		propladRead:      Allow,
		propladOtherwise: Deny,
	}
	if read {
		o.gives[propladCanary] = Canary
	}
	for rule := range numPropladRules {
		if o.applies[rule] {
			o.rule, o.verdict = rule, o.gives[rule]
			break
		}
	}
	other := PkgInstall
	if ph == PkgInstall {
		other = AgentCode
	}
	o.otherWritable = write && propladCovers(r.phases[other].writable, canon)
	o.viaOption = optionCovers && canon != "" && !r.git.covers(canon)
	return o
}

// propladCounts is what a run reached. Every count is of a call on which Decide agreed with the reference.
type propladCounts struct {
	calls   int
	rule    [numPropladRules][3]int               // [first applicable rule][Verdict]
	verdict [3]int                                // [Verdict]
	shadow  [numPropladRules][numPropladRules]int // [winner][later rule that applies and gives another Verdict]
	// otherPhase: rule (h) decided a write-class Op although a Writable_Pattern of the other phase covers the
	// path (Requirement 10.7).
	otherPhase int
	// optionOverWritable: rule (c) denied a write because of a WithProtected path alone, on a path a Writable_Pattern
	// of the phase covers.
	optionOverWritable int
}

func (c *propladCounts) add(o propladOutcome) {
	c.calls++
	c.rule[o.rule][o.verdict]++
	c.verdict[o.verdict]++
	for later := o.rule + 1; later < numPropladRules; later++ {
		if o.applies[later] && o.gives[later] != o.verdict {
			c.shadow[o.rule][later]++
		}
	}
	if o.rule == propladOtherwise && o.otherWritable {
		c.otherPhase++
	}
	if o.rule == propladProtected && o.viaOption && o.applies[propladWritable] {
		c.optionOverWritable++
	}
}

// require fails t for every ladder case the run did not reach: each rule with each Verdict it can give, each of
// Deny, Allow and Canary, each order-sensitive overlap, Requirement 10.7 and a WithProtected denial that only the
// option explains.
func (c *propladCounts) require(t testing.TB, what string) {
	t.Helper()
	if c.calls == 0 {
		t.Errorf("%s: no call was compared", what)
	}
	for rule := range numPropladRules {
		for _, v := range propladReachable[rule] {
			if c.rule[rule][v] == 0 {
				t.Errorf("%s: no call was decided by rule %s with Verdict %s", what, propladRuleNames[rule], propladVerdictName(v))
			}
		}
	}
	for _, v := range []Verdict{Deny, Allow, Canary} {
		if c.verdict[v] == 0 {
			t.Errorf("%s: no call returned %s", what, propladVerdictName(v))
		}
	}
	for _, pr := range propladPairs {
		if c.shadow[pr.win][pr.other] == 0 {
			t.Errorf("%s: no call was decided by rule %s while rule %s applied and gave another Verdict",
				what, propladRuleNames[pr.win], propladRuleNames[pr.other])
		}
	}
	if c.otherPhase == 0 {
		t.Errorf("%s: no write was denied by rule (h) while a Writable_Pattern of the other phase covered its path (Requirement 10.7)", what)
	}
	if c.optionOverWritable == 0 {
		t.Errorf("%s: no write on a writable path was denied only because of a WithProtected path", what)
	}
}

func (c *propladCounts) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d calls", c.calls)
	for rule := range numPropladRules {
		fmt.Fprintf(&b, "\n    %-44s Deny %6d  Allow %6d  Canary %6d", propladRuleNames[rule],
			c.rule[rule][Deny], c.rule[rule][Allow], c.rule[rule][Canary])
	}
	for _, pr := range propladPairs {
		fmt.Fprintf(&b, "\n    %s over %s: %d", propladRuleNames[pr.win], propladRuleNames[pr.other], c.shadow[pr.win][pr.other])
	}
	fmt.Fprintf(&b, "\n    rule (h) with the other phase writable: %d; WithProtected over a writable path: %d", c.otherPhase, c.optionOverWritable)
	return b.String()
}

// Subjects: a Permit with the Deciders built from it and the references that go with them.

// propladConfig is one Decider and the reference for the same options.
type propladConfig struct {
	name string
	d    *Decider
	ref  *propladRef
}

// propladSubject is one Permit under test, with and without WithProtected options.
type propladSubject struct {
	name      string
	model     gpDoc
	doc       []byte
	protected []string
	configs   [2]propladConfig // without options, with options
}

// propladBuild parses doc, which was rendered from model, and builds both Deciders.
func propladBuild(t gpFatalfer, name string, model gpDoc, doc []byte, protected []string) propladSubject {
	p := gpMustParse(t, doc)
	opts := make([]Option, len(protected))
	for i, arg := range protected {
		opts[i] = WithProtected(arg)
	}
	d0, err := p.Decider()
	if err != nil || d0 == nil {
		t.Fatalf("%s permit: Decider() = %v, %v\n--- document ---\n%s--- end ---", name, d0, err, doc)
	}
	d1, err := p.Decider(opts...)
	if err != nil || d1 == nil {
		t.Fatalf("%s permit: Decider(WithProtected %q) = %v, %v\n--- document ---\n%s--- end ---", name, protected, d1, err, doc)
	}
	return propladSubject{
		name: name, model: model, doc: doc, protected: protected,
		configs: [2]propladConfig{
			{name: "without options", d: d0, ref: newPropladRef(t, model, nil)},
			{name: "with WithProtected", d: d1, ref: newPropladRef(t, model, protected)},
		},
	}
}

// check compares Decide with the reference for every valid phase, every defined Op and each path that the
// Canonicalizer accepts, on both Deciders of s, and counts what the reference decided. A path the Canonicalizer
// rejects is skipped: Property 13 covers it.
func (s *propladSubject) check(rt *rapid.T, c *propladCounts, paths []string) {
	for _, path := range paths {
		canon, err := Canonical(path)
		if err != nil {
			continue
		}
		for i := range s.configs {
			cfg := &s.configs[i]
			for _, ph := range propladPhases {
				for _, op := range propladOps {
					want := cfg.ref.eval(ph, op, canon)
					if got := cfg.d.Decide(ph, op, path); got != want.verdict {
						var applies []string
						for rule, ok := range want.applies {
							if ok {
								applies = append(applies, propladRuleNames[rule])
							}
						}
						rt.Fatalf("%s permit, Decider %s: Decide(phase %d, %s, %q) = %s; the reference gives %s by rule %s\n"+
							"canonical form %q; rules that apply: %s; WithProtected %q\n--- document ---\n%s--- end ---",
							s.name, cfg.name, int(ph), propladOpNames[op], path, propladVerdictName(got),
							propladVerdictName(want.verdict), propladRuleNames[want.rule], canon, strings.Join(applies, ", "), s.protected, s.doc)
					}
					c.add(want)
				}
			}
		}
	}
}

// The attacking permit: a Permit from genPermitDocProtected (Writable_Patterns .git, .git/**, ** and .airlock) with
// drawn patterns added to every list of both phases, so the rules overlap on the paths that matter: hidden and
// protected paths covered by writable, deny and canary patterns, and canaries over deny and writable patterns.
var (
	propladAttackWritable = []string{"**", "**/*", ".git", ".git/**", ".git/hooks/*", "**/.git", ".airlock", ".airlock/**",
		"src/**", ".github/**", ".env", "**/.env"}
	// propladAttackRules are for the Deny and Canary lists. None covers every path, so reads and writes outside the
	// built-in protections still reach rules (f) to (h).
	propladAttackRules = []string{".git", ".git/**", ".git/hooks/*", "**/.git", ".airlock", ".airlock/**", "**/.airlock",
		"src/**", ".github/**", ".env", "**/.env", ".gitignore"}
)

func propladAddAttack(rt *rapid.T, list, pool []string) []string {
	add := rapid.SliceOfNDistinct(rapid.SampledFrom(pool), 0, 3, rapid.ID[string]).Draw(rt, "attackPatterns")
	if len(add) == 0 {
		return list
	}
	list = gpNonNil(list)
	for _, p := range add {
		if !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	return list
}

func propladAttack(rt *rapid.T, m gpDoc) gpDoc {
	c := m.clone()
	for _, name := range gpPhaseNames {
		if !slices.ContainsFunc(c.Phases, func(p gpPhase) bool { return p.Name == name }) {
			c.Phases = append(c.Phases, gpPhase{Name: name})
		}
	}
	for i := range c.Phases {
		ph := &c.Phases[i]
		ph.Writable = propladAddAttack(rt, ph.Writable, propladAttackWritable)
		ph.Deny = propladAddAttack(rt, ph.Deny, propladAttackRules)
		ph.Canaries = propladAddAttack(rt, ph.Canaries, propladAttackRules)
	}
	return c
}

// The fixed permit has a path for every rule and every order-sensitive overlap, so a run reaches them whatever
// the generators draw. The agent:code phase writes anywhere; pkg:install writes under out/, conf/ and the paths
// below that the built-in protections must beat.
var propladFixtureModel = gpDoc{Phases: []gpPhase{
	{
		Name:     "pkg:install",
		Writable: []string{"out/**", "conf/**", "canary/**", "deny/**", ".git", ".git/**", ".airlock", ".airlock/**"},
		Deny:     []string{"deny/**", "canary/both", ".git/denied", ".airlock/**"},
		Canaries: []string{"canary/**", ".airlock/key", ".git/canary", "**/.env"},
	},
	{
		Name:     "agent:code",
		Writable: []string{"**"},
		Deny:     []string{"deny/**", "canary/both", ".git/denied", ".airlock/**"},
		Canaries: []string{"canary/**", ".airlock/key", ".git/canary", "**/.env"},
	},
}}

// propladFixtureProtected are the WithProtected paths of the fixed permit; conf/permit.toml lies under a pkg:install
// Writable_Pattern and docs/*/gen is a pattern.
var propladFixtureProtected = []string{"conf/permit.toml", "docs/*/gen"}

var propladFixturePaths = []string{
	"", ".git", ".git/hooks/pre-commit", ".git/canary", ".git/denied",
	".airlock", ".airlock/state", ".airlock/key",
	".env", "sub/.env", "canary/x", "canary/both", "deny/x", "out/x", "plain/x",
	"conf/permit.toml", "docs/a/gen", "docs/a/other",
	".gitignore", ".github/workflows/ci.yml", ".airlock-old", "sub/.git/config",
}

// Paths.

// propladAnchors are fixed paths asked of every random subject.
var propladAnchors = []string{
	".git", ".git/hooks/pre-commit", ".airlock", ".airlock/state", ".env", "sub/.env", ".gitignore",
	".github/workflows/ci.yml", ".airlock-old", "sub/.git/config", "src/main.go", "zz/free",
}

var propladShapes = []pathShape{shapePlain, shapeGit, shapeAirlock, shapeLookalike, shapeCanary}

// propladInstantiate returns a path that the canonical pattern pat matches, with 0 to 2 extra components below it
// (a pattern covers its descendants): each "**" becomes 0 to 2 components and each '*' 1 to 3 lower-case letters
// or digits.
func propladInstantiate(rt *rapid.T, pat string) string {
	var comps []string
	for _, c := range strings.Split(pat, "/") {
		switch {
		case c == "**":
			for range rapid.IntRange(0, 2).Draw(rt, "doublestar") {
				comps = append(comps, rapid.StringMatching(`[a-z0-9]{1,4}`).Draw(rt, "component"))
			}
		case strings.Contains(c, "*"):
			var b strings.Builder
			for i, piece := range strings.Split(c, "*") {
				if i > 0 {
					b.WriteString(rapid.StringMatching(`[a-z0-9]{1,3}`).Draw(rt, "star"))
				}
				b.WriteString(piece)
			}
			comps = append(comps, b.String())
		default:
			comps = append(comps, c)
		}
	}
	for range rapid.IntRange(0, 2).Draw(rt, "descendants") {
		comps = append(comps, rapid.StringMatching(`[a-z0-9]{1,4}`).Draw(rt, "descendant"))
	}
	return strings.Join(comps, "/")
}

// propladPatterns returns the distinct patterns of every list of every phase of m.
func propladPatterns(m gpDoc) []string {
	var out []string
	for _, ph := range m.Phases {
		for _, list := range [][]string{ph.Writable, ph.Deny, ph.Canaries} {
			for _, p := range list {
				if !slices.Contains(out, p) {
					out = append(out, p)
				}
			}
		}
	}
	return out
}

// propladWithVariants returns paths followed by a drawn case or normalization variant of each.
func propladWithVariants(rt *rapid.T, paths []string) []string {
	out := slices.Clone(paths)
	for _, p := range paths {
		out = append(out, variantOf(p).Draw(rt, "variant"))
	}
	return out
}

// propladRandomPaths draws the paths asked of a random subject: the root, fixed anchors, paths of the git, airlock
// and canary shapes, paths of other shapes, instances of the permit's own patterns, instances of the WithProtected
// paths, and a variant of each.
func propladRandomPaths(rt *rapid.T, m gpDoc, protected []string) []string {
	paths := []string{""}
	paths = append(paths, rapid.SliceOfNDistinct(rapid.SampledFrom(propladAnchors), 3, 4, rapid.ID[string]).Draw(rt, "anchors")...)
	paths = append(paths, genGitPath().Draw(rt, "gitPath"), genAirlockPath().Draw(rt, "airlockPath"), genCanaryPath().Draw(rt, "canaryPath"))
	for range 3 {
		paths = append(paths, genPathOfShape(rapid.SampledFrom(propladShapes).Draw(rt, "shape")).Draw(rt, "shapedPath"))
	}
	if pats := propladPatterns(m); len(pats) > 0 {
		for range 6 {
			paths = append(paths, propladInstantiate(rt, rapid.SampledFrom(pats).Draw(rt, "pattern")))
		}
	}
	for _, arg := range protected {
		if canon, err := Canonical(arg); err == nil {
			paths = append(paths, propladInstantiate(rt, canon))
		}
	}
	return propladWithVariants(rt, paths)
}

// propladDrawProtected draws a WithProtected path: an accepted canonical path, sometimes with wildcards and
// sometimes written as a case or normalization variant.
func propladDrawProtected(rt *rapid.T) string {
	shape := rapid.SampledFrom([]pathShape{shapePlain, shapeLookalike, shapeCanary}).Draw(rt, "protectedShape")
	canon, err := Canonical(genPathOfShape(shape).Draw(rt, "protectedRaw"))
	if err != nil {
		canon = "permit.toml"
	}
	arg := canon
	if rapid.Bool().Draw(rt, "protectedWild?") {
		arg = gpWildcard(rt, canon)
	}
	if rapid.Bool().Draw(rt, "protectedVariant?") {
		v := variantOf(arg).Draw(rt, "protectedVariant")
		if want, err := Canonical(arg); err == nil {
			if got, err := Canonical(v); err == nil && got == want {
				arg = v
			}
		}
	}
	return arg
}

// Feature: policy-and-capfs, Property 14: Decide follows the precedence ladder. For any Permit, valid Phase,
// defined Op and Canonicalizer-accepted path, Decide returns the Verdict of the first applicable rule in the fixed
// order (a) Hidden_Path → Deny, (b) Link/Mknod → Deny, (c) write-class on Protected_Path or root → Deny, (d)
// Canary_Pattern covers → Canary for read-class else Deny, (e) Deny_Pattern covers → Deny, (f) write-class and
// Writable_Pattern covers → Allow, (g) read-class → Allow, (h) otherwise Deny, matching an independent reference
// evaluation of the ladder.
//
// Each check draws a Permit from genPermitDocAny and an attacking Permit (genPermitDocProtected plus drawn patterns
// in every list), 1 or 2 WithProtected paths, and for each Permit builds one Decider without options and one with
// them. It asks every valid Phase and every defined Op about the root, fixed anchors, paths of the git, airlock,
// canary and other shapes, instances of the Permit's own patterns and of the WithProtected paths, and a case or
// normalization variant of each, and compares Decide with the reference evaluator. A fixed Permit with a path for
// every rule and overlap gets the same treatment on every check.
//
// The run fails if, for the random Permits and again for the fixed one, any rule (a) to (h) never decided a call with
// each Verdict it can give, if Deny, Allow or Canary was never returned, or if any overlap that makes the ladder's
// order observable was never reached (Requirements 8.7, 9.3, 10.7 and 10.11).
//
// **Validates: Requirements 10.6, 10.7, 10.11, 8.7, 9.3**
func TestPropDecideLadder(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	fixture := propladBuild(t, "fixed", propladFixtureModel, gpBuild(propladFixtureModel).Doc, propladFixtureProtected)

	var random, fixed propladCounts
	var seen gpFeatureCounts
	genAny, genProtected := genPermitDocAny(), genPermitDocProtected()
	genProt := rapid.Custom(propladDrawProtected)
	rapid.Check(t, func(rt *rapid.T) {
		g := genAny.Draw(rt, "permit")
		base := genProtected.Draw(rt, "attackBase")
		atk := propladAttack(rt, base.Model)
		protected := rapid.SliceOfN(genProt, 1, 2).Draw(rt, "protected")

		seen.add(g.Features)
		seen.add(base.Features)
		subjects := []propladSubject{
			propladBuild(rt, "generated", g.Model, g.Doc, protected),
			propladBuild(rt, "attacking", atk, gpBuild(atk).Doc, protected),
		}
		for i := range subjects {
			subjects[i].check(rt, &random, propladRandomPaths(rt, subjects[i].model, protected))
		}
		fixture.check(rt, &fixed, propladWithVariants(rt, propladFixturePaths))
	})
	if t.Failed() {
		return
	}
	t.Logf("random permits: %s\n  fixed permit: %s", random.summary(), fixed.summary())
	random.require(t, "random permits")
	fixed.require(t, "fixed permit")
	// The attacking generator must have drawn each Writable_Pattern that covers the built-in protections.
	seen.requireReached(t, gpProtectFeatures...)
}
