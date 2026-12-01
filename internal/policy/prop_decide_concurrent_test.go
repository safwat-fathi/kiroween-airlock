package policy

import (
	"fmt"
	"math/rand/v2"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Property 19 compares every Decide verdict with the verdict of a first sequential call on the same Decider. The
// expectation comes from Requirements 10.8, 10.9 and 21.1(c), not from decide.go:
//
//   - a repeated call returns the first call's Verdict, right after it and again after the other calls of a shuffled
//     pass (10.8);
//   - a second Decider built from the same Permit with the same options, one built from a re-parsed Permit that is
//     Permit_Equal to it, and one built from the Permit's printed form re-parsed, return the same Verdict for every
//     input (10.8);
//   - propdcGoroutines goroutines that each make propdcCalls calls on one shared Decider, released together by a start
//     barrier, get for every call the Verdict of the sequential call with the same arguments (10.9). Under -race the
//     run must also report no data race. The shared Decider is built from the same Permit and options as the others
//     but has had no call before the goroutines start: a Decider that the sequential passes had already called
//     would hide state that is filled on first use, such as a memo table, because the goroutines would only read it.
//
// Each check draws one Permit, either from genPermitDocAny or an attacking Permit (genPermitDocProtected plus the
// drawn patterns of Property 14, so some phase has Writable_Patterns such as .git, .git/**, ** or .airlock), and 0 to
// 2 WithProtected paths. It draws about 35 (Phase, Op, path) inputs: the root, an anchor, paths of the git, airlock,
// canary and plain shapes, instances of the Permit's own patterns and of the WithProtected paths, a path of any
// short shape (some of which the Canonicalizer rejects), a case or normalization variant, and now and then a
// near-limit path. Each path gets a drawn valid Phase with a read and a write Op, plus one drawn Phase and Op that may
// be invalid.
//
// Under -race Canonical runs about 15 times slower, and 8 x 1,000 calls take about a second of CPU time, so a check
// runs the concurrent part on 1 in 8 draws (drawn rather than counted, so that a failing case replays and shrinks).
// The sequential comparisons run on every check. A fixed Permit, the one of Property 14 with a path for every rule
// of the ladder, gets every comparison, including the concurrent calls, once per run, so every run reaches the
// concurrent part whatever the number of checks.
//
// A goroutine's calls are a drawn permutation of the inputs, repeated up to propdcCalls calls, so every goroutine
// covers every input and the goroutines meet on different inputs at the same moment. rapid.T is not safe off the
// calling goroutine, so a goroutine only records what it saw and the calling goroutine reports it.
//
// The run fails if it never reached each Verdict, sequentially and concurrently, an invalid Phase, an undefined Op,
// a rejected path, a WithProtected Decider or each of the comparisons above, or if the concurrent calls it made are
// not exactly propdcGoroutines x propdcCalls for every Permit it stressed (Requirement 21.10).
//
// **Validates: Requirements 10.8, 10.9, 21.1**

const (
	// propdcGoroutines and propdcCalls are the 8 goroutines and 1,000 calls each of Requirement 10.9.
	propdcGoroutines = 8
	propdcCalls      = 1000
	// propdcSeedMix keeps the second word of the PCG stream apart from the drawn seed.
	propdcSeedMix = 0x9e3779b97f4a7c15
)

// propdcShapes are the shapes whose paths stay short, so a check does not spend its time in Canonical: the accepted
// shapes except near-limit paths (added rarely, on their own) and the rejected shapes except the 4,097-byte and
// longer ones.
var propdcShapes = []pathShape{
	shapePlain, shapeGit, shapeAirlock, shapeLookalike, shapeCanary,
	shapeDotDot, shapeDot, shapeEmptyComponent, shapeRejectedRune, shapeAbsolute, shapeInvalidUTF8,
}

// propdcFixedExtras are paths added to propladFixturePaths for the fixed Permit: other spellings of protected and
// canary paths, and paths the Canonicalizer rejects.
var propdcFixedExtras = []string{".GIT/config", ".Airlock/State", "sub/.ENV", "a/../b", "/etc", ".git\u200b/x", "\xff", "a//b"}

// propdcInput is one call to Decide.
type propdcInput struct {
	ph       Phase
	op       Op
	path     string
	rejected bool // Canonical rejects path
}

func (in propdcInput) String() string {
	return fmt.Sprintf("Decide(Phase %d, Op %d, %s)", int(in.ph), int(in.op), propdtShow(in.path))
}

// propdcCounts is what a set of Permits reached.
type propdcCounts struct {
	subjects      int
	withProtected int // subjects whose Deciders carry WithProtected options
	stressed      int // subjects that got concurrent calls
	inputs        int
	sequential    int    // Decide calls made on the calling goroutine
	repeated      int    // repeat calls compared: adjacent and after a shuffled pass
	twin          int    // inputs compared on a second Decider from the same Permit
	reparsed      int    // inputs compared on a Decider from a re-parsed Permit
	printed       int    // inputs compared on a Decider from a printed and re-parsed Permit
	concurrent    int    // calls made on the goroutines
	goroutines    int    // goroutines that ran
	verdicts      [3]int // sequential first calls by Verdict, indexed by Deny, Allow, Canary
	concVerdicts  [3]int // concurrent calls by Verdict
	invalidPhase  int    // inputs with an invalid Phase
	undefinedOp   int    // inputs with an undefined Op
	rejectedPath  int    // inputs with a valid Phase, a defined Op and a path Canonical rejects
}

// require fails t for every case the Permits of what did not reach (Requirement 21.10).
func (c *propdcCounts) require(t testing.TB, what string) {
	t.Helper()
	need := func(n int, reached string) {
		t.Helper()
		if n == 0 {
			t.Errorf("%s: the run reached no %s", what, reached)
		}
	}
	need(c.subjects, "Permit")
	need(c.withProtected, "Decider built with WithProtected")
	need(c.stressed, "Permit with concurrent calls")
	need(c.inputs, "input")
	need(c.sequential, "sequential call")
	need(c.repeated, "repeated call")
	need(c.twin, "input on a second Decider from the same Permit")
	need(c.reparsed, "input on a Decider from a re-parsed Permit")
	need(c.printed, "input on a Decider from a printed and re-parsed Permit")
	need(c.concurrent, "concurrent call")
	need(c.goroutines, "goroutine")
	for _, v := range []Verdict{Deny, Allow, Canary} {
		need(c.verdicts[v], fmt.Sprintf("sequential call that returned %s", propladVerdictName(v)))
	}
	need(c.invalidPhase, "input with an invalid Phase")
	need(c.undefinedOp, "input with an undefined Op")
	need(c.rejectedPath, "input with a valid Phase, a defined Op and a path the Canonicalizer rejects")
	if want := c.stressed * propdcGoroutines * propdcCalls; c.concurrent != want {
		t.Errorf("%s: the run made %d concurrent calls, want %d (%d Permits x %d goroutines x %d calls)",
			what, c.concurrent, want, c.stressed, propdcGoroutines, propdcCalls)
	}
}

func (c *propdcCounts) summary() string {
	return fmt.Sprintf("%d Permits (%d with WithProtected, %d with concurrent calls), %d inputs; %d sequential calls, "+
		"repeats %d, second Decider %d, re-parsed %d, printed %d; %d concurrent calls on %d goroutines; first-call "+
		"verdicts Deny %d, Allow %d, Canary %d; concurrent Deny %d, Allow %d, Canary %d; invalid Phase %d, "+
		"undefined Op %d, rejected path %d",
		c.subjects, c.withProtected, c.stressed, c.inputs, c.sequential, c.repeated, c.twin, c.reparsed, c.printed,
		c.concurrent, c.goroutines, c.verdicts[Deny], c.verdicts[Allow], c.verdicts[Canary],
		c.concVerdicts[Deny], c.concVerdicts[Allow], c.concVerdicts[Canary],
		c.invalidPhase, c.undefinedOp, c.rejectedPath)
}

// propdcDrawPaths draws the paths asked of one Permit model m with the WithProtected paths protected.
func propdcDrawPaths(rt *rapid.T, m gpDoc, protected []string) []string {
	paths := []string{
		"",
		rapid.SampledFrom(propladAnchors).Draw(rt, "anchor"),
		genGitPath().Draw(rt, "gitPath"),
		genAirlockPath().Draw(rt, "airlockPath"),
		genCanaryPath().Draw(rt, "canaryPath"),
		genPathOfShape(shapePlain).Draw(rt, "plainPath"),
		genPathOfShape(rapid.SampledFrom(propdcShapes).Draw(rt, "shape")).Draw(rt, "shapedPath"),
	}
	if pats := propladPatterns(m); len(pats) > 0 {
		for range 2 {
			paths = append(paths, propladInstantiate(rt, rapid.SampledFrom(pats).Draw(rt, "pattern")))
		}
	}
	for _, arg := range protected {
		if canon, err := Canonical(arg); err == nil {
			paths = append(paths, propladInstantiate(rt, canon))
		}
	}
	paths = append(paths, variantOf(rapid.SampledFrom(paths).Draw(rt, "variantOf")).Draw(rt, "variant"))
	// A near-limit path takes Canonical far longer than the rest together, so one comes on 1 check in 4.
	if drawRare(rt, 2, "nearLimit?") {
		paths = append(paths, genPathOfShape(shapeNearLimit).Draw(rt, "nearLimitPath"))
	}
	return paths
}

// propdcDrawInputs draws the inputs for paths: a drawn valid Phase with a read and a write Op, and one drawn Phase
// and Op that may be invalid or undefined.
func propdcDrawInputs(rt *rapid.T, paths []string) []propdcInput {
	var inputs []propdcInput
	for _, path := range paths {
		_, err := Canonical(path)
		add := func(ph Phase, op Op) {
			inputs = append(inputs, propdcInput{ph: ph, op: op, path: path, rejected: err != nil})
		}
		ph := rapid.SampledFrom(propladPhases).Draw(rt, "phase")
		add(ph, OpRead)
		add(ph, OpWrite)
		add(propdtDrawPhase(rt), propdtDrawOp(rt))
	}
	return inputs
}

// propdcFixedInputs are the inputs of the fixed Permit: every valid Phase and every defined Op on each fixed path,
// and an invalid Phase and an undefined Op on each.
func propdcFixedInputs() []propdcInput {
	var inputs []propdcInput
	for _, path := range append(append([]string(nil), propladFixturePaths...), propdcFixedExtras...) {
		_, err := Canonical(path)
		add := func(ph Phase, op Op) {
			inputs = append(inputs, propdcInput{ph: ph, op: op, path: path, rejected: err != nil})
		}
		for _, ph := range propladPhases {
			for _, op := range propladOps {
				add(ph, op)
			}
		}
		add(PhaseInvalid, OpRead)
		add(AgentCode+1, OpWrite)
		add(PkgInstall, OpInvalid)
		add(AgentCode, OpMknod+1)
	}
	return inputs
}

// propdcSubject is one Permit under test: the document it was rendered from, its model and its WithProtected paths.
type propdcSubject struct {
	name      string
	model     gpDoc
	doc       []byte
	protected []string
}

func (s *propdcSubject) options() []Option {
	opts := make([]Option, len(s.protected))
	for i, arg := range s.protected {
		opts[i] = WithProtected(arg)
	}
	return opts
}

// build returns a Decider from p with the WithProtected options of s.
func (s *propdcSubject) build(t gpFatalfer, p Permit, which string) *Decider {
	d, err := p.Decider(s.options()...)
	if err != nil || d == nil {
		t.Fatalf("%s permit: %s Decider(WithProtected %q) = %v, %v\n--- document ---\n%s--- end ---",
			s.name, which, s.protected, d, err, s.doc)
	}
	return d
}

// fail reports a disagreement on input in and stops the check.
func (s *propdcSubject) fail(t gpFatalfer, what string, in propdcInput, got, want Verdict) {
	t.Fatalf("%s permit: %s: %s = %s, want %s (Canonical rejected the path: %v); WithProtected %q\n--- document ---\n%s--- end ---",
		s.name, what, in, propladVerdictName(got), propladVerdictName(want), in.rejected, s.protected, s.doc)
}

// call runs d.Decide(in) and fails t if it panics.
func (s *propdcSubject) call(t gpFatalfer, what string, d *Decider, in propdcInput) Verdict {
	v, panicV := propdtDecide(d, in.ph, in.op, in.path)
	if panicV != nil {
		t.Fatalf("%s permit: %s: %s panicked: %v\n--- document ---\n%s--- end ---", s.name, what, in, panicV, s.doc)
	}
	return v
}

// propdcWorker is one goroutine's calls and what it saw. Only the goroutine that runs it writes it, and the calling
// goroutine reads it after the WaitGroup, which orders the two.
type propdcWorker struct {
	seq      []int // indexes into the inputs, one per call
	calls    int
	verdicts [3]int
	bad      bool    // a call returned a Verdict other than the sequential one
	badAt    int     // position in seq of that call
	badGot   Verdict // and what it returned
	panicV   any
	panicAt  int // position in seq of the call that panicked
}

// run makes the calls of w on d and stops at the first difference from want or panic.
func (w *propdcWorker) run(d *Decider, inputs []propdcInput, want []Verdict) {
	k := 0
	defer func() {
		if r := recover(); r != nil {
			w.panicV, w.panicAt = r, k
		}
	}()
	for ; k < len(w.seq); k++ {
		i := w.seq[k]
		in := inputs[i]
		got := d.Decide(in.ph, in.op, in.path)
		w.calls++
		if got != want[i] {
			w.bad, w.badAt, w.badGot = true, k, got
			return
		}
		w.verdicts[got]++
	}
}

// propdcSequence returns calls indexes into n inputs: whole permutations of the inputs, cut at calls.
func propdcSequence(rng *rand.Rand, n, calls int) []int {
	seq := make([]int, 0, calls+n)
	for len(seq) < calls {
		seq = append(seq, rng.Perm(n)...)
	}
	return seq[:calls]
}

// stress makes propdcCalls calls from each of propdcGoroutines goroutines on d, released together, and fails t unless
// every call returned the Verdict in want for its input. d should have had no call yet, so that state filled on first
// use is filled while the goroutines run.
func (s *propdcSubject) stress(t gpFatalfer, c *propdcCounts, d *Decider, inputs []propdcInput, want []Verdict, rng *rand.Rand) {
	// Every sequence is drawn here, before any goroutine starts, so a failing run replays the same calls.
	workers := make([]propdcWorker, propdcGoroutines)
	for g := range workers {
		workers[g].seq = propdcSequence(rng, len(inputs), propdcCalls)
	}
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for g := range workers {
		ready.Add(1)
		done.Go(func() {
			ready.Done()
			<-start
			workers[g].run(d, inputs, want)
		})
	}
	ready.Wait() // every goroutine is running and waiting at the barrier
	close(start)
	done.Wait()

	c.stressed++
	for g := range workers {
		w := &workers[g]
		c.goroutines++
		c.concurrent += w.calls
		for v, n := range w.verdicts {
			c.concVerdicts[v] += n
		}
		if w.panicV != nil {
			in := inputs[w.seq[w.panicAt]]
			t.Fatalf("%s permit: goroutine %d: %s panicked on its call %d: %v\n--- document ---\n%s--- end ---",
				s.name, g, in, w.panicAt, w.panicV, s.doc)
		}
		if w.bad {
			i := w.seq[w.badAt]
			s.fail(t, fmt.Sprintf("goroutine %d, call %d, differs from the sequential call (Requirement 10.9)", g, w.badAt),
				inputs[i], w.badGot, want[i])
		}
		if w.calls != propdcCalls {
			t.Fatalf("%s permit: goroutine %d made %d calls, want %d", s.name, g, w.calls, propdcCalls)
		}
	}
}

// check runs the comparisons of Property 19 for the Permit of s, the concurrent calls only if stress is set.
func (s *propdcSubject) check(t gpFatalfer, c *propdcCounts, inputs []propdcInput, rng *rand.Rand, stress bool) {
	if len(inputs) == 0 || len(inputs) > propdcCalls {
		t.Fatalf("%s permit: %d inputs, want 1 to %d so that each goroutine covers every input", s.name, len(inputs), propdcCalls)
	}
	p := gpMustParse(t, s.doc)
	d := s.build(t, p, "primary")
	var cold *Decider // shared by the goroutines; no call is made on it before they start
	if stress {
		cold = s.build(t, p, "concurrent")
	}
	c.subjects++
	if len(s.protected) > 0 {
		c.withProtected++
	}
	c.inputs += len(inputs)

	// The first call on each input is the expected Verdict; an adjacent repeat must match it (Requirement 10.8).
	want := make([]Verdict, len(inputs))
	for i, in := range inputs {
		v := s.call(t, "first call", d, in)
		switch v {
		case Deny, Allow, Canary:
		default:
			s.fail(t, "first call returned a Verdict other than Deny, Allow or Canary (Requirement 10.1)", in, v, Deny)
		}
		if again := s.call(t, "repeat call", d, in); again != v {
			s.fail(t, "a repeat call right after the first one differs from it (Requirement 10.8)", in, again, v)
		}
		want[i] = v
		c.sequential += 2
		c.repeated++
		c.verdicts[v]++
		validPh, definedOp := propdtPhaseValid(in.ph), propdtOpDefined(in.op)
		if !validPh {
			c.invalidPhase++
		}
		if !definedOp {
			c.undefinedOp++
		}
		if validPh && definedOp && in.rejected {
			c.rejectedPath++
		}
	}

	// A repeat call after every other input was called, in another order, must still match.
	for _, i := range rng.Perm(len(inputs)) {
		if again := s.call(t, "shuffled repeat", d, inputs[i]); again != want[i] {
			s.fail(t, "a repeat call after calls on the other inputs differs from the first one (Requirement 10.8)", inputs[i], again, want[i])
		}
		c.sequential++
		c.repeated++
	}

	// Deciders from the same Permit, from a re-parsed Permit_Equal one and from the printed form of the Permit
	// answer alike (Requirement 10.8).
	re := gpMustParse(t, s.doc)
	if !re.Equal(p) {
		t.Fatalf("%s permit: two Parse calls on one document returned Permits that are not Permit_Equal\n--- document ---\n%s--- end ---", s.name, s.doc)
	}
	printed, err := Print(p)
	if err != nil {
		t.Fatalf("%s permit: Print: %v\n--- document ---\n%s--- end ---", s.name, err, s.doc)
	}
	back, err := Parse(printed)
	if err != nil || !back.Equal(p) {
		t.Fatalf("%s permit: the printed form does not parse back to a Permit_Equal Permit (Parse error: %v)\n--- document ---\n%s--- end ---\n--- printed ---\n%s--- end ---",
			s.name, err, s.doc, printed)
	}
	for _, other := range []struct {
		what string
		d    *Decider
		n    *int
	}{
		{"second Decider from the same Permit", s.build(t, p, "second"), &c.twin},
		{"Decider from a re-parsed Permit", s.build(t, re, "re-parsed"), &c.reparsed},
		{"Decider from the printed and re-parsed Permit", s.build(t, back, "printed"), &c.printed},
	} {
		for i, in := range inputs {
			if v := s.call(t, other.what, other.d, in); v != want[i] {
				s.fail(t, other.what+" differs from the first Decider (Requirement 10.8)", in, v, want[i])
			}
			c.sequential++
			*other.n++
		}
	}

	if stress {
		s.stress(t, c, cold, inputs, want, rng) // Requirement 10.9
	}
}

// Feature: policy-and-capfs, Property 19: Decide determinism and concurrency equivalence. For any Permit, Phase, Op
// and path, repeated Decide calls with the same arguments return the same Verdict whatever other calls run between
// them, two Deciders built from Permit_Equal Permits with the same options agree on every call, and 8 goroutines each
// making 1,000 calls return, for every call, the Verdict a sequential call would return, with no data race under
// -race.
//
// **Validates: Requirements 10.8, 10.9, 21.1**
func TestPropDecideConcurrent(t *testing.T) {
	var random propdcCounts
	var seen gpFeatureCounts
	genAny, genProtected := genPermitDocAny(), genPermitDocProtected()
	genProt := rapid.Custom(propladDrawProtected)
	rapid.Check(t, func(rt *rapid.T) {
		var s propdcSubject
		if rapid.Bool().Draw(rt, "attacking") {
			base := genProtected.Draw(rt, "attackBase")
			atk := propladAttack(rt, base.Model)
			seen.add(base.Features)
			s = propdcSubject{name: "attacking", model: atk, doc: gpBuild(atk).Doc}
		} else {
			g := genAny.Draw(rt, "permit")
			seen.add(g.Features)
			s = propdcSubject{name: "generated", model: g.Model, doc: g.Doc}
		}
		s.protected = rapid.SliceOfN(genProt, 0, 2).Draw(rt, "protected")
		stress := drawRare(rt, 3, "stress?")
		seed := rapid.Uint64().Draw(rt, "seed")
		inputs := propdcDrawInputs(rt, propdcDrawPaths(rt, s.model, s.protected))
		s.check(rt, &random, inputs, rand.New(rand.NewPCG(seed, propdcSeedMix)), stress)
	})
	if t.Failed() {
		return
	}

	fixed := propdcSubject{
		name:      "fixed",
		model:     propladFixtureModel,
		doc:       gpBuild(propladFixtureModel).Doc,
		protected: propladFixtureProtected,
	}
	var fixedCounts propdcCounts
	fixed.check(t, &fixedCounts, propdcFixedInputs(), rand.New(rand.NewPCG(1, propdcSeedMix)), true)
	if t.Failed() {
		return
	}

	t.Logf("random permits: %s\n  fixed permit: %s", random.summary(), fixedCounts.summary())
	random.require(t, "random permits")
	fixedCounts.require(t, "fixed permit")
	// Only about 1 check in 8 makes concurrent calls, so a few random Permits may have no canary to read; the
	// concurrent calls of the random and the fixed Permits together must return each Verdict.
	for _, v := range []Verdict{Deny, Allow, Canary} {
		if random.concVerdicts[v]+fixedCounts.concVerdicts[v] == 0 {
			t.Errorf("the run made no concurrent call that returned %s", propladVerdictName(v))
		}
	}
	// The attacking generator must have drawn each Writable_Pattern that covers the built-in protections.
	seen.requireReached(t, gpProtectFeatures...)
}
