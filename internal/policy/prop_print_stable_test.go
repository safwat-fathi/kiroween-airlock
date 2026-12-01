package policy

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

const (
	// propstRepeats is how many times one Permit is printed. Go randomizes map iteration order on every range, so a
	// printer that walks the phase map unsorted differs between calls only some of the time; repeating the call and
	// building the same Permit in different insertion orders (propstVariants) make the difference near certain
	// across a run.
	propstRepeats = 6

	// propstSweepMaxSeeds bounds the deterministic sweep of TestPropPrintStable. The sweep stops at the first seed
	// after which it has reached every gpFeature and both coverage counters, far below this bound for the current
	// generators.
	propstSweepMaxSeeds = 4096
)

// propstFatalf is the Fatalf of a *testing.T or *rapid.T. It implements gpFatalfer, so gpMustParse can use it.
type propstFatalf func(format string, args ...any)

func (f propstFatalf) Fatalf(format string, args ...any) { f(format, args...) }

// propstCounts tallies what Property 8 checked.
type propstCounts struct {
	cases     int // documents checked
	nonEmpty  int // cases whose printed form was non-empty
	twoPhases int // cases whose Permit has rules for both phases, so the phase map holds two keys
	swapped   int // cases whose reordered document lists the two phase tables in the other order
	compared  int // Permits and documents whose printed bytes were compared with Print(P)
	features  gpFeatureCounts
}

// done reports whether c reached every gpFeature, a non-empty printed form, and both phase orders.
func (c *propstCounts) done() bool {
	for f := range numGPFeatures {
		if c.features[f] == 0 {
			return false
		}
	}
	return c.nonEmpty > 0 && c.twoPhases > 0 && c.swapped > 0
}

// propstFlipEmpty returns a nil slice for an empty non-nil one, an empty non-nil slice for a nil one, and a copy of
// any other. All three forms are Permit_Equal as list values (Equal treats a nil list as an empty one).
func propstFlipEmpty[S ~[]E, E any](s S) S {
	switch {
	case s == nil:
		return S{}
	case len(s) == 0:
		return nil
	default:
		return slices.Clone(s)
	}
}

// propstRefill returns a copy of p whose phase map is built by inserting the keys in ascending or descending Phase
// order. The copy is Permit_Equal to p; only the map's internal layout differs.
func propstRefill(p Permit, descending bool) Permit {
	c := p.clone()
	keys := make([]Phase, 0, len(c.phases))
	for ph := range c.phases {
		keys = append(keys, ph)
	}
	slices.Sort(keys)
	if descending {
		slices.Reverse(keys)
	}
	m := make(map[Phase]phaseRules, len(keys))
	for _, ph := range keys {
		m[ph] = c.phases[ph]
	}
	c.phases = m
	return c
}

// propstSwapNilEmpty returns a copy of p in which every list and the phase map that was nil is empty and non-nil,
// and every one that was empty and non-nil is nil. The copy is Permit_Equal to p.
func propstSwapNilEmpty(p Permit) Permit {
	c := p.clone()
	c.pkgOut = propstFlipEmpty(c.pkgOut)
	c.connect = propstFlipEmpty(c.connect)
	c.registries = propstFlipEmpty(c.registries)
	c.providers = propstFlipEmpty(c.providers)
	c.agents = propstFlipEmpty(c.agents)
	c.mcp = propstFlipEmpty(c.mcp)
	for i := range c.mcp {
		c.mcp[i].Tools = propstFlipEmpty(c.mcp[i].Tools)
	}
	switch {
	case c.phases == nil:
		c.phases = map[Phase]phaseRules{}
	case len(c.phases) == 0:
		c.phases = nil
	}
	for ph, r := range c.phases {
		r.writable = propstFlipEmpty(r.writable)
		r.deny = propstFlipEmpty(r.deny)
		r.canaries = propstFlipEmpty(r.canaries)
		r.connect = propstFlipEmpty(r.connect)
		c.phases[ph] = r
	}
	return c
}

// propstVariants build a Permit that is Permit_Equal to their argument by other means than printing it again.
var propstVariants = []struct {
	name  string
	build func(Permit) Permit
}{
	{"a deep copy", Permit.clone},
	{"phases inserted in ascending order", func(p Permit) Permit { return propstRefill(p, false) }},
	{"phases inserted in descending order", func(p Permit) Permit { return propstRefill(p, true) }},
	{"nil and empty lists swapped", propstSwapNilEmpty},
}

// propstShuffle permutes s in place with pick(n), which returns an index in [0, n).
func propstShuffle[E any](s []E, pick func(n int) int) {
	for i := len(s) - 1; i > 0; i-- {
		j := pick(i + 1)
		s[i], s[j] = s[j], s[i]
	}
}

// propstReorder renders d with its tables and keys in another order that means the same permit: the keys of every
// table are shuffled, and the registries (each with its routes), providers, MCP servers and phase tables (each with
// its limits table) are merged into one random interleaving that keeps the document order within registries,
// providers and MCP servers, since list order is part of a Permit (D-15), and puts the phase tables in a random
// order. The root keys and the [egress] table stay first. It also returns the order of the phase table names.
func propstReorder(d gpDoc, pick func(n int) int) (doc []byte, phases []string) {
	var head []gpTable
	var registries, providers, mcps, phaseUnits [][]gpTable
	for _, tb := range d.tables() {
		switch tb.Kind {
		case gpTableRoot, gpTableEgress:
			head = append(head, tb)
		case gpTableRegistry:
			registries = append(registries, []gpTable{tb})
		case gpTableRoute:
			registries[len(registries)-1] = append(registries[len(registries)-1], tb)
		case gpTableProvider:
			providers = append(providers, []gpTable{tb})
		case gpTableMCP:
			mcps = append(mcps, []gpTable{tb})
		case gpTablePhase:
			phaseUnits = append(phaseUnits, []gpTable{tb})
		case gpTableLimits:
			phaseUnits[len(phaseUnits)-1] = append(phaseUnits[len(phaseUnits)-1], tb)
		default:
			panic(fmt.Sprintf("propstReorder: unexpected table kind %v", tb.Kind))
		}
	}
	propstShuffle(phaseUnits, pick)
	for _, u := range phaseUnits {
		phases = append(phases, u[0].Path[1])
	}

	queues := [][][]gpTable{registries, providers, mcps, phaseUnits}
	out := head
	for {
		var live []int
		for i, q := range queues {
			if len(q) > 0 {
				live = append(live, i)
			}
		}
		if len(live) == 0 {
			break
		}
		i := live[pick(len(live))]
		out = append(out, queues[i][0]...)
		queues[i] = queues[i][1:]
	}
	for i := range out {
		propstShuffle(out[i].KVs, pick)
	}
	return gpRender(out), phases
}

// propstReformat renders d with another string quoting, integer notation and [egress] header choice. The document
// means the same permit.
func propstReformat(d gpDoc) []byte {
	c := d.clone()
	c.LiteralStrings = !c.LiteralStrings
	c.IntStyle = (c.IntStyle + 1) % 3
	c.EgressHeader = !c.EgressHeader
	return c.render()
}

// propstCheckPermit prints p, the Permit Parse returned for doc, and requires every Permit_Equal Permit built from
// it to print the same bytes: p printed again propstRepeats-1 times, the Permit parsed from the printed bytes, and
// each of propstVariants. It returns the reference bytes, Print(p). fatalf is called on the first failure.
func propstCheckPermit(fatalf propstFatalf, what string, doc []byte, p Permit, c *propstCounts) (ref []byte, ok bool) {
	printOf := func(how string, q Permit) ([]byte, bool) {
		out, err := Print(q)
		if err != nil {
			fatalf("%s: Print of %s = %v; want nil error\n--- document (%d bytes) ---\n%s--- end ---", what, how, err, len(doc), doc)
			return nil, false
		}
		return out, true
	}
	same := func(how string, got []byte) bool {
		c.compared++
		if bytes.Equal(got, ref) {
			return true
		}
		fatalf("%s: %s printed other bytes than Print(P)\n--- document ---\n%s--- Print(P), %d bytes ---\n%s--- %s, %d bytes ---\n%s--- end ---",
			what, how, doc, len(ref), ref, how, len(got), got)
		return false
	}

	ref, ok = printOf("P", p)
	if !ok {
		return nil, false
	}
	for i := 2; i <= propstRepeats; i++ {
		how := fmt.Sprintf("call %d of Print(P)", i)
		again, printed := printOf(how, p)
		if !printed || !same(how, again) {
			return nil, false
		}
	}

	// Requirement 4.5: the Permit obtained by parsing Print(P) prints to the same bytes.
	p2, err := Parse(ref)
	if err != nil {
		fatalf("%s: Parse(Print(P)) = %v; want nil error\n--- document ---\n%s--- printed ---\n%s--- end ---", what, err, doc, ref)
		return nil, false
	}
	if !p2.Equal(p) {
		fatalf("%s: Parse(Print(P)) is not Permit_Equal to P\n--- document ---\n%s--- printed ---\n%s--- end ---", what, doc, ref)
		return nil, false
	}
	if out, printed := printOf("Parse(Print(P))", p2); !printed || !same("Print(Parse(Print(P)))", out) {
		return nil, false
	}

	for _, v := range propstVariants {
		q := v.build(p)
		if !q.Equal(p) {
			fatalf("%s: the Permit built as %s is not Permit_Equal to P; the variant builder is wrong\n--- document ---\n%s--- end ---", what, v.name, doc)
			return nil, false
		}
		if out, printed := printOf(v.name, q); !printed || !same("Print of "+v.name, out) {
			return nil, false
		}
	}
	return ref, true
}

// propstCheckDocs parses the generated document g in other forms that mean the same permit, a reordered one and a
// reformatted one, and requires each to parse to a Permit that is Permit_Equal to p and to print the bytes ref.
// It returns whether the reordered document lists the two phase tables in the other order than g.
func propstCheckDocs(fatalf propstFatalf, what string, g gpGenerated, p Permit, ref []byte, pick func(n int) int, c *propstCounts) (swapped, ok bool) {
	reordered, order := propstReorder(g.Model, pick)
	docs := []struct {
		name string
		doc  []byte
	}{
		{"the tables and keys reordered", reordered},
		{"the strings, integers and [egress] header written another way", propstReformat(g.Model)},
	}
	for _, d := range docs {
		q, err := Parse(d.doc)
		if err != nil {
			fatalf("%s: Parse rejected the document with %s: %v\n--- original ---\n%s--- changed ---\n%s--- end ---", what, d.name, err, g.Doc, d.doc)
			return false, false
		}
		if !q.Equal(p) {
			fatalf("%s: the document with %s does not parse to a Permit_Equal Permit\n--- original ---\n%s--- changed ---\n%s--- end ---", what, d.name, g.Doc, d.doc)
			return false, false
		}
		out, err := Print(q)
		if err != nil {
			fatalf("%s: Print of the document with %s = %v; want nil error\n--- changed ---\n%s--- end ---", what, d.name, err, d.doc)
			return false, false
		}
		c.compared++
		if !bytes.Equal(out, ref) {
			fatalf("%s: the document with %s printed other bytes than the original\n--- original ---\n%s--- changed ---\n%s--- original printed, %d bytes ---\n%s--- changed printed, %d bytes ---\n%s--- end ---",
				what, d.name, g.Doc, d.doc, len(ref), ref, len(out), out)
			return false, false
		}
	}
	var orig []string
	for _, ph := range g.Model.Phases {
		orig = append(orig, ph.Name)
	}
	return len(orig) == 2 && len(order) == 2 && orig[0] != order[0], true
}

// propstCheck runs both checks on one generated document and records what it reached in c.
func propstCheck(fatalf propstFatalf, what string, g gpGenerated, pick func(n int) int, c *propstCounts) bool {
	p := gpMustParse(fatalf, g.Doc)
	ref, ok := propstCheckPermit(fatalf, what, g.Doc, p, c)
	if !ok {
		return false
	}
	swapped, ok := propstCheckDocs(fatalf, what, g, p, ref, pick, c)
	if !ok {
		return false
	}
	c.cases++
	if len(ref) > 0 {
		c.nonEmpty++
	}
	if len(p.phases) == 2 {
		c.twoPhases++
	}
	if swapped {
		c.swapped++
	}
	c.features.add(g.Features)
	return true
}

// Feature: policy-and-capfs, Property 8: Printer byte-stability. For any Permit the parser accepts, Print returns
// byte-identical output on every call, and Print(P) equals Print(Parse(Print(P))), so Permit_Equal Permits always
// print to the same bytes.
//
// Each check draws a generated document, parses it to P and prints P once as the reference. Every other Print must
// return the reference bytes: further calls on P itself; the Permit parsed from the reference; a deep copy of P;
// copies whose phase map was filled in ascending and in descending key order, and whose nil and empty lists were
// swapped; and the Permits parsed from the same document with its tables and keys in another order (the phase
// tables in a random order, the keys of each table shuffled, registries, providers, MCP servers and phases
// interleaved, list order kept since it is part of a Permit) and with another string, integer and [egress] header
// style. The Default_Permit gets the Permit-level checks too.
//
// Feature coverage (Requirement 4.6) is guaranteed in every run, whatever rapid's seed and check count: after the
// rapid.Check run, a deterministic sweep draws genPermitDocAny().Example(seed) for seeds 0, 1, 2, ... and checks
// each document until the sweep alone has reached every gpFeature, a non-empty printed form, a Permit with both
// phases, and a document whose phase tables the reordering swapped. Each seed has its own fixed random source for the
// reordering, so the sweep checks the same documents on every run.
//
// **Validates: Requirements 4.5**
func TestPropPrintStable(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	var random propstCounts
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		pick := func(n int) int {
			if n <= 1 {
				return 0
			}
			return rapid.IntRange(0, n-1).Draw(rt, "pick")
		}
		propstCheck(rt.Fatalf, "generated", g, pick, &random)
	})
	if t.Failed() {
		return
	}

	// Requirement 4.5 for the Default_Permit.
	def := DefaultPermitBytes()
	var defCounts propstCounts
	ref, ok := propstCheckPermit(t.Fatalf, "Default_Permit", def, gpMustParse(t, def), &defCounts)
	if ok && len(ref) == 0 {
		t.Fatalf("the Default_Permit printed as an empty document")
	}

	var sweep propstCounts
	seeds := 0
	for seed := 0; seed < propstSweepMaxSeeds && !sweep.done(); seed++ {
		rng := rand.New(rand.NewPCG(uint64(seed), 0x9e3779b97f4a7c15))
		g := genPermitDocAny().Example(seed)
		if !propstCheck(t.Fatalf, fmt.Sprintf("sweep seed %d", seed), g, rng.IntN, &sweep) {
			return
		}
		seeds = seed + 1
	}

	t.Logf("rapid run: %d documents checked (%d printed non-empty, %d with both phases, %d with the phase tables swapped, %d byte comparisons); sweep: %d seeds (%d printed non-empty, %d with both phases, %d swapped)",
		random.cases, random.nonEmpty, random.twoPhases, random.swapped, random.compared+defCounts.compared,
		seeds, sweep.nonEmpty, sweep.twoPhases, sweep.swapped)
	if random.cases == 0 {
		t.Errorf("the rapid run checked no document")
	}
	if random.nonEmpty+sweep.nonEmpty == 0 {
		t.Errorf("no document printed a non-empty form, so no byte comparison covered any content")
	}
	if random.twoPhases+sweep.twoPhases == 0 {
		t.Errorf("no Permit had rules for both phases, so the order of the phase map's keys was never exercised")
	}
	if random.swapped+sweep.swapped == 0 {
		t.Errorf("no reordered document listed the phase tables in the other order")
	}
	sweep.features.requireReached(t) // every gpFeature, deterministically
}
