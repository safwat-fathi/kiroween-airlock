package policy

import (
	"fmt"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// proprtSweepMaxSeeds bounds the deterministic sweep of TestPropPermitRoundTrip. The sweep stops at the first seed
// after which every gpFeature has been reached, which for the current generators is far below this bound.
const proprtSweepMaxSeeds = 4096

// proprtCounts tallies what Property 7 checked.
type proprtCounts struct {
	cases    int // documents round-tripped
	nonEmpty int // documents whose printed form was non-empty, so Equal had to tell P2 from the zero Permit
	features gpFeatureCounts
}

// proprtCheck runs the round trip on P1, the Permit Parse returned for the Valid_Permit_Document doc: it prints P1,
// checks the printed bytes (nil error, at most maxPermitBytes, valid UTF-8), parses them to P2 and requires P2 to be
// Permit_Equal to P1. As a guard against an Equal that always reports true, a non-empty printed form must not be
// Equal to the zero Permit: Print leaves out only values the zero Permit also holds, so any line it writes is content
// the zero Permit lacks. fatalf is called on the first failure; the results report whether the printed form was
// non-empty and whether every check passed.
func proprtCheck(fatalf func(format string, args ...any), what string, doc []byte, p1 Permit) (nonEmpty, ok bool) {
	out, err := Print(p1)
	if err != nil {
		fatalf("%s: Print(Parse(doc)) = %v; want nil error\n--- document (%d bytes) ---\n%s--- end ---", what, err, len(doc), doc)
		return false, false
	}
	if len(out) > maxPermitBytes {
		fatalf("%s: Print returned %d bytes, over the limit of %d", what, len(out), maxPermitBytes)
		return false, false
	}
	if !utf8.Valid(out) {
		fatalf("%s: Print returned invalid UTF-8\n--- printed ---\n%q\n--- end ---", what, out)
		return false, false
	}
	p2, err := Parse(out)
	if err != nil {
		fatalf("%s: Parse(Print(P1)) = %v; want nil error\n--- document ---\n%s--- printed ---\n%s--- end ---", what, err, doc, out)
		return false, false
	}
	if !p2.Equal(p1) {
		fatalf("%s: Parse(Print(P1)) is not Permit_Equal to P1\n--- document ---\n%s--- printed ---\n%s--- end ---", what, doc, out)
		return false, false
	}
	if len(out) > 0 && p2.Equal(Permit{}) {
		fatalf("%s: a Permit that prints %d bytes is Permit_Equal to the zero Permit\n--- printed ---\n%s--- end ---", what, len(out), out)
		return false, false
	}
	return len(out) > 0, true
}

func (c *proprtCounts) add(g gpGenerated, nonEmpty bool) {
	c.cases++
	if nonEmpty {
		c.nonEmpty++
	}
	c.features.add(g.Features)
}

// allReached reports whether c reached every gpFeature.
func (c *proprtCounts) allReached() bool {
	for f := range numGPFeatures {
		if c.features[f] == 0 {
			return false
		}
	}
	return true
}

// Feature: policy-and-capfs, Property 7: Permit round trip. For any Permit P obtained by parsing a
// Valid_Permit_Document, parsing the bytes that Print(P) returns yields a Permit that is Permit_Equal to P
// (Parse ∘ Print ∘ Parse is the identity on parsed Permits). The printed bytes are also at most 1 MiB and valid
// UTF-8, and the Default_Permit round-trips.
//
// Feature coverage (Requirement 4.6) is guaranteed in every run, whatever rapid's seed and check count: after the
// rapid.Check run, a deterministic sweep draws genPermitDocAny().Example(seed) for seeds 0, 1, 2, ... and round-trips
// each document until the sweep alone has reached every gpFeature (both phases, both canary actions, exact and
// wildcard canaries, package outputs, general and per-phase Connect_Hosts, registries with several routes and
// GitHub_Archive_Host upstreams, providers, Agent_Names, MCP servers with empty and non-empty tools, both
// Credential_Reference forms, limits, and the Writable_Patterns .git, .git/**, ** and .airlock of Requirement 21.1).
// The seeds are fixed, so the sweep checks the same documents on every run.
//
// **Validates: Requirements 4.2, 4.3, 4.1, 21.1**
func TestPropPermitRoundTrip(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	var random proprtCounts
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		p1 := gpMustParse(rt, g.Doc)
		if nonEmpty, ok := proprtCheck(rt.Fatalf, "generated", g.Doc, p1); ok {
			random.add(g, nonEmpty)
		}
	})
	if t.Failed() {
		return
	}

	// Requirement 4.4: the Default_Permit round-trips.
	def := DefaultPermitBytes()
	if nonEmpty, ok := proprtCheck(t.Fatalf, "Default_Permit", def, gpMustParse(t, def)); ok && !nonEmpty {
		t.Fatalf("the Default_Permit printed as an empty document")
	}

	var sweep proprtCounts
	seeds := 0
	for seed := 0; seed < proprtSweepMaxSeeds && !sweep.allReached(); seed++ {
		g := genPermitDocAny().Example(seed)
		what := fmt.Sprintf("sweep seed %d", seed)
		nonEmpty, ok := proprtCheck(t.Fatalf, what, g.Doc, gpMustParse(t, g.Doc))
		if !ok {
			return
		}
		sweep.add(g, nonEmpty)
		seeds = seed + 1
	}

	t.Logf("rapid run: %d documents round-tripped (%d printed non-empty); sweep: %d seeds (%d printed non-empty)",
		random.cases, random.nonEmpty, seeds, sweep.nonEmpty)
	if random.cases == 0 {
		t.Errorf("the rapid run round-tripped no document")
	}
	if random.nonEmpty+sweep.nonEmpty == 0 {
		t.Errorf("no document printed a non-empty form, so Equal was never asked to tell content from the zero Permit")
	}
	sweep.features.requireReached(t) // every gpFeature, deterministically
}
