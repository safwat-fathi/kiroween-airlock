package policy

import (
	"bytes"
	"fmt"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// Property 26 draws a base Permit and an airlock.toml document that Narrow accepts (genAirlockBase and
// genAirlockAccepted, the generators of Properties 24 and 25), narrows the base with the document, and narrows the
// result again with the same document. The expectation is Requirement 14.10 restated here, and does not come from
// narrow.go: the second narrowing returns a nil error and a Permit that is Permit_Equal to the first result.
// Requirement 14.10 says nothing about a different document. One that names an entry the first narrowing dropped is
// refused under Requirement 14.5, where the narrowed Permit is the base, and is not asked here.
//
// Three independent questions are asked of the pair, so that a broken Equal cannot make the property pass:
//
//   - Equal in both directions, which is Permit_Equal over every field including registry routes, provider routes,
//     Agent_Names, MCP servers, path rules, limits and the set of phase tables;
//   - the printed form of the two Permits is identical bytes. Printing writes every field in a fixed order and reads
//     no map in iteration order, so this holds exactly when the two Permits hold the same values, and it does not use
//     Equal. The first Permit is printed before the second narrowing and the second after it, so a second narrowing
//     that changes its input or shares memory with it shows as different bytes. The bytes are those of render, which
//     Print returns unchanged once it has re-parsed them; Print's re-parse and Equal check (Requirement 4) cost ten
//     times as much as render and are not what Requirement 14.10 is about, so this property does not pay for them;
//   - the entries of each category of the second Permit are exactly what the document selects from the base
//     (gaSelection.Kept, Requirement 14.1), in base order, so a Narrow that is stable but keeps the wrong entries
//     also fails here.
//
// A run that never reached one of the cases below fails (Requirements 21.10, 22.7); see propnidCounts.require.

// propnidCounts is what a run reached.
type propnidCounts struct {
	checks   int // base Permits drawn
	accepted int // documents Narrow accepted
	nonEmpty int // ... that list at least one category (Requirement 21.10)
	keyless  int // ... that list none: empty, whitespace or comment-only, where the first result equals the base

	mixedAbsent int // ... that list one category and leave another absent, so the absent one keeps every entry
	emptyList   int // ... with an empty list for some category
	emptied     int // ... where an empty list removed every entry of a category that had some, so the second pass lists none against none
	partial     int // ... where a list named some but not all of a category's entries, so the second pass resolves names in a reduced base

	dropped    [numGACategories]int // documents after which the first result had fewer entries in the category than the base
	anyDropped int                  // ... in at least one category
}

// require fails t for every case the run did not reach.
func (c *propnidCounts) require(t testing.TB) {
	t.Helper()
	need := func(n int, what string) {
		t.Helper()
		if n == 0 {
			t.Errorf("the run reached no %s", what)
		}
	}
	need(c.nonEmpty, "non-empty airlock.toml that Narrow accepted (Requirement 21.10)")
	need(c.keyless, "accepted airlock.toml with no keys")
	need(c.mixedAbsent, "accepted airlock.toml that lists one category and leaves another absent")
	need(c.emptyList, "accepted airlock.toml with an empty list")
	need(c.emptied, "accepted airlock.toml whose empty list removed every entry of a category")
	need(c.partial, "accepted airlock.toml whose list named some but not all entries of a category")
	for cat := range numGACategories {
		need(c.dropped[cat], fmt.Sprintf("accepted airlock.toml after which the narrowed Permit had fewer %v than the base", cat))
	}
	need(c.anyDropped, "accepted airlock.toml after which the narrowed Permit was smaller than the base")
}

func (c *propnidCounts) summary() string {
	return fmt.Sprintf("%d base Permits; accepted %d (non-empty %d, no keys %d, one listed and one absent %d, empty list %d, "+
		"empty list that removed entries %d, proper subset %d); narrowed Permit with fewer registries %d, agents %d, providers %d, any %d",
		c.checks, c.accepted, c.nonEmpty, c.keyless, c.mixedAbsent, c.emptyList, c.emptied, c.partial,
		c.dropped[gaRegistries], c.dropped[gaAgents], c.dropped[gaProviders], c.anyDropped)
}

// propnidShown returns the printed form of p as text for a failure message, cut like the documents are, or the error
// that stopped it.
func propnidShown(p Permit) string {
	out, err := render(p)
	if err != nil {
		return fmt.Sprintf("(not printable: %v)", err)
	}
	return string(out[:min(len(out), propnnwShown)])
}

// propnidCheck narrows k.base with the accepted document a twice and requires the second result to be the first, then
// counts the case. It fails through k.fatalf, which shows the base permit and the document.
func propnidCheck(k *propnnwCase, c *propnidCounts, a gaAccepted) {
	base := k.base.Permit
	first, err := Narrow(base, a.Doc)
	if err != nil {
		k.fatalf("Narrow rejected a generated document: %v", err)
	}
	// Printed before the second narrowing, so that one that changes its input is seen.
	printedFirst, err := render(first)
	if err != nil {
		k.fatalf("the narrowed Permit cannot be printed: %v", err)
	}

	second, err := Narrow(first, a.Doc)
	if err != nil {
		k.fatalf("narrowing the narrowed Permit again with the same document returned an error (Requirement 14.10): %v\n--- narrowed once (printed) ---\n%s",
			err, printedFirst[:min(len(printedFirst), propnnwShown)])
	}
	if !first.Equal(second) || !second.Equal(first) {
		k.fatalf("the second narrowing is not Permit_Equal to the first (Requirement 14.10; Equal %v, reversed %v)\n--- narrowed once (printed) ---\n%s\n--- narrowed twice (printed) ---\n%s",
			first.Equal(second), second.Equal(first), propnidShown(first), propnidShown(second))
	}
	printedSecond, err := render(second)
	if err != nil {
		k.fatalf("the Permit narrowed twice cannot be printed: %v", err)
	}
	if !bytes.Equal(printedFirst, printedSecond) {
		k.fatalf("the Permit narrowed once and the Permit narrowed twice print to different bytes (Requirement 14.10)\n--- narrowed once (printed) ---\n%s\n--- narrowed twice (printed) ---\n%s",
			printedFirst[:min(len(printedFirst), propnnwShown)], printedSecond[:min(len(printedSecond), propnnwShown)])
	}
	for cat := range numGACategories {
		if got, want := gaBaseNames(second, cat), a.Sel.Kept(base, cat); !slices.Equal(got, want) {
			k.fatalf("after the second narrowing the %v are %q; the document selects %q from the base (Requirements 14.1, 14.10)", cat, got, want)
		}
	}

	c.accepted++
	listed, absent := 0, 0
	var hasEmpty, hasEmptied, hasPartial bool
	for cat := range numGACategories {
		before, after := len(gaBaseNames(base, cat)), len(gaBaseNames(first, cat))
		switch a.Kinds[cat] {
		case gaSelAbsent:
			absent++
		case gaSelEmpty:
			listed++
			hasEmpty = true
			hasEmptied = hasEmptied || before > 0
		case gaSelPartial:
			listed++
			hasPartial = true
		default:
			listed++
		}
		if after < before {
			c.dropped[cat]++
		}
	}
	switch {
	case listed == 0:
		c.keyless++
	case absent > 0:
		c.nonEmpty++
		c.mixedAbsent++
	default:
		c.nonEmpty++
	}
	for _, f := range []struct {
		ok bool
		n  *int
	}{{hasEmpty, &c.emptyList}, {hasEmptied, &c.emptied}, {hasPartial, &c.partial}, {smallerThanBase(base, first), &c.anyDropped}} {
		if f.ok {
			*f.n++
		}
	}
}

// Feature: policy-and-capfs, Property 26: Narrowing is idempotent. For any base Permit and accepted Airlock_Toml,
// narrowing the narrowed Permit again with the same Airlock_Toml returns a nil error and a Permit equal to the
// narrowed Permit.
//
// Each check draws a base Permit and an accepted document, narrows the base, narrows the result with the same
// document, and requires a nil error, Permit_Equal Permits, identical printed bytes and the entries the document
// selects. The run fails if it never accepted a non-empty document (Requirement 21.10) or one with no keys; never saw a
// document that lists one category and leaves another absent, an empty list, an empty list that removed entries, or a
// list naming only some of a category's entries; or never narrowed to fewer registries, agents or providers
// (Requirement 22.7).
//
// **Validates: Requirements 14.10**
func TestPropNarrowIdempotent(t *testing.T) {
	var c propnidCounts
	rapid.Check(t, func(rt *rapid.T) {
		b := genAirlockBase().Draw(rt, "base")
		a := genAirlockAccepted(b.Permit).Draw(rt, "accepted")
		c.checks++
		propnidCheck(&propnnwCase{rt: rt, base: b, kind: "accepted", doc: a.Doc}, &c, a)
	})
	if t.Failed() {
		return
	}
	t.Logf("%s", c.summary())
	c.require(t)
}
