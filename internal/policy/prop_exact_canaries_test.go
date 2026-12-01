package policy

import (
	"math"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// propecFixedInvalidPhases are Phase values outside the two valid phases that every check asks about: the zero
// Phase, its neighbours and the ends of the int range.
var propecFixedInvalidPhases = []Phase{PhaseInvalid, Phase(-1), Phase(3), Phase(math.MinInt), Phase(math.MaxInt)}

// propecDrawInvalidPhase draws a Phase value that is neither PkgInstall nor AgentCode.
func propecDrawInvalidPhase(t *rapid.T) Phase {
	v := rapid.Int().Draw(t, "invalidPhase")
	if Phase(v) == PkgInstall || Phase(v) == AgentCode {
		return PhaseInvalid
	}
	return Phase(v)
}

// propecIsExact reports whether a generator canary pattern has no '*' anywhere, so no "*" segment and no "**"
// component: an Exact_Canary.
func propecIsExact(pat string) bool { return !strings.Contains(pat, "*") }

// propecAddDuplicates sometimes inserts, into each phase of d, a second copy of one of its Exact_Canaries at a random
// position, so deduplication is exercised on most runs. Generated patterns are in Canonical_Form (D-11), so a
// duplicate Canonical_Form is a byte-identical copy.
func propecAddDuplicates(t *rapid.T, d *gpDoc) {
	for i := range d.Phases {
		ph := &d.Phases[i]
		var exact []string
		for _, c := range ph.Canaries {
			if propecIsExact(c) {
				exact = append(exact, c)
			}
		}
		if len(exact) == 0 || !rapid.Bool().Draw(t, "duplicateExact?") {
			continue
		}
		dup := rapid.SampledFrom(exact).Draw(t, "duplicate")
		at := rapid.IntRange(0, len(ph.Canaries)).Draw(t, "duplicateAt")
		ph.Canaries = slices.Insert(ph.Canaries, at, dup)
	}
}

// propecOracle is the expected Exact_Canary list for one phase of the model: the Canonical_Form of each canary with
// no '*', first occurrence first. It also reports whether the model listed any wildcard canary and any duplicate
// Exact_Canary. A phase the model leaves out gives an empty list.
func propecOracle(t *rapid.T, d gpDoc, ph Phase) (want []string, wildcard, duplicate bool) {
	want = []string{}
	for _, mp := range d.Phases {
		got, err := ParsePhase(mp.Name)
		if err != nil {
			t.Fatalf("generator produced phase name %q: %v", mp.Name, err)
		}
		if got != ph {
			continue
		}
		for _, c := range mp.Canaries {
			if !propecIsExact(c) {
				wildcard = true
				continue
			}
			canon, err := Canonical(c)
			if err != nil {
				t.Fatalf("generator produced exact canary %q that Canonical rejects: %v", c, err)
			}
			if slices.Contains(want, canon) {
				duplicate = true
				continue
			}
			want = append(want, canon)
		}
	}
	return want, wildcard, duplicate
}

// propecCheckEntries fails t unless every entry of list is a Canonical_Form with no '*' and appears only once.
func propecCheckEntries(t *rapid.T, ph Phase, list []string) {
	seen := make(map[string]bool, len(list))
	for _, e := range list {
		if canon, err := Canonical(e); err != nil || canon != e {
			t.Fatalf("ExactCanaries(%d) entry %q is not a Canonical_Form (Canonical gives %q, %v)", int(ph), e, canon, err)
		}
		if strings.Contains(e, "*") {
			t.Fatalf("ExactCanaries(%d) entry %q has a wildcard component", int(ph), e)
		}
		if seen[e] {
			t.Fatalf("ExactCanaries(%d) lists %q more than once: %q", int(ph), e, list)
		}
		seen[e] = true
	}
}

// Feature: policy-and-capfs, Property 12: For any Permit and valid Phase, the Exact_Canary list contains only
// Canonical_Forms, contains no entry with a `*` or `**` component, contains each entry at most once, and is
// identical in contents and order on repeated requests; for an invalid Phase it is empty.
//
// **Validates: Requirements 7.9, 7.10, 7.11**
func TestPropExactCanaries(t *testing.T) {
	var withExact, wildcardOnly, withDuplicates, invalidCases int
	rapid.Check(t, func(rt *rapid.T) {
		d := genPermitDocAny().Draw(rt, "permit").Model.clone()
		propecAddDuplicates(rt, &d)
		g := gpBuild(d)
		p := gpMustParse(rt, g.Doc)

		for _, ph := range []Phase{PkgInstall, AgentCode} {
			want, wildcard, duplicate := propecOracle(rt, g.Model, ph)
			switch {
			case len(want) > 0:
				withExact++
			case wildcard:
				wildcardOnly++
			}
			if duplicate {
				withDuplicates++
			}

			first := p.ExactCanaries(ph)
			if !slices.Equal(first, want) {
				rt.Fatalf("ExactCanaries(%d) = %q, want %q\n--- document ---\n%s--- end ---", int(ph), first, want, g.Doc)
			}
			propecCheckEntries(rt, ph, first)

			second := p.ExactCanaries(ph)
			if !slices.Equal(second, first) {
				rt.Fatalf("ExactCanaries(%d) changed between calls: %q, then %q", int(ph), first, second)
			}

			// Mutate both returned slices, including through any spare capacity, then ask again.
			for i := range first {
				first[i] = "propec-mutated"
			}
			_ = append(first, "propec-appended")
			slices.Reverse(second)
			_ = append(second[:0], "propec-overwritten")
			if third := p.ExactCanaries(ph); !slices.Equal(third, want) {
				rt.Fatalf("ExactCanaries(%d) after mutating earlier results = %q, want %q", int(ph), third, want)
			}
		}

		invalid := append(slices.Clone(propecFixedInvalidPhases), propecDrawInvalidPhase(rt))
		for _, ph := range invalid {
			invalidCases++
			if got := p.ExactCanaries(ph); len(got) != 0 {
				rt.Fatalf("ExactCanaries(%d) for an invalid Phase = %q, want an empty list", int(ph), got)
			}
		}
	})

	for _, ph := range append([]Phase{PkgInstall, AgentCode}, propecFixedInvalidPhases...) {
		if got := (Permit{}).ExactCanaries(ph); len(got) != 0 {
			t.Errorf("Permit{}.ExactCanaries(%d) = %q, want an empty list", int(ph), got)
		}
	}

	t.Logf("phases with exact canaries %d, with only wildcard canaries %d, with duplicate exact canaries %d, invalid-phase cases %d",
		withExact, wildcardOnly, withDuplicates, invalidCases)
	for name, n := range map[string]int{
		"phase with exact canaries":           withExact,
		"phase with only wildcard canaries":   wildcardOnly,
		"phase with duplicate exact canaries": withDuplicates,
		"invalid-phase case":                  invalidCases,
	} {
		if n == 0 {
			t.Errorf("no generated case reached a %s", name)
		}
	}
}
