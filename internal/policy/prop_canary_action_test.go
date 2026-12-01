package policy

import (
	"math"
	"testing"

	"pgregory.net/rapid"
)

// propcaState is what a document says about one phase's canary_action.
type propcaState int

const (
	propcaKill  propcaState = iota // canary_action = "kill"
	propcaAlert                    // canary_action = "alert"
	propcaUnset                    // no canary_action, or no table for the phase

	numPropcaStates
)

var propcaStateNames = [numPropcaStates]string{"kill", "alert", "unset"}

func (s propcaState) String() string {
	if s < 0 || s >= numPropcaStates {
		return "invalid-state"
	}
	return propcaStateNames[s]
}

// propcaValidPhases are the two valid phases with their document names, written out here rather than taken from
// ParsePhase, so the oracle does not depend on the code under test.
var propcaValidPhases = [2]struct {
	ph   Phase
	name string
}{
	{PkgInstall, "pkg:install"},
	{AgentCode, "agent:code"},
}

// propcaFixedInvalid are invalid Phase values drawn often: the zero Phase, values next to the valid ones and the
// ends of the type's range.
var propcaFixedInvalid = []Phase{PhaseInvalid, -1, 3, 4, math.MinInt, math.MaxInt}

// propcaGenInvalidPhase draws a Phase that is neither PkgInstall nor AgentCode.
func propcaGenInvalidPhase() *rapid.Generator[Phase] {
	return rapid.OneOf(
		rapid.SampledFrom(propcaFixedInvalid),
		rapid.Map(rapid.Int().Filter(func(v int) bool { return v != int(PkgInstall) && v != int(AgentCode) }),
			func(v int) Phase { return Phase(v) }),
	)
}

// propcaModelState reads the canary_action the model gives the phase called name.
func propcaModelState(d gpDoc, name string) propcaState {
	for _, p := range d.Phases {
		if p.Name != name {
			continue
		}
		switch {
		case p.CanaryAction == nil:
			return propcaUnset
		case *p.CanaryAction == "kill":
			return propcaKill
		case *p.CanaryAction == "alert":
			return propcaAlert
		default:
			// The generator only writes kill or alert; anything else would be rejected by Parse.
			return numPropcaStates
		}
	}
	return propcaUnset
}

// propcaOracle is the Canary_Action Requirement 7.3 to 7.5 gives the valid phase at index i under state s.
func propcaOracle(i int, s propcaState) CanaryAction {
	switch s {
	case propcaKill:
		return CanaryKill
	case propcaAlert:
		return CanaryAlert
	default:
		if propcaValidPhases[i].ph == AgentCode {
			return CanaryAlert
		}
		return CanaryKill
	}
}

// propcaWithState returns a copy of d in which the phase called name has state s, adding a bare table for the phase
// if d has none.
func propcaWithState(d gpDoc, name string, s propcaState) gpDoc {
	c := d.clone()
	idx := -1
	for i := range c.Phases {
		if c.Phases[i].Name == name {
			idx = i
		}
	}
	if idx < 0 {
		c.Phases = append(c.Phases, gpPhase{Name: name})
		idx = len(c.Phases) - 1
	}
	switch s {
	case propcaKill:
		c.Phases[idx].CanaryAction = gpPtr("kill")
	case propcaAlert:
		c.Phases[idx].CanaryAction = gpPtr("alert")
	default:
		c.Phases[idx].CanaryAction = nil
	}
	return c
}

// propcaAnyAlert reports whether the model sets canary_action = "alert" for some phase.
func propcaAnyAlert(d gpDoc) bool {
	for _, v := range propcaValidPhases {
		if propcaModelState(d, v.name) == propcaAlert {
			return true
		}
	}
	return false
}

// Feature: policy-and-capfs, Property 11: For any Permit, requesting the Canary_Action for an invalid Phase
// (including the zero Phase) reports kill; for a valid Phase with no action set it reports kill for pkg:install and
// alert for agent:code; for a valid Phase with an action set it reports that action; and the value set for one
// Phase never changes the value reported for the other.
//
// Each check parses a genPermitDocAny document, compares CanaryAction for both valid phases with an oracle computed
// from the generator's model, asks for several invalid Phase values, then re-sets the other phase's canary_action
// to a drawn state and checks the first phase's answer is unchanged.
//
// **Validates: Requirements 7.3, 7.4, 7.5, 7.6**
func TestPropCanaryActionDefaults(t *testing.T) {
	var (
		cells                                  [2][numPropcaStates]int // valid phase × model state
		invalidZero, invalidNeg, invalidPos    int
		invalidWithAlert                       int // invalid-phase requests on a Permit that sets alert somewhere
		independence, independenceChangedOther int
	)
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		p := gpMustParse(rt, g.Doc)

		// Requirements 7.3 to 7.5: each valid phase against the model.
		for i, v := range propcaValidPhases {
			s := propcaModelState(g.Model, v.name)
			if s == numPropcaStates {
				rt.Fatalf("model gives %s a canary_action other than kill or alert\n%s", v.name, g.Doc)
			}
			cells[i][s]++
			if got, want := p.CanaryAction(v.ph), propcaOracle(i, s); got != want {
				rt.Fatalf("CanaryAction(%s) = %v, want %v (canary_action %v)\n--- document ---\n%s--- end ---",
					v.name, got, want, s, g.Doc)
			}
		}

		// Requirement 7.6: any invalid Phase gets kill, whatever the Permit sets.
		alert := propcaAnyAlert(g.Model)
		for _, ph := range rapid.SliceOfN(propcaGenInvalidPhase(), 1, 4).Draw(rt, "invalidPhases") {
			switch {
			case ph == PhaseInvalid:
				invalidZero++
			case ph < 0:
				invalidNeg++
			default:
				invalidPos++
			}
			if alert {
				invalidWithAlert++
			}
			if got := p.CanaryAction(ph); got != CanaryKill {
				rt.Fatalf("CanaryAction(Phase(%d)) = %v, want CanaryKill\n--- document ---\n%s--- end ---", int(ph), got, g.Doc)
			}
		}

		// Requirement 7.5: the value set for one phase does not change the other's.
		i := rapid.IntRange(0, 1).Draw(rt, "keptPhase")
		kept, other := propcaValidPhases[i], propcaValidPhases[1-i]
		newState := propcaState(rapid.IntRange(0, int(numPropcaStates)-1).Draw(rt, "otherState"))
		m := propcaWithState(g.Model, other.name, newState)
		doc := gpBuild(m).Doc
		q := gpMustParse(rt, doc)
		independence++
		if newState != propcaModelState(g.Model, other.name) {
			independenceChangedOther++
		}
		if got, want := q.CanaryAction(kept.ph), p.CanaryAction(kept.ph); got != want {
			rt.Fatalf("setting %s canary_action to %v changed CanaryAction(%s) from %v to %v\n--- before ---\n%s--- after ---\n%s--- end ---",
				other.name, newState, kept.name, want, got, g.Doc, doc)
		}
		if got, want := q.CanaryAction(other.ph), propcaOracle(1-i, newState); got != want {
			rt.Fatalf("after setting %s canary_action to %v, CanaryAction(%s) = %v, want %v\n%s",
				other.name, newState, other.name, got, want, doc)
		}
	})

	for i, v := range propcaValidPhases {
		for s := range numPropcaStates {
			if cells[i][s] == 0 {
				t.Errorf("no generated permit gave %s canary_action %v", v.name, s)
			}
		}
	}
	for _, c := range []struct {
		n    int
		what string
	}{
		{invalidZero, "the zero Phase"},
		{invalidNeg, "a negative Phase"},
		{invalidPos, "an out-of-range positive Phase"},
		{invalidWithAlert, "an invalid Phase on a Permit that sets alert"},
		{independence, "an independence check"},
		{independenceChangedOther, "an independence check that changed the other phase"},
	} {
		if c.n == 0 {
			t.Errorf("the run never reached %s", c.what)
		}
	}
	t.Logf("cells pkg:install %v, agent:code %v; invalid zero %d, negative %d, positive %d (with alert %d); independence %d (changed %d)",
		cells[0], cells[1], invalidZero, invalidNeg, invalidPos, invalidWithAlert, independence, independenceChangedOther)
}
