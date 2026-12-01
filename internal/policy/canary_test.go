package policy

import (
	"fmt"
	"slices"
	"testing"
)

// canaryInvalidPhases are Phase values outside the two valid phases.
var canaryInvalidPhases = []Phase{PhaseInvalid, Phase(-1), Phase(3), Phase(99)}

func canaryActionPtr(a CanaryAction) *CanaryAction { return &a }

// TestCanaryActionDefaults checks the unset defaults (Requirement 7.3, 7.4) and the invalid-phase fallback on the
// Zero_Permit (7.6).
func TestCanaryActionDefaults(t *testing.T) {
	permits := map[string]Permit{
		"zero permit": {},
		"phases present, action unset": {phases: map[Phase]phaseRules{
			PkgInstall: {canaries: mustPatterns(t, ".env")},
			AgentCode:  {canaries: mustPatterns(t, ".env")},
		}},
	}
	for name, p := range permits {
		t.Run(name, func(t *testing.T) {
			if got := p.CanaryAction(PkgInstall); got != CanaryKill {
				t.Errorf("CanaryAction(PkgInstall) = %v, want CanaryKill", got)
			}
			if got := p.CanaryAction(AgentCode); got != CanaryAlert {
				t.Errorf("CanaryAction(AgentCode) = %v, want CanaryAlert", got)
			}
			for _, ph := range canaryInvalidPhases {
				if got := p.CanaryAction(ph); got != CanaryKill {
					t.Errorf("CanaryAction(Phase(%d)) = %v, want CanaryKill", int(ph), got)
				}
			}
		})
	}
}

// TestCanaryActionSet checks that each action can be set on each phase independently (Requirement 7.5) and that an
// invalid phase gets kill whatever is set, including a rule stored under an invalid key (7.6).
func TestCanaryActionSet(t *testing.T) {
	actions := []CanaryAction{CanaryKill, CanaryAlert}
	for _, pkg := range actions {
		for _, agent := range actions {
			t.Run(fmt.Sprintf("pkg=%d,agent=%d", pkg, agent), func(t *testing.T) {
				p := Permit{phases: map[Phase]phaseRules{
					PkgInstall: {canaryAction: canaryActionPtr(pkg)},
					AgentCode:  {canaryAction: canaryActionPtr(agent)},
				}}
				if got := p.CanaryAction(PkgInstall); got != pkg {
					t.Errorf("CanaryAction(PkgInstall) = %v, want %v", got, pkg)
				}
				if got := p.CanaryAction(AgentCode); got != agent {
					t.Errorf("CanaryAction(AgentCode) = %v, want %v", got, agent)
				}
			})
		}
	}

	t.Run("one phase set, other keeps default", func(t *testing.T) {
		p := Permit{phases: map[Phase]phaseRules{PkgInstall: {canaryAction: canaryActionPtr(CanaryAlert)}}}
		if got := p.CanaryAction(AgentCode); got != CanaryAlert {
			t.Errorf("CanaryAction(AgentCode) = %v, want CanaryAlert", got)
		}
		p = Permit{phases: map[Phase]phaseRules{AgentCode: {canaryAction: canaryActionPtr(CanaryKill)}}}
		if got := p.CanaryAction(PkgInstall); got != CanaryKill {
			t.Errorf("CanaryAction(PkgInstall) = %v, want CanaryKill", got)
		}
	})

	t.Run("invalid phase ignores the permit", func(t *testing.T) {
		rules := map[Phase]phaseRules{
			PkgInstall: {canaryAction: canaryActionPtr(CanaryAlert)},
			AgentCode:  {canaryAction: canaryActionPtr(CanaryAlert)},
		}
		for _, ph := range canaryInvalidPhases {
			rules[ph] = phaseRules{canaryAction: canaryActionPtr(CanaryAlert)}
		}
		p := Permit{phases: rules}
		for _, ph := range canaryInvalidPhases {
			if got := p.CanaryAction(ph); got != CanaryKill {
				t.Errorf("CanaryAction(Phase(%d)) = %v, want CanaryKill", int(ph), got)
			}
		}
	})

	t.Run("undefined stored action fails closed", func(t *testing.T) {
		p := Permit{phases: map[Phase]phaseRules{AgentCode: {canaryAction: canaryActionPtr(CanaryAction(7))}}}
		if got := p.CanaryAction(AgentCode); got != CanaryKill {
			t.Errorf("CanaryAction(AgentCode) = %v, want CanaryKill", got)
		}
	})
}

// TestExactCanaries checks the Exact_Canary list: canonical, wildcard-free, deduplicated in first-seen order
// (Requirement 7.9), empty for a phase with none (7.10) and for an invalid phase (7.11).
func TestExactCanaries(t *testing.T) {
	p := Permit{phases: map[Phase]phaseRules{
		PkgInstall: {canaries: mustPatterns(t,
			"config/secret.json", ".env", "**/.env", "**/.env.*", "*.pem", "a/*/b", "x/**", ".env", "config/secret.json",
		)},
		AgentCode: {canaries: mustPatterns(t, "**/.env", "*.key")},
	}}
	for _, ph := range canaryInvalidPhases {
		p.phases[ph] = phaseRules{canaries: mustPatterns(t, ".env")}
	}

	tests := []struct {
		name string
		ph   Phase
		want []string
	}{
		{"exact entries in first-seen order", PkgInstall, []string{"config/secret.json", ".env"}},
		{"only wildcard canaries", AgentCode, []string{}},
	}
	for _, ph := range canaryInvalidPhases {
		tests = append(tests, struct {
			name string
			ph   Phase
			want []string
		}{fmt.Sprintf("invalid Phase(%d)", int(ph)), ph, []string{}})
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := p.ExactCanaries(tc.ph)
			if got == nil || !slices.Equal(got, tc.want) {
				t.Errorf("ExactCanaries(%d) = %#v, want %#v", int(tc.ph), got, tc.want)
			}
		})
	}

	t.Run("zero permit", func(t *testing.T) {
		for _, ph := range append([]Phase{PkgInstall, AgentCode}, canaryInvalidPhases...) {
			if got := (Permit{}).ExactCanaries(ph); got == nil || len(got) != 0 {
				t.Errorf("Permit{}.ExactCanaries(%d) = %#v, want an empty list", int(ph), got)
			}
		}
	})

	t.Run("fresh slice each call", func(t *testing.T) {
		first := p.ExactCanaries(PkgInstall)
		first[0] = "mutated"
		_ = append(first[:1], "appended")
		if got := p.ExactCanaries(PkgInstall); !slices.Equal(got, []string{"config/secret.json", ".env"}) {
			t.Errorf("after mutating an earlier result, ExactCanaries(PkgInstall) = %#v", got)
		}
	})

	// compilePattern only stores Canonical_Forms, so this source is built by hand to check that the list is keyed
	// by Canonical_Form rather than by source text.
	t.Run("case variants dedupe to one canonical entry", func(t *testing.T) {
		upper := pattern{src: ".ENV", comps: []patComp{{kind: compLiteral, lit: ".ENV"}}}
		q := Permit{phases: map[Phase]phaseRules{
			PkgInstall: {canaries: append([]pattern{upper}, mustPatterns(t, ".env")...)},
		}}
		if got := q.ExactCanaries(PkgInstall); !slices.Equal(got, []string{".env"}) {
			t.Errorf("ExactCanaries(PkgInstall) = %#v, want [\".env\"]", got)
		}
	})
}
