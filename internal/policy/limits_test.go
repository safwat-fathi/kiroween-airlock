package policy

import (
	"errors"
	"testing"
)

// The per-phase defaults (D-35), written out so a change to limitTable fails here.
var (
	wantDefaultPkgInstall = Limits{WriteBudgetBytes: 2 << 30, SessionSeconds: 1800}
	wantDefaultAgentCode  = Limits{WriteBudgetBytes: 4 << 30, SessionSeconds: 7200}
)

// permitWithLimits builds a Permit whose phase tables set exactly the given limit keys, as Parse would record them.
// A phase listed with an empty map has a phase table but no limits keys.
func permitWithLimits(set map[Phase]map[limitField]int64) Permit {
	p := Permit{phases: map[Phase]phaseRules{}}
	for ph, fields := range set {
		var r phaseRules
		for f, v := range fields {
			r.limits.set(f, v)
		}
		p.phases[ph] = r
	}
	return p
}

// TestLimitsFor checks that a set limit is returned exactly, a missing key takes the per-phase default, a present
// zero stays zero, and a value set for one phase leaves the other phase alone.
//
// Validates: Requirements 13.1, 13.2
func TestLimitsFor(t *testing.T) {
	tests := []struct {
		name   string
		permit Permit
		ph     Phase
		want   Limits
	}{
		{"zero permit pkg:install", Permit{}, PkgInstall, wantDefaultPkgInstall},
		{"zero permit agent:code", Permit{}, AgentCode, wantDefaultAgentCode},
		{
			"phase table without limits",
			permitWithLimits(map[Phase]map[limitField]int64{PkgInstall: {}, AgentCode: {}}),
			AgentCode, wantDefaultAgentCode,
		},
		{
			"both keys set",
			permitWithLimits(map[Phase]map[limitField]int64{
				PkgInstall: {limitWriteBudgetBytes: 12345, limitSessionSeconds: 60},
			}),
			PkgInstall, Limits{WriteBudgetBytes: 12345, SessionSeconds: 60},
		},
		{
			"one key set, other defaulted",
			permitWithLimits(map[Phase]map[limitField]int64{AgentCode: {limitSessionSeconds: 42}}),
			AgentCode, Limits{WriteBudgetBytes: wantDefaultAgentCode.WriteBudgetBytes, SessionSeconds: 42},
		},
		{
			"present zero stays zero",
			permitWithLimits(map[Phase]map[limitField]int64{PkgInstall: {limitWriteBudgetBytes: 0}}),
			PkgInstall, Limits{WriteBudgetBytes: 0, SessionSeconds: wantDefaultPkgInstall.SessionSeconds},
		},
		{
			"range minimums",
			permitWithLimits(map[Phase]map[limitField]int64{
				AgentCode: {limitWriteBudgetBytes: 0, limitSessionSeconds: 1},
			}),
			AgentCode, Limits{WriteBudgetBytes: 0, SessionSeconds: 1},
		},
		{
			"range maximums",
			permitWithLimits(map[Phase]map[limitField]int64{
				PkgInstall: {limitWriteBudgetBytes: 16 << 30, limitSessionSeconds: 86400},
			}),
			PkgInstall, Limits{WriteBudgetBytes: 16 << 30, SessionSeconds: 86400},
		},
		{
			"value equal to the default",
			permitWithLimits(map[Phase]map[limitField]int64{
				PkgInstall: {limitWriteBudgetBytes: 2 << 30, limitSessionSeconds: 1800},
			}),
			PkgInstall, wantDefaultPkgInstall,
		},
		{
			"other phase set, this phase defaulted",
			permitWithLimits(map[Phase]map[limitField]int64{
				PkgInstall: {limitWriteBudgetBytes: 7, limitSessionSeconds: 8},
			}),
			AgentCode, wantDefaultAgentCode,
		},
		{
			"each phase keeps its own values",
			permitWithLimits(map[Phase]map[limitField]int64{
				PkgInstall: {limitWriteBudgetBytes: 7, limitSessionSeconds: 8},
				AgentCode:  {limitWriteBudgetBytes: 9, limitSessionSeconds: 10},
			}),
			AgentCode, Limits{WriteBudgetBytes: 9, SessionSeconds: 10},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.permit.LimitsFor(tc.ph)
			if err != nil {
				t.Fatalf("LimitsFor(%d) err = %v, want nil", tc.ph, err)
			}
			if got != tc.want {
				t.Errorf("LimitsFor(%d) = %+v, want %+v", tc.ph, got, tc.want)
			}
		})
	}
}

// TestLimitsForUnknownPhase checks that an invalid phase, including the zero Phase, returns the zero Limits and an
// error wrapping ErrUnknownPhase, even from a Permit that sets limits.
//
// Validates: Requirements 13.3
func TestLimitsForUnknownPhase(t *testing.T) {
	set := permitWithLimits(map[Phase]map[limitField]int64{
		PkgInstall: {limitWriteBudgetBytes: 1, limitSessionSeconds: 2},
		AgentCode:  {limitWriteBudgetBytes: 3, limitSessionSeconds: 4},
	})
	for _, p := range []Permit{{}, set} {
		for _, ph := range []Phase{PhaseInvalid, AgentCode + 1, -1, 1 << 30} {
			got, err := p.LimitsFor(ph)
			if !errors.Is(err, ErrUnknownPhase) {
				t.Errorf("LimitsFor(%d) err = %v, want errors.Is(err, ErrUnknownPhase)", ph, err)
			}
			if got != (Limits{}) {
				t.Errorf("LimitsFor(%d) = %+v, want zero Limits", ph, got)
			}
		}
	}
}

// TestLimitsForIsolation checks that repeated calls return equal values and that changing a returned Limits does
// not change a later result.
//
// Validates: Requirements 13.6
func TestLimitsForIsolation(t *testing.T) {
	set := permitWithLimits(map[Phase]map[limitField]int64{PkgInstall: {limitSessionSeconds: 99}})
	for _, p := range []Permit{{}, set} {
		for _, ph := range []Phase{PkgInstall, AgentCode} {
			first, err := p.LimitsFor(ph)
			if err != nil {
				t.Fatalf("LimitsFor(%d) err = %v", ph, err)
			}
			want := first
			first.WriteBudgetBytes = -1
			first.SessionSeconds = -1
			second, err := p.LimitsFor(ph)
			if err != nil {
				t.Fatalf("LimitsFor(%d) second err = %v", ph, err)
			}
			if second != want {
				t.Errorf("LimitsFor(%d) after mutating an earlier result = %+v, want %+v", ph, second, want)
			}
		}
	}
}
