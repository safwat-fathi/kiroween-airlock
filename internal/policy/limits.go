package policy

import "fmt"

// LimitsFor returns the Limits for ph. Each limit is the value the permit document set for ph, or the per-phase
// default from limitTable when the document had no key for it; a key set to 0 stays 0 (Requirement 13 criteria 1
// and 2). The Zero_Permit therefore returns the defaults. The result is a fresh value, so changing it never affects
// a later call (Requirement 13 criterion 6). An invalid phase, including PhaseInvalid, returns the zero Limits and an
// error wrapping ErrUnknownPhase (Requirement 13 criterion 3).
func (p Permit) LimitsFor(ph Phase) (Limits, error) {
	if !ph.valid() {
		return Limits{}, fmt.Errorf("%w: limits requested for phase value %d", ErrUnknownPhase, int(ph))
	}
	set := p.phases[ph].limits // a missing phase table reads as the zero partialLimits: nothing set
	var out Limits
	for f := range limitTable {
		field := limitField(f)
		v, ok := set.get(field)
		if !ok {
			d, valid := limitTable[f].defaultFor(ph)
			if !valid {
				// Unreachable after the valid() check above; fail closed rather than return a partial default.
				return Limits{}, fmt.Errorf("%w: no default for phase value %d", ErrUnknownPhase, int(ph))
			}
			v = d
		}
		dst := limitsField(&out, field)
		if dst == nil {
			return Limits{}, fmt.Errorf("policy: limit field %d has no Limits field", f)
		}
		*dst = v
	}
	return out, nil
}

// limitField indexes one per-phase limit in limitTable and partialLimits.
type limitField int

const (
	limitWriteBudgetBytes limitField = iota
	limitSessionSeconds
	numLimitFields
)

// limitSpec is one row of the range and default table (D-35). The parser range-checks against min and max, both
// inclusive (Requirement 3 criterion 14), and a missing key takes the default for its phase (Requirement 13
// criterion 2). Every default lies within [min, max] (Requirement 13 criterion 4).
type limitSpec struct {
	key           string // TOML key under [phases."<name>".limits]
	min, max      int64
	defPkgInstall int64
	defAgentCode  int64
}

// limitTable is the single source of the limit keys, ranges and per-phase defaults. It holds exactly the two D-35
// fields; VM sizing belongs to setup.toml. Indexed by limitField.
var limitTable = [numLimitFields]limitSpec{
	limitWriteBudgetBytes: {
		key:           "write_budget_bytes",
		min:           0,
		max:           16 << 30, // 16 GiB
		defPkgInstall: 2 << 30,  // 2 GiB
		defAgentCode:  4 << 30,  // 4 GiB
	},
	limitSessionSeconds: {
		key:           "session_seconds",
		min:           1,
		max:           86400,
		defPkgInstall: 1800,
		defAgentCode:  7200,
	},
}

// inRange reports whether v lies within the spec's inclusive range.
func (s *limitSpec) inRange(v int64) bool {
	return v >= s.min && v <= s.max
}

// defaultFor returns the spec's default for ph. An invalid phase returns 0 and false.
func (s *limitSpec) defaultFor(ph Phase) (int64, bool) {
	switch ph {
	case PkgInstall:
		return s.defPkgInstall, true
	case AgentCode:
		return s.defAgentCode, true
	default:
		return 0, false
	}
}

// limitFieldByKey returns the field whose TOML key is exactly key.
func limitFieldByKey(key string) (limitField, bool) {
	for f := range limitTable {
		if limitTable[f].key == key {
			return limitField(f), true
		}
	}
	return 0, false
}

// limitsField returns a pointer to the Limits field that f names, or nil for an out-of-range f.
func limitsField(l *Limits, f limitField) *int64 {
	switch f {
	case limitWriteBudgetBytes:
		return &l.WriteBudgetBytes
	case limitSessionSeconds:
		return &l.SessionSeconds
	default:
		return nil
	}
}

// partialLimits holds the limits one phase table of a permit document sets. present records which keys the
// document had, so a present 0 stays distinct from a missing key (Requirement 13 criterion 2). val[f] is meaningful
// only where present[f] is true and is kept 0 otherwise. The zero value sets nothing. Arrays keep the type a plain
// value, so copying it copies everything.
type partialLimits struct {
	present [numLimitFields]bool
	val     [numLimitFields]int64
}

// set records v for f. It does not range-check; the parser does that against limitTable.
func (l *partialLimits) set(f limitField, v int64) {
	l.present[f] = true
	l.val[f] = v
}

// get returns the value set for f and whether the document had the key.
func (l *partialLimits) get(f limitField) (int64, bool) {
	return l.val[f], l.present[f]
}

// equal reports whether l and m set the same keys to the same values. Values of absent keys are ignored.
func (l partialLimits) equal(m partialLimits) bool {
	for f := range l.present {
		if l.present[f] != m.present[f] {
			return false
		}
		if l.present[f] && l.val[f] != m.val[f] {
			return false
		}
	}
	return true
}
