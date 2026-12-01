// Package policy is airlock's pure policy logic: permit parsing and printing, path canonicalization for matching,
// pattern matching, per-phase decisions, symlink-target rules, MCP tool rules, limits and narrowing. It performs
// no I/O and reads no environment; every answer depends only on its arguments and the Permit it is asked about.
package policy

import (
	"errors"
	"fmt"
)

// Phase is one of the two phases airlock runs. The zero value, PhaseInvalid, is not a valid phase, and neither is
// any value outside the declared constants; every function that takes a Phase treats such values as the most
// restrictive case.
type Phase int

const (
	// PhaseInvalid is the zero value. It is never returned with a nil error.
	PhaseInvalid Phase = iota
	// PkgInstall is the "pkg:install" phase.
	PkgInstall
	// AgentCode is the "agent:code" phase.
	AgentCode
)

// The only phase names, compared byte for byte.
const (
	namePkgInstall = "pkg:install"
	nameAgentCode  = "agent:code"
)

// ErrUnknownPhase reports a phase name or Phase value that is not one of the two valid phases.
var ErrUnknownPhase = errors.New("policy: unknown phase")

// ParsePhase returns the Phase whose name is exactly s. Matching is byte-exact: no case folding, trimming or
// Unicode normalization. Any other string returns PhaseInvalid and an error wrapping ErrUnknownPhase.
func ParsePhase(s string) (Phase, error) {
	switch s {
	case namePkgInstall:
		return PkgInstall, nil
	case nameAgentCode:
		return AgentCode, nil
	default:
		return PhaseInvalid, fmt.Errorf("%w: %q", ErrUnknownPhase, s)
	}
}

// valid reports whether p is PkgInstall or AgentCode.
func (p Phase) valid() bool {
	switch p {
	case PkgInstall, AgentCode:
		return true
	default:
		return false
	}
}

// CanaryAction is the reaction a later component takes when a canary is opened. The zero value is CanaryKill, the
// stricter action.
type CanaryAction int

const (
	// CanaryKill stops the VM.
	CanaryKill CanaryAction = iota
	// CanaryAlert audits, notifies and keeps serving the decoy.
	CanaryAlert
)

// CanaryAction reports the Canary_Action for phase ph (Requirement 7.3 to 7.6). An invalid phase, including the zero
// Phase and any out-of-range value, gets CanaryKill whatever the Permit sets. A valid phase gets the value its rules
// set, or, when unset (including in the Zero_Permit), CanaryKill for pkg:install and CanaryAlert for agent:code.
func (p Permit) CanaryAction(ph Phase) CanaryAction {
	if !ph.valid() {
		return CanaryKill
	}
	if r, ok := p.phases[ph]; ok && r.canaryAction != nil {
		switch a := *r.canaryAction; a {
		case CanaryKill, CanaryAlert:
			return a
		default:
			return CanaryKill
		}
	}
	switch ph {
	case PkgInstall:
		return CanaryKill
	case AgentCode:
		return CanaryAlert
	default:
		return CanaryKill
	}
}

// ExactCanaries returns the Canonical_Form of every Exact_Canary for phase ph: each Canary_Pattern with no "*" or
// "**" component (Requirement 7.9 to 7.11). Entries keep document order, each Canonical_Form appears once (its first
// occurrence wins), and every call returns a freshly allocated slice the caller may modify. An invalid phase or a
// phase with no Exact_Canary gives an empty slice.
//
// Stored patterns are already canonical (compilePattern enforces D-11); canonicalizing again keeps deduplication
// correct even if that ever stops holding. A source the Canonicalizer rejects cannot match any path, so it is left
// out rather than planted.
func (p Permit) ExactCanaries(ph Phase) []string {
	out := []string{}
	if !ph.valid() {
		return out
	}
	r, ok := p.phases[ph]
	if !ok {
		return out
	}
	seen := make(map[string]struct{}, len(r.canaries))
	for i := range r.canaries {
		pat := &r.canaries[i]
		if !pat.exact() {
			continue
		}
		canon, err := Canonical(pat.src)
		if err != nil {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out
}

// exact reports whether p is non-empty and made only of literal components, so it names exactly one path.
func (p *pattern) exact() bool {
	if len(p.comps) == 0 {
		return false
	}
	for i := range p.comps {
		if p.comps[i].kind != compLiteral {
			return false
		}
	}
	return true
}

// canaryContent is the decoy served instead of every canary file, for every phase.
const canaryContent = "# placeholder\n"

// CanaryContent returns a freshly allocated copy of the 14-byte decoy "# placeholder\n". Callers may modify the
// returned slice; later calls are unaffected.
func CanaryContent() []byte {
	return []byte(canaryContent)
}
