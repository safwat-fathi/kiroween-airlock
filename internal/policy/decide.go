package policy

import (
	"fmt"
	"slices"
	"strings"
)

// Op is a filesystem operation the Decider rules on. The zero value, OpInvalid, is not a defined Op, and neither is
// any value outside the declared constants; the Decider denies both.
type Op int

const (
	// OpInvalid is the zero value. The Decider denies it.
	OpInvalid Op = iota
	// OpLookup is read-class: walking to a name.
	OpLookup
	// OpRead is read-class: reading file contents or a directory listing.
	OpRead
	// OpReadlink is read-class: reading a symlink target.
	OpReadlink
	// OpWrite is write-class: writing file contents.
	OpWrite
	// OpCreate is write-class: creating a file or directory.
	OpCreate
	// OpRemove is write-class: removing a name.
	OpRemove
	// OpRename is write-class: renaming from or to a name.
	OpRename
	// OpSymlink is write-class: creating a symlink.
	OpSymlink
	// OpSetAttr is write-class: changing mode, times or size.
	OpSetAttr
	// OpLink (hard link) is always denied.
	OpLink
	// OpMknod is always denied.
	OpMknod
)

// opClass sorts Ops for the decision ladder.
type opClass int

const (
	classUndefined opClass = iota // OpInvalid and every out-of-range value
	classRead
	classWrite
	classNever // OpLink and OpMknod
)

func (op Op) class() opClass {
	switch op {
	case OpLookup, OpRead, OpReadlink:
		return classRead
	case OpWrite, OpCreate, OpRemove, OpRename, OpSymlink, OpSetAttr:
		return classWrite
	case OpLink, OpMknod:
		return classNever
	default:
		return classUndefined
	}
}

// Verdict is the Decider's answer. The zero value is Deny.
type Verdict int

const (
	// Deny refuses the operation. It is the zero value.
	Deny Verdict = iota
	// Allow permits the operation on the real file.
	Allow
	// Canary serves the decoy from CanaryContent instead of the real file.
	Canary
)

// Root-anchored built-in protections (D-23). A path is covered by one of these exactly when its first canonical
// component equals it; ".gitignore", ".github" and ".airlock-old" are not.
const (
	protectedGit  = ".git"     // Protected_Path: every write-class Op is denied
	hiddenAirlock = ".airlock" // Hidden_Path: every Op is denied
)

// deciderConfig collects Options before the Decider is built.
type deciderConfig struct {
	protected []pattern
}

// Option configures a Decider built by Permit.Decider.
type Option func(*deciderConfig) error

// WithProtected registers path as a Protected_Path: every write-class Op on a path its Canonical_Form covers is
// denied in both phases (Requirement 8.3). It is meant for a permit file that lives inside the project.
//
// path is canonicalized when the Decider is built. The empty path (the project root) is rejected rather than making
// the whole project read-only (D-27), and so is any path the Canonicalizer rejects; either way the error wraps
// ErrBadPath and Permit.Decider returns no Decider (Requirement 8.4). A "*" or "**" in path acts as in a Pattern, so
// a protected path with a wildcard protects at least the literal name (fail closed); every other character,
// including "?[]{}", is literal.
func WithProtected(path string) Option {
	return func(c *deciderConfig) error {
		if path == "" {
			return fmt.Errorf("policy: protected path: %w: the project root cannot be a protected path", ErrBadPath)
		}
		canon, err := Canonical(path)
		if err != nil {
			return fmt.Errorf("policy: protected path: %w", err)
		}
		c.protected = append(c.protected, protectedPattern(canon))
		return nil
	}
}

// protectedPattern compiles a non-empty Canonical_Form into a pattern. Unlike compilePattern it accepts "?[]{}" as
// literal bytes, since a protected path is a path rather than a permit pattern, and it applies no structural bounds:
// the Canonicalizer has already capped the path at 4,096 bytes and the matcher is polynomial in any case.
func protectedPattern(canon string) pattern {
	parts := strings.Split(canon, "/")
	comps := make([]patComp, 0, len(parts))
	for _, c := range parts {
		switch {
		case c == "**":
			comps = append(comps, patComp{kind: compDoublestar})
		case strings.Contains(c, "*"):
			comps = append(comps, patComp{kind: compStar, segs: strings.Split(c, "*")})
		default:
			comps = append(comps, patComp{kind: compLiteral, lit: c})
		}
	}
	return pattern{src: canon, comps: comps}
}

// deciderRules is the compiled rule set of one phase. The slices are private copies of the Permit's.
type deciderRules struct {
	writable []pattern
	deny     []pattern
	canaries []pattern
}

// Decider answers Decide queries for one Permit and one set of Options. It is built once by Permit.Decider and never
// changes afterwards, so any number of goroutines may call Decide concurrently without a lock.
type Decider struct {
	rules     [AgentCode + 1]deciderRules // indexed by valid Phase; index 0 (PhaseInvalid) stays empty and unused
	protected []pattern                   // WithProtected paths
}

// Decider compiles p and opts into a Decider. If any Option fails, it returns nil and that error; for a bad
// WithProtected path the error wraps ErrBadPath (Requirement 8.4). The Decider holds its own copies of every rule
// list, so it shares no mutable memory with p.
func (p Permit) Decider(opts ...Option) (*Decider, error) {
	var cfg deciderConfig
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&cfg); err != nil {
			return nil, err
		}
	}
	d := &Decider{protected: cfg.protected}
	for _, ph := range [...]Phase{PkgInstall, AgentCode} {
		r, ok := p.phases[ph]
		if !ok {
			continue
		}
		d.rules[ph] = deciderRules{
			writable: slices.Clone(r.writable),
			deny:     slices.Clone(r.deny),
			canaries: slices.Clone(r.canaries),
		}
	}
	return d, nil
}

// Decide returns the Verdict for Op op on path in phase ph (Requirements 8, 9 and 10). It never panics and never
// returns anything but Deny, Allow or Canary. An invalid phase, an undefined Op, a path the Canonicalizer rejects or
// a nil Decider gives Deny. Otherwise only the path's Canonical_Form is matched, against these rules in order; the
// first that applies wins:
//
//	(a) Hidden_Path (covered by ".airlock")                              → Deny
//	(b) OpLink or OpMknod                                                → Deny
//	(c) write-class on a Protected_Path (".git" or WithProtected) or ""  → Deny
//	(d) a Canary_Pattern of ph covers the path                           → Canary if read-class, else Deny
//	(e) a Deny_Pattern of ph covers the path                             → Deny
//	(f) write-class and a Writable_Pattern of ph covers the path         → Allow
//	(g) read-class                                                       → Allow
//	(h) otherwise                                                        → Deny
func (d *Decider) Decide(ph Phase, op Op, path string) Verdict {
	if d == nil || !ph.valid() {
		return Deny
	}
	class := op.class()
	switch class {
	case classRead, classWrite, classNever:
	default:
		return Deny
	}
	canon, err := Canonical(path)
	if err != nil {
		return Deny
	}
	first, _, _ := strings.Cut(canon, "/")

	// (a)
	if first == hiddenAirlock {
		return Deny
	}
	// (b)
	if class == classNever {
		return Deny
	}
	// (c)
	if class == classWrite && (canon == "" || first == protectedGit || anyCovers(d.protected, canon)) {
		return Deny
	}
	r := &d.rules[ph]
	// (d)
	if anyCovers(r.canaries, canon) {
		switch class {
		case classRead:
			return Canary
		default:
			return Deny
		}
	}
	// (e)
	if anyCovers(r.deny, canon) {
		return Deny
	}
	switch class {
	case classWrite:
		// (f)
		if anyCovers(r.writable, canon) {
			return Allow
		}
		return Deny
	case classRead:
		// (g)
		return Allow
	default:
		// (h)
		return Deny
	}
}

// anyCovers reports whether any pattern in pats covers the canonical path canon.
func anyCovers(pats []pattern, canon string) bool {
	for i := range pats {
		if pats[i].covers(canon) {
			return true
		}
	}
	return false
}
