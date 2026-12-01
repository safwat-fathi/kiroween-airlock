package policy

import (
	"fmt"
	"strings"
)

// Structural bounds on a Pattern (Requirement 6.7, Decision D-21). compilePattern rejects anything larger, so a
// stored pattern never exceeds them.
const (
	maxPatternComponents  = 64
	maxPatternDoublestars = 16
	maxStarsPerComponent  = 16
)

// patternForbidden holds the glob characters airlock does not support (Requirement 3.8).
const patternForbidden = "?[]{}"

type compKind int

const (
	compLiteral    compKind = iota + 1 // byte-exact match of one path component
	compStar                           // one path component, '*' matches any run of bytes within it
	compDoublestar                     // zero or more whole path components
)

// patComp is one compiled Pattern component.
type patComp struct {
	kind compKind
	lit  string   // compLiteral: the component
	segs []string // compStar: the literal pieces between the '*'s; len(segs) == stars+1
}

// pattern is a compiled Pattern. src is the canonical source text, kept for errors and printing. The zero value has
// no components and matches nothing; compilePattern never returns it.
type pattern struct {
	src   string
	comps []patComp
}

// compilePattern validates src and compiles it. It rejects an empty pattern, any of "?[]{}", a component in which
// "**" appears with any other character, a pattern the Canonicalizer rejects, a pattern that is not already in
// Canonical_Form (D-11), and a pattern over the D-21 bounds. Every error's text contains src.
func compilePattern(src string) (pattern, error) {
	if src == "" {
		return pattern{}, patternError(src, "pattern is empty")
	}
	if i := strings.IndexAny(src, patternForbidden); i >= 0 {
		return pattern{}, patternError(src, fmt.Sprintf("unsupported character %q at byte %d", src[i], i))
	}
	canon, err := Canonical(src)
	if err != nil {
		return pattern{}, fmt.Errorf("policy: invalid pattern \"%s\": %w", src, err)
	}
	if canon != src {
		return pattern{}, patternError(src, fmt.Sprintf("not in canonical form (canonical form is \"%s\")", canon))
	}
	parts := strings.Split(src, "/")
	if len(parts) > maxPatternComponents {
		return pattern{}, patternError(src, fmt.Sprintf("%d components, over the limit of %d", len(parts), maxPatternComponents))
	}
	comps := make([]patComp, 0, len(parts))
	doublestars := 0
	for i, c := range parts {
		switch {
		case c == "**":
			doublestars++
			if doublestars > maxPatternDoublestars {
				return pattern{}, patternError(src, fmt.Sprintf("more than %d \"**\" components", maxPatternDoublestars))
			}
			comps = append(comps, patComp{kind: compDoublestar})
		case strings.Contains(c, "**"):
			return pattern{}, patternError(src, fmt.Sprintf("component %d mixes \"**\" with other characters", i))
		case strings.Contains(c, "*"):
			if n := strings.Count(c, "*"); n > maxStarsPerComponent {
				return pattern{}, patternError(src, fmt.Sprintf("component %d has %d '*', over the limit of %d", i, n, maxStarsPerComponent))
			}
			comps = append(comps, patComp{kind: compStar, segs: strings.Split(c, "*")})
		default:
			comps = append(comps, patComp{kind: compLiteral, lit: c})
		}
	}
	return pattern{src: src, comps: comps}, nil
}

func patternError(src, reason string) error {
	return fmt.Errorf("policy: invalid pattern \"%s\": %s", src, reason)
}

// matchComp reports whether component c matches the single canonical path component s. It must not be called for
// a doublestar.
func (c *patComp) matchComp(s string) bool {
	switch c.kind {
	case compLiteral:
		return c.lit == s
	case compStar:
		return matchStars(c.segs, s)
	default:
		return false
	}
}

// matchStars reports whether s is segs[0] + * + segs[1] + ... + * + segs[n-1], where each * matches any run of
// bytes. With '*' as the only wildcard, anchoring the first and last pieces and placing every middle piece at its
// leftmost occurrence is exact, so the cost is linear in len(s) per piece. Pieces and s are valid UTF-8, so byte
// matches fall on rune boundaries.
func matchStars(segs []string, s string) bool {
	first, last := segs[0], segs[len(segs)-1]
	if len(s) < len(first)+len(last) || !strings.HasPrefix(s, first) || !strings.HasSuffix(s, last) {
		return false
	}
	mid := s[len(first) : len(s)-len(last)]
	for _, seg := range segs[1 : len(segs)-1] {
		i := strings.Index(mid, seg)
		if i < 0 {
			return false
		}
		mid = mid[i+len(seg):]
	}
	return true
}

// run computes, for every j in 0..len(path), whether the whole pattern matches exactly the first j components of
// path. It fills the (pattern component × path index) table one row at a time, so each component-match test runs
// at most once per (component, path component) pair and the cost stays polynomial for any input.
func (p *pattern) run(path []string) []bool {
	n := len(path)
	cur := make([]bool, n+1)
	next := make([]bool, n+1)
	cur[0] = true
	for k := range p.comps {
		c := &p.comps[k]
		clear(next)
		alive := false
		if c.kind == compDoublestar {
			reach := false
			for j := 0; j <= n; j++ {
				reach = reach || cur[j]
				next[j] = reach
				alive = alive || reach
			}
		} else {
			for j := 0; j < n; j++ {
				if cur[j] && c.matchComp(path[j]) {
					next[j+1] = true
					alive = true
				}
			}
		}
		if !alive {
			return nil
		}
		cur, next = next, cur
	}
	return cur
}

func splitCanonical(canon string) []string {
	if canon == "" {
		return nil
	}
	return strings.Split(canon, "/")
}

// match reports whether p matches the canonical path canon, anchored at the project root, with no path components
// left over (Requirement 6.1 to 6.3). canon must be a Canonical result.
func (p *pattern) match(canon string) bool {
	if len(p.comps) == 0 {
		return false
	}
	path := splitCanonical(canon)
	r := p.run(path)
	return r != nil && r[len(path)]
}

// covers reports whether p matches the canonical path canon or any leading run of its components
// (Requirement 6.4). canon must be a Canonical result.
//
// The empty leading run is included: only a pattern made entirely of "**" components matches it, and such a
// pattern matches every path anyway, so including it changes no result.
func (p *pattern) covers(canon string) bool {
	if len(p.comps) == 0 {
		return false
	}
	for _, ok := range p.run(splitCanonical(canon)) {
		if ok {
			return true
		}
	}
	return false
}

// matchPath canonicalizes path and reports whether p matches it. If the Canonicalizer rejects path, it returns
// false and an error for which errors.Is(err, ErrBadPath) is true (Requirement 6.6).
func (p *pattern) matchPath(path string) (bool, error) {
	canon, err := Canonical(path)
	if err != nil {
		return false, fmt.Errorf("policy: matching pattern \"%s\": %w", p.src, err)
	}
	return p.match(canon), nil
}

// coversPath canonicalizes path and reports whether p Covers it. If the Canonicalizer rejects path, it returns false
// and an error for which errors.Is(err, ErrBadPath) is true (Requirement 6.6).
func (p *pattern) coversPath(path string) (bool, error) {
	canon, err := Canonical(path)
	if err != nil {
		return false, fmt.Errorf("policy: matching pattern \"%s\": %w", p.src, err)
	}
	return p.covers(canon), nil
}
