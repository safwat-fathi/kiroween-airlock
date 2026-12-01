package policy

import (
	"errors"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Each check draws prop5PairsPerCheck Pattern and path pairs, redrawing a rejected path up to prop5Attempts times,
// so the default 100 checks give the 1,000 accepted pairs per run that Requirement 6.5 asks for. Each accepted path
// is compared against prop5VariantsPerPair variants.
const (
	prop5PairsPerCheck   = 12
	prop5VariantsPerPair = 3
	prop5Attempts        = 4
	prop5MinPairs        = 1000
)

// prop5Expect is what a generated Pattern is known, by construction, to do with its path.
type prop5Expect int

const (
	prop5ExpectNone  prop5Expect = iota // no claim
	prop5ExpectMatch                    // derived from the whole path without a change that breaks the match
	prop5ExpectCover                    // a proper leading run of such a Pattern, so it Covers the path
)

// prop5Pattern is a compiled Pattern and its by-construction expectation.
type prop5Pattern struct {
	Pat    pattern
	Expect prop5Expect
}

// prop5Pool holds realistic canonical Patterns, including the default permit's shapes and non-ASCII literals.
var prop5Pool = []string{
	".git", ".airlock", ".env", "**/.env", "**/.env.*", ".env.*", "node_modules", "node_modules/**", "**", "*",
	"*/**", "**/*", "src/**", "**/*.js", "**/*.json", ".git/hooks", "**/.git", "a/**/b", "*.env*", "é*", "**/ж*",
	"*σ*", "ss*/**", "**/k*",
}

// prop5Shapes are the shapes the Canonicalizer usually accepts, without shapeNearLimit, which is drawn rarely.
var prop5Shapes = []pathShape{shapePlain, shapeGit, shapeAirlock, shapeLookalike, shapeCanary}

// genProp5Path draws an accepted-shape path: each of prop5Shapes with weight 4, shapeNearLimit with weight 1.
func genProp5Path() *rapid.Generator[shapedPath] {
	gens := make([]*rapid.Generator[string], numPathShapes)
	for _, s := range append([]pathShape{shapeNearLimit}, prop5Shapes...) {
		gens[s] = genPathOfShape(s)
	}
	return rapid.Custom(func(t *rapid.T) shapedPath {
		s := shapeNearLimit
		if k := rapid.IntRange(0, 4*len(prop5Shapes)).Draw(t, "shapeKind"); k < 4*len(prop5Shapes) {
			s = prop5Shapes[k%len(prop5Shapes)]
		}
		return shapedPath{Path: gens[s].Draw(t, "path"), Shape: s}
	})
}

func prop5MustCompile(t *rapid.T, src string) pattern {
	p, err := compilePattern(src)
	if err != nil {
		t.Fatalf("pool pattern %q does not compile: %v", src, err)
	}
	return p
}

// prop5StarComponent returns c with one or two runs of runes replaced by '*', so the result matches c.
func prop5StarComponent(t *rapid.T, c string) string {
	offs := runeBoundaries(c)
	// cuts holds indexes into offs in non-decreasing order, so the pieces appear in c in order.
	cuts := make([]int, 4)
	for n := range cuts {
		lo := 0
		if n > 0 {
			lo = cuts[n-1]
		}
		cuts[n] = rapid.IntRange(lo, len(offs)-1).Draw(t, "starCut")
	}
	i, j, k, l := offs[cuts[0]], offs[cuts[1]], offs[cuts[2]], offs[cuts[3]]
	if rapid.Bool().Draw(t, "twoStars") {
		if mid := c[j:k]; mid != "" {
			return c[:i] + "*" + mid + "*" + c[l:]
		}
	}
	return c[:i] + "*" + c[l:]
}

// prop5Derive builds a Pattern source from the canonical components comps. Each component stays literal, becomes
// "*", a partial star component or "**", and "**" may be inserted before it. The result matches comps. It may then
// be cut to a proper leading run (it still Covers comps) or have one component changed (no claim).
func prop5Derive(t *rapid.T, comps []string) (string, prop5Expect) {
	out := make([]string, 0, len(comps)+4)
	doublestars := 0
	addDoublestar := func() bool {
		if doublestars >= maxPatternDoublestars {
			return false
		}
		out = append(out, "**")
		doublestars++
		return true
	}
	for _, c := range comps {
		if rapid.IntRange(0, 9).Draw(t, "insertDoublestar") == 0 {
			addDoublestar()
		}
		switch k := rapid.IntRange(0, 9).Draw(t, "compAction"); {
		case k < 5:
			out = append(out, c)
		case k < 6:
			out = append(out, "*")
		case k < 8:
			out = append(out, prop5StarComponent(t, c))
		default:
			if !addDoublestar() {
				out = append(out, c)
			}
		}
	}
	switch rapid.IntRange(0, 3).Draw(t, "alter") {
	case 1:
		if len(out) > 1 {
			return strings.Join(out[:rapid.IntRange(1, len(out)-1).Draw(t, "keep")], "/"), prop5ExpectCover
		}
	case 2:
		i := rapid.IntRange(0, len(out)-1).Draw(t, "mutate")
		if out[i] == "**" {
			out[i] = "q"
		} else {
			out[i] = "q" + out[i]
		}
		return strings.Join(out, "/"), prop5ExpectNone
	}
	return strings.Join(out, "/"), prop5ExpectMatch
}

// genProp5Pattern draws a Pattern for the canonical path canon: usually derived from canon, sometimes from the pool
// or derived from an unrelated path. A derived source that does not compile (over a bound, or not canonical after a
// cut inside a normalization sequence) is replaced by a pool Pattern with no claim.
func genProp5Pattern(paths *rapid.Generator[shapedPath], canon string) *rapid.Generator[prop5Pattern] {
	return rapid.Custom(func(t *rapid.T) prop5Pattern {
		var src string
		expect := prop5ExpectNone
		switch rapid.IntRange(0, 4).Draw(t, "patternKind") {
		case 0:
			src = rapid.SampledFrom(prop5Pool).Draw(t, "pool")
		case 1:
			other, err := Canonical(paths.Draw(t, "otherPath").Path)
			if err != nil {
				src = rapid.SampledFrom(prop5Pool).Draw(t, "pool")
				break
			}
			src, _ = prop5Derive(t, splitCanonical(other))
		default:
			src, expect = prop5Derive(t, splitCanonical(canon))
		}
		p, err := compilePattern(src)
		if err != nil {
			return prop5Pattern{Pat: prop5MustCompile(t, rapid.SampledFrom(prop5Pool).Draw(t, "fallback")), Expect: prop5ExpectNone}
		}
		return prop5Pattern{Pat: p, Expect: expect}
	})
}

// prop5CoversByDefinition reports whether p matches some non-empty leading run of the components of canon.
func prop5CoversByDefinition(p *pattern, canon string) bool {
	comps := splitCanonical(canon)
	for k := 1; k <= len(comps); k++ {
		if p.match(strings.Join(comps[:k], "/")) {
			return true
		}
	}
	return false
}

// Feature: policy-and-capfs, Property 5: For any Pattern and path, the Pattern Covers the path if and only if the
// Pattern matches the path's Canonical_Form or the Canonical_Form of any leading run of its components, and the
// match and Covers results are identical for every path variant differing only in letter case or Unicode
// normalization form that the Canonicalizer accepts.
//
// **Validates: Requirements 6.4, 6.5**
func TestPropMatchCoversUnderVariants(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	var counts shapeCounts
	var pairs, variantPairs, variantMatched, variantUnmatched, coveredNotMatched int
	paths := genProp5Path()
	rapid.Check(t, func(rt *rapid.T) {
		for range prop5PairsPerCheck {
			// The shared alphabet draws the case-unstable U+0131 often enough that about a third of paths are
			// rejected, so redraw a rejected path a few times before giving up on this pair.
			var sp shapedPath
			var canon string
			var err error
			for range prop5Attempts {
				sp = paths.Draw(rt, "sp")
				if canon, err = Canonical(sp.Path); err == nil {
					break
				}
				if !errors.Is(err, ErrBadPath) {
					rt.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", sp.Path, err)
				}
			}
			if err != nil {
				continue
			}
			pp := genProp5Pattern(paths, canon).Draw(rt, "pattern")
			p := &pp.Pat
			pairs++
			counts.add(sp.Shape)

			match, covers := p.match(canon), p.covers(canon)
			if want := prop5CoversByDefinition(p, canon); covers != want {
				rt.Fatalf("pattern %q, path %q (canonical %q): covers = %v, but matching a leading run gives %v",
					p.src, sp.Path, canon, covers, want)
			}
			switch {
			case pp.Expect == prop5ExpectMatch && !match:
				rt.Fatalf("pattern %q was derived to match %q but does not", p.src, canon)
			case pp.Expect == prop5ExpectCover && !covers:
				rt.Fatalf("pattern %q is a leading run of a pattern matching %q but does not cover it", p.src, canon)
			}
			if covers && !match {
				coveredNotMatched++
			}

			for range prop5VariantsPerPair {
				v := variantOf(sp.Path).Draw(rt, "variant")
				vCanon, err := Canonical(v)
				if err != nil {
					continue // Property 5 covers only accepted variants; rejected paths are Requirement 6.6
				}
				gotMatch, errMatch := p.matchPath(v)
				gotCovers, errCovers := p.coversPath(v)
				if errMatch != nil || errCovers != nil {
					rt.Fatalf("pattern %q, accepted variant %q: matchPath error %v, coversPath error %v",
						p.src, v, errMatch, errCovers)
				}
				if gotMatch != match || gotCovers != covers {
					rt.Fatalf("pattern %q: path %q (canonical %q) gives match %v, covers %v; variant %q (canonical %q) gives match %v, covers %v",
						p.src, sp.Path, canon, match, covers, v, vCanon, gotMatch, gotCovers)
				}
				if hasNonASCII(sp.Path) && v != sp.Path {
					variantPairs++
					if match {
						variantMatched++
					} else {
						variantUnmatched++
					}
				}
			}
		}
	})
	if t.Failed() {
		return
	}
	counts.requireReached(t, append([]pathShape{shapeNearLimit}, prop5Shapes...)...)
	if pairs < prop5MinPairs {
		t.Errorf("checked %d accepted Pattern and path pairs, want at least %d (run with at least 100 checks)", pairs, prop5MinPairs)
	}
	if variantPairs == 0 {
		t.Error("no accepted non-ASCII path was compared with an accepted, different variant")
	}
	if variantMatched == 0 {
		t.Error("no accepted non-ASCII path with a different variant was matched by its Pattern")
	}
	if variantUnmatched == 0 {
		t.Error("no accepted non-ASCII path with a different variant was left unmatched by its Pattern")
	}
	if coveredNotMatched == 0 {
		t.Error("no Pattern covered a path through a proper leading run without matching the whole path")
	}
	t.Logf("pairs %d, non-ASCII variant pairs %d (matched %d, unmatched %d), covered-not-matched %d",
		pairs, variantPairs, variantMatched, variantUnmatched, coveredNotMatched)
}
