package policy

// Shared rapid generators for project-relative paths (Requirements 5.11, 6.5, 21.1).
//
// Every generator returns raw input for Canonical, never a canonical form. Each path belongs to one
// pathShape, so a property can count how often it reached a shape and fail on zero (Requirements
// 21.10, 22.7). Shapes from shapeLongInput on carry exactly one defect and Canonical must reject every
// value of them. The other shapes are usually accepted. They are not guaranteed to be, because the
// non-ASCII alphabet draws the case-unstable dotless i (which Canonical rejects) for 1 in 256 units
// and long paths may grow past a limit when folded. Properties about accepted paths must check
// Canonical's error first.
//
// Typical use:
//
//	var counts shapeCounts
//	rapid.Check(t, func(t *rapid.T) {
//		sp := genShapedPath().Draw(t, "path")
//		v := variantOf(sp.Path).Draw(t, "variant")
//		...
//		counts.add(sp.Shape)
//	})
//	counts.requireReached(t, shapeGit, shapeAirlock)

import (
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// pathShape classifies a generated path.
type pathShape int

const (
	// shapePlain is an ordinary path whose first component is not .git or .airlock in any variant.
	shapePlain pathShape = iota
	// shapeGit is .git or a descendant; the first component is a case variant of ".git".
	shapeGit
	// shapeAirlock is .airlock or a descendant; case variants include the Kelvin sign for "k".
	shapeAirlock
	// shapeLookalike resembles a protected path (.gitignore, .github, .airlock-old, x/.git) but is
	// covered by neither .git nor .airlock.
	shapeLookalike
	// shapeCanary ends in .env or .env.<suffix>, in any case, at any depth.
	shapeCanary
	// shapeNearLimit has a 250 to 255 byte component or is 4,090 to 4,096 bytes long.
	shapeNearLimit

	// shapeLongInput has a component over 255 bytes or is over 4,096 bytes long (Requirement 5.8).
	shapeLongInput
	// shapeLongCanonical is within the input limits, but case folding makes a component longer than
	// 255 bytes or the whole form longer than 4,096 bytes (Requirement 5.13).
	shapeLongCanonical
	// shapeDotDot contains a ".." component.
	shapeDotDot
	// shapeDot contains a "." component.
	shapeDot
	// shapeEmptyComponent contains an empty component ("a//b" or a trailing "/"), without a leading "/".
	shapeEmptyComponent
	// shapeRejectedRune contains one Rejected_Rune.
	shapeRejectedRune
	// shapeAbsolute starts with "/".
	shapeAbsolute
	// shapeInvalidUTF8 contains one invalid UTF-8 sequence.
	shapeInvalidUTF8

	numPathShapes
)

// firstRejectedShape is the first shape that Canonical must reject for every generated value.
const firstRejectedShape = shapeLongInput

var pathShapeNames = [numPathShapes]string{
	shapePlain:          "plain",
	shapeGit:            "git",
	shapeAirlock:        "airlock",
	shapeLookalike:      "lookalike",
	shapeCanary:         "canary",
	shapeNearLimit:      "near-limit",
	shapeLongInput:      "long-input",
	shapeLongCanonical:  "long-canonical",
	shapeDotDot:         "dotdot",
	shapeDot:            "dot",
	shapeEmptyComponent: "empty-component",
	shapeRejectedRune:   "rejected-rune",
	shapeAbsolute:       "absolute",
	shapeInvalidUTF8:    "invalid-utf8",
}

func (s pathShape) String() string {
	if s < 0 || s >= numPathShapes {
		return "invalid-shape"
	}
	return pathShapeNames[s]
}

// mustReject reports whether Canonical must return an ErrBadPath error for every path of shape s.
func (s pathShape) mustReject() bool { return s >= firstRejectedShape }

// shapedPath is a generated path and its shape.
type shapedPath struct {
	Path  string
	Shape pathShape
}

// shapeCounts counts generated paths per shape across one rapid.Check run.
type shapeCounts [numPathShapes]int

func (c *shapeCounts) add(s pathShape) { c[s]++ }

// requireReached fails t for each listed shape (every shape if none are listed) that was never counted.
func (c *shapeCounts) requireReached(t testing.TB, shapes ...pathShape) {
	t.Helper()
	if len(shapes) == 0 {
		for s := range numPathShapes {
			shapes = append(shapes, s)
		}
	}
	for _, s := range shapes {
		if c[s] == 0 {
			t.Errorf("no generated path had shape %v", s)
		}
	}
}

// Alphabets. Units are strings because some are multi-rune NFD sequences.
var (
	asciiLetterUnits = splitRunes("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
	// asciiOtherUnits includes '.', ' ' and '\' (an ordinary character, D-19).
	asciiOtherUnits = splitRunes(`0123456789-_. ~+@\`)

	// stableUnits are non-ASCII letters whose full upper, lower and title mappings and NFC/NFD forms
	// all canonicalize to the same form, so variant properties reach accepted non-ASCII inputs.
	// TestStableUnitsCanonicalizeAlike checks that claim.
	stableUnits = []string{
		"é", "É", "e\u0301", "E\u0301", // precomposed and NFD
		"ñ", "Ñ", "n\u0303",
		"ü", "Ü", "u\u0308",
		"å", "Å", "A\u030A", "\u212B", // U+212B ANGSTROM SIGN, a singleton decomposition
		"ß", "ẞ", // full folding: ss
		"\u212A",      // KELVIN SIGN, folds to k
		"Σ", "σ", "ς", // sigma forms, including final sigma
		"Ω", "ω", "\u2126", // U+2126 OHM SIGN
		"ﬁ",           // U+FB01 LATIN SMALL LIGATURE FI, full upper FI
		"Ǆ", "ǅ", "ǆ", // DZ caron: upper, title, lower
		"ŉ",      // U+0149, folds to U+02BC n (grows one byte)
		"İ",      // U+0130, folds to i U+0307 (grows one byte)
		"ǰ", "ΐ", // full upper/fold expand to several runes
		"ά", "Ά",
		"ſ", // U+017F LONG S, folds to s
		"Ж", "ж", "Я", "я",
		"각", "\u1100\u1161\u11A8", // Hangul syllable and its NFD jamo
		"中", "あ", "ア", // caseless
	}

	// unstableUnits are drawn for 1 in 256 units of the non-ASCII alphabet (see drawUnit). U+0131
	// DOTLESS I uppercases to I, which folds to i, so its variants do not canonicalize alike, and
	// Canonical rejects it (Requirement 5.15).
	unstableUnits = []string{"\u0131"}

	// rejectedRunes samples every Rejected_Rune class: Cc, Cf, Default_Ignorable_Code_Point that is
	// neither Cc nor Cf, and both variation selector ranges.
	rejectedRunes = []rune{
		0x0000, 0x0009, 0x000A, 0x000D, 0x001B, 0x001F, 0x007F, 0x0080, 0x0085, 0x009F, // Cc
		0x00AD, 0x061C, 0x180E, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202E, // Cf
		0x2060, 0x2066, 0x2069, 0xFEFF, 0xFFF9, 0x110BD, 0x13430, 0x1BCA0, 0x1D173, // Cf
		0xE0001, 0xE0020, 0xE007F, // Cf tags
		0x034F, 0x115F, 0x3164, 0xFFA0, 0xE01F0, // default-ignorable, not Cf
		0x180B, 0xFE00, 0xFE0F, 0xE0100, 0xE01EF, // variation selectors
	}

	// invalidUTF8Seqs are each invalid wherever they are inserted at a rune boundary.
	invalidUTF8Seqs = []string{
		"\xff", "\xfe", "\x80", "\xc0\x80", "\xc1\xbf", "\xed\xa0\x80", "\xe2\x82", "\xf4\x90\x80\x80", "\xf0\x9f",
	}

	// gitInnerNames and airlockInnerNames are realistic descendants of the protected directories.
	gitInnerNames     = []string{"hooks", "pre-commit", "post-checkout", "config", "HEAD", "refs", "heads", "objects", "info", "exclude", "index"}
	airlockInnerNames = []string{"state", "journal", "audit.jsonl", "permit.toml", "undo"}

	// lookalikeNames resemble .git or .airlock but are neither in any variant.
	lookalikeNames = []string{
		".gitignore", ".github", ".gitmodules", ".gitattributes", ".git-old", ".git~", ".git.bak", ".git ",
		" .git", `.git\hooks`, "git", ".gi", "..git", "_git",
		".airlock-old", ".airlocks", ".airlock.bak", "airlock", ".airloc", "_airlock", "..airlock",
	}

	// canaryNames are exact canary-shaped last components.
	canaryNames = []string{".env", ".env.local", ".env.production", ".env.development.local", ".env.test"}

	// longCanonicalUnits grow from 2 bytes to 3 when folded and are not recomposed by NFC.
	longCanonicalUnits = []string{"ŉ", "İ"}
)

func splitRunes(s string) []string {
	out := make([]string, 0, len(s))
	for _, r := range s {
		out = append(out, string(r))
	}
	return out
}

// foldComponent restates Canonical's per-component transform so the generators can classify paths
// without depending on the code under test.
func foldComponent(c string) string {
	return norm.NFC.String(cases.Fold().String(norm.NFD.String(c)))
}

// isProtectedName reports whether c is ".git" or ".airlock" in some case or normalization variant.
func isProtectedName(c string) bool {
	f := foldComponent(c)
	return f == ".git" || f == ".airlock"
}

// unprotected returns c with its first byte replaced by 'x' if c names .git or .airlock. Such a c
// always starts with ASCII '.', so the length and UTF-8 validity are kept.
func unprotected(c string) string {
	if isProtectedName(c) {
		return "x" + c[1:]
	}
	return c
}

// fixDots replaces a "." or ".." component with "x" or "xx".
func fixDots(c string) string {
	if c == "." || c == ".." {
		return strings.Repeat("x", len(c))
	}
	return c
}

// unstableCoins is the number of fair coins that must all land true for drawUnit to pick an
// unstableUnits entry, so a non-ASCII-alphabet unit is case-unstable with probability 1/256.
const unstableCoins = 8

// drawRare reports true with probability 2^-coins. It draws fair coins (rapid.Bool is unbiased)
// and stops at the first false, so it costs about two draws and shrinks towards false. Ranged
// draws such as rapid.IntRange and rapid.SampledFrom favour their smallest value and index, so a
// rare outcome must never sit at value or index 0 of one.
func drawRare(t *rapid.T, coins int, label string) bool {
	for range coins {
		if !rapid.Bool().Draw(t, label) {
			return false
		}
	}
	return true
}

// drawUnit draws one unit. With asciiOnly it is an ASCII letter or other ASCII character. Otherwise
// it is case-unstable with probability 1/256 (drawRare), else an ASCII letter, other ASCII
// character or stableUnits entry, with the common kinds at the small values rapid favours.
func drawUnit(t *rapid.T, asciiOnly bool) string {
	if !asciiOnly && drawRare(t, unstableCoins, "unstable?") {
		return rapid.SampledFrom(unstableUnits).Draw(t, "unstable")
	}
	k := rapid.IntRange(0, 199).Draw(t, "unitKind")
	switch {
	case asciiOnly && k < 160, !asciiOnly && k < 80:
		return rapid.SampledFrom(asciiLetterUnits).Draw(t, "letter")
	case asciiOnly, k < 100:
		return rapid.SampledFrom(asciiOtherUnits).Draw(t, "other")
	default:
		return rapid.SampledFrom(stableUnits).Draw(t, "nonASCII")
	}
}

// drawComponent draws one well-formed component of 1 to 12 units (at most 108 bytes), never "." or
// "..", in its drawn form, NFC or NFD.
func drawComponent(t *rapid.T) string {
	asciiOnly := rapid.IntRange(0, 2).Draw(t, "asciiOnly") == 0
	n := rapid.IntRange(1, 12).Draw(t, "units")
	var b strings.Builder
	for range n {
		b.WriteString(drawUnit(t, asciiOnly))
	}
	c := b.String()
	switch rapid.IntRange(0, 2).Draw(t, "form") {
	case 1:
		c = norm.NFC.String(c)
	case 2:
		c = norm.NFD.String(c)
	}
	return fixDots(c)
}

// drawComponents draws min to max components with drawComponent.
func drawComponents(t *rapid.T, minN, maxN int) []string {
	n := rapid.IntRange(minN, maxN).Draw(t, "components")
	comps := make([]string, 0, n)
	for range n {
		comps = append(comps, drawComponent(t))
	}
	return comps
}

// drawPlainComponents draws min to max components whose first is not .git or .airlock.
func drawPlainComponents(t *rapid.T, minN, maxN int) []string {
	comps := drawComponents(t, minN, maxN)
	if len(comps) > 0 {
		comps[0] = unprotected(comps[0])
	}
	return comps
}

// caseOf returns name with each ASCII letter drawn as lower or upper case, and each "k" also
// possibly as U+212A KELVIN SIGN.
func caseOf(t *rapid.T, name string) string {
	var b strings.Builder
	for _, r := range name {
		if r < 'a' || r > 'z' {
			b.WriteRune(r)
			continue
		}
		hi := 1
		if r == 'k' {
			hi = 2
		}
		switch rapid.IntRange(0, hi).Draw(t, "case") {
		case 0:
			b.WriteRune(r)
		case 1:
			b.WriteRune(r - 'a' + 'A')
		default:
			b.WriteRune('\u212A')
		}
	}
	return b.String()
}

// caseOfAny lowers each ASCII letter of name, then applies caseOf.
func caseOfAny(t *rapid.T, name string) string { return caseOf(t, strings.ToLower(name)) }

// fillTo returns exactly n bytes of valid UTF-8 made by repeating seed rune by rune and padding with
// 'x' when the next rune does not fit. The result is never "." or "..".
func fillTo(seed string, n int) string {
	b := make([]byte, 0, n)
fill:
	for len(b) < n {
		for _, r := range seed {
			if len(b)+utf8.RuneLen(r) > n {
				break fill
			}
			b = utf8.AppendRune(b, r)
		}
	}
	for len(b) < n {
		b = append(b, 'x')
	}
	return fixDots(string(b))
}

// drawSeed draws a component to repeat in long paths, ASCII-only half the time.
func drawSeed(t *rapid.T) string {
	if rapid.Bool().Draw(t, "asciiSeed") {
		n := rapid.IntRange(1, 8).Draw(t, "seedLen")
		var b strings.Builder
		for range n {
			b.WriteString(drawUnit(t, true))
		}
		return b.String()
	}
	return drawComponent(t)
}

// fillPath returns exactly total bytes of components of at most 255 bytes, joined by "/", with a
// first component that is not .git or .airlock.
func fillPath(t *rapid.T, seed string, total int) string {
	var comps []string
	remaining := total
	for remaining > maxComponentBytes {
		n := min(rapid.IntRange(64, maxComponentBytes).Draw(t, "compLen"), remaining-2)
		comps = append(comps, fillTo(seed, n))
		remaining -= n + 1
	}
	comps = append(comps, fillTo(seed, remaining))
	comps[0] = unprotected(comps[0])
	return strings.Join(comps, "/")
}

// withLongComponent returns 0 to 2 plain components, long, then 0 to 2 components, joined by "/".
func withLongComponent(t *rapid.T, long string) string {
	comps := append(drawComponents(t, 0, 2), long)
	comps = append(comps, drawComponents(t, 0, 2)...)
	comps[0] = unprotected(comps[0])
	return strings.Join(comps, "/")
}

// runeBoundaries returns every offset in c at which a rune starts, plus len(c).
func runeBoundaries(c string) []int {
	offs := make([]int, 0, len(c)+1)
	for i := range c {
		offs = append(offs, i)
	}
	return append(offs, len(c))
}

// insertAtBoundary inserts s into a drawn component of comps at a drawn rune boundary.
func insertAtBoundary(t *rapid.T, comps []string, s string) {
	i := rapid.IntRange(0, len(comps)-1).Draw(t, "component")
	offs := runeBoundaries(comps[i])
	off := offs[rapid.IntRange(0, len(offs)-1).Draw(t, "offset")]
	comps[i] = comps[i][:off] + s + comps[i][off:]
}

// insertComponent inserts c into comps at a drawn index in [lo, len(comps)].
func insertComponent(t *rapid.T, comps []string, c string, lo int) []string {
	i := rapid.IntRange(lo, len(comps)).Draw(t, "index")
	return append(comps[:i], append([]string{c}, comps[i:]...)...)
}

// genPathOfShape returns a generator of paths of shape s. It panics on an invalid shape.
func genPathOfShape(s pathShape) *rapid.Generator[string] {
	switch s {
	case shapePlain:
		return rapid.Custom(func(t *rapid.T) string {
			return strings.Join(drawPlainComponents(t, 1, 6), "/")
		})
	case shapeGit:
		return genProtectedPath(".git", gitInnerNames)
	case shapeAirlock:
		return genProtectedPath(".airlock", airlockInnerNames)
	case shapeLookalike:
		return rapid.Custom(func(t *rapid.T) string {
			var comps []string
			if rapid.Bool().Draw(t, "nested") {
				// .git or .airlock below the root is not covered by the root patterns.
				comps = drawPlainComponents(t, 1, 2)
				comps = append(comps, caseOf(t, rapid.SampledFrom([]string{".git", ".airlock"}).Draw(t, "name")))
			} else {
				comps = []string{caseOfAny(t, rapid.SampledFrom(lookalikeNames).Draw(t, "name"))}
			}
			return strings.Join(append(comps, drawComponents(t, 0, 3)...), "/")
		})
	case shapeCanary:
		return rapid.Custom(func(t *rapid.T) string {
			comps := drawPlainComponents(t, 0, 3)
			var last string
			if rapid.Bool().Draw(t, "exactName") {
				last = caseOf(t, rapid.SampledFrom(canaryNames).Draw(t, "name"))
			} else {
				last = caseOf(t, ".env.") + drawComponent(t)
			}
			comps = append(comps, last)
			comps[0] = unprotected(comps[0])
			return strings.Join(comps, "/")
		})
	case shapeNearLimit:
		return rapid.Custom(func(t *rapid.T) string {
			seed := drawSeed(t)
			if rapid.Bool().Draw(t, "longPath") {
				return fillPath(t, seed, rapid.IntRange(maxPathBytes-6, maxPathBytes).Draw(t, "total"))
			}
			return withLongComponent(t, fillTo(seed, rapid.IntRange(maxComponentBytes-5, maxComponentBytes).Draw(t, "compLen")))
		})
	case shapeLongInput:
		return rapid.Custom(func(t *rapid.T) string {
			seed := drawSeed(t)
			if rapid.Bool().Draw(t, "longPath") {
				return fillPath(t, seed, rapid.IntRange(maxPathBytes+1, maxPathBytes+4).Draw(t, "total"))
			}
			return withLongComponent(t, fillTo(seed, rapid.IntRange(maxComponentBytes+1, maxComponentBytes+5).Draw(t, "compLen")))
		})
	case shapeLongCanonical:
		return rapid.Custom(func(t *rapid.T) string {
			unit := rapid.SampledFrom(longCanonicalUnits).Draw(t, "unit")
			if rapid.Bool().Draw(t, "longPath") {
				// k components of m units: input k*(2m+1)-1 <= 3,932 bytes, canonical
				// k*(3m+1)-1 >= 4,249 bytes, every canonical component 3m <= 255 bytes.
				k := rapid.IntRange(17, 23).Draw(t, "k")
				comps := make([]string, k)
				for i := range comps {
					comps[i] = strings.Repeat(unit, rapid.IntRange(83, 85).Draw(t, "m"))
				}
				return strings.Join(comps, "/")
			}
			// m units: input 2m <= 254 bytes, canonical 3m >= 258 bytes.
			return withLongComponent(t, strings.Repeat(unit, rapid.IntRange(86, 127).Draw(t, "m")))
		})
	case shapeDotDot, shapeDot, shapeEmptyComponent:
		comp, lo := "..", 0
		switch s {
		case shapeDot:
			comp = "."
		case shapeEmptyComponent:
			comp, lo = "", 1 // index 0 would make a leading "/" instead
		}
		return rapid.Custom(func(t *rapid.T) string {
			return strings.Join(insertComponent(t, drawPlainComponents(t, 1, 5), comp, lo), "/")
		})
	case shapeRejectedRune:
		return rapid.Custom(func(t *rapid.T) string {
			comps := drawPlainComponents(t, 1, 5)
			insertAtBoundary(t, comps, string(rapid.SampledFrom(rejectedRunes).Draw(t, "rune")))
			return strings.Join(comps, "/")
		})
	case shapeAbsolute:
		return rapid.Custom(func(t *rapid.T) string {
			return "/" + strings.Join(drawPlainComponents(t, 1, 5), "/")
		})
	case shapeInvalidUTF8:
		return rapid.Custom(func(t *rapid.T) string {
			comps := drawPlainComponents(t, 1, 5)
			insertAtBoundary(t, comps, rapid.SampledFrom(invalidUTF8Seqs).Draw(t, "seq"))
			return strings.Join(comps, "/")
		})
	default:
		panic("genPathOfShape: invalid shape " + s.String())
	}
}

// genProtectedPath generates root (a lowercase ASCII name) in a drawn case, then 0 to 4 components
// that are either drawn case variants of inner names or drawn components.
func genProtectedPath(root string, inner []string) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		comps := []string{caseOf(t, root)}
		for range rapid.IntRange(0, 4).Draw(t, "depth") {
			if rapid.Bool().Draw(t, "known") {
				comps = append(comps, caseOfAny(t, rapid.SampledFrom(inner).Draw(t, "inner")))
			} else {
				comps = append(comps, drawComponent(t))
			}
		}
		return strings.Join(comps, "/")
	})
}

// genGitPath generates paths covered by .git. Every value is Canonical-accepted unless a drawn
// descendant component holds a case-unstable rune.
func genGitPath() *rapid.Generator[string] { return genPathOfShape(shapeGit) }

// genAirlockPath generates paths covered by .airlock, with the same caveat as genGitPath.
func genAirlockPath() *rapid.Generator[string] { return genPathOfShape(shapeAirlock) }

// genCanaryPath generates canary-shaped paths such as .env and x/.env.local.
func genCanaryPath() *rapid.Generator[string] { return genPathOfShape(shapeCanary) }

// genShapedPath draws a shape uniformly, then a path of that shape. With the default 100 checks a
// given shape can be missed; properties that must reach one shape should draw from genPathOfShape.
func genShapedPath() *rapid.Generator[shapedPath] {
	gens := make([]*rapid.Generator[shapedPath], 0, numPathShapes)
	for s := range numPathShapes {
		gens = append(gens, rapid.Map(genPathOfShape(s), func(p string) shapedPath {
			return shapedPath{Path: p, Shape: s}
		}))
	}
	return rapid.OneOf(gens...)
}

// genAnyPath generates paths of every shape.
func genAnyPath() *rapid.Generator[string] {
	return rapid.Map(genShapedPath(), func(sp shapedPath) string { return sp.Path })
}

// pathVariantOps are the mappings of Requirement 5.11, applied to the whole path. Casers are
// stateful, so each call builds a fresh one.
var pathVariantOps = map[string]func(string) string{
	"upper": func(s string) string { return cases.Upper(language.Und).String(s) },
	"lower": func(s string) string { return cases.Lower(language.Und).String(s) },
	"title": func(s string) string { return cases.Title(language.Und).String(s) },
	"nfc":   norm.NFC.String,
	"nfd":   norm.NFD.String,
}

var pathVariantOpNames = []string{"upper", "lower", "title", "nfc", "nfd"}

// variantOf generates p after a sequence of 1 to 5 drawn mappings among full uppercase, full
// lowercase, full titlecase (language.Und, so no Turkic rules), NFC and NFD. The result may equal p.
func variantOf(p string) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		v := p
		for _, name := range rapid.SliceOfN(rapid.SampledFrom(pathVariantOpNames), 1, 5).Draw(t, "ops") {
			v = pathVariantOps[name](v)
		}
		return v
	})
}

// hasNonASCII reports whether s contains a byte outside ASCII.
func hasNonASCII(s string) bool {
	for i := range len(s) {
		if s[i] >= utf8.RuneSelf {
			return true
		}
	}
	return false
}

// pathStats returns the component list and the longest component length.
func pathStats(p string) (comps []string, maxComp int) {
	comps = strings.Split(p, "/")
	for _, c := range comps {
		maxComp = max(maxComp, len(c))
	}
	return comps, maxComp
}

// checkShape checks the structural claim of shape s about p without calling Canonical.
func checkShape(t *rapid.T, s pathShape, p string) {
	comps, maxComp := pathStats(p)
	withinLimits := maxComp <= maxComponentBytes && len(p) <= maxPathBytes
	wellFormed := utf8.ValidString(p) && withinLimits && !strings.ContainsFunc(p, isGeneratedRejectedRune)
	for _, c := range comps {
		wellFormed = wellFormed && c != "" && c != "." && c != ".."
	}
	first, last := foldComponent(comps[0]), foldComponent(comps[len(comps)-1])
	var ok bool
	switch s {
	case shapePlain, shapeLookalike:
		ok = wellFormed && !isProtectedName(comps[0])
	case shapeGit:
		ok = wellFormed && first == ".git"
	case shapeAirlock:
		ok = wellFormed && first == ".airlock"
	case shapeCanary:
		ok = wellFormed && !isProtectedName(comps[0]) && (last == ".env" || strings.HasPrefix(last, ".env."))
	case shapeNearLimit:
		ok = wellFormed && (maxComp >= maxComponentBytes-5 || len(p) >= maxPathBytes-6)
	case shapeLongInput:
		ok = !withinLimits
	case shapeLongCanonical:
		ok = wellFormed
	case shapeDotDot:
		ok = containsComponent(comps, "..")
	case shapeDot:
		ok = containsComponent(comps, ".")
	case shapeEmptyComponent:
		ok = containsComponent(comps, "") && p[0] != '/'
	case shapeRejectedRune:
		ok = strings.ContainsFunc(p, isGeneratedRejectedRune)
	case shapeAbsolute:
		ok = p[0] == '/'
	case shapeInvalidUTF8:
		ok = !utf8.ValidString(p)
	default:
		t.Fatalf("checkShape: invalid shape %v", s)
	}
	if !ok {
		t.Fatalf("shape %v: generated %q does not have the shape", s, p)
	}
}

func containsComponent(comps []string, want string) bool {
	for _, c := range comps {
		if c == want {
			return true
		}
	}
	return false
}

func isGeneratedRejectedRune(r rune) bool {
	for _, x := range rejectedRunes {
		if r == x {
			return true
		}
	}
	return false
}

// TestPathGenerators checks that every shape generator produces its advertised shape, that every
// value of a rejected shape is rejected with ErrBadPath, and that every other shape reaches accepted
// paths whose canonical form keeps the shape's meaning.
func TestPathGenerators(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	for s := range numPathShapes {
		t.Run(s.String(), func(t *testing.T) {
			accepted := 0
			rapid.Check(t, func(rt *rapid.T) {
				p := genPathOfShape(s).Draw(rt, "path")
				checkShape(rt, s, p)
				canon, err := Canonical(p)
				if err != nil && !errors.Is(err, ErrBadPath) {
					rt.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", p, err)
				}
				if s.mustReject() {
					if err == nil {
						rt.Fatalf("Canonical(%q) = %q, nil; want ErrBadPath for shape %v", p, canon, s)
					}
					return
				}
				if err != nil {
					return
				}
				accepted++
				first := strings.Split(canon, "/")[0]
				var ok bool
				switch s {
				case shapeGit:
					ok = first == ".git"
				case shapeAirlock:
					ok = first == ".airlock"
				case shapePlain, shapeLookalike:
					ok = first != ".git" && first != ".airlock"
				case shapeCanary:
					last := canon[strings.LastIndexByte(canon, '/')+1:]
					ok = last == ".env" || strings.HasPrefix(last, ".env.")
				case shapeNearLimit:
					ok = true
				default:
					rt.Fatalf("unexpected accepted shape %v", s)
				}
				if !ok {
					rt.Fatalf("shape %v: Canonical(%q) = %q loses the shape", s, p, canon)
				}
			})
			if !s.mustReject() && accepted == 0 {
				t.Fatalf("shape %v: Canonical accepted no generated path", s)
			}
		})
	}
	t.Run("shaped", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) {
			sp := genShapedPath().Draw(rt, "sp")
			checkShape(rt, sp.Shape, sp.Path)
		})
	})
}

// TestVariantOfReachesNonASCII checks that variantOf, applied to plain paths, reaches pairs where
// the path has non-ASCII letters, the variant differs and Canonical accepts both.
func TestVariantOfReachesNonASCII(t *testing.T) {
	reached := 0
	rapid.Check(t, func(rt *rapid.T) {
		p := genPathOfShape(shapePlain).Draw(rt, "path")
		v := variantOf(p).Draw(rt, "variant")
		if !hasNonASCII(p) || v == p {
			return
		}
		if _, err := Canonical(p); err != nil {
			return
		}
		if _, err := Canonical(v); err != nil {
			return
		}
		reached++
	})
	if reached == 0 {
		t.Fatal("variantOf reached no accepted non-ASCII path with an accepted, different variant")
	}
}

// TestRejectedRunesAreRejected checks that every rune in rejectedRunes is a Rejected_Rune.
func TestRejectedRunesAreRejected(t *testing.T) {
	for _, r := range rejectedRunes {
		p := "a" + string(r) + "b"
		if got, err := Canonical(p); !errors.Is(err, ErrBadPath) {
			t.Errorf("Canonical(%q) (rune %U) = %q, %v; want ErrBadPath", p, r, got, err)
		}
	}
}

// TestStableUnitsCanonicalizeAlike checks the claim behind stableUnits: each unit, alone and after
// an ASCII letter, is accepted and every single variant mapping keeps its canonical form.
func TestStableUnitsCanonicalizeAlike(t *testing.T) {
	for _, u := range stableUnits {
		for _, p := range []string{u, "x" + u} {
			want, err := Canonical(p)
			if err != nil {
				t.Errorf("Canonical(%q) error %v, want accepted", p, err)
				continue
			}
			for _, name := range pathVariantOpNames {
				v := pathVariantOps[name](p)
				if got, err := Canonical(v); err != nil || got != want {
					t.Errorf("Canonical(%s(%q) = %q) = %q, %v; want %q", name, p, v, got, err, want)
				}
			}
		}
	}
}

// TestUnstableUnitsAreRare checks the documented rate of drawUnit: Canonical rejects few paths of
// the accepted shapes. Before drawRare, U+0131 sat at unitKind 0, which rapid favours, and about 37%
// of such paths were rejected.
func TestUnstableUnitsAreRare(t *testing.T) {
	const maxRejectedPercent = 10
	var drawn, rejected, unstable int
	rapid.Check(t, func(rt *rapid.T) {
		for range 20 {
			p := genPathOfShape(rapid.SampledFrom([]pathShape{shapePlain, shapeGit, shapeAirlock, shapeLookalike, shapeCanary}).Draw(rt, "shape")).Draw(rt, "path")
			drawn++
			if _, err := Canonical(p); err != nil {
				rejected++
			}
			if strings.ContainsRune(p, 0x0131) {
				unstable++
			}
		}
	})
	t.Logf("drew %d paths of accepted shapes: %d rejected, %d with U+0131", drawn, rejected, unstable)
	if rejected*100 > drawn*maxRejectedPercent {
		t.Errorf("Canonical rejected %d of %d paths of accepted shapes, over %d%%", rejected, drawn, maxRejectedPercent)
	}
}
