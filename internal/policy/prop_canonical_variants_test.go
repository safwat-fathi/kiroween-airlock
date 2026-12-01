package policy

import (
	"errors"
	"strings"
	"testing"
	"unicode"

	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// prop2VariantsPerPath is how many chained-mapping variants each accepted path is compared with.
const prop2VariantsPerPath = 4

// prop2Class labels the scripts the local rune generator adds to the shared alphabet.
type prop2Class int

const (
	prop2Shared   prop2Class = iota // a non-ASCII path from the shared generators
	prop2Greek                      // contains a Greek letter or Greek combining mark
	prop2Cherokee                   // contains a Cherokee letter
	prop2Turkic                     // contains U+0130 or a combining dot above U+0307
	numProp2Classes
)

var prop2ClassNames = [numProp2Classes]string{"shared non-ASCII", "Greek", "Cherokee", "Turkic"}

var (
	// prop2GreekMarks are the combining marks Greek polytonic text uses, including U+0345
	// YPOGEGRAMMENI, which Canonical rejects (Requirement 5.16).
	prop2GreekMarks = []rune{0x0301, 0x0300, 0x0308, 0x0313, 0x0314, 0x0342, 0x0345, 0x0304, 0x0306}

	// prop2GreekSpecials are Greek letters whose mappings are known to be irregular: iota-subscript
	// forms (rejected), symbol variants that fold to a base letter, U+1FBE PROSGEGRAMMENI, and
	// letters whose full uppercase expands to several runes.
	prop2GreekSpecials = []string{
		"ΰ", "ΐ", "ῒ", "ῢ", "ῦ", "ῶ", "ϐ", "ϑ", "ϕ", "ϖ", "ϰ", "ϱ", "ϵ", "ϴ", "\u1FBE", "ς", "Ϊ́",
		"ᾳ", "ᾼ", "ᾷ", "ῃ", "ῌ", "ῳ", "ῼ", "ᾀ", "ᾈ", "ᾏ", "ᾼ\u0342", "Α\u0345", "ω\u0342\u0345",
	}

	// prop2TurkicUnits are the dotted and dotless i forms. U+0131 is case-unstable and rejected
	// (Requirement 5.15). The others are accepted.
	prop2TurkicUnits = []string{"İ", "i\u0307", "I\u0307", "i", "I", "\u0131", "\u0131\u0307", "İ\u0301"}
)

// prop2DrawUnit draws one unit: from the shared non-ASCII alphabet, a Greek letter (any script
// member, or a special), a Greek combining mark, a Cherokee letter (upper or lower case) or a
// Turkic i form.
func prop2DrawUnit(t *rapid.T) string {
	switch rapid.IntRange(0, 5).Draw(t, "unitClass") {
	case 0:
		return drawUnit(t, false)
	case 1:
		return string(rapid.RuneFrom(nil, unicode.Greek).Draw(t, "greek"))
	case 2:
		return rapid.SampledFrom(prop2GreekSpecials).Draw(t, "greekSpecial")
	case 3:
		return string(rapid.SampledFrom(prop2GreekMarks).Draw(t, "greekMark"))
	case 4:
		return string(rapid.RuneFrom(nil, unicode.Cherokee).Draw(t, "cherokee"))
	default:
		return rapid.SampledFrom(prop2TurkicUnits).Draw(t, "turkic")
	}
}

// genProp2ExoticPath generates paths of 1 to 4 components of 1 to 8 prop2DrawUnit units each, in
// the drawn form, NFC or NFD. A component that is "." or ".." is replaced by fixDots.
func genProp2ExoticPath() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		comps := make([]string, rapid.IntRange(1, 4).Draw(t, "components"))
		for i := range comps {
			var b strings.Builder
			for range rapid.IntRange(1, 8).Draw(t, "units") {
				b.WriteString(prop2DrawUnit(t))
			}
			c := b.String()
			switch rapid.IntRange(0, 2).Draw(t, "form") {
			case 1:
				c = norm.NFC.String(c)
			case 2:
				c = norm.NFD.String(c)
			}
			comps[i] = fixDots(c)
		}
		return strings.Join(comps, "/")
	})
}

// prop2Classes reports which local classes p contains. It inspects the NFD form so precomposed
// and decomposed inputs are classified alike.
func prop2Classes(p string) (classes [numProp2Classes]bool) {
	for _, r := range norm.NFD.String(p) {
		switch {
		case unicode.Is(unicode.Greek, r), r == 0x0313, r == 0x0314, r == 0x0342, r == 0x0345:
			classes[prop2Greek] = true
		case unicode.Is(unicode.Cherokee, r):
			classes[prop2Cherokee] = true
		case r == 0x0307: // U+0130 decomposes to I U+0307
			classes[prop2Turkic] = true
		}
	}
	return classes
}

// prop2HasUnstable reports whether p contains the case-unstable U+0131 or a Ypogegrammeni_Rune
// (U+0345, or a rune whose NFD contains it). It restates the definitions instead of calling the
// tables under test.
func prop2HasUnstable(p string) (caseUnstable, ypogegrammeni bool) {
	for _, r := range p {
		if r == 0x0131 {
			caseUnstable = true
		}
		if strings.ContainsRune(norm.NFD.String(string(r)), 0x0345) {
			ypogegrammeni = true
		}
	}
	return caseUnstable, ypogegrammeni
}

// Feature: policy-and-capfs, Property 2: For any input the Canonicalizer accepts, every variant produced by one or
// more chained applications of full uppercase, full lowercase, full titlecase, NFC or NFD that the Canonicalizer
// also accepts produces the identical Canonical_Form.
//
// **Validates: Requirements 5.11, 5.15, 5.16**
func TestPropCanonicalVariants(t *testing.T) {
	var reached [numProp2Classes]int
	var accepted, rejectedUnstable, rejectedYpo int
	shared, exotic := genShapedPath(), genProp2ExoticPath()

	rapid.Check(t, func(rt *rapid.T) {
		var p string
		fromShared := rapid.Bool().Draw(rt, "fromShared")
		if fromShared {
			p = shared.Draw(rt, "shaped").Path
		} else {
			p = exotic.Draw(rt, "exotic")
		}

		canon, err := Canonical(p)
		if err != nil {
			if !errors.Is(err, ErrBadPath) {
				rt.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", p, err)
			}
			unstable, ypo := prop2HasUnstable(p)
			if unstable {
				rejectedUnstable++
			}
			if ypo {
				rejectedYpo++
			}
			return
		}
		accepted++
		classes := prop2Classes(p)
		classes[prop2Shared] = fromShared && hasNonASCII(p)

		for range prop2VariantsPerPath {
			v := variantOf(p).Draw(rt, "variant")
			vCanon, err := Canonical(v)
			if err != nil {
				if !errors.Is(err, ErrBadPath) {
					rt.Fatalf("Canonical(%q) (variant of %q) error %v does not wrap ErrBadPath", v, p, err)
				}
				continue // the property covers only variants the Canonicalizer accepts
			}
			if vCanon != canon {
				rt.Fatalf("Canonical(%q) = %q, but its variant %q canonicalizes to %q", p, canon, v, vCanon)
			}
			if v == p || !hasNonASCII(p) {
				continue
			}
			for c, has := range classes {
				if has {
					reached[c]++
				}
			}
		}
	})
	if t.Failed() {
		return
	}
	for c, n := range reached {
		if n == 0 {
			t.Errorf("no accepted %s path was compared with an accepted, different variant", prop2ClassNames[c])
		}
	}
	if rejectedUnstable == 0 {
		t.Error("no generated path held the case-unstable U+0131, so its rejection was not exercised")
	}
	if rejectedYpo == 0 {
		t.Error("no generated path held a Ypogegrammeni_Rune, so its rejection was not exercised")
	}
	t.Logf("accepted %d; reached shared %d, Greek %d, Cherokee %d, Turkic %d; rejected with U+0131 %d, with ypogegrammeni %d",
		accepted, reached[prop2Shared], reached[prop2Greek], reached[prop2Cherokee], reached[prop2Turkic],
		rejectedUnstable, rejectedYpo)
}
