package policy

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// prop3HazardRunes are runes that Canonical must refuse or that change under folding: the
// case-unstable U+0131, Ypogegrammeni_Runes, Rejected_Runes from the shared sample, lowercase
// Cherokee (which x/text folds the wrong way), runes that grow when folded, U+FFFD and an
// unassigned rune (Cn, accepted by Decision D-18). If a check in Canonical is removed, an accepted
// output can carry one of them, and the independent checks below see it.
var prop3HazardRunes = append([]rune{
	0x0131,                                         // case-unstable
	0x0345, 0x1F80, 0x1FB3, 0x1FB7, 0x1FBC, 0x1FFC, // Ypogegrammeni_Runes
	0xAB70, 0x13F8, // lowercase Cherokee
	0x0149, 0x0130, // fold to two runes
	0xFFFD, 0x0378, // replacement character, unassigned
}, rejectedRunes...)

// prop3Source labels where a drawn path came from.
type prop3Source int

const (
	prop3FromShaped    prop3Source = iota // genShapedPath, every shape
	prop3FromNearLimit                    // genPathOfShape(shapeNearLimit)
	prop3FromHazard                       // genProp3HazardPath
	numProp3Sources
)

var prop3SourceNames = [numProp3Sources]string{"shaped", "near-limit", "hazard"}

// genProp3HazardPath generates 1 to 4 components of shared drawUnit units, then inserts 0 to 2
// runes, each a prop3HazardRunes entry or any rune, at drawn rune boundaries.
func genProp3HazardPath() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		comps := make([]string, rapid.IntRange(1, 4).Draw(t, "components"))
		for i := range comps {
			var b strings.Builder
			for range rapid.IntRange(1, 10).Draw(t, "units") {
				b.WriteString(drawUnit(t, false))
			}
			comps[i] = fixDots(b.String())
		}
		for range rapid.IntRange(0, 2).Draw(t, "inserts") {
			var r rune
			if rapid.Bool().Draw(t, "anyRune") {
				r = rapid.Rune().Draw(t, "rune")
			} else {
				r = rapid.SampledFrom(prop3HazardRunes).Draw(t, "hazard")
			}
			insertAtBoundary(t, comps, string(r))
		}
		comps[0] = unprotected(comps[0])
		return strings.Join(comps, "/")
	})
}

// prop3IsRejectedRune restates Rejected_Rune from the unicode tables: general category Cc or Cf,
// Default_Ignorable_Code_Point (Go derives it from Other_Default_Ignorable_Code_Point, Cf and
// Variation_Selector, and the union is a superset), or a variation selector range.
func prop3IsRejectedRune(r rune) bool {
	if (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF) {
		return true
	}
	return unicode.Is(unicode.Cc, r) ||
		unicode.Is(unicode.Cf, r) ||
		unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r) ||
		unicode.Is(unicode.Variation_Selector, r)
}

// prop3IsCaseUnstable is true for U+0131, the whole set the requirements name for the x/text
// v0.44.0 tables, and also for any rune in Canonical's table, so a table that grows after an
// x/text upgrade is still checked.
func prop3IsCaseUnstable(r rune) bool {
	return r == 0x0131 || isCaseUnstable(r)
}

// prop3IsYpogegrammeni restates Ypogegrammeni_Rune: U+0345 or a rune whose NFD contains it.
//
// Case folding maps U+0345 to U+03B9, which NFC does not recompose, so no Ypogegrammeni_Rune can
// reach an output even if Canonical stopped rejecting them on input. This check states the
// requirement; removal of the input rejection is caught by Property 2 (prop_canonical_variants_test.go).
func prop3IsYpogegrammeni(r rune) bool {
	return r == 0x0345 || strings.ContainsRune(norm.NFD.String(string(r)), 0x0345)
}

// prop3CheckShape returns a description of the first way canon breaks the Property 3 shape, or "".
// The empty string is the project root and has no components.
func prop3CheckShape(canon string) string {
	if canon == "" {
		return ""
	}
	if !utf8.ValidString(canon) {
		return "is not valid UTF-8"
	}
	if !norm.NFC.IsNormalString(canon) {
		return "is not in NFC"
	}
	if canon[0] == '/' {
		return "has a leading /"
	}
	if len(canon) > maxPathBytes {
		return "is over 4,096 bytes"
	}
	for _, r := range canon {
		switch {
		case prop3IsRejectedRune(r):
			return "contains Rejected_Rune " + prop3Hex(r)
		case prop3IsCaseUnstable(r):
			return "contains Case_Unstable_Rune " + prop3Hex(r)
		case prop3IsYpogegrammeni(r):
			return "contains Ypogegrammeni_Rune " + prop3Hex(r)
		}
	}
	for _, c := range strings.Split(canon, "/") {
		switch {
		case c == "":
			return "has an empty component"
		case c == ".":
			return "has a . component"
		case c == "..":
			return "has a .. component"
		case len(c) > maxComponentBytes:
			return "has a component over 255 bytes"
		}
	}
	return ""
}

func prop3Hex(r rune) string { return fmt.Sprintf("%U", r) }

// prop3NearLimit reports whether canon has a component of at least 250 bytes or is at least 4,090
// bytes long.
func prop3NearLimit(canon string) bool {
	_, maxComp := pathStats(canon)
	return maxComp >= maxComponentBytes-5 || len(canon) >= maxPathBytes-6
}

// TestProp3CheckShapeCatchesBadForms checks that prop3CheckShape reports each defect, so the property
// below can fail.
func TestProp3CheckShapeCatchesBadForms(t *testing.T) {
	bad := []string{
		"a\xffb", "e\u0301", "/a", "a//b", "a/", "a/./b", "a/../b", "..",
		"a\u0000b", "a\u200bb", "a\u00adb", "a\u115fb", "a\ufe0fb", "a\U000E0100b", "a\u180bb",
		"a\u0131b", "a\u0345b", "\u1fb3", "\u1ffc",
		strings.Repeat("x", maxComponentBytes+1),
		strings.Repeat("x/", maxPathBytes/2) + "x",
	}
	for _, p := range bad {
		if prop3CheckShape(p) == "" {
			t.Errorf("prop3CheckShape(%q) found no defect", p)
		}
	}
	good := []string{"", "a", "a/b", ".env", "é", "\u13a0", "\u0378", strings.Repeat("x", maxComponentBytes)}
	for _, p := range good {
		if why := prop3CheckShape(p); why != "" {
			t.Errorf("prop3CheckShape(%q) = %q, want no defect", p, why)
		}
	}
}

// Feature: policy-and-capfs, Property 3: For any input the Canonicalizer accepts, the Canonical_Form contains no
// Rejected_Rune, no Case_Unstable_Rune, no Ypogegrammeni_Rune, no `..` component, no `.` component, no empty
// component and no leading `/`, and is valid UTF-8 in NFC.
//
// **Validates: Requirements 5.12**
func TestPropCanonicalShape(t *testing.T) {
	var accepted, nonASCII, nearLimit int
	var bySource [numProp3Sources]int
	shaped, near, hazard := genShapedPath(), genPathOfShape(shapeNearLimit), genProp3HazardPath()

	rapid.Check(t, func(rt *rapid.T) {
		src := prop3Source(rapid.IntRange(0, int(numProp3Sources)-1).Draw(rt, "source"))
		var p string
		switch src {
		case prop3FromShaped:
			p = shaped.Draw(rt, "shaped").Path
		case prop3FromNearLimit:
			p = near.Draw(rt, "nearLimit")
		default:
			p = hazard.Draw(rt, "hazard")
		}

		canon, err := Canonical(p)
		if err != nil {
			if !errors.Is(err, ErrBadPath) {
				rt.Fatalf("Canonical(%+q) error %v does not wrap ErrBadPath", p, err)
			}
			return
		}
		if why := prop3CheckShape(canon); why != "" {
			rt.Fatalf("Canonical(%+q) = %+q, which %s", p, canon, why)
		}
		accepted++
		bySource[src]++
		if hasNonASCII(canon) {
			nonASCII++
		}
		if prop3NearLimit(canon) {
			nearLimit++
		}
	})
	if t.Failed() {
		return
	}
	t.Logf("accepted %d (shaped %d, near-limit %d, hazard %d); non-ASCII %d, near-limit output %d",
		accepted, bySource[prop3FromShaped], bySource[prop3FromNearLimit], bySource[prop3FromHazard], nonASCII, nearLimit)
	for s, n := range bySource {
		if n == 0 {
			t.Errorf("Canonical accepted no path from the %s generator", prop3SourceNames[s])
		}
	}
	if nonASCII == 0 {
		t.Error("Canonical accepted no path with a non-ASCII canonical form")
	}
	if nearLimit == 0 {
		t.Error("Canonical accepted no path with a near-limit canonical form")
	}
}
