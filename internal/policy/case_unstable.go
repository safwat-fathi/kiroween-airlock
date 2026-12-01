package policy

import "unicode"

// caseUnstable is the set of case-unstable runes for the golang.org/x/text v0.44.0 (Unicode 17.0.0)
// tables. A rune r is case-unstable when it is not a Rejected_Rune and the canonical transform of its
// full uppercase, full lowercase or full titlecase mapping (cases.Upper, cases.Lower and cases.Title
// with language.Und) differs from the canonical transform of r itself. Canonical rejects any input
// that contains one, so a case variant of an accepted path can never change its Canonical_Form
// (Requirement 5.11).
//
// The only member is U+0131 LATIN SMALL LETTER DOTLESS I: it folds to itself, but its uppercase
// "I" folds to "i".
//
// The table is precomputed because deriving it means one pass over every Unicode scalar value, too
// slow for package initialization. TestCaseUnstableTable recomputes it exhaustively and fails, printing
// the replacement table, on any difference (for example after an x/text upgrade).
var caseUnstable = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x0131, Hi: 0x0131, Stride: 1},
	},
}

// isCaseUnstable reports whether r is in caseUnstable.
func isCaseUnstable(r rune) bool {
	return unicode.Is(caseUnstable, r)
}

// ypogegrammeni is the set of Ypogegrammeni_Runes for the golang.org/x/text v0.44.0 (Unicode 17.0.0)
// tables: U+0345 COMBINING GREEK YPOGEGRAMMENI and every scalar value whose canonical decomposition
// (NFD) contains U+0345, all of them iota-subscript Greek letters in U+1F80..U+1FFC. Canonical rejects
// any input that contains one (Requirement 5.16, Decision B).
//
// Case folding moves the iota out of the combining sequence, so a mark that follows it attaches to a
// different letter depending on which mapping ran first. "ᾼ͂" (U+1FBC U+0342) canonicalizes to "ᾶι",
// while its uppercase "ΑΙ͂" canonicalizes to "αῖ". Rejecting these runes keeps a chain of case and
// normalization mappings of an accepted path from changing its Canonical_Form (Requirement 5.11).
//
// The table is precomputed for the same reason as caseUnstable; TestYpogegrammeniTable recomputes it
// over every scalar value and fails, printing the replacement table, on any difference.
var ypogegrammeni = &unicode.RangeTable{
	R16: []unicode.Range16{
		{Lo: 0x0345, Hi: 0x0345, Stride: 1},
		{Lo: 0x1F80, Hi: 0x1FAF, Stride: 1},
		{Lo: 0x1FB2, Hi: 0x1FB4, Stride: 1},
		{Lo: 0x1FB7, Hi: 0x1FB7, Stride: 1},
		{Lo: 0x1FBC, Hi: 0x1FBC, Stride: 1},
		{Lo: 0x1FC2, Hi: 0x1FC4, Stride: 1},
		{Lo: 0x1FC7, Hi: 0x1FC7, Stride: 1},
		{Lo: 0x1FCC, Hi: 0x1FCC, Stride: 1},
		{Lo: 0x1FF2, Hi: 0x1FF4, Stride: 1},
		{Lo: 0x1FF7, Hi: 0x1FF7, Stride: 1},
		{Lo: 0x1FFC, Hi: 0x1FFC, Stride: 1},
	},
}

// isYpogegrammeni reports whether r is in ypogegrammeni.
func isYpogegrammeni(r rune) bool {
	return unicode.Is(ypogegrammeni, r)
}
