package policy

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// ErrBadPath is wrapped by every error Canonical returns.
var ErrBadPath = errors.New("policy: bad path")

const (
	// maxPathBytes caps both the input path and its canonical form (Requirement 5.8, 5.13).
	maxPathBytes = 4096
	// maxComponentBytes caps every input and canonical component (Requirement 5.8, 5.13).
	maxComponentBytes = 255
	// maxFoldRounds bounds the fixed-point iteration of the component transform.
	maxFoldRounds = 4
)

// Canonical converts a slash-separated path relative to the project root into the form used for
// pattern matching. The result is for matching only and must never be used for filesystem access.
//
// The empty string is the project root and is returned unchanged. Every other input is split on '/'
// only ('\' is an ordinary character), and each component c becomes NFC(fold(NFD(c))), where fold is
// Unicode full case folding (status C and F, without the Turkic T mappings). The transform is repeated
// until it reaches a fixed point, so Canonical(Canonical(p)) == Canonical(p) holds by construction.
//
// Canonical rejects, in this order: input over 4,096 bytes, invalid UTF-8, a leading '/', any
// Rejected_Rune (Cc, Cf, Default_Ignorable_Code_Point, variation selectors), case-unstable rune (see
// caseUnstable) or Ypogegrammeni_Rune (U+0345 and the runes whose NFD contains it; see ypogegrammeni),
// an empty, "." or ".." component, and a component over 255 bytes. The same component and length
// checks, and the rune check, are repeated on the transformed output. On rejection it returns "" and
// an error for which errors.Is(err, ErrBadPath) is true; the error text gives rune values, byte
// offsets and component indexes only, never the path. Unassigned (Cn) runes are accepted (Decision
// D-18).
func Canonical(path string) (string, error) {
	if path == "" {
		return "", nil
	}
	if len(path) > maxPathBytes {
		return "", badPath("path is %d bytes, over the %d-byte limit", len(path), maxPathBytes)
	}
	if !utf8.ValidString(path) {
		return "", badPath("path is not valid UTF-8")
	}
	if path[0] == '/' {
		return "", badPath("path is absolute")
	}
	if off, r, kind, ok := findBadRune(path); ok {
		return "", badPath("%s %U at byte %d", kind, r, off)
	}
	comps := strings.Split(path, "/")
	for i, c := range comps {
		if err := checkComponent(i, c); err != nil {
			return "", err
		}
	}

	folder := cases.Fold() // a Caser is stateful; one per call keeps Canonical safe for concurrent use
	total := len(comps) - 1
	for i, c := range comps {
		out, ok := transform(folder, c)
		if !ok {
			return "", badPath("component %d does not reach a canonical fixed point", i)
		}
		if off, r, kind, bad := findBadRune(out); bad {
			return "", badPath("canonical component %d contains %s %U at byte %d", i, kind, r, off)
		}
		if err := checkComponent(i, out); err != nil {
			return "", err
		}
		comps[i] = out
		total += len(out)
		if total > maxPathBytes {
			return "", badPath("canonical path is over the %d-byte limit", maxPathBytes)
		}
	}
	return strings.Join(comps, "/"), nil
}

// transform applies NFC(fold(NFD(c))) until the result stops changing. It reports false if no fixed
// point is reached within maxFoldRounds. With fixCherokee in place, one round already yields a fixed
// point for every scalar value in the Unicode 17 tables; the loop and its bound keep idempotence true
// by construction (fail closed) if a future table update breaks that.
func transform(folder cases.Caser, c string) (string, bool) {
	cur := c
	for range maxFoldRounds {
		next := norm.NFC.String(fixCherokee(folder.String(norm.NFD.String(cur))))
		if next == cur {
			return cur, true
		}
		cur = next
	}
	return "", false
}

// fixCherokee corrects x/text's Cherokee folding. CaseFolding.txt folds lowercase Cherokee
// (U+AB70..U+ABBF, U+13F8..U+13FD) to uppercase (U+13A0..U+13EF, U+13F0..U+13F5), and uppercase folds
// to itself. x/text v0.44.0 cases.Fold also maps uppercase to lowercase, so its output swaps case on
// every call and never settles. Mapping any lowercase Cherokee left in the output to uppercase gives
// the CaseFolding.txt result. No other rune folds to lowercase Cherokee.
func fixCherokee(s string) string {
	if !strings.ContainsFunc(s, isLowerCherokee) {
		return s
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0xAB70 && r <= 0xABBF:
			return r - 0xAB70 + 0x13A0
		case r >= 0x13F8 && r <= 0x13FD:
			return r - 8
		}
		return r
	}, s)
}

func isLowerCherokee(r rune) bool {
	return (r >= 0xAB70 && r <= 0xABBF) || (r >= 0x13F8 && r <= 0x13FD)
}

// checkComponent applies the per-component rules shared by input and output: not empty, not "."
// or "..", and at most maxComponentBytes long.
func checkComponent(i int, c string) error {
	switch c {
	case "":
		return badPath("component %d is empty", i)
	case ".", "..":
		return badPath("component %d is %q", i, c)
	}
	if len(c) > maxComponentBytes {
		return badPath("component %d is %d bytes, over the %d-byte limit", i, len(c), maxComponentBytes)
	}
	return nil
}

// findBadRune returns the byte offset, value and kind ("rejected rune", "case-unstable rune" or
// "ypogegrammeni rune") of the first rune in s that Canonical refuses: a Rejected_Rune or a member of
// caseUnstable or ypogegrammeni.
func findBadRune(s string) (int, rune, string, bool) {
	for off, r := range s {
		switch {
		case isRejectedRune(r):
			return off, r, "rejected rune", true
		case isCaseUnstable(r):
			return off, r, "case-unstable rune", true
		case isYpogegrammeni(r):
			return off, r, "ypogegrammeni rune", true
		}
	}
	return 0, 0, "", false
}

// isRejectedRune reports whether r is a Rejected_Rune: general category Cc or Cf, the
// Default_Ignorable_Code_Point property, or a variation selector.
//
// Go's unicode package has no Default_Ignorable_Code_Point table. Unicode derives it as
// Other_Default_Ignorable_Code_Point + Cf + Variation_Selector, minus White_Space, U+FFF9..U+FFFB,
// U+13430..U+1343F and Prepended_Concatenation_Mark. Every subtracted rune is Cf (or not in the
// set at all), and Cf is rejected on its own, so the union below equals Cc ∪ Cf ∪ DICP ∪ VS exactly.
func isRejectedRune(r rune) bool {
	switch {
	case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return unicode.In(r,
		unicode.Cc,
		unicode.Cf,
		unicode.Other_Default_Ignorable_Code_Point,
		unicode.Variation_Selector,
	)
}

func badPath(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrBadPath, fmt.Sprintf(format, args...))
}
