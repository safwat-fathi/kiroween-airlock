package policy

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/language"
	"golang.org/x/text/unicode/norm"
)

// canonRow is one Canonicalizer decision. ok false means the input must be rejected.
type canonRow struct {
	name string
	in   string
	want string
	ok   bool
}

func accept(name, in, want string) canonRow {
	return canonRow{name: name, in: in, want: want, ok: true}
}

func reject(name, in string) canonRow {
	return canonRow{name: name, in: in}
}

// path4096 is exactly 4,096 bytes: 15 components of 255 bytes, then 254 and 1, and 16 slashes. Each
// component is lowercase ASCII, so Canonical leaves it unchanged.
var path4096 = strings.Repeat(strings.Repeat("a", 255)+"/", 15) + strings.Repeat("b", 254) + "/c"

func canonicalRows() []canonRow {
	rep := strings.Repeat
	nApos := rep("ŉ", 85) // 170 bytes; folds to "ʼn" x 85, 255 bytes
	rows := []canonRow{
		// 5.2: the empty string is the project root.
		accept("5.2 empty is root", "", ""),

		// 5.1: per-component NFC(fold(NFD(c))), only '/' separates.
		accept("5.1 ascii lower unchanged", "src/main.go", "src/main.go"),
		accept("5.1 ascii upper folds", "A/B", "a/b"),
		accept("5.1 .GIT folds", ".GIT/config", ".git/config"),
		accept("5.1 mixed case path", ".Git/Hooks/Pre-Commit", ".git/hooks/pre-commit"),
		accept("5.1 sharp s to ss", "ß", "ss"),
		accept("5.1 sharp s in word", "Straße", "strasse"),
		accept("5.1 sharp s does not grow", rep("ß", 127)+"a", rep("s", 254)+"a"),
		accept("5.1 ligature ff", "\ufb00", "ff"),
		accept("5.1 precomposed upper", "\u00c9", "\u00e9"),
		accept("5.1 NFD upper composes", "E\u0301", "\u00e9"),
		accept("5.1 NFD lower composes", "e\u0301", "\u00e9"),
		accept("5.1 Kelvin sign", "\u212a", "k"),
		accept("5.1 Angstrom sign", "\u212b", "\u00e5"),
		accept("5.1 Greek sigma forms", "\u03a3\u03b1\u03c2", "\u03c3\u03b1\u03c3"),
		accept("5.1 backslash is ordinary", "a\\b", "a\\b"),
		accept("5.1 backslash with case", "A\\B/C", "a\\b/c"),
		accept("5.1 Cherokee upper stays", "\u13a0", "\u13a0"),
		accept("5.1 Cherokee lower folds to upper", "\uab70\u13f8", "\u13a0\u13f0"),
		accept("5.1 D-18 unassigned accepted", "\u0378", "\u0378"),
		accept("5.1 D-18 noncharacter accepted", "\U0010ffff", "\U0010ffff"),
		accept("5.1 private use accepted", "\ue000", "\ue000"),

		// 5.11 and the case-unstable decision: dotted and dotless i.
		accept("5.11 capital I", "I", "i"),
		accept("5.11 small i", "i", "i"),
		accept("5.11 capital I with dot", "\u0130", "i\u0307"),
		accept("5.11 i with combining dot", "i\u0307", "i\u0307"),
		accept("5.11 I with combining dot", "I\u0307", "i\u0307"),
		accept("5.11 .gİt is not .git", ".g\u0130t", ".gi\u0307t"),
		reject("case-unstable dotless i", "\u0131"),
		reject("case-unstable .gıt", ".g\u0131t"),
		reject("case-unstable in second component", "a/\u0131/b"),

		// 5.3: leading '/'.
		reject("5.3 slash alone", "/"),
		reject("5.3 absolute", "/a"),
		reject("5.3 absolute etc", "/etc/passwd"),
		reject("5.3 double slash root", "//"),

		// 5.4: '..' components.
		reject("5.4 dotdot alone", ".."),
		reject("5.4 trailing dotdot", "a/.."),
		reject("5.4 leading dotdot", "../a"),
		reject("5.4 inner dotdot", "a/../.git"),

		// 5.5: empty and '.' components.
		reject("5.5 dot alone", "."),
		reject("5.5 leading dot", "./a"),
		reject("5.5 inner dot", "a/./b"),
		reject("5.5 trailing slash", "a/"),
		reject("5.5 double slash", "a//b"),
		accept("5.5 three dots accepted", "...", "..."),
		accept("5.5 dots inside accepted", "a..b", "a..b"),
		accept("5.5 dotdot prefix accepted", "..a", "..a"),
		accept("5.5 hidden file accepted", ".a/b.", ".a/b."),
		accept("5.5 three dots component", "a/.../b", "a/.../b"),

		// 5.6: Rejected_Rune at other positions and look-alikes of protected names.
		reject("5.6 .git + ZWSP", ".git\u200b"),
		reject("5.6 .git + VS16", ".git\ufe0f/config"),
		reject("5.6 tab in name", ".env\t"),

		// 5.7: invalid UTF-8.
		reject("5.7 surrogate high", "\xed\xa0\x80"),
		reject("5.7 surrogate low", "\xed\xbf\xbf"),
		reject("5.7 surrogate in component", "a/\xed\xb0\x80b"),
		reject("5.7 overlong slash 2 bytes", "\xc0\xaf"),
		reject("5.7 overlong 2 bytes", "\xc1\xbf"),
		reject("5.7 overlong slash 3 bytes", "a\xe0\x80\xafb"),
		reject("5.7 overlong slash 4 bytes", "\xf0\x80\x80\xaf"),
		reject("5.7 truncated 3 bytes", "\xe2\x82"),
		reject("5.7 truncated at end", "abc\xe2"),
		reject("5.7 truncated 4 bytes", "\xf0\x9f\x98/a"),
		reject("5.7 lone continuation", "\x80"),
		reject("5.7 invalid byte", "a\xffb"),
		reject("5.7 above U+10FFFF", "\xf4\x90\x80\x80"),

		// 5.8: input length limits.
		accept("5.8 component of 255 bytes", rep("a", 255), rep("a", 255)),
		accept("5.8 second component of 255 bytes", "x/"+rep("a", 255), "x/"+rep("a", 255)),
		reject("5.8 component of 256 bytes", rep("a", 256)),
		reject("5.8 second component of 256 bytes", "x/"+rep("a", 256)),
		accept("5.8 path of 4,096 bytes", path4096, path4096),
		accept("5.8 path of 4,096 one-byte components", rep("a/", 2047)+"aa", rep("a/", 2047)+"aa"),
		reject("5.8 path of 4,097 bytes", path4096+"c"),
		reject("5.8 path of 4,097 one-byte components", rep("a/", 2048)+"a"),

		// 5.13: output length limits after case-folding growth. U+0149 (2 bytes) folds to U+02BC U+006E
		// (3 bytes).
		accept("5.13 growth to exactly 255 bytes", nApos, rep("\u02bcn", 85)),
		reject("5.13 component grows past 255 bytes", rep("ŉ", 100)+rep("a", 55)),
		reject("5.13 path grows past 4,096 bytes", strings.TrimSuffix(rep(nApos+"/", 17), "/")),
	}

	// 5.6: every listed Rejected_Rune example, plus default-ignorables outside Cf and an unassigned
	// default-ignorable, at the start, in the middle, at the end and in a later component.
	for _, r := range []rune{
		0x0000, 0x0009, 0x001f, 0x007f, 0x0085, 0x009f, // Cc
		0x00ad, 0x061c, 0x200b, 0x200d, 0x200e, 0x202e, 0x2066, 0xfeff, 0xe0001, // Cf
		0x034f, 0x115f, 0x3164, 0xffa0, // Default_Ignorable, not Cf
		0x2065, 0xe0080, 0xe0fff, // Default_Ignorable, unassigned
		0x180b, 0xfe00, 0xfe0f, 0xe0100, 0xe01ef, // variation selectors
	} {
		s := string(r)
		rows = append(rows,
			reject(fmt.Sprintf("5.6 %U leading", r), s+"a"),
			reject(fmt.Sprintf("5.6 %U inner", r), "a"+s+"b"),
			reject(fmt.Sprintf("5.6 %U trailing", r), "a"+s),
			reject(fmt.Sprintf("5.6 %U alone in later component", r), "a/"+s),
		)
	}
	return rows
}

// TestCanonicalTable checks Requirement 5 criteria 1-9 and 13 by example. Every rejection must
// return "" and an ErrBadPath error (5.9). Every acceptance must be idempotent (5.10) and valid
// UTF-8 in NFC (5.12).
func TestCanonicalTable(t *testing.T) {
	for _, tc := range canonicalRows() {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonical(tc.in)
			if !tc.ok {
				if err == nil || !errors.Is(err, ErrBadPath) {
					t.Fatalf("Canonical(%+q) error = %v, want an ErrBadPath error", tc.in, err)
				}
				if got != "" {
					t.Fatalf("Canonical(%+q) = %+q with error, want \"\"", tc.in, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("Canonical(%+q) error = %v, want nil", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("Canonical(%+q) = %+q, want %+q", tc.in, got, tc.want)
			}
			if !utf8.ValidString(got) || !norm.NFC.IsNormalString(got) {
				t.Fatalf("Canonical(%+q) = %+q, not valid UTF-8 in NFC", tc.in, got)
			}
			again, err := Canonical(got)
			if err != nil || again != got {
				t.Fatalf("Canonical(Canonical(%+q)) = %+q, %v, want %+q, nil", tc.in, again, err, got)
			}
		})
	}
}

// TestCanonicalRejectsEveryVariationSelector covers "every variation selector" in 5.6.
func TestCanonicalRejectsEveryVariationSelector(t *testing.T) {
	for _, rg := range [][2]rune{{0xfe00, 0xfe0f}, {0xe0100, 0xe01ef}} {
		for r := rg[0]; r <= rg[1]; r++ {
			if got, err := Canonical("a" + string(r)); got != "" || !errors.Is(err, ErrBadPath) {
				t.Errorf("Canonical(a + %U) = %+q, %v, want \"\", ErrBadPath", r, got, err)
			}
		}
	}
}

// sweepRunes calls check for every Unicode scalar value except '/', split across goroutines. Each
// goroutine gets its own fold, upper, lower and title Casers, because a Caser is stateful. It returns
// the runes for which check reported true, sorted.
func sweepRunes(check func(r rune, c *runeCasers) bool) []rune {
	workers := runtime.GOMAXPROCS(0)
	const span = unicode.MaxRune + 1
	chunk := (span + workers - 1) / workers
	found := make([][]rune, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			c := newRuneCasers()
			for r := rune(w * chunk); r < rune(min((w+1)*chunk, span)); r++ {
				if (r >= 0xd800 && r <= 0xdfff) || r == '/' {
					continue
				}
				if check(r, c) {
					found[w] = append(found[w], r)
				}
			}
		})
	}
	wg.Wait()
	return slices.Concat(found...)
}

type runeCasers struct {
	fold, upper, lower, title cases.Caser
}

func newRuneCasers() *runeCasers {
	return &runeCasers{
		fold:  cases.Fold(),
		upper: cases.Upper(language.Und),
		lower: cases.Lower(language.Und),
		title: cases.Title(language.Und),
	}
}

// variants returns the full uppercase, lowercase and titlecase mappings of s.
func (c *runeCasers) variants(s string) [3]string {
	return [3]string{c.upper.String(s), c.lower.String(s), c.title.String(s)}
}

// rangeTableOf builds the stride-1 RangeTable holding exactly the sorted runes rs.
func rangeTableOf(rs []rune) *unicode.RangeTable {
	tab := &unicode.RangeTable{}
	for i := 0; i < len(rs); {
		j := i
		for j+1 < len(rs) && rs[j+1] == rs[j]+1 && (rs[j+1] > 0xffff) == (rs[i] > 0xffff) {
			j++
		}
		if rs[i] <= 0xffff {
			tab.R16 = append(tab.R16, unicode.Range16{Lo: uint16(rs[i]), Hi: uint16(rs[j]), Stride: 1})
			if rs[j] <= unicode.MaxLatin1 {
				tab.LatinOffset++
			}
		} else {
			tab.R32 = append(tab.R32, unicode.Range32{Lo: uint32(rs[i]), Hi: uint32(rs[j]), Stride: 1})
		}
		i = j + 1
	}
	return tab
}

// TestCaseUnstableTable recomputes caseUnstable from the x/text tables over every scalar value and
// fails, printing the replacement table, on any difference.
func TestCaseUnstableTable(t *testing.T) {
	got := sweepRunes(func(r rune, c *runeCasers) bool {
		if isRejectedRune(r) {
			return false
		}
		s := string(r)
		vs := c.variants(s)
		if vs == [3]string{s, s, s} {
			return false
		}
		base, baseOK := transform(c.fold, s)
		for _, v := range vs {
			if v == s {
				continue
			}
			if tv, ok := transform(c.fold, v); ok != baseOK || tv != base {
				return true
			}
		}
		return false
	})
	if want := rangeTableOf(got); !reflect.DeepEqual(want, caseUnstable) {
		var b strings.Builder
		fmt.Fprintf(&b, "caseUnstable is stale; recomputed %d runes. Replace it with:\n", len(got))
		fmt.Fprintf(&b, "var caseUnstable = &unicode.RangeTable{\n\tR16: []unicode.Range16{\n")
		for _, rg := range want.R16 {
			fmt.Fprintf(&b, "\t\t{Lo: 0x%04X, Hi: 0x%04X, Stride: 1},\n", rg.Lo, rg.Hi)
		}
		fmt.Fprintf(&b, "\t},\n\tR32: []unicode.Range32{\n")
		for _, rg := range want.R32 {
			fmt.Fprintf(&b, "\t\t{Lo: 0x%X, Hi: 0x%X, Stride: 1},\n", rg.Lo, rg.Hi)
		}
		fmt.Fprintf(&b, "\t},\n\tLatinOffset: %d,\n}", want.LatinOffset)
		t.Fatal(b.String())
	}
}

// TestCanonicalSingleRuneCaseVariants checks Requirement 5.11 exhaustively for one-rune inputs: for
// every accepted rune r, each of its full uppercase, lowercase and titlecase mappings that Canonical
// also accepts has the same Canonical_Form as r.
//
// **Validates: Requirements 5.11**
func TestCanonicalSingleRuneCaseVariants(t *testing.T) {
	var mu sync.Mutex
	var msgs []string
	sweepRunes(func(r rune, c *runeCasers) bool {
		s := string(r)
		vs := c.variants(s)
		if vs == [3]string{s, s, s} {
			return false
		}
		base, err := Canonical(s)
		if err != nil {
			return false
		}
		for _, v := range vs {
			if v == s {
				continue
			}
			if cv, err := Canonical(v); err == nil && cv != base {
				mu.Lock()
				msgs = append(msgs, fmt.Sprintf("%U: Canonical(%+q) = %+q, Canonical(%+q) = %+q", r, s, base, v, cv))
				mu.Unlock()
			}
		}
		return false
	})
	slices.Sort(msgs)
	for i, m := range msgs {
		if i == 20 {
			t.Errorf("... and %d more", len(msgs)-i)
			break
		}
		t.Error(m)
	}
}
