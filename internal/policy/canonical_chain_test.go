package policy

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"unicode"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// formatRangeTable prints tab as Go source for a variable named name, for pasting into
// case_unstable.go when a recomputed table differs.
func formatRangeTable(name string, tab *unicode.RangeTable) string {
	var b strings.Builder
	fmt.Fprintf(&b, "var %s = &unicode.RangeTable{\n", name)
	if len(tab.R16) > 0 {
		fmt.Fprintf(&b, "\tR16: []unicode.Range16{\n")
		for _, rg := range tab.R16 {
			fmt.Fprintf(&b, "\t\t{Lo: 0x%04X, Hi: 0x%04X, Stride: 1},\n", rg.Lo, rg.Hi)
		}
		fmt.Fprintf(&b, "\t},\n")
	}
	if len(tab.R32) > 0 {
		fmt.Fprintf(&b, "\tR32: []unicode.Range32{\n")
		for _, rg := range tab.R32 {
			fmt.Fprintf(&b, "\t\t{Lo: 0x%X, Hi: 0x%X, Stride: 1},\n", rg.Lo, rg.Hi)
		}
		fmt.Fprintf(&b, "\t},\n")
	}
	if tab.LatinOffset > 0 {
		fmt.Fprintf(&b, "\tLatinOffset: %d,\n", tab.LatinOffset)
	}
	b.WriteString("}")
	return b.String()
}

// TestYpogegrammeniTable recomputes ypogegrammeni from the x/text NFD tables over every scalar value
// (U+0345, or a rune whose NFD contains U+0345) and fails, printing the replacement table, on any
// difference (Requirement 5.16).
//
// **Validates: Requirements 5.16**
func TestYpogegrammeniTable(t *testing.T) {
	got := sweepRunes(func(r rune, _ *runeCasers) bool {
		if r == 0x0345 {
			return true
		}
		s := string(r)
		if norm.NFD.IsNormalString(s) {
			return false // NFD(s) == s, and s is not U+0345
		}
		return strings.ContainsRune(norm.NFD.String(s), 0x0345)
	})
	if want := rangeTableOf(got); !reflect.DeepEqual(want, ypogegrammeni) {
		t.Fatalf("ypogegrammeni is stale; recomputed %d runes. Replace it with:\n%s",
			len(got), formatRangeTable("ypogegrammeni", want))
	}
	// Every table member must also be rejected by Canonical, alone and in a later component.
	for _, r := range got {
		for _, in := range []string{string(r), "a/" + string(r)} {
			if c, err := Canonical(in); c != "" || !errors.Is(err, ErrBadPath) {
				t.Errorf("Canonical(%+q) = %+q, %v, want \"\", ErrBadPath", in, c, err)
			}
		}
	}
}

// TestCanonicalYpogegrammeniRows checks Requirement 5.16 by example. A rejection must name the
// first Ypogegrammeni_Rune as U+XXXX; the accepted rows are near neighbours without U+0345.
//
// **Validates: Requirements 5.16, 5.17**
func TestCanonicalYpogegrammeniRows(t *testing.T) {
	rejects := []struct {
		name string
		in   string
		rune rune
	}{
		{"U+0345 alone", "\u0345", 0x0345},
		{"U+0345 after alpha (NFD of U+1FBC)", "\u0391\u0345", 0x0345},
		{"U+1FB3", "\u1fb3", 0x1fb3},
		{"U+1FBC", "\u1fbc", 0x1fbc},
		{"U+1FB7", "\u1fb7", 0x1fb7},
		{"U+1FC3", "\u1fc3", 0x1fc3},
		{"U+1FCC", "\u1fcc", 0x1fcc},
		{"U+1FF3", "\u1ff3", 0x1ff3},
		{"U+1FFC", "\u1ffc", 0x1ffc},
		{"U+1F80", "\u1f80", 0x1f80},
		{"U+1FAF", "\u1faf", 0x1faf},
		{"counterexample U+1FBC U+0342", "\u1fbc\u0342", 0x1fbc},
		{"in a later component", "src/\u1ff3.txt", 0x1ff3},
	}
	for _, tc := range rejects {
		t.Run("reject "+tc.name, func(t *testing.T) {
			got, err := Canonical(tc.in)
			if got != "" || !errors.Is(err, ErrBadPath) {
				t.Fatalf("Canonical(%+q) = %+q, %v, want \"\", ErrBadPath", tc.in, got, err)
			}
			if want := fmt.Sprintf("ypogegrammeni rune %U", tc.rune); !strings.Contains(err.Error(), want) {
				t.Fatalf("Canonical(%+q) error %q does not contain %q", tc.in, err, want)
			}
		})
	}

	accepts := []struct{ name, in, want string }{
		{"U+1FB6 alpha with perispomeni", "\u1fb6", "\u1fb6"},
		{"NFD of U+1FB6", "\u03b1\u0342", "\u1fb6"},
		{"plain iota", "\u03b9", "\u03b9"},
		{"capital iota", "\u0399", "\u03b9"},
		{"U+1FBE prosgegrammeni folds to iota", "\u1fbe", "\u03b9"},
		{"uppercase side of the counterexample", "\u0391\u0399\u0342", "\u03b1\u1fd6"},
		{"lowercase side of the counterexample", "\u03b1\u03b9\u0342", "\u03b1\u1fd6"},
	}
	for _, tc := range accepts {
		t.Run("accept "+tc.name, func(t *testing.T) {
			if got, err := Canonical(tc.in); err != nil || got != tc.want {
				t.Fatalf("Canonical(%+q) = %+q, %v, want %+q, nil", tc.in, got, err, tc.want)
			}
		})
	}
}

// chainDepth is the longest chain of mappings TestCanonicalChainedMappings follows from each seed.
const chainDepth = 4

var chainMapNames = [...]string{"upper", "lower", "title", "NFC", "NFD"}

// chainApply applies mapping i of chainMapNames to s.
func chainApply(c *runeCasers, i int, s string) string {
	switch i {
	case 0:
		return c.upper.String(s)
	case 1:
		return c.lower.String(s)
	case 2:
		return c.title.String(s)
	case 3:
		return norm.NFC.String(s)
	default:
		return norm.NFD.String(s)
	}
}

// chainResult is the outcome of chainCheck for one seed.
type chainResult struct {
	accepted bool   // canon accepted the seed
	variants int    // distinct strings other than the seed reached by some chain
	mismatch string // non-empty when an accepted variant has a different canonical form
}

// chainCheck explores every chain of up to depth mappings from seed, breadth first over the distinct
// strings reached, and compares canon of each reachable string that canon accepts with canon(seed).
// A string first reached at depth d is expanded with the remaining budget, which is the most any
// chain reaching it has, so every chain of length <= depth is covered. Rejected intermediates are
// expanded too, because a later mapping may lead back to an accepted variant.
func chainCheck(c *runeCasers, seed string, depth int, canon func(string) (string, error)) chainResult {
	var res chainResult
	if chainFixed(c, seed) {
		return res // most scalar values: no mapping changes them, so no chain does
	}
	via := map[string]string{seed: ""}
	frontier := []string{seed}
	var base string
	for d := 1; d <= depth && len(frontier) > 0; d++ {
		var next []string
		for _, s := range frontier {
			for i := range chainMapNames {
				v := chainApply(c, i, s)
				if _, seen := via[v]; seen {
					continue
				}
				via[v] = strings.TrimPrefix(via[s]+","+chainMapNames[i], ",")
				next = append(next, v)
			}
		}
		if len(next) > 0 && res.variants == 0 {
			// Canonicalize the seed only once it is known to have a variant.
			var err error
			if base, err = canon(seed); err != nil {
				return res
			}
			res.accepted = true
		}
		res.variants += len(next)
		for _, v := range next {
			if cv, err := canon(v); err == nil && cv != base {
				res.mismatch = fmt.Sprintf("Canonical(%+q) = %+q, but chain [%s] gives %+q with Canonical %+q",
					seed, base, via[v], v, cv)
				return res
			}
		}
		frontier = next
	}
	return res
}

// chainFixed reports whether every mapping in chainMapNames leaves s unchanged. It uses the
// normalization quick checks and the Casers' Span, which do not allocate. By the
// transform.SpanningTransformer contract, a Span of len(s) with a nil error means the Caser leaves s
// unchanged.
func chainFixed(c *runeCasers, s string) bool {
	if !norm.NFC.IsNormalString(s) || !norm.NFD.IsNormalString(s) {
		return false
	}
	b := []byte(s)
	for _, cs := range [...]*cases.Caser{&c.upper, &c.lower, &c.title} {
		cs.Reset()
		if n, err := cs.Span(b, true); err != nil || n != len(b) {
			return false
		}
	}
	return true
}

// chainScripts labels the blocks whose coverage TestCanonicalChainedMappings requires.
type chainScript int

const (
	chainOther chainScript = iota
	chainLatin
	chainGreek
	chainCherokee
	numChainScripts
)

var chainScriptNames = [numChainScripts]string{"other", "Latin", "Greek", "Cherokee"}

// chainBlocks are the blocks whose runes are paired with each of chainMarks.
var chainBlocks = []struct {
	lo, hi rune
	script chainScript
}{
	{0x0041, 0x024F, chainLatin}, // Basic Latin letters to Latin Extended-B, including U+0130 and U+0131
	{0x1E00, 0x1EFF, chainLatin}, // Latin Extended Additional
	{0x0370, 0x03FF, chainGreek}, // Greek and Coptic
	{0x1F00, 0x1FFF, chainGreek}, // Greek Extended
	{0x13A0, 0x13FF, chainCherokee},
	{0xAB70, 0xABBF, chainCherokee}, // Cherokee Supplement
}

// chainMarks are the combining marks appended to each block rune: grave, acute, dot above, diaeresis,
// psili, dasia and perispomeni.
var chainMarks = []rune{0x0300, 0x0301, 0x0307, 0x0308, 0x0313, 0x0314, 0x0342}

// chainSamples are multi-rune seeds: Greek polytonic words, both sides of the U+1FBC U+0342
// counterexample, Cherokee in both cases, Turkic dotted and dotless i, and Latin expansions.
var chainSamples = []string{
	"\u1f08\u03b8\u1fc6\u03bd\u03b1\u03b9", // Ἀθῆναι
	"\u1f41\u03bc\u03b7\u03c1\u03bf\u03c2", // Ὁμηρος
	"\u03b0", "\u0390", "\u03a5\u0308\u0301", "\u03c5\u0313\u0342", "\u03a9\u0342", "\u03c9\u0342\u0399",
	"\u0391\u0399\u0342", "\u03b1\u03b9\u0342", "\u1fbc\u0342", "\u0391\u0345\u0342",
	"\u13e3\u13b3\u13a9", "\uabb3\uab83\uab79", "\u13f8\u13f5", // ᏣᎳᎩ in both cases, small and capital ye
	"\u0130stanbul", "I\u0307", "i\u0307\u0301", "\u0131i", "D\u0131yarbak\u0131r",
	"Stra\u00dfe", "\u1e9e", "\u01c5emal", "\u0149", "\ufb03", "\u01f0\u0323", "\u1e96", "a\\B/C\u0301",
}

// chainScriptOf classifies s by the first Latin, Greek or Cherokee letter in its NFD.
func chainScriptOf(s string) chainScript {
	for _, r := range norm.NFD.String(s) {
		switch {
		case unicode.Is(unicode.Greek, r):
			return chainGreek
		case unicode.Is(unicode.Cherokee, r):
			return chainCherokee
		case unicode.Is(unicode.Latin, r):
			return chainLatin
		}
	}
	return chainOther
}

// chainParallel calls fn(i, c) for every i in [0, n), split into contiguous chunks across GOMAXPROCS
// goroutines, each with its own runeCasers (a Caser is stateful).
func chainParallel(n int, fn func(i int, c *runeCasers)) {
	workers := runtime.GOMAXPROCS(0)
	chunk := (n + workers - 1) / workers
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			c := newRuneCasers()
			for i := w * chunk; i < min((w+1)*chunk, n); i++ {
				fn(i, c)
			}
		})
	}
	wg.Wait()
}

// TestCanonicalChainedMappings checks Requirement 5.11 for chained mappings: for every seed that
// Canonical accepts, every string reached by a chain of up to chainDepth of full upper, full lower,
// full title, NFC and NFD that Canonical also accepts has the same Canonical_Form. The seeds are every
// Unicode scalar value except '/' and the surrogates, every Latin, Greek and Cherokee block rune
// followed by each of chainMarks, and chainSamples. Criteria 5.15 and 5.16 exist so this holds; the
// vacuity subtest shows the check finds the U+1FBC U+0342 counterexample when Ypogegrammeni_Runes are
// not rejected.
//
// **Validates: Requirements 5.11, 5.15, 5.16**
func TestCanonicalChainedMappings(t *testing.T) {
	t.Run("vacuity: counterexample found without the ypogegrammeni rule", func(t *testing.T) {
		res := chainCheck(newRuneCasers(), "\u1fbc\u0342", chainDepth, canonicalWithoutYpogegrammeni)
		if !res.accepted || res.mismatch == "" {
			t.Fatalf("chainCheck without the ypogegrammeni rule = %+v, want an accepted seed with a mismatch", res)
		}
		t.Log(res.mismatch)
		if c, err := Canonical("\u1fbc\u0342"); c != "" || !errors.Is(err, ErrBadPath) {
			t.Fatalf("Canonical(U+1FBC U+0342) = %+q, %v, want \"\", ErrBadPath", c, err)
		}
	})

	var seeds []string
	var scripts []chainScript
	for _, b := range chainBlocks {
		for r := b.lo; r <= b.hi; r++ {
			for _, m := range chainMarks {
				seeds = append(seeds, string(r)+string(m))
				scripts = append(scripts, b.script)
			}
		}
	}
	for _, s := range chainSamples {
		seeds = append(seeds, s)
		scripts = append(scripts, chainScriptOf(s))
	}

	var mu sync.Mutex
	var msgs []string
	report := func(m string) {
		mu.Lock()
		msgs = append(msgs, m)
		mu.Unlock()
	}
	var reached [numChainScripts]atomic.Int64
	var singles atomic.Int64

	// Single runes. The block runes are counted per script; the rest only in singles.
	sweepRunes(func(r rune, c *runeCasers) bool {
		res := chainCheck(c, string(r), chainDepth, Canonical)
		if res.mismatch != "" {
			report(fmt.Sprintf("%U: %s", r, res.mismatch))
		}
		if res.accepted && res.variants > 0 {
			singles.Add(1)
			for _, b := range chainBlocks {
				if r >= b.lo && r <= b.hi {
					reached[b.script].Add(1)
				}
			}
		}
		return false
	})

	// Rune plus combining mark pairs, and the samples.
	chainParallel(len(seeds), func(i int, c *runeCasers) {
		res := chainCheck(c, seeds[i], chainDepth, Canonical)
		if res.mismatch != "" {
			report(res.mismatch)
		}
		if res.accepted && res.variants > 0 {
			reached[scripts[i]].Add(1)
		}
	})

	slices.Sort(msgs)
	for i, m := range msgs {
		if i == 20 {
			t.Errorf("... and %d more", len(msgs)-i)
			break
		}
		t.Error(m)
	}
	for s := chainLatin; s < numChainScripts; s++ {
		if reached[s].Load() == 0 {
			t.Errorf("no accepted %s seed had a variant, so the %s blocks were not exercised", chainScriptNames[s], chainScriptNames[s])
		}
	}
	t.Logf("depth %d; %d single runes and %d pair or sample seeds; accepted seeds with variants: %d single, Latin %d, Greek %d, Cherokee %d",
		chainDepth, unicode.MaxRune+1-0x800-1, len(seeds), singles.Load(),
		reached[chainLatin].Load(), reached[chainGreek].Load(), reached[chainCherokee].Load())
}

// canonicalWithoutYpogegrammeni is a single-component Canonical with every rule except the
// ypogegrammeni rejection, used only to show that TestCanonicalChainedMappings can fail.
func canonicalWithoutYpogegrammeni(s string) (string, error) {
	bad := func(r rune) bool { return isRejectedRune(r) || isCaseUnstable(r) || r == '/' }
	if s == "" || strings.ContainsFunc(s, bad) {
		return "", ErrBadPath
	}
	out, ok := transform(cases.Fold(), s)
	if !ok || strings.ContainsFunc(out, bad) {
		return "", ErrBadPath
	}
	return out, nil
}

// errTextMarker is a component no Canonical error message could contain by accident.
const errTextMarker = "zq7marker"

// TestCanonicalErrorTextIsPathFree checks Requirement 5.17 for every rejection reason Canonical can
// reach: the error text contains neither the marker component nor the full input, is printable ASCII
// (so no raw input bytes), and names the reason with the expected text, which shows the intended
// check fired. The "no canonical fixed point" and "canonical component contains" reasons are not
// reachable with the current tables, so they have no row.
//
// **Validates: Requirements 5.17**
func TestCanonicalErrorTextIsPathFree(t *testing.T) {
	m := errTextMarker
	rep := strings.Repeat
	nApos := rep("\u0149", 85) // 170 bytes; folds to 255 bytes
	rows := []struct {
		name, in, want string
	}{
		{"input over 4,096 bytes", m + "/" + path4096, "over the 4096-byte limit"},
		{"invalid UTF-8", m + "/\xff" + m, "not valid UTF-8"},
		{"surrogate half", m + "/\xed\xa0\x80", "not valid UTF-8"},
		{"absolute", "/" + m, "absolute"},
		{"rejected rune NUL", m + "\x00" + m, "rejected rune U+0000 at byte 9"},
		{"rejected rune ZWSP", m + "/" + m + "\u200b", "rejected rune U+200B"},
		{"rejected rune RLO", m + "\u202e" + m, "rejected rune U+202E"},
		{"variation selector", m + "/\ufe0f", "rejected rune U+FE0F"},
		{"case-unstable rune", m + "/\u0131" + m, "case-unstable rune U+0131"},
		{"ypogegrammeni rune", m + "/" + m + "\u1fb3", "ypogegrammeni rune U+1FB3"},
		{"U+0345", m + "/\u0391\u0345" + m, "ypogegrammeni rune U+0345"},
		{"empty component", m + "//" + m, "component 1 is empty"},
		{"trailing slash", m + "/", "component 1 is empty"},
		{"dot component", m + "/./" + m, `component 1 is "."`},
		{"dotdot component", m + "/../" + m, `component 1 is ".."`},
		{"input component over 255 bytes", m + "/" + rep(m, 29), "component 1 is 261 bytes"},
		{"canonical component over 255 bytes", m + "/" + rep("\u0149", 100) + m, "component 1 is 309 bytes"},
		{"canonical path over 4,096 bytes", m + "/" + strings.TrimSuffix(rep(nApos+"/", 17), "/"),
			"canonical path is over the 4096-byte limit"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Canonical(tc.in)
			if got != "" || !errors.Is(err, ErrBadPath) {
				t.Fatalf("Canonical(%+q) = %+q, %v, want \"\", ErrBadPath", tc.in, got, err)
			}
			text := err.Error()
			if !strings.Contains(text, tc.want) {
				t.Fatalf("error %q does not contain %q; a different check fired", text, tc.want)
			}
			if strings.Contains(text, m) {
				t.Fatalf("error %q contains the marker component %q", text, m)
			}
			if strings.Contains(text, tc.in) {
				t.Fatalf("error %q contains the full input", text)
			}
			for i := 0; i < len(text); i++ {
				if b := text[i]; b < 0x20 || b > 0x7e {
					t.Fatalf("error %+q has byte 0x%02x at %d, outside printable ASCII", text, b, i)
				}
			}
		})
	}
}
