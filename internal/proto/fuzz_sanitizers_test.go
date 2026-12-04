package proto

import (
	"testing"
)

// FuzzSanitizers is the fuzz target of the sanitizer properties (Requirement 10 criterion 8). It feeds one string to the
// three sanitizers and checks, for that string: the Sanitize closure, idempotence and split safety (Properties 14, 15 and
// 17), the SanitizeReview closure and idempotence (Properties 19 and 20), and the OneLine round trip and output shape
// (Property 22).
//
// The seeds are every input of the three decision tables (sanitizeTableInputs, sanitizeReviewTableInputs and
// oneLineTableInputs). They are added here with f.Add and kept as files under testdata/fuzz/FuzzSanitizers/, which `go test`
// replays without -fuzz (Requirement 16 criterion 6). TestFuzzSanitizersCorpusHoldsSeeds fails when a file is missing or
// changed. A failing input that a fuzz run finds is added to that directory and stays there (Requirement 16 criterion 7).
func FuzzSanitizers(f *testing.F) {
	for _, in := range fuzzSanitizersSeeds() {
		f.Add(in)
	}
	f.Fuzz(func(t *testing.T, in string) {
		fuzzSanitizersCheck(t, in)
	})
}

// fuzzSanitizersSeeds returns the inputs of the three decision tables, in table order.
func fuzzSanitizersSeeds() []string {
	var all []string
	all = append(all, sanitizeTableInputs...)
	all = append(all, sanitizeReviewTableInputs...)
	all = append(all, oneLineTableInputs...)
	return all
}

// fuzzSanitizersCheck runs every check of the target on one input.
func fuzzSanitizersCheck(t reachReporter, in string) {
	t.Helper()
	sanitizeClosureCheck(t, "Sanitize", in, Sanitize)
	sanitizeIdempotentCheck(t, "Sanitize", in, Sanitize)
	for _, k := range fuzzSplitOffsets(len(in)) {
		sanitizeSplitCheck(t, in, k)
	}
	reviewClosureCheck(t, in)
	sanitizeIdempotentCheck(t, "SanitizeReview", in, SanitizeReview)
	oneLineCheck(t, in)
}

// fuzzSplitOffsets returns every offset 0 to n for a string of at most 48 bytes, and otherwise the ends and a spread of
// offsets between them, so the cost of one input stays small.
func fuzzSplitOffsets(n int) []int {
	if n <= 48 {
		out := make([]int, n+1)
		for i := range out {
			out[i] = i
		}
		return out
	}
	return []int{0, 1, n / 4, n / 3, n / 2, 2 * n / 3, n - 1, n}
}

func TestFuzzSanitizersCorpusHoldsSeeds(t *testing.T) {
	isolateEnv(t)
	var want [][]any
	for _, in := range fuzzSanitizersSeeds() {
		want = append(want, []any{in})
	}
	assertCorpusContains(t, "FuzzSanitizers", want...)
}

// TestFuzzSanitizersSeedsCoverEveryTable makes sure that each table contributes its rows (a seed list built from the wrong
// slice would still pass the corpus check) and that the seeds run through the check.
func TestFuzzSanitizersSeedsCoverEveryTable(t *testing.T) {
	if len(sanitizeTableInputs) < 12 || len(sanitizeReviewTableInputs) < 10 || len(oneLineTableInputs) < 11 {
		t.Fatalf("decision tables hold %d, %d and %d inputs, want at least 12, 10 and 11 (the rows of Requirements 8.11, 9.8 and 10.7)",
			len(sanitizeTableInputs), len(sanitizeReviewTableInputs), len(oneLineTableInputs))
	}
	if got, want := len(fuzzSanitizersSeeds()), len(sanitizeTableInputs)+len(sanitizeReviewTableInputs)+len(oneLineTableInputs); got != want {
		t.Fatalf("%d seeds, want %d", got, want)
	}
	for _, in := range fuzzSanitizersSeeds() {
		fuzzSanitizersCheck(t, in)
	}
}
