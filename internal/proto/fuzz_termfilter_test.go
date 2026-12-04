package proto

import (
	"fmt"
	"strings"
	"testing"
)

// FuzzTermFilter is the fuzz target of the TermFilter properties (Requirement 11 criterion 10). It takes a byte string and a
// split offset and checks, for that string: byte provenance (Property 26), chunking invariance at the split and with single
// bytes (Property 23), the independent recognizer (Property 24) and idempotence (Property 25).
//
// The seeds are in fuzzTermFilterSeeds: every dropped input of the decision tables, a CSI_Body of 64 bytes and one of 65, and
// one CSI_Sequence cut at every offset. They are added here with f.Add and kept as files under
// testdata/fuzz/FuzzTermFilter/, which `go test` replays without -fuzz (Requirement 16 criterion 6).
// TestFuzzTermFilterCorpusHoldsSeeds fails when a file is missing or changed. A failing input that a fuzz run finds is added to
// that directory and stays there (Requirement 16 criterion 7).
func FuzzTermFilter(f *testing.F) {
	for _, s := range fuzzTermFilterSeeds() {
		f.Add([]byte(s.data), s.split)
	}
	f.Fuzz(func(t *testing.T, data []byte, split int) {
		fuzzTermFilterCheck(t, data, split)
	})
}

// fuzzTermFilterSeed is one seed: the corpus file name, the bytes and the split offset.
type fuzzTermFilterSeed struct {
	name  string
	data  string
	split int
}

// fuzzTermFilterSeeds returns the seeds, in a fixed order.
func fuzzTermFilterSeeds() []fuzzTermFilterSeed {
	var out []fuzzTermFilterSeed
	for i, in := range termGroundTableDropped {
		out = append(out, fuzzTermFilterSeed{fmt.Sprintf("dropped-ground-%03d", i), in, len(in) / 2})
	}
	for i, in := range termCSITableDropped {
		out = append(out, fuzzTermFilterSeed{fmt.Sprintf("dropped-csi-%03d", i), in, len(in) / 2})
	}
	out = append(out,
		fuzzTermFilterSeed{"csi-body-64", "\x1b[" + strings.Repeat("0", 64) + "m", 33},
		fuzzTermFilterSeed{"csi-body-65", "\x1b[" + strings.Repeat("0", 65) + "m", 34},
	)
	seq := "\x1b[38;5;196m"
	for cut := 0; cut <= len(seq); cut++ {
		out = append(out, fuzzTermFilterSeed{fmt.Sprintf("csi-cut-at-%02d", cut), seq, cut})
	}
	return out
}

// fuzzTermFilterCheck runs every check of the target on one input.
func fuzzTermFilterCheck(t reachReporter, data []byte, split int) {
	t.Helper()
	k := ((split % (len(data) + 1)) + len(data) + 1) % (len(data) + 1)
	chunks := termPartition(data, []int{k})
	out := termFilterChunks(chunks)
	termSubsequenceCheck(t, data, out)
	termChunkingCheck(t, data, chunks)
	termChunkingCheck(t, data, termPartition(data, termSingleByteCuts(len(data))))
	termTokensCheck(t, data, out)
	termIdempotentCheck(t, data, out)
}

func TestFuzzTermFilterCorpusHoldsSeeds(t *testing.T) {
	isolateEnv(t)
	var want [][]any
	for _, s := range fuzzTermFilterSeeds() {
		want = append(want, []any{[]byte(s.data), s.split})
	}
	assertCorpusContains(t, "FuzzTermFilter", want...)
}

// TestFuzzTermFilterSeedsAreWhatTheyName checks that the seeds hold what Requirement 11 criterion 10 asks for, and run through
// the check.
func TestFuzzTermFilterSeedsAreWhatTheyName(t *testing.T) {
	seeds := fuzzTermFilterSeeds()
	if len(termGroundTableDropped) < 40 || len(termCSITableDropped) < 60 {
		t.Fatalf("the tables give %d and %d dropped inputs, want at least 40 and 60", len(termGroundTableDropped), len(termCSITableDropped))
	}
	byName := map[string]fuzzTermFilterSeed{}
	for _, s := range seeds {
		byName[s.name] = s
		if len(termFilterWhole([]byte(s.data))) != 0 && strings.HasPrefix(s.name, "dropped-") {
			t.Errorf("seed %s is not dropped: %q", s.name, s.data)
		}
		fuzzTermFilterCheck(t, []byte(s.data), s.split)
	}
	if got := termFilterWhole([]byte(byName["csi-body-64"].data)); string(got) != byName["csi-body-64"].data {
		t.Errorf("the 64-byte body seed is not emitted")
	}
	if got := termFilterWhole([]byte(byName["csi-body-65"].data)); len(got) != 0 {
		t.Errorf("the 65-byte body seed is not dropped")
	}
	if len(byName["csi-body-64"].data)-3 != 64 || len(byName["csi-body-65"].data)-3 != 65 {
		t.Errorf("the body seeds are not 64 and 65 bytes long")
	}
	for cut := 0; cut <= len("\x1b[38;5;196m"); cut++ {
		if _, ok := byName[fmt.Sprintf("csi-cut-at-%02d", cut)]; !ok {
			t.Errorf("no seed cuts the CSI sequence at offset %d", cut)
		}
	}
}
