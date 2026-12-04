package proto

import (
	"testing"
)

// FuzzDecodeRequest is the fuzz target of Property 12 (Requirement 5 criteria 12 and 13). It feeds arbitrary bytes to
// DecodeRequest and runs propRequestTotalCheck: no panic, an error that wraps ErrInvalidRequest with no Request, or a
// Request inside every range that survives a round trip through EncodeRequest.
//
// The seeds are in fuzzDecodeRequestSeeds. They are added here with f.Add and kept as files under
// testdata/fuzz/FuzzDecodeRequest/, which `go test` replays without -fuzz (Requirement 16 criterion 6).
// TestFuzzDecodeRequestCorpusHoldsSeeds fails when a file is missing or changed. A failing input that a fuzz run finds is
// added to that directory and stays there (Requirement 16 criterion 7).
func FuzzDecodeRequest(f *testing.F) {
	for _, s := range fuzzDecodeRequestSeeds {
		f.Add([]byte(s.in))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		propRequestTotalCheck(t, data)
	})
}

// fuzzDecodeRequestSeed is one seed: the corpus file name, the input and whether DecodeRequest must accept it.
type fuzzDecodeRequestSeed struct {
	name   string
	in     string
	accept bool
}

// fuzzDecodeRequestSeeds are the seeds of Requirement 5 criterion 13, then a few more that give the fuzzer the shapes that
// the decoder tells apart.
var fuzzDecodeRequestSeeds = []fuzzDecodeRequestSeed{
	{"minimal-request", `{"argv":["a"],"dir":""}`, true},
	{"every-key", `{"argv":["sh","-c","true"],"dir":"w","env":{"K":"v"},"tty":true,"rows":24,"cols":80,"seed_len":4096,"clone":{"bytes":1,"entries":2}}`, true},
	{"unknown-key", `{"argv":["a"],"dir":"","extra":1}`, false},
	{"second-object", `{"argv":["a"],"dir":""}{"argv":["b"],"dir":""}`, false},
	{"null", `null`, false},
	{"seed-len-maxseedhost-plus-1", `{"argv":["a"],"dir":"","seed_len":33554433}`, false},
	{"rows-65536", `{"argv":["a"],"dir":"","rows":65536}`, false},
	{"empty-argv", `{"argv":[],"dir":""}`, false},

	{"trailing-newline", "{\"argv\":[\"a\"],\"dir\":\"\"}\n", false},
	{"rows-string", `{"argv":["a"],"dir":"","rows":"24"}`, false},
	{"clone-negative-bytes", `{"argv":["a"],"dir":"","clone":{"bytes":-1,"entries":0}}`, false},
	{"seed-len-maxseedhost", `{"argv":["a"],"dir":"","seed_len":33554432}`, true},
	{"empty-input", ``, false},
}

func TestFuzzDecodeRequestCorpusHoldsSeeds(t *testing.T) {
	isolateEnv(t)
	want := make([][]any, 0, len(fuzzDecodeRequestSeeds))
	for _, s := range fuzzDecodeRequestSeeds {
		want = append(want, []any{[]byte(s.in)})
	}
	assertCorpusContains(t, "FuzzDecodeRequest", want...)
}

// TestFuzzDecodeRequestSeedsDoWhatTheirNamesSay decodes each seed on its own, so a seed with a wrong byte (a seed_len of
// MaxSeedHost that is really MaxSeedHost+1, say) fails here and not silently as a copy of another.
func TestFuzzDecodeRequestSeedsDoWhatTheirNamesSay(t *testing.T) {
	seen := map[string]string{}
	for _, s := range fuzzDecodeRequestSeeds {
		t.Run(s.name, func(t *testing.T) {
			if prev, dup := seen[s.in]; dup {
				t.Errorf("seeds %q and %q hold the same input", prev, s.name)
			}
			seen[s.in] = s.name
			_, err := DecodeRequest([]byte(s.in))
			if s.accept != (err == nil) {
				t.Fatalf("DecodeRequest(%q) error = %v, want accepted = %v", s.in, err, s.accept)
			}
		})
	}
}
