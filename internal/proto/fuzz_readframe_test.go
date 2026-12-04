package proto

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
)

// FuzzReadFrame is the fuzz target of Property 8 (Requirement 4 criteria 11 and 12). It feeds arbitrary bytes to ReadFrame
// and runs the same check as TestPropFrameTotal, propFrameTotalCheck: no panic, io.EOF only with no byte left,
// io.ErrUnexpectedEOF for a cut Frame, ErrBadFrameType and ErrFrameTooLarge after exactly 5 bytes, the exact number of bytes
// consumed, and every returned Frame re-encoding to the bytes consumed.
//
// Each input is read twice, whole and one byte per Read. The two runs must both agree with the oracle, so a result that
// depends on how the reader cuts its reads fails as well.
//
// The seeds are in fuzzReadFrameSeeds. They are added here with f.Add and kept as files under testdata/fuzz/FuzzReadFrame/,
// which `go test` replays without -fuzz (Requirement 16 criterion 6). TestFuzzReadFrameCorpusHoldsSeeds fails when a file is
// missing or changed. A failing input that a fuzz run finds is added to that directory and stays there (Requirement 16
// criterion 7).
func FuzzReadFrame(f *testing.F) {
	for _, s := range fuzzReadFrameSeeds {
		f.Add(s.data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		propFrameTotalCheck(t, nil, data, bytes.NewReader(data))
		propFrameTotalCheck(t, nil, data, iotest.OneByteReader(bytes.NewReader(data)))
	})
}

// fuzzReadFrameSeed is one seed of FuzzReadFrame: the corpus file name, the input, and the result that ReadFrame must give
// for it on its own. want is nil for a Frame, io.EOF for no byte at all, and otherwise the sentinel that the error wraps.
type fuzzReadFrameSeed struct {
	name string
	data []byte
	want error
}

// fuzzReadFrameSeeds are the seeds that Requirement 4 criterion 12 names, then three more that give the fuzzer a Frame with
// a payload, a payload that is cut short and the empty input. All use type 'R'. The bytes are written out, not built with
// frameEncodeHeader, so the seeds do not depend on the oracle encoder they exercise.
var fuzzReadFrameSeeds = []fuzzReadFrameSeed{
	// A header that declares 4,294,967,295 payload bytes.
	{"declared-length-4294967295", []byte("R\xff\xff\xff\xff"), ErrFrameTooLarge},
	// MaxFrame is 1,048,576 = 0x00100000, so MaxFrame+1 is 0x00100001.
	{"declared-length-maxframe-plus-1", []byte("R\x00\x10\x00\x01"), ErrFrameTooLarge},
	// MaxFrame with no payload at all: a valid length with every payload byte missing.
	{"declared-length-maxframe-no-payload", []byte("R\x00\x10\x00\x00"), io.ErrUnexpectedEOF},
	// A header cut after its first 1, 2, 3 and 4 bytes. The fifth byte, the last of the length, is missing.
	{"header-cut-after-1-byte", []byte("R"), io.ErrUnexpectedEOF},
	{"header-cut-after-2-bytes", []byte("R\x00"), io.ErrUnexpectedEOF},
	{"header-cut-after-3-bytes", []byte("R\x00\x00"), io.ErrUnexpectedEOF},
	{"header-cut-after-4-bytes", []byte("R\x00\x00\x00"), io.ErrUnexpectedEOF},
	// 'Q' is not a Frame_Type, and the rest of the header is valid, so the type byte is the only reason to refuse it.
	{"type-byte-not-a-frame-type", []byte("Q\x00\x00\x00\x00"), ErrBadFrameType},
	{"zero-length-frame", []byte("R\x00\x00\x00\x00"), nil},

	{"frame-with-payload", []byte("R\x00\x00\x00\x03abc"), nil},
	{"payload-cut-short", []byte("R\x00\x00\x00\x03ab"), io.ErrUnexpectedEOF},
	{"empty-input", []byte{}, io.EOF},
}

// TestFuzzReadFrameCorpusHoldsSeeds fails when a seed of FuzzReadFrame has no file in testdata/fuzz/FuzzReadFrame/, or when
// a file there does not parse. `go test` replays whatever files exist, so without this check a deleted or edited seed would
// shrink the replayed corpus without any failure (Requirement 4 criterion 12).
func TestFuzzReadFrameCorpusHoldsSeeds(t *testing.T) {
	isolateEnv(t)
	want := make([][]any, 0, len(fuzzReadFrameSeeds))
	for _, s := range fuzzReadFrameSeeds {
		want = append(want, []any{s.data})
	}
	assertCorpusContains(t, "FuzzReadFrame", want...)
}

// TestFuzzReadFrameSeedsDoWhatTheirNamesSay reads each seed on its own and checks the result its name promises, so a seed
// with a wrong byte (a MaxFrame+1 header that is really MaxFrame, say) fails here and not silently as a duplicate of another.
func TestFuzzReadFrameSeedsDoWhatTheirNamesSay(t *testing.T) {
	for _, s := range fuzzReadFrameSeeds {
		t.Run(s.name, func(t *testing.T) {
			r := newCountingReader(bytes.NewReader(s.data))
			_, _, err := ReadFrame(r)
			switch {
			case s.want == nil:
				if err != nil {
					t.Fatalf("ReadFrame = %v, want a Frame", err)
				}
			case s.want == io.EOF:
				if err != io.EOF {
					t.Fatalf("ReadFrame = %v, want io.EOF itself", err)
				}
			default:
				if !errors.Is(err, s.want) || errors.Is(err, io.EOF) {
					t.Fatalf("ReadFrame = %v, want an error that wraps %v and does not match io.EOF", err, s.want)
				}
			}
			if r.n != len(s.data) {
				// Every seed is a whole header, a cut or one Frame, so ReadFrame takes all of it and no more.
				t.Fatalf("ReadFrame took %d of the %d bytes", r.n, len(s.data))
			}
		})
	}
}

// TestFuzzReadFrameSeedsAreDistinct makes sure that no two seeds are the same bytes, since a copy-paste slip would leave
// one of the cases of Requirement 4 criterion 12 uncovered while the corpus check still passes.
func TestFuzzReadFrameSeedsAreDistinct(t *testing.T) {
	seen := map[string]string{}
	names := map[string]bool{}
	for _, s := range fuzzReadFrameSeeds {
		if prev, dup := seen[string(s.data)]; dup {
			t.Errorf("seeds %q and %q hold the same bytes %q", prev, s.name, s.data)
		}
		seen[string(s.data)] = s.name
		if names[s.name] {
			t.Errorf("two seeds are named %q", s.name)
		}
		names[s.name] = true
	}
}
