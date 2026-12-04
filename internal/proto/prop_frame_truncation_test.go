package proto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"pgregory.net/rapid"
)

// Labels that TestPropFrameTruncation requires on top of frameReachSeq2 and frameReachEmptyPayload (Requirement 16
// criterion 5). Each names a kind of cut that the property must have tried, so a run in which the offset generator
// never left 0, or never landed inside a payload, fails instead of passing without exercising the rule.
//
// The kinds follow the cases of Requirement 4 criteria 1 to 3 and 10: the cut at the start, at a Clean_Boundary with more
// Frames behind it, and at the very end; the cut inside a header (1 to 4 bytes); the cut after a complete header with no
// payload byte read; and the cut inside a payload. The last two labels check that the offset generator really lands one
// byte either side of a boundary.
const (
	propFrameTruncReachZero      = "cut at offset 0"
	propFrameTruncReachInner     = "cut at a Frame boundary with more Frames behind it"
	propFrameTruncReachWhole     = "cut at the end of a non-empty stream"
	propFrameTruncReachHeader    = "cut inside a Frame header"
	propFrameTruncReachHeaderEnd = "cut after a complete header, before its payload"
	propFrameTruncReachPayload   = "cut inside a payload"
	propFrameTruncReachBefore    = "cut one byte before a boundary"
	propFrameTruncReachAfter     = "cut one byte after a boundary"
)

// propFrameTruncAllReach lists every label above. The fixed-sequence test, which tries every offset, must reach all of
// them as well, so a mistake in the classifier below shows up there.
var propFrameTruncAllReach = []string{
	propFrameTruncReachZero,
	propFrameTruncReachInner,
	propFrameTruncReachWhole,
	propFrameTruncReachHeader,
	propFrameTruncReachHeaderEnd,
	propFrameTruncReachPayload,
	propFrameTruncReachBefore,
	propFrameTruncReachAfter,
}

// propFrameTruncReporter is the part of testing.TB that propFrameTruncCheck uses. *testing.T and *rapid.T satisfy it, and
// a fake lets a test show that the check can fail.
type propFrameTruncReporter interface {
	Helper()
	Fatalf(format string, args ...any)
}

// propFrameTruncReaders are the ways the tests serve a cut stream to ReadFrame. All of them deliver exactly the bytes they
// were given and then io.EOF, and differ only in how the bytes arrive, so none of them may change the result.
var propFrameTruncReaders = []struct {
	name string
	mk   func(cut []byte) io.Reader
}{
	{"whole slice", func(b []byte) io.Reader { return bytes.NewReader(b) }},
	{"one byte per read", func(b []byte) io.Reader { return iotest.OneByteReader(bytes.NewReader(b)) }},
	{"last bytes arrive together with io.EOF", func(b []byte) io.Reader { return iotest.DataErrReader(bytes.NewReader(b)) }},
	{"half of the buffer per read", func(b []byte) io.Reader { return iotest.HalfReader(bytes.NewReader(b)) }},
}

// Feature: proto, Property 7: Frame truncation. For any sequence of 0 to 20 Frames with Frame_Types from the 13 and
// payloads of 0 to 4,096 bytes, and a cut offset from 0 to the byte length of the sequence, reading only the first
// `offset` bytes returns the Frames that lie wholly inside them, then io.EOF exactly when the offset is a Clean_Boundary,
// and otherwise an error for which errors.Is(err, io.EOF) is false. The error is also io.ErrUnexpectedEOF, which is what
// Requirement 4 criteria 2 and 3 give for a header or a payload that ends early.
//
// The offset is drawn with a bias toward 0, each Frame boundary, one byte either side of a boundary, the interior of a
// header, the point just after a header, and the end of the stream, because a uniform draw over up to 80,000 bytes would
// rarely land on those. The expected Frames and the boundaries come from the oracle in gen_frame_test.go (frameEncodeSeq,
// frameBoundaries), which does not call WriteFrame or ReadFrame. Every offset of a small fixed sequence is tried by
// TestPropFrameTruncEveryOffsetFixed.
//
// **Validates: Requirements 4.10**
func TestPropFrameTruncation(t *testing.T) {
	var tr reachTracker
	seq := genFrameSeq(&tr)
	// Each cut kind is one draw in eight, so a single kind is missing from a batch of 100 iterations about once in 1,000
	// runs. tr.check runs another batch with a new seed while a label is missing; see reachMaxBatches.
	tr.check(t, func(rt *rapid.T) {
		items := seq.Draw(rt, "frames")
		offset := propFrameTruncDrawOffset(rt, items)
		cut := frameEncodeSeq(items)[:offset]
		r := propFrameTruncDrawReader(rt, &tr, cut)
		propFrameTruncCheck(rt, &tr, items, offset, r)
	}, append([]string{frameReachSeq2, frameReachEmptyPayload}, propFrameTruncAllReach...)...)
}

// propFrameTruncDrawOffset draws a cut offset into frameEncodeSeq(items), from 0 to its length inclusive. The eight kinds
// are equally likely, so every label of propFrameTruncAllReach is reached within the default 100 iterations with a very
// high probability: 0; a boundary; a boundary minus one; a boundary plus one; 1 to 4 bytes into a header; the end of a
// header (preferring a Frame that has a payload, so that the cut comes before a payload byte); a uniform offset; and the
// whole stream. An empty sequence has only the offset 0.
func propFrameTruncDrawOffset(rt *rapid.T, items []frameItem) int {
	bounds := frameBoundaries(items)
	total := bounds[len(bounds)-1]
	starts := bounds[:len(bounds)-1] // where each Frame begins; empty for an empty sequence

	switch rapid.IntRange(0, 7).Draw(rt, "cut kind") {
	case 0:
		return 0
	case 1:
		return rapid.SampledFrom(bounds).Draw(rt, "boundary")
	case 2:
		return max(rapid.SampledFrom(bounds).Draw(rt, "boundary to cut before")-1, 0)
	case 3:
		return min(rapid.SampledFrom(bounds).Draw(rt, "boundary to cut after")+1, total)
	case 4:
		if len(starts) == 0 {
			return 0
		}
		// A header is 5 bytes, so start+1 to start+4 never reaches the end of the Frame.
		return rapid.SampledFrom(starts).Draw(rt, "header start") + rapid.IntRange(1, 4).Draw(rt, "bytes into the header")
	case 5:
		var withPayload []int
		for i, it := range items {
			if len(it.payload) > 0 {
				withPayload = append(withPayload, starts[i])
			}
		}
		if len(withPayload) > 0 {
			return rapid.SampledFrom(withPayload).Draw(rt, "start of a Frame with a payload") + 5
		}
		if len(starts) > 0 {
			return rapid.SampledFrom(starts).Draw(rt, "start of a Frame") + 5
		}
		return 0
	case 6:
		return rapid.IntRange(0, total).Draw(rt, "offset")
	default:
		return total
	}
}

// propFrameTruncDrawReader draws how the cut stream is served: one of propFrameTruncReaders, or a chunkedReader over a
// random partition of the cut bytes (which also gives zero-sized reads).
func propFrameTruncDrawReader(rt *rapid.T, tr *reachTracker, cut []byte) io.Reader {
	i := rapid.IntRange(0, len(propFrameTruncReaders)).Draw(rt, "reader kind")
	if i == len(propFrameTruncReaders) {
		return newChunkedReader(cut, genFramePartition(len(cut), tr).Draw(rt, "read sizes"))
	}
	return propFrameTruncReaders[i].mk(cut)
}

// propFrameTruncCheck reads Frames from r until ReadFrame fails and checks the result against the statement of Property 7
// for the stream frameEncodeSeq(items) cut at offset. r must serve exactly the first offset bytes of that stream and
// then report end of input. It records the kind of cut on tr when tr is not nil.
//
// The read loop makes at most len(items)+2 calls, so a ReadFrame that never fails fails the check instead of hanging it.
func propFrameTruncCheck(t propFrameTruncReporter, tr *reachTracker, items []frameItem, offset int, r io.Reader) {
	t.Helper()
	bounds := frameBoundaries(items)
	total := bounds[len(bounds)-1]
	if offset < 0 || offset > total {
		t.Fatalf("test bug: cut offset %d is outside the stream of %d bytes", offset, total)
		return
	}
	propFrameTruncClassify(tr, bounds, offset)

	// Frames that lie wholly inside the first offset bytes: those whose end is at or before the cut.
	want := 0
	for i := 1; i < len(bounds); i++ {
		if bounds[i] <= offset {
			want = i
		}
	}
	onBoundary := slices.Contains(bounds, offset)
	where := fmt.Sprintf("stream of %d Frames and %d bytes (boundaries %v) cut at byte %d", len(items), total, bounds, offset)

	var got []frameItem
	var err error
	for range len(items) + 2 {
		var typ FrameType
		var payload []byte
		typ, payload, err = ReadFrame(r)
		if err != nil {
			break
		}
		got = append(got, frameItem{typ: typ, payload: payload})
		if len(got) > want {
			t.Fatalf("%s: ReadFrame returned Frame %d, but only %d Frames lie wholly inside the cut", where, len(got), want)
			return
		}
	}
	if err == nil {
		t.Fatalf("%s: ReadFrame returned no error after %d Frames, want an error after %d", where, len(got), want)
		return
	}

	if !frameItemsEqual(got, items[:want]) {
		t.Fatalf("%s: ReadFrame returned %d Frames before the error %v, which differ from the first %d Frames written",
			where, len(got), err, want)
		return
	}

	if onBoundary {
		// Requirement 4 criterion 1: io.EOF itself, and only at a Clean_Boundary.
		if err != io.EOF {
			t.Fatalf("%s: after %d Frames ReadFrame returned %v, want io.EOF at a Clean_Boundary", where, want, err)
		}
		return
	}
	if errors.Is(err, io.EOF) {
		t.Fatalf("%s: after %d Frames ReadFrame returned %v, which matches io.EOF, but the cut is not at a Clean_Boundary",
			where, want, err)
		return
	}
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("%s: after %d Frames ReadFrame returned %v, want an error that wraps io.ErrUnexpectedEOF", where, want, err)
	}
}

// propFrameTruncClassify records on tr which kind of cut offset is, given the boundaries of the stream. It decides this
// from the oracle's boundaries alone. It does nothing when tr is nil.
func propFrameTruncClassify(tr *reachTracker, bounds []int, offset int) {
	if tr == nil {
		return
	}
	total := bounds[len(bounds)-1]
	if offset == 0 {
		tr.seen(propFrameTruncReachZero)
	}
	if slices.Contains(bounds, offset) {
		if offset > 0 && offset < total {
			tr.seen(propFrameTruncReachInner)
		}
		if offset == total && total > 0 {
			tr.seen(propFrameTruncReachWhole)
		}
		return
	}

	// The cut is inside a Frame. Find where that Frame starts: the largest boundary below the offset.
	start := 0
	for _, b := range bounds {
		if b < offset {
			start = b
		}
	}
	switch inFrame := offset - start; {
	case inFrame <= 4:
		tr.seen(propFrameTruncReachHeader)
	case inFrame == 5:
		tr.seen(propFrameTruncReachHeaderEnd)
	default:
		tr.seen(propFrameTruncReachPayload)
	}
	if slices.Contains(bounds, offset+1) {
		tr.seen(propFrameTruncReachBefore)
	}
	if slices.Contains(bounds, offset-1) {
		tr.seen(propFrameTruncReachAfter)
	}
}

// TestPropFrameTruncEveryOffsetFixed tries every cut offset from 0 to the length of a small fixed sequence, through every
// reader in propFrameTruncReaders. This is the "every cut offset" of Requirement 4 criterion 10 taken literally, which the
// property above cannot do for sequences of up to 80,000 bytes. The sequence has payloads of 0, 1, 3 and 16 bytes, an empty
// Frame at the start, in the middle and at the end, and 7 different types. It must reach every kind of cut.
func TestPropFrameTruncEveryOffsetFixed(t *testing.T) {
	pattern := func(n int) []byte {
		p := make([]byte, n)
		for i := range p {
			p[i] = byte(0xA0 + i)
		}
		return p
	}
	items := []frameItem{
		{'R', nil},
		{'S', pattern(1)},
		{'W', pattern(16)},
		{'F', nil},
		{'T', pattern(3)},
		{'A', pattern(16)},
		{'C', nil},
	}
	data := frameEncodeSeq(items)
	if len(data) != 71 {
		t.Fatalf("test bug: fixed stream has %d bytes, want 71 (7 headers and 36 payload bytes)", len(data))
	}

	var tr reachTracker
	for _, rd := range propFrameTruncReaders {
		t.Run(rd.name, func(t *testing.T) {
			for offset := 0; offset <= len(data); offset++ {
				propFrameTruncCheck(t, &tr, items, offset, rd.mk(data[:offset]))
			}
		})
	}
	tr.require(t, propFrameTruncAllReach...)
}

// TestPropFrameTruncHandTable checks the result for every offset of one 12-byte stream against a table written by hand
// from Requirement 4 criteria 1 to 3. It uses neither the oracle encoder, the oracle boundaries nor propFrameTruncCheck, so
// a mistake in those cannot hide a mistake in ReadFrame.
//
// The stream is the Frame (R, "ab") of 7 bytes followed by the empty Frame S of 5 bytes. Its Clean_Boundaries are 0, 7 and
// 12.
func TestPropFrameTruncHandTable(t *testing.T) {
	stream := []byte("R\x00\x00\x00\x02ab" + "S\x00\x00\x00\x00")
	if len(stream) != 12 {
		t.Fatalf("test bug: stream has %d bytes, want 12", len(stream))
	}
	all := []frameItem{{'R', []byte("ab")}, {'S', nil}}

	tests := []struct {
		name        string
		first, last int  // the offsets this row covers, inclusive
		frames      int  // Frames that lie wholly inside the cut
		clean       bool // the offset is a Clean_Boundary
	}{
		{"start of the stream", 0, 0, 0, true},
		{"1 to 4 bytes of the first header", 1, 4, 0, false},
		{"complete first header, no payload byte", 5, 5, 0, false},
		{"first header and one payload byte", 6, 6, 0, false},
		{"first Frame whole", 7, 7, 1, true},
		{"1 to 4 bytes of the second header", 8, 11, 1, false},
		{"both Frames whole", 12, 12, 2, true},
	}
	for _, tc := range tests {
		for offset := tc.first; offset <= tc.last; offset++ {
			for _, rd := range propFrameTruncReaders {
				t.Run(fmt.Sprintf("%s, offset %d, %s", tc.name, offset, rd.name), func(t *testing.T) {
					r := rd.mk(stream[:offset])
					var got []frameItem
					var err error
					for range 3 {
						var typ FrameType
						var payload []byte
						typ, payload, err = ReadFrame(r)
						if err != nil {
							break
						}
						got = append(got, frameItem{typ, payload})
					}
					if !frameItemsEqual(got, all[:tc.frames]) {
						t.Fatalf("got %d Frames %v, want the first %d Frames", len(got), got, tc.frames)
					}
					if tc.clean {
						if err != io.EOF {
							t.Fatalf("error = %v, want io.EOF", err)
						}
						return
					}
					if errors.Is(err, io.EOF) || !errors.Is(err, io.ErrUnexpectedEOF) {
						t.Fatalf("error = %v, want io.ErrUnexpectedEOF and not io.EOF", err)
					}
				})
			}
		}
	}
}

// propFrameTruncFake is a reporter that records the first failure and stops the check with a panic, so that a test can
// observe that propFrameTruncCheck fails without failing itself.
type propFrameTruncFake struct{ msg string }

type propFrameTruncStop struct{}

func (f *propFrameTruncFake) Helper() {}

func (f *propFrameTruncFake) Fatalf(format string, args ...any) {
	f.msg = fmt.Sprintf(format, args...)
	panic(propFrameTruncStop{})
}

// propFrameTruncFails runs check with a fake reporter and returns the failure message, and whether the check failed.
func propFrameTruncFails(check func(t propFrameTruncReporter)) (msg string, failed bool) {
	f := &propFrameTruncFake{}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(propFrameTruncStop); !ok {
				panic(r)
			}
			msg, failed = f.msg, true
		}
	}()
	check(f)
	return "", false
}

// TestPropFrameTruncCheckCanFail feeds propFrameTruncCheck a reader that does not match the offset it is told about, and
// asserts that the check fails each time and says why. This shows that every kind of failure the property can report is
// reachable (a passing test must be able to fail).
func TestPropFrameTruncCheckCanFail(t *testing.T) {
	items := []frameItem{{'R', []byte("ab")}, {'S', nil}}
	data := frameEncodeSeq(items) // 12 bytes, boundaries 0, 7 and 12

	tests := []struct {
		name    string
		offset  int    // the offset the check is told
		served  []byte // what the reader really serves
		wantMsg string
	}{
		{"io.EOF expected at 0, header cut served", 0, data[:3], "want io.EOF at a Clean_Boundary"},
		{"io.EOF expected at 7, payload cut served", 7, data[:6], "differ from the first 1 Frames"},
		{"io.EOF expected at the end, last header cut served", 12, data[:10], "differ from the first 2 Frames"},
		{"a cut inside a header is told, a clean boundary is served", 3, data[:0], "matches io.EOF"},
		{"a cut inside a payload is told, a clean boundary is served", 6, data[:7], "lie wholly inside the cut"},
		{"a cut inside a header is told, the whole stream is served", 3, data, "lie wholly inside the cut"},
		{"an error that is not an unexpected EOF", 3, []byte("\x00\x00\x00\x00\x00"), "want an error that wraps io.ErrUnexpectedEOF"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg, failed := propFrameTruncFails(func(rep propFrameTruncReporter) {
				propFrameTruncCheck(rep, nil, items, tc.offset, bytes.NewReader(tc.served))
			})
			if !failed {
				t.Fatal("propFrameTruncCheck passed, want a failure")
			}
			if !strings.Contains(msg, tc.wantMsg) {
				t.Fatalf("failure message = %q, want it to contain %q", msg, tc.wantMsg)
			}
		})
	}

	t.Run("an offset outside the stream is a test bug", func(t *testing.T) {
		if _, failed := propFrameTruncFails(func(rep propFrameTruncReporter) {
			propFrameTruncCheck(rep, nil, items, len(data)+1, bytes.NewReader(data))
		}); !failed {
			t.Fatal("propFrameTruncCheck accepted an offset past the end of the stream")
		}
	})

	t.Run("a reader that never ends fails the check instead of hanging it", func(t *testing.T) {
		// Every ReadFrame gets a valid empty Frame. The check stops at the first Frame past the two that lie inside the
		// whole stream.
		msg, failed := propFrameTruncFails(func(rep propFrameTruncReporter) {
			propFrameTruncCheck(rep, nil, items, len(data), &propFrameTruncRepeat{frame: frameEncode('S', nil)})
		})
		if !failed || !strings.Contains(msg, "ReadFrame returned Frame 3") {
			t.Fatalf("check on a reader that never ends = %q, failed %v; want a failure at Frame 3", msg, failed)
		}
	})
}

// propFrameTruncRepeat serves the same Frame bytes forever.
type propFrameTruncRepeat struct {
	frame []byte
	pos   int
}

func (r *propFrameTruncRepeat) Read(p []byte) (int, error) {
	n := 0
	for n < len(p) {
		c := copy(p[n:], r.frame[r.pos:])
		n += c
		r.pos = (r.pos + c) % len(r.frame)
	}
	return n, nil
}
