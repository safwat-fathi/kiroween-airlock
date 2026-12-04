package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"testing"

	"pgregory.net/rapid"
)

// Labels that TestPropFrameTotal requires on top of the Frame labels of gen_frame_test.go (a sequence of at least 2
// Frames, an empty payload, the all-single-bytes partition and a zero-sized read). They are recorded by
// propFrameTotalCheck from what a run of ReadFrame really met, not from what a generator meant to build, so a cut that
// removes the interesting part of an input does not count. Each name is the rule the run reached.
const (
	propFrameTotalReachEOF       = "io.EOF at a Clean_Boundary"
	propFrameTotalReachCutHeader = "header cut after 1 to 4 bytes"
	propFrameTotalReachCutBody   = "payload cut short"
	propFrameTotalReachTooLarge  = "valid type, declared length above MaxFrame"
	propFrameTotalReachBadType   = "type byte that is not a Frame_Type, length within MaxFrame"
)

// propFrameTotalHeaderLen is the length of a Frame_Header. The oracle below keeps its own copy of the layout of
// Requirement 3 criterion 3 and does not read frameHeaderLen from frame.go.
const propFrameTotalHeaderLen = 5

// propFrameTotalReporter is the part of testing.TB that propFrameTotalCheck uses. *testing.T and *rapid.T satisfy it,
// and a recording fake lets a test show that the check can fail.
type propFrameTotalReporter interface {
	Helper()
	Fatalf(format string, args ...any)
}

// Feature: proto, Property 8: ReadFrame totality and self-consistency. For any byte string, ReadFrame returns a result or
// an error without panicking, and every Frame it returns re-encodes through WriteFrame to exactly the bytes ReadFrame
// consumed to produce it.
//
// The input is not limited to well-formed Frames. It mixes well-formed sequences with headers that carry every length
// that matters (0, MaxFrame-1, MaxFrame, MaxFrame+1, 4,294,967,295 and random ones), with and without a Frame_Type, with
// a body that is shorter than, equal to or longer than the declared length, with raw bytes and with cuts. Every input is
// read through a random partition into reads, including reads of one byte and reads of 0 bytes.
//
// For each call, propFrameTotalCheck compares the result with an oracle that works out the one allowed outcome from the
// bytes alone, so the check also covers: io.EOF only when no header byte is left, io.ErrUnexpectedEOF (never io.EOF) for
// a cut header or a cut payload, ErrBadFrameType and ErrFrameTooLarge decided after exactly 5 bytes, and a byte count that
// never exceeds 5 plus the declared length.
//
// **Validates: Requirements 4.11**
func TestPropFrameTotal(t *testing.T) {
	var tr reachTracker
	input := propFrameTotalGenInput()
	// The labels come from what a run of ReadFrame reached, and the run stops at the first outcome that is not a Frame, so
	// "valid type, declared length above MaxFrame" is reached by only about 6 iterations in 100 and is missing from one
	// batch of 100 about once in 500 runs. tr.check runs another batch with a new seed while a label is missing; see
	// reachMaxBatches.
	tr.check(t, func(rt *rapid.T) {
		data := input.Draw(rt, "input")
		sizes := genFramePartition(len(data), &tr).Draw(rt, "read partition")
		propFrameTotalCheck(rt, &tr, data, newChunkedReader(data, sizes))
	},
		frameReachSeq2, frameReachEmptyPayload, frameReachSingleBytes, frameReachZeroRead,
		propFrameTotalReachEOF, propFrameTotalReachCutHeader, propFrameTotalReachCutBody,
		propFrameTotalReachTooLarge, propFrameTotalReachBadType,
	)
}

// propFrameTotalKind says which of the five outcomes the oracle expects from one ReadFrame call.
type propFrameTotalKind int

const (
	propFrameTotalFrame      propFrameTotalKind = iota // a complete Frame
	propFrameTotalEOF                                  // no byte left: io.EOF itself
	propFrameTotalCutHeader                            // 1 to 4 bytes left: io.ErrUnexpectedEOF
	propFrameTotalCutPayload                           // complete header, fewer payload bytes than declared: io.ErrUnexpectedEOF
	propFrameTotalRefused                              // complete header that ReadFrame must refuse after 5 bytes
)

// propFrameTotalWant is the oracle's answer for the bytes at one position.
type propFrameTotalWant struct {
	kind     propFrameTotalKind
	consumed int       // bytes the call must take from the reader, no more and no fewer
	typ      FrameType // propFrameTotalFrame only
	payload  []byte    // propFrameTotalFrame only
	oneOf    []error   // propFrameTotalRefused only: the returned error must wrap at least one of these
	label    string    // the reach label of this outcome, "" for a Frame and for a header with both defects
}

// propFrameTotalExpect decides, from the bytes rest that are still to be read, what one ReadFrame call must do. It is
// written from Requirement 4 criteria 1 to 6 and shares no code with frame.go.
//
// A header that has both a type byte that is not a Frame_Type and a length above MaxFrame meets criterion 4 and criterion
// 5 at once, and the requirements do not say which error wins, so either sentinel is accepted for it.
func propFrameTotalExpect(rest []byte) propFrameTotalWant {
	switch {
	case len(rest) == 0:
		return propFrameTotalWant{kind: propFrameTotalEOF, consumed: 0, label: propFrameTotalReachEOF}
	case len(rest) < propFrameTotalHeaderLen:
		return propFrameTotalWant{kind: propFrameTotalCutHeader, consumed: len(rest), label: propFrameTotalReachCutHeader}
	}

	typ := FrameType(rest[0])
	length := binary.BigEndian.Uint32(rest[1:propFrameTotalHeaderLen])
	badType := !frameTestIsType(rest[0])
	tooLarge := length > MaxFrame
	if badType || tooLarge {
		w := propFrameTotalWant{kind: propFrameTotalRefused, consumed: propFrameTotalHeaderLen}
		if badType {
			w.oneOf = append(w.oneOf, ErrBadFrameType)
		}
		if tooLarge {
			w.oneOf = append(w.oneOf, ErrFrameTooLarge)
		}
		switch {
		case badType && !tooLarge:
			w.label = propFrameTotalReachBadType
		case tooLarge && !badType:
			w.label = propFrameTotalReachTooLarge
		}
		return w
	}

	// length is at most MaxFrame from here on, so the sums below cannot overflow.
	if len(rest) < propFrameTotalHeaderLen+int(length) {
		return propFrameTotalWant{kind: propFrameTotalCutPayload, consumed: len(rest), label: propFrameTotalReachCutBody}
	}
	end := propFrameTotalHeaderLen + int(length)
	return propFrameTotalWant{kind: propFrameTotalFrame, consumed: end, typ: typ, payload: rest[propFrameTotalHeaderLen:end]}
}

// propFrameTotalCheck reads data through ReadFrame from r, which must serve exactly the bytes of data in order, until the
// first error, and checks every call against propFrameTotalExpect. It checks, for each call: no panic; the number of bytes
// taken from r (counted by a countingReader, so the count is what ReadFrame really asked for); the error or the Frame; and,
// for a Frame, that its type and payload re-encode to exactly the consumed bytes, through the oracle encoder frameEncode
// and through WriteFrame. It records reach labels on tr when tr is not nil.
//
// Every t.Fatalf is followed by a return, so a reporter whose Fatalf does not stop the caller works too.
func propFrameTotalCheck(t propFrameTotalReporter, tr *reachTracker, data []byte, r io.Reader) {
	t.Helper()
	cr := newCountingReader(r)
	pos, frames := 0, 0
	for {
		want := propFrameTotalExpect(data[pos:])
		before := cr.n
		ft, payload, err := propFrameTotalRead(t, cr, data, pos)
		consumed := cr.n - before
		at := fmt.Sprintf("at offset %d of the %d-byte input, next bytes %s", pos, len(data), propFrameTotalShow(data[pos:]))

		if consumed != want.consumed {
			t.Fatalf("ReadFrame took %d bytes from the reader, want %d, %s (result: type %q, %d-byte payload, error %v)",
				consumed, want.consumed, at, byte(ft), len(payload), err)
			return
		}

		switch want.kind {
		case propFrameTotalFrame:
			if err != nil {
				t.Fatalf("ReadFrame = %v, want a Frame of type %q with a %d-byte payload, %s", err, byte(want.typ), len(want.payload), at)
				return
			}
			if ft != want.typ || !bytes.Equal(payload, want.payload) {
				t.Fatalf("ReadFrame = type %q with %d payload bytes, want type %q with %d payload bytes, %s",
					byte(ft), len(payload), byte(want.typ), len(want.payload), at)
				return
			}
			// Self-consistency: what ReadFrame returned encodes back to the bytes it consumed.
			got := data[pos : pos+consumed]
			if enc := frameEncode(ft, payload); !bytes.Equal(enc, got) {
				t.Fatalf("the Frame re-encodes to %s through the oracle encoder, but ReadFrame consumed %s, %s",
					propFrameTotalShow(enc), propFrameTotalShow(got), at)
				return
			}
			w := &spyWriter{}
			if werr := WriteFrame(w, ft, payload); werr != nil {
				t.Fatalf("WriteFrame refused the Frame that ReadFrame returned (type %q, %d-byte payload): %v, %s",
					byte(ft), len(payload), werr, at)
				return
			}
			if enc := w.joined(); !bytes.Equal(enc, got) {
				t.Fatalf("the Frame re-encodes to %s through WriteFrame, but ReadFrame consumed %s, %s",
					propFrameTotalShow(enc), propFrameTotalShow(got), at)
				return
			}
			pos += consumed
			frames++
			if len(payload) == 0 {
				frameSeen(tr, frameReachEmptyPayload)
			}
			if frames >= 2 {
				frameSeen(tr, frameReachSeq2)
			}
			continue // the next call; the input is not over until an error says so

		case propFrameTotalEOF:
			// Requirement 4 criterion 1: io.EOF itself, and only here.
			if err != io.EOF {
				t.Fatalf("ReadFrame = %v at a Clean_Boundary with no byte left, want io.EOF itself, %s", err, at)
				return
			}

		case propFrameTotalCutHeader, propFrameTotalCutPayload:
			// Requirement 4 criteria 2 and 3: io.ErrUnexpectedEOF, never io.EOF.
			if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
				t.Fatalf("ReadFrame = %v for a cut Frame, want an error for which errors.Is(err, io.ErrUnexpectedEOF) is true and errors.Is(err, io.EOF) is false, %s", err, at)
				return
			}

		case propFrameTotalRefused:
			// Requirement 4 criteria 4 and 5, decided after exactly 5 bytes (checked above).
			if !propFrameTotalWrapsOneOf(err, want.oneOf) {
				t.Fatalf("ReadFrame = %v, want an error that wraps one of %v, %s", err, want.oneOf, at)
				return
			}

		default:
			t.Fatalf("propFrameTotalCheck: unknown outcome kind %d", want.kind)
			return
		}

		// Every outcome other than a Frame ends the run: what a reader does after an error is not specified.
		if err != nil && errors.Is(err, io.EOF) && want.kind != propFrameTotalEOF {
			t.Fatalf("ReadFrame = %v, which matches io.EOF away from a Clean_Boundary, %s", err, at)
			return
		}
		if want.label != "" {
			frameSeen(tr, want.label)
		}
		return
	}
}

// propFrameTotalRead calls ReadFrame and turns a panic into a test failure that names the input.
func propFrameTotalRead(t propFrameTotalReporter, r io.Reader, data []byte, pos int) (ft FrameType, payload []byte, err error) {
	t.Helper()
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("ReadFrame panicked at offset %d of the %d-byte input, next bytes %s: %v", pos, len(data), propFrameTotalShow(data[pos:]), p)
		}
	}()
	return ReadFrame(r)
}

// propFrameTotalWrapsOneOf reports whether errors.Is(err, e) holds for at least one e.
func propFrameTotalWrapsOneOf(err error, targets []error) bool {
	for _, e := range targets {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// propFrameTotalShow renders the start of b for a failure message, quoted so that no raw control byte reaches the log.
func propFrameTotalShow(b []byte) string {
	const limit = 24
	if len(b) <= limit {
		return fmt.Sprintf("%q", b)
	}
	return fmt.Sprintf("%q... (%d bytes)", b[:limit], len(b))
}

// propFrameTotalLengths are the declared lengths that matter: the edges of the range, the edges of MaxFrame, and the
// edges of a 32-bit field. Lengths at and above MaxFrame make ReadFrame allocate up to MaxFrame bytes for a valid type, so
// the generator keeps them to a small share of the draws.
var propFrameTotalLengths = []uint32{
	0, 1, 2, 3, 255, 256, 65535, 65536,
	MaxFrame - 1, MaxFrame, MaxFrame + 1, MaxFrame + 2,
	1 << 24, 1<<31 - 1, 1 << 31, 1<<32 - 1,
}

// propFrameTotalGenInput draws a byte string that ReadFrame must survive. It is built from at most one well-formed
// sequence and 0 to 3 segments (see propFrameTotalGenSegment), and a third of the strings are then cut at a random offset.
// It passes no tracker to the generators it uses: the labels come from propFrameTotalCheck, from what the run reached.
func propFrameTotalGenInput() *rapid.Generator[[]byte] {
	seq := genFrameSeq(nil)
	seg := propFrameTotalGenSegment()
	return rapid.Custom(func(t *rapid.T) []byte {
		data := []byte{}
		if rapid.Bool().Draw(t, "starts with a well-formed sequence") {
			data = frameEncodeSeq(seq.Draw(t, "sequence"))
		}
		for range rapid.IntRange(0, 3).Draw(t, "segments") {
			data = append(data, seg.Draw(t, "segment")...)
		}
		if rapid.IntRange(0, 2).Draw(t, "cut class") == 0 {
			data = data[:rapid.IntRange(0, len(data)).Draw(t, "cut offset")]
		}
		return data
	})
}

// propFrameTotalGenSegment draws one piece of an input: a well-formed Frame (a third of the draws); a header with a valid
// type, a length from propFrameTotalLengths or a random one, and a body of 0 to 40 bytes, or for a small length 0 to 2
// bytes more than it declares; the same with a type byte that is not a Frame_Type; raw bytes; or the first 1 to 4 bytes of a
// header.
func propFrameTotalGenSegment() *rapid.Generator[[]byte] {
	item := genFrameItem(nil)
	validType, badType := genFrameType(), genFrameBadType()
	anyLength := rapid.OneOf(rapid.SampledFrom(propFrameTotalLengths), rapid.Uint32())
	smallOrAnyLength := rapid.OneOf(rapid.Uint32Range(0, 300), anyLength)

	withBody := func(t *rapid.T, typ FrameType, length uint32) []byte {
		n := rapid.IntRange(0, 40).Draw(t, "body length")
		if length <= 40 {
			n = rapid.IntRange(0, int(length)+2).Draw(t, "body length near the declared length")
		}
		body := rapid.SliceOfN(rapid.Byte(), n, n).Draw(t, "body")
		return append(frameEncodeHeader(typ, length), body...)
	}

	return rapid.Custom(func(t *rapid.T) []byte {
		switch rapid.IntRange(0, 5).Draw(t, "segment kind") {
		case 0, 1:
			it := item.Draw(t, "frame")
			return frameEncode(it.typ, it.payload)
		case 2:
			return withBody(t, validType.Draw(t, "valid type"), anyLength.Draw(t, "declared length"))
		case 3:
			return withBody(t, badType.Draw(t, "invalid type"), smallOrAnyLength.Draw(t, "declared length"))
		case 4:
			return rapid.SliceOfN(rapid.Byte(), 0, 32).Draw(t, "raw bytes")
		default:
			hdr := frameEncodeHeader(validType.Draw(t, "valid type"), smallOrAnyLength.Draw(t, "declared length"))
			return hdr[:rapid.IntRange(1, 4).Draw(t, "header bytes kept")]
		}
	})
}

// ---- tests of the check itself ----

// propFrameTotalFake records what propFrameTotalCheck reports. Fatalf stops the check the way testing.T does, by a panic
// that propFrameTotalRun recovers.
type propFrameTotalFake struct{ msgs []string }

type propFrameTotalStop struct{}

func (f *propFrameTotalFake) Helper() {}

func (f *propFrameTotalFake) Fatalf(format string, args ...any) {
	f.msgs = append(f.msgs, fmt.Sprintf(format, args...))
	panic(propFrameTotalStop{})
}

// propFrameTotalRun runs propFrameTotalCheck against a fake reporter and returns what it reported.
func propFrameTotalRun(data []byte, r io.Reader) (msgs []string) {
	var f propFrameTotalFake
	defer func() {
		if p := recover(); p != nil {
			if _, ok := p.(propFrameTotalStop); !ok {
				panic(p)
			}
		}
		msgs = f.msgs
	}()
	propFrameTotalCheck(&f, nil, data, r)
	return nil
}

// TestPropFrameTotalCheckAgreesWithReadFrame feeds the check inputs that ReadFrame handles correctly, one for each outcome
// of the oracle, and expects no report.
func TestPropFrameTotalCheckAgreesWithReadFrame(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty input", nil},
		{"one Frame", frameEncode('R', []byte("abc"))},
		{"sequence with empty payloads", frameEncodeSeq([]frameItem{{'R', []byte("abc")}, {'S', nil}, {'F', bytes.Repeat([]byte{7}, 4096)}, {'T', nil}})},
		{"zero-length Frame", []byte("R\x00\x00\x00\x00")},
		{"Frame then header cut after 1 byte", append(frameEncode('R', []byte("x")), 'S')},
		{"header cut after 1 byte", []byte("R")},
		{"header cut after 2 bytes", []byte("R\x00")},
		{"header cut after 3 bytes", []byte("R\x00\x00")},
		{"header cut after 4 bytes", []byte("R\x00\x00\x00")},
		{"payload cut short", []byte("R\x00\x00\x00\x03ab")},
		{"declared payload with none sent", []byte("R\x00\x00\x00\x03")},
		{"MaxFrame with no payload", frameEncodeHeader('R', MaxFrame)},
		{"MaxFrame plus 1", frameEncodeHeader('R', MaxFrame+1)},
		{"4,294,967,295", frameEncodeHeader('R', 0xFFFFFFFF)},
		{"type byte that is not a Frame_Type", frameEncodeHeader('Q', 0)},
		{"bad type and oversize length together", frameEncodeHeader('Q', 0xFFFFFFFF)},
		{"bytes after a refused header", append(frameEncodeHeader('R', MaxFrame+1), "tail"...)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			whole := propFrameTotalRun(tc.data, bytes.NewReader(tc.data))
			singles := propFrameTotalRun(tc.data, &propFrameTotalOneByte{data: tc.data})
			if len(whole) != 0 || len(singles) != 0 {
				t.Fatalf("check reported %q (whole reads) and %q (one byte at a time) for input %s",
					whole, singles, propFrameTotalShow(tc.data))
			}
		})
	}
}

// propFrameTotalOneByte serves data one byte per Read.
type propFrameTotalOneByte struct {
	data []byte
	pos  int
}

func (r *propFrameTotalOneByte) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

// TestPropFrameTotalCheckCanFail makes the reader serve bytes that differ from the data the oracle works from, which is
// what a ReadFrame that misparses the stream looks like to the check. Each case must be reported, so a passing property
// is evidence and not an empty loop.
func TestPropFrameTotalCheckCanFail(t *testing.T) {
	tests := []struct {
		name   string
		data   []byte // what the oracle expects ReadFrame to find
		served []byte // what the reader really serves
	}{
		{"other type", []byte("R\x00\x00\x00\x01x"), []byte("S\x00\x00\x00\x01x")},
		{"other payload", []byte("R\x00\x00\x00\x01x"), []byte("R\x00\x00\x00\x01y")},
		{"other length", []byte("R\x00\x00\x00\x01x"), []byte("R\x00\x00\x00\x02xy")},
		{"extra Frame", []byte("R\x00\x00\x00\x00"), []byte("R\x00\x00\x00\x00S\x00\x00\x00\x00")},
		{"Frame missing", []byte("R\x00\x00\x00\x00S\x00\x00\x00\x00"), []byte("R\x00\x00\x00\x00")},
		{"ends early", []byte("R\x00\x00\x00\x03abc"), []byte("R\x00\x00\x00\x03ab")},
		{"ends inside the header", []byte("R\x00\x00\x00\x00"), []byte("R\x00")},
		{"nothing served", []byte("R\x00\x00\x00\x00"), nil},
		{"oversize length served as small", frameEncodeHeader('R', MaxFrame+1), []byte("R\x00\x00\x00\x00")},
		{"bad type served as valid", frameEncodeHeader('Q', 0), []byte("R\x00\x00\x00\x00")},
		{"bytes served where none are expected", nil, []byte("R\x00\x00\x00\x00")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if msgs := propFrameTotalRun(tc.data, bytes.NewReader(tc.served)); len(msgs) != 1 {
				t.Fatalf("check reported %q for data %s read from %s, want exactly one report",
					msgs, propFrameTotalShow(tc.data), propFrameTotalShow(tc.served))
			}
		})
	}
}
