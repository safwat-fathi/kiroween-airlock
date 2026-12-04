package proto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

// Example and IF tests for WriteFrame, ReadFrame and the Frame_Type set (Requirements 3 and 4; Requirement 16
// criteria 3 and 4). The rapid properties for the same functions live in prop_frame_*_test.go.
//
// Every expected byte string comes from the oracle encoder in gen_frame_test.go (frameEncode, frameEncodeHeader), which
// does not call WriteFrame. Every ReadFrame test runs the code under test over a reader that records how many bytes were
// taken (countingReader) and that reports an error to the test when asked for a byte past the limit that the rule being
// tested allows (failAfterReader), so a reader that reads ahead fails here and not only in a property.
//
// Helpers in this file start with frameEx.

// frameExLengths are the payload lengths that Requirement 16 criterion 4 names.
var frameExLengths = []struct {
	name string
	n    int
}{
	{"0", 0},
	{"1", 1},
	{"MaxFrame-1", MaxFrame - 1},
	{"MaxFrame", MaxFrame},
	{"MaxFrame+1", MaxFrame + 1},
}

// frameExBigPayload holds MaxFrame+1 bytes with a repeating, non-constant pattern. Tests slice it, so no test builds a
// second large buffer. Nobody changes it.
var frameExBigPayload = frameExPattern(MaxFrame + 1)

func frameExPattern(n int) []byte {
	p := make([]byte, n)
	for i := range p {
		p[i] = byte(i % 251)
	}
	return p
}

// frameExSentinel follows the Frame in the reader of a ReadFrame test. ReadFrame must leave every one of these bytes
// unread.
var frameExSentinel = []byte("SENTINEL: not part of the frame")

// frameExDescribe says where two byte strings differ without printing them, because some are 1 MiB.
func frameExDescribe(got, want []byte) string {
	if len(got) != len(want) {
		return fmt.Sprintf("length %d, want %d", len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			return fmt.Sprintf("byte %d is 0x%02x, want 0x%02x", i, got[i], want[i])
		}
	}
	return "equal"
}

// frameExWriterFunc is an io.Writer made of a function, for the writers that spyWriter cannot imitate.
type frameExWriterFunc func(p []byte) (int, error)

func (f frameExWriterFunc) Write(p []byte) (int, error) { return f(p) }

// frameExResult is what one ReadFrame call did.
type frameExResult struct {
	typ      FrameType
	payload  []byte
	err      error
	consumed int    // bytes that ReadFrame took from the reader
	rest     []byte // bytes ReadFrame left in the reader
}

// frameExRead calls ReadFrame once over data. limit is the most that the rule under test lets ReadFrame ask for: a read
// that would go past it is reported to t and refused. wrap, when not nil, wraps the reader that ReadFrame sees (for
// example iotest.OneByteReader), inside the byte counter and outside the limit check.
func frameExRead(t *testing.T, data []byte, limit int, wrap func(io.Reader) io.Reader) frameExResult {
	t.Helper()
	br := bytes.NewReader(data)
	var src io.Reader = newFailAfterReader(t, br, limit)
	if wrap != nil {
		src = wrap(src)
	}
	cr := newCountingReader(src)
	typ, payload, err := ReadFrame(cr)
	rest, rerr := io.ReadAll(br)
	if rerr != nil {
		t.Fatalf("reading what ReadFrame left: %v", rerr)
	}
	if cr.n+len(rest) != len(data) {
		t.Fatalf("test bug: ReadFrame took %d bytes and %d are left, but the input has %d", cr.n, len(rest), len(data))
	}
	return frameExResult{typ: typ, payload: payload, err: err, consumed: cr.n, rest: rest}
}

// frameExRequireCut fails t unless err is a cut frame: it matches io.ErrUnexpectedEOF and does not match io.EOF
// (Requirement 4 criteria 2 and 3).
func frameExRequireCut(t *testing.T, err error) {
	t.Helper()
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("err = %v, want one that matches io.ErrUnexpectedEOF", err)
	}
	if err == io.EOF || errors.Is(err, io.EOF) {
		t.Errorf("err = %v matches io.EOF; a cut frame must not read as a clean end", err)
	}
}

// frameExReaders are the two ways that the cut-header tests feed bytes: all at once, and one byte per Read call.
var frameExReaders = []struct {
	name string
	wrap func(io.Reader) io.Reader
}{
	{"whole reads", nil},
	{"one byte per read", iotest.OneByteReader},
}

// ---- Frame_Type set (Requirement 3 criterion 1) ----

func TestFrameTypeSetHasExactlyThirteenMembers(t *testing.T) {
	const letters = "RSIZWOEXCAYTF" // written out from Requirement 3 criterion 1, not taken from frame.go
	if len(letters) != 13 {
		t.Fatalf("test bug: %d letters, want 13", len(letters))
	}
	valid := 0
	for b := range 256 {
		want := strings.IndexByte(letters, byte(b)) >= 0
		got := FrameType(b).Valid()
		if got != want {
			t.Errorf("FrameType(0x%02x).Valid() = %v, want %v", b, got, want)
		}
		if got {
			valid++
		}
	}
	if valid != 13 {
		t.Errorf("%d byte values are Frame_Types, want exactly 13", valid)
	}
}

// ---- WriteFrame ----

// TestWriteFrameAtPayloadLengths covers payload lengths 0, 1, MaxFrame-1, MaxFrame and MaxFrame+1. Each success makes
// exactly one Write call that carries the whole Frame (Requirement 3 criterion 2). MaxFrame+1 is refused with
// ErrFrameTooLarge and no Write (criterion 4).
func TestWriteFrameAtPayloadLengths(t *testing.T) {
	for i, tc := range frameExLengths {
		typ := frameTestTypes[i]
		t.Run(tc.name, func(t *testing.T) {
			payload := frameExBigPayload[:tc.n]
			w := &spyWriter{}
			err := WriteFrame(w, typ, payload)

			if tc.n > MaxFrame {
				if !errors.Is(err, ErrFrameTooLarge) {
					t.Errorf("err = %v, want one that matches ErrFrameTooLarge", err)
				}
				if errors.Is(err, ErrBadFrameType) {
					t.Errorf("err = %v matches ErrBadFrameType for a valid type", err)
				}
				if got := w.numCalls(); got != 0 {
					t.Errorf("%d Write calls for an oversize payload, want 0", got)
				}
				return
			}

			if err != nil {
				t.Fatalf("WriteFrame: %v", err)
			}
			calls := w.snapshot()
			if len(calls) != 1 {
				t.Fatalf("%d Write calls, want exactly 1", len(calls))
			}
			if want := frameEncode(typ, payload); !bytes.Equal(calls[0], want) {
				t.Fatalf("written bytes differ from the oracle: %s", frameExDescribe(calls[0], want))
			}
		})
	}
}

// TestWriteFrameAcceptsEveryFrameType writes one empty and one small Frame of each of the 13 types.
func TestWriteFrameAcceptsEveryFrameType(t *testing.T) {
	for _, typ := range frameTestTypes {
		for _, payload := range [][]byte{nil, []byte("abc")} {
			w := &spyWriter{}
			if err := WriteFrame(w, typ, payload); err != nil {
				t.Errorf("WriteFrame(%q, %q): %v", byte(typ), payload, err)
				continue
			}
			calls := w.snapshot()
			if len(calls) != 1 {
				t.Errorf("type %q, payload %q: %d Write calls, want exactly 1", byte(typ), payload, len(calls))
				continue
			}
			if want := frameEncode(typ, payload); !bytes.Equal(calls[0], want) {
				t.Errorf("type %q, payload %q: wrote %q, want %q", byte(typ), payload, calls[0], want)
			}
		}
	}
}

// TestWriteFrameRejectsBadType covers each of the 243 byte values that are not Frame_Types (Requirement 3 criterion 5):
// ErrBadFrameType and no Write call, so no byte reaches the writer.
func TestWriteFrameRejectsBadType(t *testing.T) {
	if len(frameTestBadTypes) != 243 {
		t.Fatalf("test bug: %d non-types, want 243", len(frameTestBadTypes))
	}
	for _, typ := range frameTestBadTypes {
		for _, payload := range [][]byte{nil, []byte("abc")} {
			w := &spyWriter{}
			err := WriteFrame(w, typ, payload)
			if !errors.Is(err, ErrBadFrameType) {
				t.Errorf("type 0x%02x, payload %q: err = %v, want one that matches ErrBadFrameType", byte(typ), payload, err)
			}
			if errors.Is(err, ErrFrameTooLarge) {
				t.Errorf("type 0x%02x: err = %v matches ErrFrameTooLarge for a small payload", byte(typ), err)
			}
			if got := w.numCalls(); got != 0 {
				t.Errorf("type 0x%02x, payload %q: %d Write calls, want 0", byte(typ), payload, got)
			}
		}
	}
}

// TestWriteFrameRejectsOversizeForEveryType refuses a payload of MaxFrame+1 for each of the 13 types, with no Write
// (Requirement 3 criterion 4).
func TestWriteFrameRejectsOversizeForEveryType(t *testing.T) {
	for _, typ := range frameTestTypes {
		w := &spyWriter{}
		err := WriteFrame(w, typ, frameExBigPayload)
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Errorf("type %q: err = %v, want one that matches ErrFrameTooLarge", byte(typ), err)
		}
		if got := w.numCalls(); got != 0 {
			t.Errorf("type %q: %d Write calls, want 0", byte(typ), got)
		}
	}
}

// TestWriteFrameWrapsUnderlyingError checks that an error from the underlying Write comes back wrapped with %w
// (Requirement 3 criterion 6), and that WriteFrame made one attempt with the whole Frame and did not try again.
func TestWriteFrameWrapsUnderlyingError(t *testing.T) {
	boom := errors.New("boom: the connection is gone")
	payload := []byte("abc")
	want := frameEncode('R', payload)

	tests := []struct {
		name string
		w    func(calls *[][]byte) io.Writer
	}{
		{"writes 0 bytes and fails", func(calls *[][]byte) io.Writer {
			return frameExWriterFunc(func(p []byte) (int, error) {
				*calls = append(*calls, bytes.Clone(p))
				return 0, boom
			})
		}},
		{"writes part of the Frame and fails", func(calls *[][]byte) io.Writer {
			return frameExWriterFunc(func(p []byte) (int, error) {
				*calls = append(*calls, bytes.Clone(p))
				return 3, boom
			})
		}},
		{"writes the whole Frame and fails", func(calls *[][]byte) io.Writer {
			return frameExWriterFunc(func(p []byte) (int, error) {
				*calls = append(*calls, bytes.Clone(p))
				return len(p), boom
			})
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var calls [][]byte
			err := WriteFrame(tc.w(&calls), 'R', payload)
			if !errors.Is(err, boom) {
				t.Fatalf("err = %v, want one that matches the writer's error", err)
			}
			if err == boom || errors.Unwrap(err) == nil {
				t.Errorf("err = %v is not a wrapper (%%w) around the writer's error", err)
			}
			if errors.Is(err, ErrBadFrameType) || errors.Is(err, ErrFrameTooLarge) {
				t.Errorf("err = %v matches a validation sentinel", err)
			}
			if len(calls) != 1 {
				t.Fatalf("%d Write calls, want exactly 1 (no retry after an error)", len(calls))
			}
			if !bytes.Equal(calls[0], want) {
				t.Errorf("Write got %q, want the whole Frame %q", calls[0], want)
			}
		})
	}

	// The same through spyWriter, which also covers the largest Frame.
	for _, n := range []int{0, MaxFrame} {
		w := &spyWriter{err: boom}
		err := WriteFrame(w, 'S', frameExBigPayload[:n])
		if !errors.Is(err, boom) || errors.Unwrap(err) == nil {
			t.Errorf("payload of %d bytes: err = %v, want a %%w wrapper around the writer's error", n, err)
		}
		if got := w.numCalls(); got != 1 {
			t.Errorf("payload of %d bytes: %d Write calls, want exactly 1", n, got)
		}
	}
}

// TestWriteFrameShortWrite checks that a Write that reports fewer bytes than offered and a nil error gives an error that
// matches io.ErrShortWrite (Requirement 3 criterion 6), and that WriteFrame does not write the rest in a second call.
func TestWriteFrameShortWrite(t *testing.T) {
	tests := []struct {
		name    string
		n       int // payload length
		shortBy int // bytes the writer leaves out
	}{
		{"header only, 1 byte short", 0, 1},
		{"small payload, 1 byte short", 3, 1},
		{"small payload, nothing written", 3, 1 << 30},
		{"MaxFrame, 1 byte short", MaxFrame, 1},
		{"MaxFrame, only the header written", MaxFrame, MaxFrame},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := frameExBigPayload[:tc.n]
			w := &spyWriter{shortBy: tc.shortBy}
			err := WriteFrame(w, 'W', payload)
			if !errors.Is(err, io.ErrShortWrite) {
				t.Fatalf("err = %v, want one that matches io.ErrShortWrite", err)
			}
			calls := w.snapshot()
			if len(calls) != 1 {
				t.Fatalf("%d Write calls, want exactly 1 (no second write of the rest)", len(calls))
			}
			if want := frameEncode('W', payload); !bytes.Equal(calls[0], want) {
				t.Errorf("Write got a different Frame: %s", frameExDescribe(calls[0], want))
			}
		})
	}
}

// ---- ReadFrame ----

// TestReadFrameAtPayloadLengths covers declared payload lengths 0, 1, MaxFrame-1, MaxFrame and MaxFrame+1, each Frame
// followed by sentinel bytes. A valid Frame consumes exactly 5 plus its length and leaves the sentinel unread
// (Requirement 4 criterion 6). A declared MaxFrame+1 is refused after the 5 header bytes (criterion 4), although the
// whole payload follows it.
func TestReadFrameAtPayloadLengths(t *testing.T) {
	for i, tc := range frameExLengths {
		typ := frameTestTypes[len(frameTestTypes)-1-i]
		t.Run(tc.name, func(t *testing.T) {
			payload := frameExBigPayload[:tc.n]

			if tc.n > MaxFrame {
				data := append(frameEncode(typ, payload), frameExSentinel...)
				res := frameExRead(t, data, frameHeaderLen, nil)
				if !errors.Is(res.err, ErrFrameTooLarge) {
					t.Errorf("err = %v, want one that matches ErrFrameTooLarge", res.err)
				}
				if res.consumed != frameHeaderLen {
					t.Errorf("consumed %d bytes, want only the %d header bytes", res.consumed, frameHeaderLen)
				}
				return
			}

			data := append(frameEncode(typ, payload), frameExSentinel...)
			res := frameExRead(t, data, frameHeaderLen+tc.n, nil)
			if res.err != nil {
				t.Fatalf("ReadFrame: %v", res.err)
			}
			if res.typ != typ {
				t.Errorf("type = %q, want %q", byte(res.typ), byte(typ))
			}
			if len(res.payload) != tc.n || !bytes.Equal(res.payload, payload) {
				t.Errorf("payload differs: %s", frameExDescribe(res.payload, payload))
			}
			if want := frameHeaderLen + tc.n; res.consumed != want {
				t.Errorf("consumed %d bytes, want exactly %d", res.consumed, want)
			}
			if !bytes.Equal(res.rest, frameExSentinel) {
				t.Errorf("%d bytes left, want exactly the %d sentinel bytes", len(res.rest), len(frameExSentinel))
			}
		})
	}
}

// TestReadFrameAcceptsEveryFrameType reads one Frame of each of the 13 types.
func TestReadFrameAcceptsEveryFrameType(t *testing.T) {
	payload := []byte("abc")
	for _, typ := range frameTestTypes {
		data := append(frameEncode(typ, payload), frameExSentinel...)
		res := frameExRead(t, data, frameHeaderLen+len(payload), nil)
		if res.err != nil || res.typ != typ || !bytes.Equal(res.payload, payload) {
			t.Errorf("type %q: got type %q, payload %q, err %v", byte(typ), byte(res.typ), res.payload, res.err)
		}
		if res.consumed != frameHeaderLen+len(payload) {
			t.Errorf("type %q: consumed %d bytes, want %d", byte(typ), res.consumed, frameHeaderLen+len(payload))
		}
	}
}

// TestReadFrameEmptyInput checks that end of input before any header byte is io.EOF itself, the one clean end
// (Requirement 4 criterion 1).
func TestReadFrameEmptyInput(t *testing.T) {
	for _, rd := range frameExReaders {
		t.Run(rd.name, func(t *testing.T) {
			res := frameExRead(t, nil, frameHeaderLen, rd.wrap)
			if res.err != io.EOF {
				t.Errorf("err = %v, want io.EOF itself", res.err)
			}
			if res.consumed != 0 {
				t.Errorf("consumed %d bytes of an empty input", res.consumed)
			}
		})
	}
}

// TestReadFrameCutHeader cuts a valid Frame after 1, 2, 3 and 4 header bytes (Requirement 4 criterion 2): the error
// matches io.ErrUnexpectedEOF and never io.EOF.
func TestReadFrameCutHeader(t *testing.T) {
	full := frameEncode('R', []byte("abc"))
	for _, rd := range frameExReaders {
		for k := 1; k <= 4; k++ {
			t.Run(fmt.Sprintf("%s, cut after %d", rd.name, k), func(t *testing.T) {
				res := frameExRead(t, full[:k], frameHeaderLen, rd.wrap)
				frameExRequireCut(t, res.err)
				if res.consumed != k {
					t.Errorf("consumed %d bytes of %d", res.consumed, k)
				}
			})
		}
	}
}

// TestReadFrameCutPayload covers a complete header followed by too few payload bytes, including none at all
// (Requirement 4 criterion 3): io.ErrUnexpectedEOF and never io.EOF.
func TestReadFrameCutPayload(t *testing.T) {
	tests := []struct {
		name     string
		declared int
		have     int
	}{
		{"declared 1, no payload byte", 1, 0},
		{"declared 3, no payload byte", 3, 0},
		{"declared 3, 1 byte", 3, 1},
		{"declared 3, 2 bytes", 3, 2},
		{"declared MaxFrame, no payload byte", MaxFrame, 0},
		{"declared MaxFrame, MaxFrame-1 bytes", MaxFrame, MaxFrame - 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := append(frameEncodeHeader('S', uint32(tc.declared)), frameExBigPayload[:tc.have]...)
			res := frameExRead(t, data, frameHeaderLen+tc.declared, nil)
			frameExRequireCut(t, res.err)
			if want := frameHeaderLen + tc.have; res.consumed != want {
				t.Errorf("consumed %d bytes, want the %d that exist", res.consumed, want)
			}
		})
	}
}

// TestReadFrameRefusesOversizeLength covers declared lengths 4,294,967,295 and MaxFrame+1 (Requirement 4 criterion 4):
// ErrFrameTooLarge after the 5 header bytes, with no payload byte read.
func TestReadFrameRefusesOversizeLength(t *testing.T) {
	following := bytes.Repeat([]byte{0xEE}, 16)
	tests := []struct {
		name     string
		declared uint32
	}{
		{"4294967295", 0xFFFFFFFF},
		{"2147483648", 1 << 31},
		{"MaxFrame+1", MaxFrame + 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			data := append(frameEncodeHeader('R', tc.declared), following...)
			res := frameExRead(t, data, frameHeaderLen, nil)
			if !errors.Is(res.err, ErrFrameTooLarge) {
				t.Errorf("err = %v, want one that matches ErrFrameTooLarge", res.err)
			}
			if errors.Is(res.err, ErrBadFrameType) {
				t.Errorf("err = %v matches ErrBadFrameType for a valid type", res.err)
			}
			if res.consumed != frameHeaderLen {
				t.Errorf("consumed %d bytes, want only the %d header bytes", res.consumed, frameHeaderLen)
			}
			if !bytes.Equal(res.rest, following) {
				t.Errorf("%d bytes left, want all %d bytes after the header", len(res.rest), len(following))
			}
		})
	}
}

// TestReadFrameRefusesBadType covers each of the 243 byte values that are not Frame_Types (Requirement 4 criterion 5):
// ErrBadFrameType after the 5 header bytes, with no payload byte read, although a complete payload follows.
func TestReadFrameRefusesBadType(t *testing.T) {
	payload := []byte("abc")
	for _, typ := range frameTestBadTypes {
		data := append(frameEncode(typ, payload), frameExSentinel...)
		res := frameExRead(t, data, frameHeaderLen, nil)
		if !errors.Is(res.err, ErrBadFrameType) {
			t.Errorf("type 0x%02x: err = %v, want one that matches ErrBadFrameType", byte(typ), res.err)
		}
		if errors.Is(res.err, ErrFrameTooLarge) {
			t.Errorf("type 0x%02x: err = %v matches ErrFrameTooLarge for a small length", byte(typ), res.err)
		}
		if res.consumed != frameHeaderLen {
			t.Errorf("type 0x%02x: consumed %d bytes, want only the %d header bytes", byte(typ), res.consumed, frameHeaderLen)
		}
	}
}

// TestReadFrameWrapsReaderError checks that an error from the underlying reader other than io.EOF comes back wrapped with
// %w and never matches io.EOF, wherever in the Frame it strikes (Requirement 4 criterion 7). The last two rows are a
// reader that ends with an error that wraps io.EOF in the middle of a Frame: that is a cut Frame, so the result must
// match io.ErrUnexpectedEOF and not io.EOF (criteria 2 and 3).
func TestReadFrameWrapsReaderError(t *testing.T) {
	boom := errors.New("boom: the connection is gone")
	wrappedEOF := fmt.Errorf("conn: %w", io.EOF)
	hdr := frameEncodeHeader('R', 3)
	then := func(prefix []byte, err error) io.Reader {
		return io.MultiReader(bytes.NewReader(prefix), iotest.ErrReader(err))
	}

	tests := []struct {
		name string
		r    io.Reader
		want error // what errors.Is must find
	}{
		{"before any byte", iotest.ErrReader(boom), boom},
		{"after 2 header bytes", then(hdr[:2], boom), boom},
		{"after the header", then(hdr, boom), boom},
		{"after 1 payload byte", then(append(bytes.Clone(hdr), 'a'), boom), boom},
		{"wrapped io.EOF after 2 header bytes", then(hdr[:2], wrappedEOF), io.ErrUnexpectedEOF},
		{"wrapped io.EOF after 1 payload byte", then(append(bytes.Clone(hdr), 'a'), wrappedEOF), io.ErrUnexpectedEOF},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := ReadFrame(tc.r)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want one that matches %v", err, tc.want)
			}
			if err == io.EOF || errors.Is(err, io.EOF) {
				t.Errorf("err = %v matches io.EOF", err)
			}
			if tc.want == boom && (err == boom || errors.Unwrap(err) == nil) {
				t.Errorf("err = %v is not a wrapper (%%w) around the reader's error", err)
			}
		})
	}
}
