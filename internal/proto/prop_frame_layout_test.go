package proto

import (
	"bytes"
	"encoding/binary"
	"testing"

	"pgregory.net/rapid"
)

// Labels that TestPropFrameLayout requires on top of frameReachEmptyPayload (Requirement 16 criterion 5 asks for the
// empty payload; the other two make sure the run covers both a length that fits in one byte and one that does not, so a
// length written little-endian or truncated to its low byte cannot pass).
const (
	propFrameLayoutReachNonEmpty = "non-empty payload"
	propFrameLayoutReachWide     = "payload longer than 255 bytes"
)

// propFrameLayoutReporter is the part of testing.TB that propFrameLayoutCheck uses. *testing.T and *rapid.T satisfy it.
type propFrameLayoutReporter interface {
	Helper()
	Fatalf(format string, args ...any)
}

// Feature: proto, Property 2: Frame layout. For any FrameType and any payload of 0 to 4,096 bytes, the bytes WriteFrame
// writes are the type byte, the payload length as a 4-byte big-endian unsigned integer, then the payload, written in
// exactly one Write call.
//
// The expected bytes come from the oracle frameEncode in gen_frame_test.go and from encoding/binary, neither of which
// calls WriteFrame or shares code with frame.go.
//
// **Validates: Requirements 3.2, 3.3**
func TestPropFrameLayout(t *testing.T) {
	var tr reachTracker
	typ := genFrameType()
	payload := genFramePayload(&tr)
	rapid.Check(t, func(rt *rapid.T) {
		ft := typ.Draw(rt, "frame type")
		p := payload.Draw(rt, "payload")
		propFrameLayoutCheck(rt, &tr, ft, p)
	})
	tr.require(t, frameReachEmptyPayload, propFrameLayoutReachNonEmpty, propFrameLayoutReachWide)
}

// TestPropFrameLayoutEveryType runs the same check once for each of the 13 Frame_Types at lengths around the byte
// boundaries of the length field, because the random run is not certain to draw every type.
func TestPropFrameLayoutEveryType(t *testing.T) {
	for _, ft := range frameTestTypes {
		for _, n := range []int{0, 1, 255, 256, frameTestMaxPayload} {
			p := make([]byte, n)
			for i := range p {
				p[i] = byte(i*7 + 3)
			}
			propFrameLayoutCheck(t, nil, ft, p)
		}
	}
}

// propFrameLayoutCheck writes one Frame through a spyWriter and checks the number of Write calls, the return value and
// each part of the bytes written. It records reach labels on tr when tr is not nil.
func propFrameLayoutCheck(t propFrameLayoutReporter, tr *reachTracker, ft FrameType, payload []byte) {
	t.Helper()
	if len(payload) > 0 {
		frameSeen(tr, propFrameLayoutReachNonEmpty)
	}
	if len(payload) > 255 {
		frameSeen(tr, propFrameLayoutReachWide)
	}

	w := &spyWriter{}
	if err := WriteFrame(w, ft, payload); err != nil {
		t.Fatalf("WriteFrame(%q, %d-byte payload) = %v, want nil", byte(ft), len(payload), err)
	}

	// Requirement 3 criterion 2: exactly one Write call.
	calls := w.snapshot()
	if len(calls) != 1 {
		t.Fatalf("WriteFrame(%q, %d-byte payload) made %d Write calls, want exactly 1", byte(ft), len(payload), len(calls))
	}
	got := calls[0]

	// Requirement 3 criterion 3: type byte, 4-byte big-endian length, payload.
	if len(got) != 5+len(payload) {
		t.Fatalf("WriteFrame(%q, %d-byte payload) wrote %d bytes, want %d", byte(ft), len(payload), len(got), 5+len(payload))
	}
	if got[0] != byte(ft) {
		t.Fatalf("type byte = %q, want %q", got[0], byte(ft))
	}
	if n := binary.BigEndian.Uint32(got[1:5]); uint64(n) != uint64(len(payload)) {
		t.Fatalf("length field % x reads as %d big-endian, want %d", got[1:5], n, len(payload))
	}
	for i, b := range payload {
		if got[5+i] != b {
			t.Fatalf("payload byte %d = 0x%02x, want 0x%02x", i, got[5+i], b)
		}
	}
	if want := frameEncode(ft, payload); !bytes.Equal(got, want) {
		t.Fatalf("frame bytes differ from the oracle encoding: got header % x, want header % x", got[:5], want[:5])
	}
}
