package proto

import (
	"bytes"
	"errors"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 1: For any byte value, FrameType(b).Valid() returns true if and only if b is one of the 13
// bytes R, S, I, Z, W, O, E, X, C, A, Y, T, F, and this is the only fact both WriteFrame and ReadFrame use to accept or
// reject a type byte.
//
// **Validates: Requirements 3.1, 3.5, 4.5**
//
// The oracle is frameTestIsType, which reads the literal letters in gen_frame_test.go and not the table in frame.go.
// For every byte b the check compares four things against it: Valid, whether WriteFrame writes the Frame, and whether
// ReadFrame returns it. The payload is always one that WriteFrame accepts and the header always declares exactly that
// payload, so the type byte is the only thing that can make either function refuse the Frame.
//
// A byte has only 256 values, and a random run need not hit all 13 valid ones. TestPropFrameTypeEveryByte therefore
// runs the same check on every value, so dropping or adding a single type is caught on every run and not only on a
// lucky one.

// Labels for the cases the property must reach (Requirement 16 criterion 5 for requirement 4's properties).
const (
	propFrameTypeReachValid   = "valid Frame_Type"
	propFrameTypeReachInvalid = "byte that is not a Frame_Type"
	propFrameTypeReachNear    = "invalid byte one bit away from a Frame_Type"
)

// propFrameTypeHeaderLen is the Frame_Header length of Requirement 3.2, written here as a literal so that the check on how
// much ReadFrame consumed does not share a constant with frame.go.
const propFrameTypeHeaderLen = 5

// propFrameTypeReporter is the part of testing.TB that propFrameTypeCheck uses. *testing.T and *rapid.T satisfy it.
type propFrameTypeReporter interface {
	Helper()
	Fatalf(format string, args ...any)
}

// propFrameTypeCheck checks one byte value b against the oracle, using payload as the Frame payload.
func propFrameTypeCheck(t propFrameTypeReporter, b byte, payload []byte) {
	t.Helper()
	typ := FrameType(b)
	want := frameTestIsType(b)

	if got := typ.Valid(); got != want {
		t.Fatalf("FrameType(0x%02x).Valid() = %v, want %v", b, got, want)
	}

	// WriteFrame accepts the type exactly when it is a Frame_Type. A refusal happens before any Write call.
	var w spyWriter
	err := WriteFrame(&w, typ, payload)
	if want {
		if err != nil {
			t.Fatalf("WriteFrame refused the valid type 0x%02x (%q): %v", b, byte(b), err)
		}
		if n := w.numCalls(); n != 1 {
			t.Fatalf("WriteFrame of type 0x%02x made %d Write calls, want 1", b, n)
		}
		if got, wantBytes := w.joined(), frameEncode(typ, payload); !bytes.Equal(got, wantBytes) {
			t.Fatalf("WriteFrame of type 0x%02x wrote %x, want %x", b, got, wantBytes)
		}
	} else {
		if !errors.Is(err, ErrBadFrameType) {
			t.Fatalf("WriteFrame of the non-type 0x%02x returned %v, want ErrBadFrameType", b, err)
		}
		if n := w.numCalls(); n != 0 {
			t.Fatalf("WriteFrame of the non-type 0x%02x made %d Write calls, want 0", b, n)
		}
	}

	// ReadFrame accepts the same byte exactly when it is a Frame_Type, on a complete and well-formed Frame. A refusal
	// consumes the 5 header bytes and no payload byte.
	cr := newCountingReader(bytes.NewReader(frameEncode(typ, payload)))
	gotType, gotPayload, err := ReadFrame(cr)
	if want {
		if err != nil {
			t.Fatalf("ReadFrame refused the valid type 0x%02x (%q): %v", b, byte(b), err)
		}
		if gotType != typ || !bytes.Equal(gotPayload, payload) {
			t.Fatalf("ReadFrame returned type 0x%02x and %d payload bytes, want 0x%02x and %d", byte(gotType), len(gotPayload), b, len(payload))
		}
	} else {
		if !errors.Is(err, ErrBadFrameType) {
			t.Fatalf("ReadFrame of the non-type 0x%02x returned %v, want ErrBadFrameType", b, err)
		}
		if cr.n != propFrameTypeHeaderLen {
			t.Fatalf("ReadFrame of the non-type 0x%02x consumed %d bytes, want only the %d header bytes", b, cr.n, propFrameTypeHeaderLen)
		}
	}
}

// propFrameTypeGen draws a type byte. A quarter of the draws are a Frame_Type, a quarter a byte that is not one, a quarter
// a Frame_Type with one bit flipped (which includes the lower-case letters and the neighbours of each letter, the places
// where a range check or an off-by-one would go wrong), and a quarter any byte. It records the labels on tr by the
// oracle's verdict on the drawn byte, so a label means the property saw that case and not just that the generator tried.
func propFrameTypeGen(tr *reachTracker) *rapid.Generator[byte] {
	valid, bad := genFrameType(), genFrameBadType()
	return rapid.Custom(func(t *rapid.T) byte {
		var b byte
		flipped := false
		switch rapid.IntRange(0, 3).Draw(t, "type byte class") {
		case 0:
			b = byte(valid.Draw(t, "valid type"))
		case 1:
			b = byte(bad.Draw(t, "invalid type"))
		case 2:
			base := byte(valid.Draw(t, "base type"))
			bit := rapid.IntRange(0, 7).Draw(t, "flipped bit")
			b = base ^ byte(1<<bit)
			flipped = true
		default:
			b = rapid.Byte().Draw(t, "any byte")
		}
		if frameTestIsType(b) {
			tr.seen(propFrameTypeReachValid)
		} else {
			tr.seen(propFrameTypeReachInvalid)
			if flipped {
				tr.seen(propFrameTypeReachNear)
			}
		}
		return b
	})
}

func TestPropFrameTypeClassification(t *testing.T) {
	var tr reachTracker
	typeByte := propFrameTypeGen(&tr)
	payload := genFramePayload(nil)

	rapid.Check(t, func(rt *rapid.T) {
		b := typeByte.Draw(rt, "type byte")
		p := payload.Draw(rt, "payload")
		propFrameTypeCheck(rt, b, p)
	})

	tr.require(t, propFrameTypeReachValid, propFrameTypeReachInvalid, propFrameTypeReachNear)
}

// TestPropFrameTypeEveryByte runs the check of Property 1 on all 256 byte values with an empty and a non-empty payload,
// and confirms that exactly 13 of them are Frame_Types (Requirement 3 criterion 1).
func TestPropFrameTypeEveryByte(t *testing.T) {
	payloads := [][]byte{{}, []byte("airlock")}
	valid := 0
	for b := range 256 {
		for _, p := range payloads {
			propFrameTypeCheck(t, byte(b), p)
		}
		if FrameType(b).Valid() {
			valid++
		}
	}
	if valid != 13 {
		t.Fatalf("%d byte values are Frame_Types, want exactly 13", valid)
	}
}
