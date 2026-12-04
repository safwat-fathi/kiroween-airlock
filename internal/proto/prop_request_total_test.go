package proto

import (
	"errors"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 12: DecodeRequest totality and range invariant. For any byte string, DecodeRequest returns a
// Request or an error without panicking, and every Request it returns satisfies the decoder's range rules (non-empty argv;
// rows and cols in 0 to 65,535; seed_len in 0 to MaxSeedHost; a present clone's bytes and entries both at least 0).
//
// **Validates: Requirements 5.10, 5.12**
//
// The ranges are checked against literals, not against the package's constants. propRequestTotalCheck is the body of both
// this property and FuzzDecodeRequest. It also holds an accepted Request to the round trip (it encodes and decodes to the
// same Request) and an error to the form of Requirement 5 criterion 11 (it wraps ErrInvalidRequest, comes with no Request).
// The inputs are noise, encodings with bytes changed, valid encodings and the bad documents of genRequestBadDoc.
func TestPropRequestTotal(t *testing.T) {
	gen := genRequestBytes()
	rapid.Check(t, func(rt *rapid.T) {
		propRequestTotalCheck(rt, gen.Draw(rt, "input"))
	})
}

// propRequestTotalCheck decodes data and fails t on a defect. A panic fails the caller too, which is the point.
func propRequestTotalCheck(t reachReporter, data []byte) {
	t.Helper()
	r, err := DecodeRequest(data)
	if err != nil {
		if !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("DecodeRequest(%q) error %q does not wrap ErrInvalidRequest", data, err)
		}
		if !requestEqual(r, Request{}) || r.Argv != nil {
			t.Fatalf("DecodeRequest(%q) returned %+v with an error", data, r)
		}
		return
	}
	switch {
	case len(r.Argv) == 0:
		t.Fatalf("DecodeRequest(%q) accepted an empty argv", data)
	case r.Rows < 0 || r.Rows > 65535, r.Cols < 0 || r.Cols > 65535:
		t.Fatalf("DecodeRequest(%q) accepted rows %d, cols %d", data, r.Rows, r.Cols)
	case r.SeedLen < 0 || r.SeedLen > 33554432:
		t.Fatalf("DecodeRequest(%q) accepted seed_len %d", data, r.SeedLen)
	case r.Clone != nil && (r.Clone.Bytes < 0 || r.Clone.Entries < 0):
		t.Fatalf("DecodeRequest(%q) accepted clone %+v", data, *r.Clone)
	}
	enc, err := EncodeRequest(r)
	if errors.Is(err, ErrFrameTooLarge) {
		return // an input of about MaxFrame bytes can grow past it when re-encoded
	}
	if err != nil {
		t.Fatalf("EncodeRequest of the Request accepted from %q: %v", data, err)
	}
	if back, err := DecodeRequest(enc); err != nil || !requestEqual(back, r) {
		t.Fatalf("the Request accepted from %q does not survive a round trip: %+v, %v", data, back, err)
	}
}
