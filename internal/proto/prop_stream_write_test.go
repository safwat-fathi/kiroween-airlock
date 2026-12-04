package proto

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 31: StreamWriter round trip. For any byte string of 0 to 600,000 bytes and any partition of it
// into Write calls followed by one Close, the bytes written to the underlying writer parse through ReadFrame into Frames of
// the stream's FrameType, each with a non-empty payload of at most Stream_Chunk_Size bytes, followed by exactly one
// End_Frame and a Clean_Boundary, and the concatenation of those payloads equals the original string.
//
// **Validates: Requirements 6.3, 6.4, 6.5, 6.8**
//
// Each Write call is also checked on its own against the underlying writer: it returns the number of bytes it was given and
// nil, it makes ceil(n/262,144) underlying Write calls (none for 0 bytes), each Frame but the last of the call carries
// exactly 262,144 bytes and the last 1 to 262,144, and every underlying Write call holds one whole Frame. The wire bytes
// must also equal the oracle encoding when the string is written in one Write call.
func TestPropStreamWrite(t *testing.T) {
	var tr reachTracker
	data := genStreamBytes(&tr)
	tr.check(t, func(rt *rapid.T) {
		s := data.Draw(rt, "string")
		sizes := genStreamWriteSizes(len(s), &tr).Draw(rt, "write sizes")
		typ := genFrameType().Draw(rt, "frame type")

		w := &spyWriter{}
		sw, err := NewStreamWriter(w, typ)
		if err != nil {
			rt.Fatalf("NewStreamWriter: %v", err)
		}
		pos := 0
		for i, n := range sizes {
			before := w.numCalls()
			got, err := sw.Write(s[pos : pos+n])
			if got != n || err != nil {
				rt.Fatalf("Write #%d of %d bytes = %d, %v; want %d, nil", i, n, got, err, n)
			}
			calls := w.snapshot()[before:]
			if want := (n + streamTestChunk - 1) / streamTestChunk; len(calls) != want {
				rt.Fatalf("Write #%d of %d bytes made %d underlying Write calls, want %d (none for 0 bytes)", i, n, len(calls), want)
			}
			for j, c := range calls {
				wantLen := min(streamTestChunk, n-j*streamTestChunk)
				if !bytes.Equal(c, frameEncode(typ, s[pos+j*streamTestChunk:pos+j*streamTestChunk+wantLen])) {
					rt.Fatalf("Write #%d of %d bytes: underlying call %d is not one Frame of %d payload bytes", i, n, j, wantLen)
				}
			}
			pos += n
		}
		if err := sw.Close(); err != nil {
			rt.Fatalf("Close = %v, want nil", err)
		}

		if msg := propStreamWriteParse(w.joined(), typ, s); msg != "" {
			rt.Fatalf("%s", msg)
		}
		if len(sizes) == 1 && !bytes.Equal(w.joined(), streamEncode(typ, s)) {
			rt.Fatalf("the wire bytes differ from the oracle encoding of the %d-byte string", len(s))
		}
	}, streamReachLong, streamReachZeroWrite)
}

// propStreamWriteParse reads wire with ReadFrame and returns "" when it is Frames of typ with non-empty payloads of at most
// 262,144 bytes that hold want in order, then exactly one End_Frame and a Clean_Boundary. Otherwise it describes the defect.
func propStreamWriteParse(wire []byte, typ FrameType, want []byte) string {
	r := bytes.NewReader(wire)
	var got []byte
	for frames := 0; ; frames++ {
		ft, payload, err := ReadFrame(r)
		if err != nil {
			return fmt.Sprintf("ReadFrame #%d: %v, want a Frame or the End_Frame", frames, err)
		}
		if ft != typ {
			return fmt.Sprintf("Frame #%d has type %q, want %q", frames, byte(ft), byte(typ))
		}
		if len(payload) == 0 {
			break // the End_Frame
		}
		if len(payload) > 262144 {
			return fmt.Sprintf("Frame #%d has a %d-byte payload, want at most 262,144", frames, len(payload))
		}
		got = append(got, payload...)
	}
	if _, _, err := ReadFrame(r); err != io.EOF {
		return fmt.Sprintf("ReadFrame after the End_Frame = %v, want io.EOF (exactly one End_Frame and a Clean_Boundary)", err)
	}
	if !bytes.Equal(got, want) {
		return fmt.Sprintf("the payloads hold %d bytes that differ from the %d-byte string", len(got), len(want))
	}
	return ""
}
