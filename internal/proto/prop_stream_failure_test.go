package proto

import (
	"bytes"
	"errors"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 32: A failed StreamWriter write is never followed by an End_Frame. For any byte string and
// partition into Write calls, and any point at which the underlying writer is made to fail, the byte count StreamWriter
// reports includes only whole Frames actually written, and every Write or Close call after the failure returns an error
// without writing any further byte; in particular, no End_Frame is ever written after a failed Write.
//
// **Validates: Requirements 6.7**
//
// The underlying writer is a failingWriter that fails the failOn-th Write call, drawn from the first one to the End_Frame
// that Close writes, and keeps 0 to 4 bytes of the failing call (a Frame cut in its header). A case checks:
//
//   - the Write that meets the failure returns the bytes of the Frames before the failing one, an error that wraps the cause,
//     and the Close that meets it returns an error that wraps the cause;
//   - the writer makes exactly failOn underlying Write calls, however many Write and Close calls follow;
//   - every later Write (of 0 bytes too) and Close returns 0 and an error that matches ErrStreamClosed and the cause;
//   - the bytes that the underlying writer accepted parse into failOn-1 whole Frames with non-empty payloads that are the
//     start of the string, so no End_Frame is among them.
func TestPropStreamFailure(t *testing.T) {
	var tr reachTracker
	data := genStreamBytes(&tr)
	tr.check(t, func(rt *rapid.T) {
		s := data.Draw(rt, "string")
		sizes := genStreamWriteSizes(len(s), &tr).Draw(rt, "write sizes")
		typ := genFrameType().Draw(rt, "frame type")

		frames := 0
		for _, n := range sizes {
			frames += (n + streamTestChunk - 1) / streamTestChunk
		}
		failOn := rapid.IntRange(1, frames+1).Draw(rt, "failing Write call") // frames+1 is the End_Frame
		w := &failingWriter{failOn: failOn, partial: rapid.IntRange(0, 4).Draw(rt, "kept bytes")}
		sw, _ := NewStreamWriter(w, typ)

		failed := false
		after := func(what string) {
			rt.Helper()
			before := len(w.calls)
			for i, op := range []func() (int, error){
				func() (int, error) { return sw.Write([]byte("x")) },
				func() (int, error) { return sw.Write(nil) },
				func() (int, error) { return 0, sw.Close() },
			} {
				n, err := op()
				if n != 0 || !errors.Is(err, ErrStreamClosed) || !errors.Is(err, errWriterFailed) {
					rt.Fatalf("operation %d after the failure in %s = %d, %v; want 0 and an error matching ErrStreamClosed and the cause", i, what, n, err)
				}
			}
			if len(w.calls) != before {
				rt.Fatalf("%d underlying Write calls after the failure in %s, want 0", len(w.calls)-before, what)
			}
		}

		pos, calls := 0, 0
		for i, n := range sizes {
			if failed {
				if got, err := sw.Write(s[pos : pos+n]); got != 0 || !errors.Is(err, ErrStreamClosed) || !errors.Is(err, errWriterFailed) {
					rt.Fatalf("Write #%d after the failure = %d, %v; want 0 and an error matching ErrStreamClosed and the cause", i, got, err)
				}
				pos += n
				continue
			}
			k := (n + streamTestChunk - 1) / streamTestChunk
			got, err := sw.Write(s[pos : pos+n])
			if calls+k < failOn {
				if got != n || err != nil {
					rt.Fatalf("Write #%d = %d, %v; want %d, nil", i, got, err, n)
				}
			} else {
				whole := failOn - calls - 1 // Frames of this Write that were written whole
				if got != whole*streamTestChunk || !errors.Is(err, errWriterFailed) {
					rt.Fatalf("failing Write #%d = %d, %v; want %d (whole Frames only) and an error wrapping the cause", i, got, err, whole*streamTestChunk)
				}
				failed = true
				after("Write")
			}
			calls += k
			pos += n
		}
		if !failed {
			err := sw.Close()
			if !errors.Is(err, errWriterFailed) {
				rt.Fatalf("Close = %v, want an error that wraps the cause (the End_Frame was the failing Write)", err)
			}
			after("Close")
		}

		if len(w.calls) != failOn {
			rt.Fatalf("%d underlying Write calls, want %d", len(w.calls), failOn)
		}
		got := streamParseLenient(w.kept)
		if len(got) != failOn-1 {
			rt.Fatalf("the accepted bytes hold %d whole Frames, want %d", len(got), failOn-1)
		}
		var payload []byte
		for i, f := range got {
			if len(f.payload) == 0 || f.typ != typ {
				rt.Fatalf("accepted Frame #%d has type %q and %d payload bytes: an End_Frame or a wrong type", i, byte(f.typ), len(f.payload))
			}
			payload = append(payload, f.payload...)
		}
		if !bytes.HasPrefix(s, payload) {
			rt.Fatalf("the accepted payloads are not the start of the string")
		}
	}, streamReachLong, streamReachZeroWrite)
}
