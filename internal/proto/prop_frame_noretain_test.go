package proto

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 3: WriteFrame does not retain or mutate the caller's payload
//
// For any payload, mutating the caller's slice after WriteFrame returns never changes what was written, and WriteFrame
// keeps no reference to the slice across calls.
//
// **Validates: Requirements 3.7**
//
// TestPropFrameNoRetain writes a generated sequence of Frames through WriteFrame into a writer that keeps the very slice
// it was given. After each call the test flips every byte of the caller's payload and checks that the slice the writer
// holds still carries the Frame. The sequence runs in two modes: a new buffer for every Frame, which catches a stale
// reference to an earlier payload, and one scratch buffer reused for every Frame, which catches a cache keyed on the slice
// itself. TestPropFrameNoRetainDetectsViolations runs the same checks against deliberately broken WriteFrame stand-ins,
// so the property is shown able to fail.

// Labels for reachTracker. The property also requires the two labels that genFrameSeq records, frameReachSeq2 and
// frameReachEmptyPayload.
const (
	propFrameNoRetainReachPoisoned = "poisoned a non-empty payload"
	propFrameNoRetainReachShared   = "one scratch buffer reused for every Frame"
	propFrameNoRetainReachFresh    = "a new buffer for every Frame"
)

// propFrameNoRetainWriteFunc has the signature of WriteFrame, so the checks can run against a broken stand-in.
type propFrameNoRetainWriteFunc func(w io.Writer, t FrameType, payload []byte) error

// propFrameNoRetainWriter keeps every slice it is given, which no conforming io.Writer may do, together with a copy of
// each slice as it was during the Write call. A caller that changes the memory behind a held slice shows up as a
// difference between the two.
type propFrameNoRetainWriter struct {
	held   [][]byte // the slices as the writer received them
	copies [][]byte // the content of each slice during its Write call
}

func (w *propFrameNoRetainWriter) Write(p []byte) (int, error) {
	w.held = append(w.held, p)
	w.copies = append(w.copies, bytes.Clone(p))
	return len(p), nil
}

// propFrameNoRetainRun passes the Frames of items to write one after another, each with a payload slice that the test
// owns, and returns a description of every way write kept or changed that slice. No problem means it did neither.
//
// With shared set, every payload is a prefix of one scratch buffer. Otherwise each is a new slice. After each call the
// test checks, in order, that write left the caller's payload as it was, made exactly one Write call before returning
// (a deferred write would hold the slice past the return), and wrote the right Frame. It then flips every byte of the
// payload and checks that the slice the writer holds is still the Frame. The expected Frames come from frameEncode.
func propFrameNoRetainRun(write propFrameNoRetainWriteFunc, items []frameItem, shared bool, tr *reachTracker) []string {
	var problems []string
	fail := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}
	if shared {
		frameSeen(tr, propFrameNoRetainReachShared)
	} else {
		frameSeen(tr, propFrameNoRetainReachFresh)
	}

	longest := 0
	for _, it := range items {
		longest = max(longest, len(it.payload))
	}
	scratch := make([]byte, longest)
	w := &propFrameNoRetainWriter{}

	for i, it := range items {
		var payload []byte
		if shared {
			payload = scratch[:len(it.payload)]
			copy(payload, it.payload)
		} else {
			payload = bytes.Clone(it.payload)
		}
		want := frameEncode(it.typ, it.payload)

		calls := len(w.held)
		if err := write(w, it.typ, payload); err != nil {
			fail("frame %d: WriteFrame returned %v, want nil", i, err)
			return problems
		}
		if !bytes.Equal(payload, it.payload) {
			fail("frame %d: WriteFrame changed the caller's payload to %x, want %x", i, payload, it.payload)
		}
		wrote := len(w.held) - calls
		if wrote != 1 {
			fail("frame %d: %d Write calls by the time WriteFrame returned, want 1", i, wrote)
		} else if !bytes.Equal(w.copies[calls], want) {
			fail("frame %d: Write call received %x, want %x", i, w.copies[calls], want)
		}

		// Flip every byte, so that a held slice that shares memory with the payload differs at every payload position.
		for j := range payload {
			payload[j] ^= 0xFF
		}
		if len(payload) > 0 {
			frameSeen(tr, propFrameNoRetainReachPoisoned)
		}

		if wrote == 1 && !bytes.Equal(w.held[calls], want) {
			fail("frame %d: after the caller changed its payload, the slice the writer holds is %x, want %x",
				i, w.held[calls], want)
		}
	}
	return problems
}

func TestPropFrameNoRetain(t *testing.T) {
	var tr reachTracker
	seq := genFrameSeq(&tr)

	rapid.Check(t, func(rt *rapid.T) {
		items := seq.Draw(rt, "frames")
		shared := rapid.Bool().Draw(rt, "shared scratch buffer")
		if problems := propFrameNoRetainRun(WriteFrame, items, shared, &tr); len(problems) > 0 {
			rt.Fatalf("WriteFrame kept or changed the caller's payload (%d Frames, shared buffer %v):\n  %s",
				len(items), shared, strings.Join(problems, "\n  "))
		}
	})

	tr.require(t, frameReachSeq2, frameReachEmptyPayload,
		propFrameNoRetainReachPoisoned, propFrameNoRetainReachShared, propFrameNoRetainReachFresh)
}

// TestPropFrameNoRetainDetectsViolations runs propFrameNoRetainRun on WriteFrame and on stand-ins that each break one
// half of Requirement 3 criterion 7, and asserts that the run reports the stand-ins and not WriteFrame.
func TestPropFrameNoRetainDetectsViolations(t *testing.T) {
	items := []frameItem{{'R', []byte("abc")}, {'S', []byte("xyz")}}

	realWrite := func() propFrameNoRetainWriteFunc { return WriteFrame }

	// clears the payload after writing: changes the caller's bytes.
	zeroes := func() propFrameNoRetainWriteFunc {
		return func(w io.Writer, typ FrameType, p []byte) error {
			err := WriteFrame(w, typ, p)
			clear(p)
			return err
		}
	}

	// queues the payload and returns without writing: keeps the slice past the return.
	defers := func() propFrameNoRetainWriteFunc {
		var pending [][]byte
		return func(w io.Writer, typ FrameType, p []byte) error {
			pending = append(pending, p)
			return nil
		}
	}

	// reuses the slice of the previous call when the length matches: keeps a reference across calls.
	stale := func() propFrameNoRetainWriteFunc {
		var last []byte
		return func(w io.Writer, typ FrameType, p []byte) error {
			if len(p) == len(last) {
				p = last
			}
			last = p
			return WriteFrame(w, typ, p)
		}
	}

	// writes the Frame it built for the previous call when it sees the same payload slice again: a cache keyed on the
	// slice, which is wrong as soon as the caller reuses the buffer.
	memoizes := func() propFrameNoRetainWriteFunc {
		var key *byte
		var cached []byte
		return func(w io.Writer, typ FrameType, p []byte) error {
			if len(p) > 0 && key == &p[0] {
				_, err := w.Write(cached)
				return err
			}
			if len(p) > 0 {
				key = &p[0]
			}
			cached = frameEncode(typ, p)
			_, err := w.Write(cached)
			return err
		}
	}

	tests := []struct {
		name   string
		write  func() propFrameNoRetainWriteFunc
		shared bool
		want   string // a substring of a reported problem; empty means no problem at all
	}{
		{"WriteFrame, new buffers", realWrite, false, ""},
		{"WriteFrame, shared buffer", realWrite, true, ""},
		{"clears the payload, new buffers", zeroes, false, "changed the caller's payload"},
		{"clears the payload, shared buffer", zeroes, true, "changed the caller's payload"},
		{"defers the write, new buffers", defers, false, "0 Write calls"},
		{"defers the write, shared buffer", defers, true, "0 Write calls"},
		{"keeps a stale slice, new buffers", stale, false, "Write call received"},
		{"memoizes by slice, shared buffer", memoizes, true, "Write call received"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			problems := propFrameNoRetainRun(tc.write(), items, tc.shared, nil)
			if tc.want == "" {
				if len(problems) > 0 {
					t.Fatalf("reported problems for a conforming write: %q", problems)
				}
				return
			}
			if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Fatalf("problems = %q, want one containing %q", problems, tc.want)
			}
		})
	}
}

// TestPropFrameNoRetainWriterKeepsTheSlice shows that the writer used by the property sees a change made behind the slice
// it holds, which is what lets the property notice a WriteFrame that shares memory with the caller.
func TestPropFrameNoRetainWriterKeepsTheSlice(t *testing.T) {
	w := &propFrameNoRetainWriter{}
	p := []byte("abc")
	if n, err := w.Write(p); n != 3 || err != nil {
		t.Fatalf("Write = %d, %v; want 3, nil", n, err)
	}
	p[0] = 'X'
	if got := string(w.held[0]); got != "Xbc" {
		t.Errorf("held slice = %q, want \"Xbc\" (the writer must keep the slice it was given, not a copy)", got)
	}
	if got := string(w.copies[0]); got != "abc" {
		t.Errorf("copy = %q, want \"abc\" (the copy must not follow later changes)", got)
	}
}
