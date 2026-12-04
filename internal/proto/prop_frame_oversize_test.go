package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"runtime"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 5: Oversize or unreachable lengths are rejected before any read or allocation. For any
// declared payload length above MaxFrame, ReadFrame returns an error for which errors.Is(err, ErrFrameTooLarge) is true,
// reads no payload byte, and allocates no buffer sized from the declared length.
//
// **Validates: Requirements 4.4**
//
// "Unreachable" means a length that the connection could never deliver, up to 4,294,967,295 (the largest value of the
// 4-byte length field). Each case feeds ReadFrame a header with a valid type byte and one such length, followed by 64
// bytes of tail that a reader sizing a buffer from the length would go on to consume. Three things are checked:
//
//   - the error satisfies errors.Is(err, ErrFrameTooLarge);
//   - the input is read through a failAfterReader with a limit of 5 bytes, so a request for any byte after the header
//     fails the test, and a countingReader below it confirms that exactly the 5 header bytes were consumed;
//   - the bytes allocated during the call (runtime.MemStats.TotalAlloc after minus before) stay below 64 KiB. A buffer
//     sized from the declared length is at least MaxFrame+1 bytes, 16 times the bound, so the bound separates the two
//     cleanly, while the few hundred bytes of the real error path fall far below it.
//
// Allocation measurement: TotalAlloc only grows, so no GC is needed to read a delta, and ReadMemStats stops the world, so
// its numbers are exact. What could disturb a delta is some other goroutine allocating inside the window. None of these
// tests calls t.Parallel, and the window holds nothing but the call under test: the reader, the input and both MemStats
// values are built before the first ReadMemStats, and the result is examined after the second. To keep a stray
// allocation from failing a correct run, every case measures the call up to propFrameOversizeAttempts times with a fresh
// reader and keeps the smallest delta. That does not weaken the check, because a defect allocates on every call. The
// harness tests at the end of the file show that a reader which sizes a buffer from the declared length is caught, and
// that one stray allocation is not.

const (
	// propFrameOversizeHeaderLen is the length of a Frame_Header (Requirement 3 criterion 1, Glossary).
	propFrameOversizeHeaderLen = 5
	// propFrameOversizeTailLen is how many bytes follow the header in the input of every case.
	propFrameOversizeTailLen = 64
	// propFrameOversizeAllocLimit is the bound on bytes allocated across one ReadFrame call: 64 KiB.
	propFrameOversizeAllocLimit = 64 << 10
	// propFrameOversizeAttempts is how many times one case measures the call; the smallest delta counts.
	propFrameOversizeAttempts = 3

	propFrameOversizeReachJustOver  = "declared length MaxFrame+1"
	propFrameOversizeReachNear      = "declared length within 4 KiB above MaxFrame"
	propFrameOversizeReachWide      = "declared length above 16 MiB"
	propFrameOversizeReachMaxUint32 = "declared length 4294967295"
)

// propFrameOversizeRead is the shape of ReadFrame. The harness tests substitute readers with a defect.
type propFrameOversizeRead func(r io.Reader) (FrameType, []byte, error)

// propFrameOversizeSink keeps the buffers that the harness readers allocate reachable, so the compiler cannot drop them.
var propFrameOversizeSink []byte

// propFrameOversizeGenLength draws a declared length above MaxFrame. Half the draws come from a list of edges (the
// smallest oversize value, the next one, 2^31 and the largest value of the field), a quarter lie within 4 KiB above
// MaxFrame, and a quarter are spread over the whole range up to 4,294,967,295.
func propFrameOversizeGenLength() *rapid.Generator[uint32] {
	edges := rapid.SampledFrom([]uint32{MaxFrame + 1, MaxFrame + 2, 1 << 31, math.MaxUint32})
	near := rapid.Uint32Range(MaxFrame+1, MaxFrame+4096)
	wide := rapid.Uint32Range(MaxFrame+1, math.MaxUint32)
	return rapid.Custom(func(t *rapid.T) uint32 {
		switch rapid.IntRange(0, 3).Draw(t, "length class") {
		case 0, 1:
			return edges.Draw(t, "edge length")
		case 2:
			return near.Draw(t, "length just over MaxFrame")
		default:
			return wide.Draw(t, "length over the whole range")
		}
	})
}

// propFrameOversizeDiff runs one case: it hands read the header (typ, length) and 64 bytes of tail and checks the
// outcome against the property. It returns "" when every check holds, and otherwise a description of the first defect.
// A read of any byte after the header is also reported to rep through the failAfterReader, which is how the property
// fails the test when the reader is asked for a payload byte. When tr is not nil it records the reach labels.
//
// typ must be a Frame_Type, because a type that is not one is rejected first with ErrBadFrameType (Requirement 4
// criterion 5), and length must be above MaxFrame.
func propFrameOversizeDiff(rep failAfterReporter, tr *reachTracker, read propFrameOversizeRead, typ FrameType, length uint32) string {
	rep.Helper()
	if !frameTestIsType(byte(typ)) {
		return fmt.Sprintf("test bug: type 0x%02x is not a Frame_Type", byte(typ))
	}
	if length <= MaxFrame {
		return fmt.Sprintf("test bug: declared length %d is not above MaxFrame", length)
	}
	if length == MaxFrame+1 {
		frameSeen(tr, propFrameOversizeReachJustOver)
	}
	if length <= MaxFrame+4096 {
		frameSeen(tr, propFrameOversizeReachNear)
	}
	if length > 1<<24 {
		frameSeen(tr, propFrameOversizeReachWide)
	}
	if length == math.MaxUint32 {
		frameSeen(tr, propFrameOversizeReachMaxUint32)
	}

	input := append(frameEncodeHeader(typ, length), bytes.Repeat([]byte{0xA5}, propFrameOversizeTailLen)...)

	// Both MemStats values are declared, and so allocated if they escape, before the first ReadMemStats.
	var before, after runtime.MemStats
	minAlloc := uint64(math.MaxUint64)
	problem := ""
	for range propFrameOversizeAttempts {
		// The reader chain is built outside the window: ReadFrame reads through the failAfterReader, which allows exactly the
		// header, and the countingReader below it counts what the input actually delivered.
		consumed := newCountingReader(bytes.NewReader(input))
		guard := newFailAfterReader(rep, consumed, propFrameOversizeHeaderLen)

		runtime.ReadMemStats(&before)
		_, _, err := read(guard)
		runtime.ReadMemStats(&after)

		minAlloc = min(minAlloc, after.TotalAlloc-before.TotalAlloc)
		switch {
		case problem != "":
			// Keep the first defect.
		case !errors.Is(err, ErrFrameTooLarge):
			problem = fmt.Sprintf("type %q, declared length %d: error = %v, want one for which errors.Is(err, ErrFrameTooLarge) is true",
				byte(typ), length, err)
		case consumed.n != propFrameOversizeHeaderLen:
			problem = fmt.Sprintf("type %q, declared length %d: consumed %d bytes, want exactly the %d header bytes and no payload byte",
				byte(typ), length, consumed.n, propFrameOversizeHeaderLen)
		}
	}
	if problem == "" && minAlloc >= propFrameOversizeAllocLimit {
		problem = fmt.Sprintf("type %q, declared length %d: allocated %d bytes in the call (smallest of %d attempts), want fewer than %d",
			byte(typ), length, minAlloc, propFrameOversizeAttempts, propFrameOversizeAllocLimit)
	}
	return problem
}

// TestPropFrameOversize is the property, over every valid type byte and declared lengths from MaxFrame+1 to
// 4,294,967,295 that propFrameOversizeGenLength draws.
func TestPropFrameOversize(t *testing.T) {
	// Let finalizers and sweeping left by earlier tests finish before the first window opens.
	runtime.GC()

	var tr reachTracker
	typ := genFrameType()
	length := propFrameOversizeGenLength()
	rapid.Check(t, func(rt *rapid.T) {
		ft := typ.Draw(rt, "frame type")
		n := length.Draw(rt, "declared length")
		if d := propFrameOversizeDiff(rt, &tr, ReadFrame, ft, n); d != "" {
			rt.Fatalf("%s", d)
		}
	})
	tr.require(t, propFrameOversizeReachJustOver, propFrameOversizeReachNear, propFrameOversizeReachWide, propFrameOversizeReachMaxUint32)
}

// TestPropFrameOversizeEdgeLengths runs the same check once for every Frame_Type at the edges of the range, because the
// random run is not certain to draw every pair.
func TestPropFrameOversizeEdgeLengths(t *testing.T) {
	lengths := []uint32{
		MaxFrame + 1, MaxFrame + 2, 2 * MaxFrame, 1 << 24, 1<<24 + 1, 1<<31 - 1, 1 << 31, math.MaxUint32 - 1, math.MaxUint32,
	}
	for _, ft := range frameTestTypes {
		for _, n := range lengths {
			if d := propFrameOversizeDiff(t, nil, ReadFrame, ft, n); d != "" {
				t.Fatal(d)
			}
		}
	}
}

// ---- harness tests: each shows that a check above can fail ----

// propFrameOversizeReadHeader reads the 5 header bytes and returns the type byte and the declared length.
func propFrameOversizeReadHeader(r io.Reader) (FrameType, uint32, error) {
	var hdr [propFrameOversizeHeaderLen]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, 0, err
	}
	return FrameType(hdr[0]), binary.BigEndian.Uint32(hdr[1:]), nil
}

// propFrameOversizeReadAllocFirst is a ReadFrame that sizes a buffer from the declared length before it checks the length
// against MaxFrame. The size is capped at 2*MaxFrame so that a run does not allocate 4 GiB, but every length above
// MaxFrame still costs more than 1 MiB, 16 times the bound of the property.
func propFrameOversizeReadAllocFirst(r io.Reader) (FrameType, []byte, error) {
	typ, length, err := propFrameOversizeReadHeader(r)
	if err != nil {
		return 0, nil, err
	}
	payload := make([]byte, min(length, 2*MaxFrame))
	propFrameOversizeSink = payload
	if length > MaxFrame {
		return 0, nil, fmt.Errorf("%w: declared %d bytes, limit %d", ErrFrameTooLarge, length, MaxFrame)
	}
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	return typ, payload, nil
}

// propFrameOversizeReadPayloadFirst is a ReadFrame that reads up to 16 payload bytes before it checks the length.
func propFrameOversizeReadPayloadFirst(r io.Reader) (FrameType, []byte, error) {
	typ, length, err := propFrameOversizeReadHeader(r)
	if err != nil {
		return 0, nil, err
	}
	payload := make([]byte, min(length, 16))
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if length > MaxFrame {
		return 0, nil, fmt.Errorf("%w: declared %d bytes, limit %d", ErrFrameTooLarge, length, MaxFrame)
	}
	return typ, payload, nil
}

// propFrameOversizeReadReturning is a ReadFrame that reads the header and then returns result for every length.
func propFrameOversizeReadReturning(result error) propFrameOversizeRead {
	return func(r io.Reader) (FrameType, []byte, error) {
		if _, _, err := propFrameOversizeReadHeader(r); err != nil {
			return 0, nil, err
		}
		return 0, nil, result
	}
}

// propFrameOversizeReadNoHeader is a ReadFrame that returns ErrFrameTooLarge without reading anything.
func propFrameOversizeReadNoHeader(io.Reader) (FrameType, []byte, error) {
	return 0, nil, ErrFrameTooLarge
}

// propFrameOversizeHarnessLengths are the declared lengths that the harness tests try: the smallest oversize value, the
// middle of the range and the largest.
var propFrameOversizeHarnessLengths = []uint32{MaxFrame + 1, 1 << 31, math.MaxUint32}

// TestPropFrameOversizeDetectsDefects shows that the check fails for each defect that it exists to catch, and passes for
// ReadFrame itself on the same lengths. A defect must be reported for every length, through the returned description,
// through the reader that the property hands to rep, or both, as the table says.
func TestPropFrameOversizeDetectsDefects(t *testing.T) {
	tests := []struct {
		name       string
		read       propFrameOversizeRead
		wantInDiff string // substring of the description; "" means the description must be empty
		wantReport bool   // the failAfterReader must have reported a read past the header
	}{
		{"ReadFrame", ReadFrame, "", false},
		{"allocates from the declared length before the check", propFrameOversizeReadAllocFirst, "allocated", false},
		{"reads payload bytes before the check", propFrameOversizeReadPayloadFirst, "ErrFrameTooLarge", true},
		{"wrong sentinel: ErrBadFrameType", propFrameOversizeReadReturning(ErrBadFrameType), "ErrFrameTooLarge", false},
		{"wrong error: io.ErrUnexpectedEOF", propFrameOversizeReadReturning(io.ErrUnexpectedEOF), "ErrFrameTooLarge", false},
		{"no error", propFrameOversizeReadReturning(nil), "ErrFrameTooLarge", false},
		{"rejects without reading the header", propFrameOversizeReadNoHeader, "consumed 0 bytes", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, n := range propFrameOversizeHarnessLengths {
				var rep failAfterFakeReporter
				d := propFrameOversizeDiff(&rep, nil, tc.read, 'R', n)
				switch {
				case tc.wantInDiff == "" && d != "":
					t.Fatalf("declared length %d: unexpected defect: %s", n, d)
				case tc.wantInDiff != "" && !strings.Contains(d, tc.wantInDiff):
					t.Fatalf("declared length %d: description %q, want it to contain %q", n, d, tc.wantInDiff)
				}
				if tc.wantReport != (len(rep.errs) > 0) {
					t.Fatalf("declared length %d: reader reported %q, want a report: %v", n, rep.errs, tc.wantReport)
				}
			}
		})
	}
}

// TestPropFrameOversizeDiffRejectsBadInput checks that the check refuses inputs that would make it vacuous: a type that is
// not a Frame_Type, and a length that is not above MaxFrame.
func TestPropFrameOversizeDiffRejectsBadInput(t *testing.T) {
	var rep failAfterFakeReporter
	for _, tc := range []struct {
		name   string
		typ    FrameType
		length uint32
	}{
		{"type is not a Frame_Type", 'a', MaxFrame + 1},
		{"length is MaxFrame", 'R', MaxFrame},
		{"length is 0", 'R', 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if d := propFrameOversizeDiff(&rep, nil, ReadFrame, tc.typ, tc.length); !strings.HasPrefix(d, "test bug:") {
				t.Fatalf("description = %q, want a \"test bug:\" report", d)
			}
		})
	}
}

// TestPropFrameOversizeToleratesOneStrayAllocation shows that taking the smallest of several measurements keeps a single
// stray allocation, the kind another goroutine could cause inside the window, from failing a correct reader, while a
// reader that allocates on every call still fails.
func TestPropFrameOversizeToleratesOneStrayAllocation(t *testing.T) {
	calls := 0
	noisyOnce := func(r io.Reader) (FrameType, []byte, error) {
		calls++
		if calls == 1 {
			propFrameOversizeSink = make([]byte, 4*propFrameOversizeAllocLimit)
		}
		return ReadFrame(r)
	}
	var rep failAfterFakeReporter
	if d := propFrameOversizeDiff(&rep, nil, noisyOnce, 'R', MaxFrame+1); d != "" {
		t.Fatalf("one stray allocation failed a correct reader: %s", d)
	}
	if calls != propFrameOversizeAttempts {
		t.Fatalf("read called %d times, want %d", calls, propFrameOversizeAttempts)
	}

	noisyAlways := func(r io.Reader) (FrameType, []byte, error) {
		propFrameOversizeSink = make([]byte, 4*propFrameOversizeAllocLimit)
		return ReadFrame(r)
	}
	if d := propFrameOversizeDiff(&rep, nil, noisyAlways, 'R', MaxFrame+1); !strings.Contains(d, "allocated") {
		t.Fatalf("a reader that allocates on every call: description %q, want an allocation report", d)
	}
}
