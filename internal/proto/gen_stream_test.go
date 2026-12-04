package proto

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// Stream generators, spies and the oracle encoder shared by the stream tests (tasks 4.3 to 4.6).
//
// What is here:
//
//	genStreamBytes          a byte string of 0 to 600,000 bytes (Requirement 6 criterion 8)
//	genStreamWriteSizes     a partition of a string into Write calls, zero-length writes included
//	genStreamReadSizes      a sequence of read-buffer sizes for a StreamReader
//	failingWriter           fails on the Nth Write call
//	closeRecorder           records whether Close was called on it
//	cappedReader            fails after a fixed number of Read calls
//	streamEncode            the oracle encoder of a Stream
//
// The tests use the literal 262,144 for the Stream_Chunk_Size and do not read the package's unexported constant, so a
// changed constant is a failing test and not a silent change of what the tests expect.

const (
	// streamTestChunk is the Stream_Chunk_Size of Requirement 6, written as a literal on purpose.
	streamTestChunk = 262144
	// streamTestMax is the longest string the generators produce (Requirement 6 criterion 8).
	streamTestMax = 600000
	// streamTestMaxRead is the largest read buffer the generators produce (Requirement 7 criterion 9).
	streamTestMaxRead = 300000
)

// Labels for reachTracker (Requirement 16 criterion 5): the two cases that the Stream properties must reach.
const (
	streamReachLong      = "longer than Stream_Chunk_Size"
	streamReachZeroWrite = "Write of 0 bytes"
)

// genStreamBytes draws a byte string of 0 to streamTestMax bytes. About one draw in six is longer than the chunk size, so
// a long string shows up within 100 iterations, while a run of 1,000 under -race stays far inside the time that the
// mutation check allows. The draws that are not long are empty, short, or of medium length, and a few sit at the edges of
// a chunk (one byte under, exactly one chunk, one over, two chunks, a chunk and a bit) where an off-by-one in the cutting
// would show. It records streamReachLong on tr when it draws a string longer than one chunk.
func genStreamBytes(tr *reachTracker) *rapid.Generator[[]byte] {
	return rapid.Custom(func(t *rapid.T) []byte {
		var n int
		switch rapid.IntRange(0, 15).Draw(t, "string class") {
		case 0, 1:
			n = 0
		case 2, 3, 4, 5:
			n = rapid.IntRange(1, 64).Draw(t, "short length")
		case 6, 7, 8, 9, 10, 11:
			n = rapid.IntRange(65, 70000).Draw(t, "medium length")
		case 12:
			n = rapid.SampledFrom([]int{streamTestChunk - 1, streamTestChunk}).Draw(t, "edge at one chunk")
		case 13:
			n = rapid.SampledFrom([]int{streamTestChunk + 1, 2*streamTestChunk - 1, 2 * streamTestChunk, 2*streamTestChunk + 1}).Draw(t, "edge above one chunk")
		case 14:
			n = rapid.IntRange(streamTestChunk+1, streamTestMax).Draw(t, "long length")
		default:
			n = streamTestMax
		}
		if n > streamTestChunk {
			streamSeen(tr, streamReachLong)
		}
		if n == 0 {
			return []byte{}
		}
		return frameRandomBytes(t, n)
	})
}

// streamSeen records label on tr, and does nothing when tr is nil.
func streamSeen(tr *reachTracker, label string) {
	if tr != nil {
		tr.seen(label)
	}
}

// genStreamWriteSizes draws a partition of total bytes into Write calls: non-negative sizes that add up to total, where a
// size of 0 stands for a Write of 0 bytes. Each draw is one of:
//
//   - one Write of everything;
//   - up to 8 random cut points, where equal cuts and cuts at either end give zero-length Writes;
//   - cuts at, just below and just above multiples of the chunk size, with a zero-length Write after each;
//   - for a string of at most 64 bytes, one byte per Write with a zero-length Write before each one and at the end.
//
// It records streamReachZeroWrite on tr whenever the partition holds a 0. The one-byte partition is limited to short
// strings, because a Write call of one byte writes a whole Frame and 600,000 of them would make a case too slow.
func genStreamWriteSizes(total int, tr *reachTracker) *rapid.Generator[[]int] {
	return rapid.Custom(func(t *rapid.T) []int {
		var sizes []int
		switch rapid.IntRange(0, 7).Draw(t, "write partition class") {
		case 0:
			sizes = []int{total}
		case 1, 2:
			sizes = append(sizes, 0, total, 0)
		case 3, 4, 5:
			cuts := make([]int, rapid.IntRange(0, 8).Draw(t, "cut points"))
			for i := range cuts {
				cuts[i] = rapid.IntRange(0, total).Draw(t, "cut")
			}
			slices.Sort(cuts)
			prev := 0
			for _, c := range cuts {
				sizes = append(sizes, c-prev)
				prev = c
			}
			sizes = append(sizes, total-prev)
		case 6:
			var cuts []int
			for k := streamTestChunk; k-1 <= total; k += streamTestChunk {
				for _, d := range []int{-1, 0, 1} {
					if c := k + d; c >= 0 && c <= total {
						cuts = append(cuts, c)
					}
				}
			}
			slices.Sort(cuts)
			prev := 0
			for _, c := range cuts {
				sizes = append(sizes, c-prev, 0)
				prev = c
			}
			sizes = append(sizes, total-prev)
		default:
			if total > 64 {
				sizes = []int{total, 0}
				break
			}
			for range total {
				sizes = append(sizes, 0, 1)
			}
			sizes = append(sizes, 0)
		}
		if slices.Contains(sizes, 0) {
			streamSeen(tr, streamReachZeroWrite)
		}
		return sizes
	})
}

// genStreamReadSizes draws a sequence of 1 to 8 read-buffer sizes from 1 to streamTestMaxRead for a StreamReader over
// total payload bytes. The property uses them in turn and starts again at the first when it reaches the end. Sizes come
// from one of: single bytes, small, medium, around the chunk size, and up to the maximum.
//
// A case must not need millions of Read calls, so every size is at least total/2000+1: about 2,000 calls at most for a
// case. The size 1 stays reachable for every string of up to 2,000 bytes, and the floor is 301 bytes for the longest.
func genStreamReadSizes(total int) *rapid.Generator[[]int] {
	floor := total/2000 + 1
	return rapid.Custom(func(t *rapid.T) []int {
		sizes := make([]int, rapid.IntRange(1, 8).Draw(t, "read size count"))
		for i := range sizes {
			var n int
			switch rapid.IntRange(0, 5).Draw(t, "read size class") {
			case 0:
				n = 1
			case 1:
				n = rapid.IntRange(2, 64).Draw(t, "small read")
			case 2:
				n = rapid.IntRange(65, 70000).Draw(t, "medium read")
			case 3:
				n = rapid.SampledFrom([]int{streamTestChunk - 1, streamTestChunk, streamTestChunk + 1}).Draw(t, "read near one chunk")
			case 4:
				n = rapid.IntRange(1, streamTestMaxRead).Draw(t, "any read")
			default:
				n = streamTestMaxRead
			}
			sizes[i] = min(max(n, floor), streamTestMaxRead)
		}
		return sizes
	})
}

// streamEncode is the oracle encoder of a Stream of Frame_Type typ holding data: Frames of at most 262,144 bytes, then
// one empty End_Frame. It is built from frameEncode and the literal chunk size and does not call StreamWriter or
// WriteFrame. Empty data gives only the End_Frame.
func streamEncode(typ FrameType, data []byte) []byte {
	out := []byte{}
	for len(data) > 0 {
		n := min(len(data), streamTestChunk)
		out = append(out, frameEncode(typ, data[:n])...)
		data = data[n:]
	}
	return append(out, frameEncode(typ, nil)...)
}

// errWriterFailed is what failingWriter returns from the Write it fails.
var errWriterFailed = errors.New("failingWriter: write failed")

// failingWriter accepts the first failOn-1 Write calls in full and fails the failOn-th: that call and every later one
// return 0 and errWriterFailed. A failOn of 0 or less never fails. Every call is recorded, the failed ones too, so a test
// can show that nothing was written after the failure. When partial is greater than 0 the failing call first keeps that
// many bytes of its argument, so the writer can also stand for one that cuts a Frame in the middle.
type failingWriter struct {
	failOn  int
	partial int
	calls   [][]byte // every call, as offered
	kept    []byte   // the bytes that the writer accepted
}

func (w *failingWriter) Write(p []byte) (int, error) {
	w.calls = append(w.calls, bytes.Clone(p))
	if w.failOn > 0 && len(w.calls) >= w.failOn {
		if len(w.calls) == w.failOn && w.partial > 0 {
			n := min(w.partial, len(p))
			w.kept = append(w.kept, p[:n]...)
			return n, errWriterFailed
		}
		return 0, errWriterFailed
	}
	w.kept = append(w.kept, p...)
	return len(p), nil
}

// closeRecorder is a writer that also has a Close method, and records every Write and every Close, so a test can show
// that StreamWriter.Close does not close the writer under it.
type closeRecorder struct {
	buf    bytes.Buffer
	writes int
	closes int
}

func (c *closeRecorder) Write(p []byte) (int, error) {
	c.writes++
	return c.buf.Write(p)
}

func (c *closeRecorder) Close() error {
	c.closes++
	return nil
}

// errReadCap is what cappedReader returns once it has served its Read calls.
var errReadCap = errors.New("cappedReader: too many Read calls")

// cappedReader wraps a reader and serves at most max Read calls. A call past the cap reads nothing and returns
// errReadCap, so a loop that a mutation turned into an endless one stops with an error and does not hang the suite.
// reads counts every call, the refused ones included.
type cappedReader struct {
	r     io.Reader
	max   int
	reads int
}

func (c *cappedReader) Read(p []byte) (int, error) {
	c.reads++
	if c.reads > c.max {
		return 0, errReadCap
	}
	return c.r.Read(p)
}

func TestGenStreamEncodeVectors(t *testing.T) {
	big := bytes.Repeat([]byte{7}, streamTestChunk+1)
	want := append(append([]byte("S\x00\x04\x00\x00"), big[:streamTestChunk]...), "S\x00\x00\x00\x01\x07"+"S\x00\x00\x00\x00"...)
	tests := []struct {
		name string
		got  []byte
		want []byte
	}{
		{"empty data is only the End_Frame", streamEncode('S', nil), []byte("S\x00\x00\x00\x00")},
		{"short data", streamEncode('O', []byte("ab")), []byte("O\x00\x00\x00\x02ab" + "O\x00\x00\x00\x00")},
		{"one byte over a chunk", streamEncode('S', big), want},
		{"exactly one chunk has no short Frame", streamEncode('E', big[:streamTestChunk]),
			append(append([]byte("E\x00\x04\x00\x00"), big[:streamTestChunk]...), "E\x00\x00\x00\x00"...)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !bytes.Equal(tc.got, tc.want) {
				t.Fatalf("got %d bytes, want %d (first bytes %q and %q)", len(tc.got), len(tc.want), tc.got[:min(12, len(tc.got))], tc.want[:min(12, len(tc.want))])
			}
		})
	}
}

// TestGenStreamGeneratorsReach checks the invariants of the generators and that a run of rapid.Check reaches the cases
// that Requirement 16 criterion 5 names for the Stream properties. It fails when a generator stops producing one.
func TestGenStreamGeneratorsReach(t *testing.T) {
	var tr reachTracker
	untracked := genStreamBytes(nil) // a nil tracker must be accepted
	gen := genStreamBytes(&tr)

	tr.check(t, func(rt *rapid.T) {
		data := gen.Draw(rt, "string")
		if len(data) > streamTestMax {
			rt.Fatalf("string of %d bytes, want at most %d", len(data), streamTestMax)
		}
		_ = untracked.Draw(rt, "untracked string")

		sizes := genStreamWriteSizes(len(data), &tr).Draw(rt, "write sizes")
		sum := 0
		for _, s := range sizes {
			if s < 0 {
				rt.Fatalf("negative write size in %v", sizes[:min(8, len(sizes))])
			}
			sum += s
		}
		if sum != len(data) {
			rt.Fatalf("write sizes add up to %d, want %d", sum, len(data))
		}

		reads := genStreamReadSizes(len(data)).Draw(rt, "read sizes")
		if len(reads) < 1 || len(reads) > 8 {
			rt.Fatalf("%d read sizes, want 1 to 8", len(reads))
		}
		for _, s := range reads {
			if s < 1 || s > streamTestMaxRead || s < len(data)/2000+1 {
				rt.Fatalf("read size %d out of range for a string of %d bytes", s, len(data))
			}
		}
	}, streamReachLong, streamReachZeroWrite)
}

func TestFailingWriter(t *testing.T) {
	w := &failingWriter{failOn: 3}
	for i, want := range []error{nil, nil, errWriterFailed, errWriterFailed} {
		n, err := w.Write([]byte("ab"))
		if err != want || (want == nil && n != 2) || (want != nil && n != 0) {
			t.Fatalf("call %d = %d, %v; want error %v", i+1, n, err, want)
		}
	}
	if len(w.calls) != 4 || string(w.kept) != "abab" {
		t.Fatalf("recorded %d calls and kept %q, want 4 calls and \"abab\"", len(w.calls), w.kept)
	}

	w = &failingWriter{failOn: 2, partial: 3}
	if n, err := w.Write([]byte("abcdef")); n != 6 || err != nil {
		t.Fatalf("call 1 = %d, %v; want 6, nil", n, err)
	}
	if n, err := w.Write([]byte("ghijkl")); n != 3 || err != errWriterFailed {
		t.Fatalf("call 2 = %d, %v; want 3, errWriterFailed", n, err)
	}
	if n, err := w.Write([]byte("mn")); n != 0 || err != errWriterFailed {
		t.Fatalf("call 3 = %d, %v; want 0, errWriterFailed", n, err)
	}
	if string(w.kept) != "abcdefghi" {
		t.Fatalf("kept %q, want \"abcdefghi\"", w.kept)
	}

	w = &failingWriter{}
	for range 5 {
		if _, err := w.Write([]byte("x")); err != nil {
			t.Fatalf("a writer with failOn 0 failed: %v", err)
		}
	}
}

func TestCloseRecorder(t *testing.T) {
	c := &closeRecorder{}
	var wc io.WriteCloser = c
	if _, err := wc.Write([]byte("ab")); err != nil {
		t.Fatal(err)
	}
	if c.writes != 1 || c.closes != 0 || c.buf.String() != "ab" {
		t.Fatalf("writes=%d closes=%d buf=%q after one Write", c.writes, c.closes, c.buf.String())
	}
	if err := wc.Close(); err != nil || c.closes != 1 {
		t.Fatalf("Close = %v, closes = %d; want nil, 1", err, c.closes)
	}
}

func TestCappedReader(t *testing.T) {
	r := &cappedReader{r: bytes.NewReader([]byte("abcdef")), max: 2}
	buf := make([]byte, 2)
	for i := range 2 {
		if n, err := r.Read(buf); n != 2 || err != nil {
			t.Fatalf("read %d = %d, %v; want 2, nil", i+1, n, err)
		}
	}
	for i := range 3 {
		if n, err := r.Read(buf); n != 0 || err != errReadCap {
			t.Fatalf("read %d past the cap = %d, %v; want 0, errReadCap", i+3, n, err)
		}
	}
	if r.reads != 5 {
		t.Fatalf("reads = %d, want 5 (refused calls are counted)", r.reads)
	}
}
