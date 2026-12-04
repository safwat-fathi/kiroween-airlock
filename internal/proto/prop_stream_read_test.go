package proto

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 33: StreamReader round trip and truncation. For any byte string of 0 to 600,000 bytes written
// through a StreamWriter in any partition: reading it back through a StreamReader with any sequence of buffer sizes from 1
// to 300,000 bytes returns the original string and then io.EOF; and for every cut offset from 0 to the stream's byte
// length minus 1 (including an offset that cuts off only the End_Frame), reading only the first offset bytes through a
// StreamReader returns only a prefix of the original string followed by an error for which errors.Is(err, io.EOF) is
// false, and once any Read call has returned a non-io.EOF error, every later Read call returns that same error without
// reading the underlying reader again.
//
// **Validates: Requirements 7.2, 7.6, 7.7, 7.8, 7.9, 7.10**
//
// The round trip also checks that the reader takes exactly the bytes of the stream from the underlying reader (a trailer
// after the End_Frame stays unread, Requirement 7 criterion 8), that Read never returns 0 bytes with a nil error for a
// non-empty buffer, and that later Reads return io.EOF without touching the underlying reader. The underlying reader is
// capped in the number of Read calls, so a reader that loops fails the case and does not hang it.
//
// The cut offset is drawn from 0, every Frame boundary, one byte either side of each, the length minus 1, the length minus
// 5 (which cuts off the End_Frame and nothing else), and anywhere. A stream of at most 40 bytes is cut at every offset.
func TestPropStreamRead(t *testing.T) {
	var tr reachTracker
	data := genStreamBytes(&tr)
	tr.check(t, func(rt *rapid.T) {
		s := data.Draw(rt, "string")
		typ := genFrameType().Draw(rt, "frame type")
		wire := propStreamReadEncode(rt, typ, s, genStreamWriteSizes(len(s), &tr).Draw(rt, "write sizes"))
		readSizes := genStreamReadSizes(len(s)).Draw(rt, "read sizes")
		bounds := frameBoundaries(streamParseLenient(wire))

		// Round trip.
		trailer := []byte("TRAILER")
		cr := newCountingReader(bytes.NewReader(append(slices.Clone(wire), trailer...)))
		sr, _ := NewStreamReader(&cappedReader{r: cr, max: 4*len(bounds) + 16}, typ)
		got, err, calls := propStreamReadAll(sr, readSizes, len(s)/min(slices.Min(readSizes), len(s)+1)+len(bounds)+8)
		if err != io.EOF || !bytes.Equal(got, s) {
			rt.Fatalf("round trip of %d bytes returned %d bytes and error %v after %d calls, want the string and io.EOF", len(s), len(got), err, calls)
		}
		if cr.n != len(wire) {
			rt.Fatalf("the reader took %d bytes of the %d-byte stream (%d bytes with the trailer)", cr.n, len(wire), cr.n+len(trailer))
		}
		reads := cr.reads
		if n, err := sr.Read(make([]byte, 8)); n != 0 || err != io.EOF || cr.reads != reads {
			rt.Fatalf("Read after io.EOF = %d, %v with %d more underlying calls, want 0, io.EOF and none", n, err, cr.reads-reads)
		}

		// Truncation.
		cuts := []int{rapid.SampledFrom([]int{
			0, len(wire) - 1, len(wire) - frameHeaderLen,
		}).Draw(rt, "edge cut")}
		b := rapid.SampledFrom(bounds).Draw(rt, "boundary")
		for _, d := range []int{-1, 0, 1} {
			cuts = append(cuts, b+d)
		}
		cuts = append(cuts, rapid.IntRange(0, len(wire)-1).Draw(rt, "any cut"))
		if len(wire) <= 40 {
			cuts = cuts[:0]
			for c := range len(wire) {
				cuts = append(cuts, c)
			}
		}
		for _, cut := range cuts {
			cut = min(max(cut, 0), len(wire)-1)
			cr := newCountingReader(bytes.NewReader(wire[:cut]))
			sr, _ := NewStreamReader(&cappedReader{r: cr, max: 4*len(bounds) + 16}, typ)
			got, err, calls := propStreamReadAll(sr, readSizes, len(s)/min(slices.Min(readSizes), len(s)+1)+len(bounds)+8)
			switch {
			case err == nil, err == io.EOF, errors.Is(err, io.EOF), !errors.Is(err, io.ErrUnexpectedEOF):
				rt.Fatalf("cut at %d of %d: error %v after %d calls, want one that wraps io.ErrUnexpectedEOF and does not match io.EOF", cut, len(wire), err, calls)
			case !bytes.HasPrefix(s, got):
				rt.Fatalf("cut at %d of %d: read %d bytes that are not a prefix of the string", cut, len(wire), len(got))
			}
			reads := cr.reads
			for i := range 2 {
				if n, again := sr.Read(make([]byte, 8)); n != 0 || again != err || cr.reads != reads {
					rt.Fatalf("cut at %d: Read %d after the error = %d, %v with %d more underlying calls; want 0, the same error and none", cut, i, n, again, cr.reads-reads)
				}
			}
		}
	}, streamReachLong, streamReachZeroWrite)
}

// propStreamReadEncode writes s through a StreamWriter in Write calls of the given sizes, closes it, and returns the bytes.
func propStreamReadEncode(rt *rapid.T, typ FrameType, s []byte, sizes []int) []byte {
	rt.Helper()
	w := &spyWriter{}
	sw, _ := NewStreamWriter(w, typ)
	pos := 0
	for _, n := range sizes {
		if _, err := sw.Write(s[pos : pos+n]); err != nil {
			rt.Fatalf("StreamWriter.Write: %v", err)
		}
		pos += n
	}
	if err := sw.Close(); err != nil {
		rt.Fatalf("StreamWriter.Close: %v", err)
	}
	return w.joined()
}

// propStreamReadAll reads sr to its first error with buffers of the sizes in turn, cycling through them, and returns the
// bytes read, the error and the number of Read calls. It stops with errTooManyReads after maxCalls calls, and with an
// error when a Read of a non-empty buffer returns 0 bytes and a nil error, so a reader that stalls ends the case.
func propStreamReadAll(sr *StreamReader, sizes []int, maxCalls int) ([]byte, error, int) {
	var got []byte
	for calls := 0; ; calls++ {
		if calls >= maxCalls {
			return got, errTooManyReads, calls
		}
		buf := make([]byte, sizes[calls%len(sizes)])
		n, err := sr.Read(buf)
		got = append(got, buf[:n]...)
		switch {
		case err != nil:
			return got, err, calls + 1
		case n == 0:
			return got, errStalledRead, calls + 1
		}
	}
}

var (
	errTooManyReads = errors.New("propStreamReadAll: too many Read calls")
	errStalledRead  = errors.New("propStreamReadAll: Read returned 0 bytes and a nil error")
)
