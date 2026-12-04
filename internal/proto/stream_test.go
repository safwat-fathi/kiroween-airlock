package proto

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"testing"
	"testing/iotest"
)

// Example and IF tests for StreamWriter and StreamReader (Requirements 6 and 7, Requirement 16 criterion 3). Each test of
// a writer also asserts what the underlying writer received, and each test of a reader what the underlying reader gave
// up.

// streamFrames splits wire into the Frames that ReadFrame returns from it, and fails the test on any error but a clean end.
func streamFrames(t *testing.T, wire []byte) []frameItem {
	t.Helper()
	var items []frameItem
	r := bytes.NewReader(wire)
	for {
		typ, payload, err := ReadFrame(r)
		if err == io.EOF {
			return items
		}
		if err != nil {
			t.Fatalf("ReadFrame of the stream bytes: %v", err)
		}
		items = append(items, frameItem{typ, payload})
	}
}

func TestStreamWriterWritesNothingUntilUsed(t *testing.T) {
	w := &spyWriter{}
	sw, err := NewStreamWriter(w, 'O')
	if err != nil || sw == nil {
		t.Fatalf("NewStreamWriter = %v, %v", sw, err)
	}
	if n := w.numCalls(); n != 0 {
		t.Fatalf("NewStreamWriter made %d Write calls, want 0", n)
	}
	if n, err := sw.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = %d, %v; want 0, nil", n, err)
	}
	if n, err := sw.Write([]byte{}); n != 0 || err != nil {
		t.Fatalf("Write([]byte{}) = %d, %v; want 0, nil", n, err)
	}
	if n := w.numCalls(); n != 0 {
		t.Fatalf("a Write of 0 bytes made %d Write calls, want 0 (an empty Frame is the End_Frame)", n)
	}
}

func TestStreamWriterRejectsNonFrameType(t *testing.T) {
	for _, bad := range frameTestBadTypes {
		w := &spyWriter{}
		sw, err := NewStreamWriter(w, bad)
		if !errors.Is(err, ErrBadFrameType) || sw != nil {
			t.Fatalf("NewStreamWriter(type 0x%02x) = %v, %v; want ErrBadFrameType and a nil StreamWriter", byte(bad), sw, err)
		}
		if w.numCalls() != 0 {
			t.Fatalf("NewStreamWriter(type 0x%02x) wrote", byte(bad))
		}
	}
	for _, good := range frameTestTypes {
		if sw, err := NewStreamWriter(&spyWriter{}, good); err != nil || sw == nil {
			t.Fatalf("NewStreamWriter(type %q) = %v, %v; want a StreamWriter", byte(good), sw, err)
		}
	}
}

func TestStreamWriterCutsIntoChunks(t *testing.T) {
	data := bytes.Repeat([]byte("0123456789abcdef"), (2*streamTestChunk+5)/16+1)[:2*streamTestChunk+5]
	for _, n := range []int{1, 7, streamTestChunk - 1, streamTestChunk, streamTestChunk + 1, 2 * streamTestChunk, 2*streamTestChunk + 5} {
		w := &spyWriter{}
		sw, _ := NewStreamWriter(w, 'S')
		got, err := sw.Write(data[:n])
		if got != n || err != nil {
			t.Fatalf("Write of %d bytes = %d, %v; want %d, nil", n, got, err, n)
		}
		calls := w.snapshot()
		wantFrames := (n + streamTestChunk - 1) / streamTestChunk
		if len(calls) != wantFrames {
			t.Fatalf("Write of %d bytes made %d underlying Write calls, want %d (one per Frame)", n, len(calls), wantFrames)
		}
		for i, c := range calls {
			want := min(streamTestChunk, n-i*streamTestChunk)
			if !bytes.Equal(c, frameEncode('S', data[i*streamTestChunk:i*streamTestChunk+want])) {
				t.Fatalf("Write of %d bytes: call %d is not the Frame of %d payload bytes (got %d bytes)", n, i, want, len(c))
			}
		}
	}
}

func TestStreamWriterCloseWritesOneEndFrame(t *testing.T) {
	w := &closeRecorder{}
	sw, _ := NewStreamWriter(w, 'T')
	if _, err := sw.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	before := w.buf.Len()
	if err := sw.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if got := w.buf.Bytes()[before:]; !bytes.Equal(got, []byte("T\x00\x00\x00\x00")) {
		t.Fatalf("Close wrote %q, want exactly one End_Frame \"T\\x00\\x00\\x00\\x00\"", got)
	}
	if w.writes != 2 {
		t.Fatalf("underlying writer saw %d Write calls, want 2 (the data Frame and the End_Frame)", w.writes)
	}
	if w.closes != 0 {
		t.Fatalf("Close closed the underlying writer %d times, want 0", w.closes)
	}

	// An empty stream is the End_Frame alone.
	w = &closeRecorder{}
	sw, _ = NewStreamWriter(w, 'T')
	if err := sw.Close(); err != nil || !bytes.Equal(w.buf.Bytes(), []byte("T\x00\x00\x00\x00")) {
		t.Fatalf("Close of an empty stream = %v, wrote %q; want nil and one End_Frame", err, w.buf.Bytes())
	}
}

func TestStreamWriterUseAfterCloseFails(t *testing.T) {
	w := &spyWriter{}
	sw, _ := NewStreamWriter(w, 'O')
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	calls := w.numCalls()
	if n, err := sw.Write([]byte("x")); n != 0 || !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("Write after Close = %d, %v; want 0, ErrStreamClosed", n, err)
	}
	if n, err := sw.Write(nil); n != 0 || !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("Write of 0 bytes after Close = %d, %v; want 0, ErrStreamClosed", n, err)
	}
	if err := sw.Close(); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("second Close = %v, want ErrStreamClosed", err)
	}
	if got := w.numCalls(); got != calls {
		t.Fatalf("a closed StreamWriter made %d more Write calls, want 0", got-calls)
	}
}

// TestStreamWriterFailedWriteStopsTheWriter covers Requirement 6 criterion 7: the cause is wrapped, the count holds whole
// Frames only, and nothing follows the failure, no End_Frame least of all.
func TestStreamWriterFailedWriteStopsTheWriter(t *testing.T) {
	data := bytes.Repeat([]byte{0x5a}, 2*streamTestChunk+10) // Frames of 262,144, 262,144 and 10 bytes
	tests := []struct {
		name    string
		failOn  int
		partial int
		want    int // bytes of whole Frames
	}{
		{"first Frame", 1, 0, 0},
		{"first Frame cut in the middle", 1, 100, 0},
		{"second Frame", 2, 0, streamTestChunk},
		{"second Frame cut in the middle", 2, 3, streamTestChunk},
		{"last Frame", 3, 0, 2 * streamTestChunk},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			w := &failingWriter{failOn: tc.failOn, partial: tc.partial}
			sw, _ := NewStreamWriter(w, 'O')
			n, err := sw.Write(data)
			if n != tc.want {
				t.Fatalf("Write = %d, want %d (the bytes of Frames written whole)", n, tc.want)
			}
			if !errors.Is(err, errWriterFailed) {
				t.Fatalf("Write error = %v, want one that wraps the cause", err)
			}
			calls := len(w.calls)
			if calls != tc.failOn {
				t.Fatalf("underlying Write calls = %d, want %d (nothing after the failed one)", calls, tc.failOn)
			}

			for i, op := range []func() (int, error){
				func() (int, error) { return sw.Write([]byte("more")) },
				func() (int, error) { return sw.Write(nil) },
				func() (int, error) { return 0, sw.Close() },
				func() (int, error) { return 0, sw.Close() },
			} {
				n, err := op()
				if n != 0 || err == nil || !errors.Is(err, ErrStreamClosed) || !errors.Is(err, errWriterFailed) {
					t.Fatalf("operation %d after the failure = %d, %v; want 0 and an error matching ErrStreamClosed and the cause", i, n, err)
				}
			}
			if len(w.calls) != calls {
				t.Fatalf("the writer made %d Write calls after the failure, want 0", len(w.calls)-calls)
			}
			for _, f := range streamParseLenient(w.kept) {
				if len(f.payload) == 0 {
					t.Fatal("an End_Frame was written after a failed Write")
				}
			}
		})
	}
}

// streamParseLenient returns the whole Frames at the start of wire and ignores a cut one at the end.
func streamParseLenient(wire []byte) []frameItem {
	var items []frameItem
	r := bytes.NewReader(wire)
	for {
		typ, payload, err := ReadFrame(r)
		if err != nil {
			return items
		}
		items = append(items, frameItem{typ, payload})
	}
}

func TestStreamWriterFailedCloseStopsTheWriter(t *testing.T) {
	w := &failingWriter{failOn: 2} // the data Frame is call 1 and the End_Frame is call 2
	sw, _ := NewStreamWriter(w, 'O')
	if _, err := sw.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	if err := sw.Close(); !errors.Is(err, errWriterFailed) {
		t.Fatalf("Close = %v, want an error that wraps the cause", err)
	}
	if err := sw.Close(); !errors.Is(err, ErrStreamClosed) || !errors.Is(err, errWriterFailed) {
		t.Fatalf("second Close = %v, want ErrStreamClosed joined with the cause", err)
	}
	if _, err := sw.Write([]byte("x")); !errors.Is(err, ErrStreamClosed) {
		t.Fatalf("Write after a failed Close = %v, want ErrStreamClosed", err)
	}
	if len(w.calls) != 2 {
		t.Fatalf("underlying Write calls = %d, want 2", len(w.calls))
	}
}

func TestStreamWriterShortWriteIsAnError(t *testing.T) {
	w := &spyWriter{shortBy: 1}
	sw, _ := NewStreamWriter(w, 'O')
	n, err := sw.Write([]byte("abc"))
	if n != 0 || !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("Write on a short writer = %d, %v; want 0 and io.ErrShortWrite", n, err)
	}
	calls := w.numCalls()
	if err := sw.Close(); err == nil || w.numCalls() != calls {
		t.Fatalf("Close after a short write = %v with %d new Write calls, want an error and none", err, w.numCalls()-calls)
	}
}

func TestStreamReaderReadsNothingUntilUsed(t *testing.T) {
	cr := newCountingReader(bytes.NewReader(streamEncode('O', []byte("abc"))))
	sr, err := NewStreamReader(cr, 'O')
	if err != nil || sr == nil {
		t.Fatalf("NewStreamReader = %v, %v", sr, err)
	}
	if cr.reads != 0 {
		t.Fatalf("NewStreamReader made %d Read calls, want 0", cr.reads)
	}
	if n, err := sr.Read(nil); n != 0 || err != nil || cr.reads != 0 {
		t.Fatalf("Read(nil) = %d, %v with %d reader calls; want 0, nil and none", n, err, cr.reads)
	}
	if n, err := sr.Read([]byte{}); n != 0 || err != nil || cr.reads != 0 {
		t.Fatalf("Read of an empty buffer = %d, %v with %d reader calls; want 0, nil and none", n, err, cr.reads)
	}
}

func TestStreamReaderRejectsNonFrameType(t *testing.T) {
	for _, bad := range frameTestBadTypes {
		cr := newCountingReader(bytes.NewReader(nil))
		sr, err := NewStreamReader(cr, bad)
		if !errors.Is(err, ErrBadFrameType) || sr != nil {
			t.Fatalf("NewStreamReader(type 0x%02x) = %v, %v; want ErrBadFrameType and a nil StreamReader", byte(bad), sr, err)
		}
		if cr.reads != 0 {
			t.Fatalf("NewStreamReader(type 0x%02x) read", byte(bad))
		}
	}
}

func TestStreamReaderEndFrameIsEOF(t *testing.T) {
	wire := append(streamEncode('O', []byte("hello")), "TRAILER"...)
	cr := newCountingReader(bytes.NewReader(wire))
	sr, _ := NewStreamReader(cr, 'O')

	buf := make([]byte, 64)
	n, err := sr.Read(buf)
	if string(buf[:n]) != "hello" || err != nil {
		t.Fatalf("first Read = %q, %v; want \"hello\", nil", buf[:n], err)
	}
	if n, err := sr.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("Read at the End_Frame = %d, %v; want 0, io.EOF itself", n, err)
	}
	if want := len(wire) - len("TRAILER"); cr.n != want {
		t.Fatalf("the reader gave up %d bytes, want %d (up to the End_Frame and no byte beyond)", cr.n, want)
	}
	reads := cr.reads
	for range 3 {
		if n, err := sr.Read(buf); n != 0 || err != io.EOF {
			t.Fatalf("Read after the End_Frame = %d, %v; want 0, io.EOF", n, err)
		}
	}
	if cr.reads != reads {
		t.Fatalf("Read after the End_Frame touched the reader %d times, want 0", cr.reads-reads)
	}
}

func TestStreamReaderServesPendingPayloadFirst(t *testing.T) {
	cr := newCountingReader(bytes.NewReader(streamEncode('O', []byte("0123456789"))))
	sr, _ := NewStreamReader(cr, 'O')
	var got []string
	for i := 0; i < 20; i++ {
		before := cr.reads
		buf := make([]byte, 3)
		n, err := sr.Read(buf)
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			t.Fatalf("Read = %d, %v", n, err)
		}
		got = append(got, string(buf[:n]))
		if i > 0 && i < 4 && cr.reads != before {
			t.Fatalf("Read %d read from the underlying reader while payload of the Frame was unread", i)
		}
	}
	if want := []string{"012", "345", "678", "9"}; !slices.Equal(got, want) {
		t.Fatalf("Reads = %q, want %q", got, want)
	}
}

func TestStreamReaderEndOfInputBeforeEndFrame(t *testing.T) {
	full := streamEncode('O', []byte("abcdef"))
	tests := []struct {
		name string
		wire []byte
		want string // the bytes read before the error
	}{
		{"empty input", nil, ""},
		{"a Frame and no End_Frame", full[:len(full)-frameHeaderLen], "abcdef"},
		{"cut inside the End_Frame", full[:len(full)-1], "abcdef"},
		{"cut inside the payload", full[:frameHeaderLen+2], ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sr, _ := NewStreamReader(bytes.NewReader(tc.wire), 'O')
			got, err := io.ReadAll(sr)
			if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) || err == io.EOF {
				t.Fatalf("ReadAll = %q, %v; want an error that wraps io.ErrUnexpectedEOF and does not match io.EOF", got, err)
			}
			if string(got) != tc.want {
				t.Fatalf("bytes before the error = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStreamReaderOtherErrorsAreWrapped(t *testing.T) {
	boom := errors.New("boom")
	t.Run("reader error", func(t *testing.T) {
		sr, _ := NewStreamReader(iotest.ErrReader(boom), 'O')
		n, err := sr.Read(make([]byte, 8))
		if n != 0 || !errors.Is(err, boom) || errors.Is(err, io.EOF) {
			t.Fatalf("Read = %d, %v; want an error that wraps the cause and does not match io.EOF", n, err)
		}
	})
	t.Run("reader error after a Frame", func(t *testing.T) {
		r := io.MultiReader(bytes.NewReader(frameEncode('O', []byte("ab"))), iotest.ErrReader(boom))
		sr, _ := NewStreamReader(r, 'O')
		got, err := io.ReadAll(sr)
		if string(got) != "ab" || !errors.Is(err, boom) || errors.Is(err, io.EOF) {
			t.Fatalf("ReadAll = %q, %v; want \"ab\" and an error wrapping the cause", got, err)
		}
	})
	t.Run("a type byte that is not a Frame_Type", func(t *testing.T) {
		sr, _ := NewStreamReader(bytes.NewReader([]byte("Q\x00\x00\x00\x00")), 'O')
		if _, err := sr.Read(make([]byte, 8)); !errors.Is(err, ErrBadFrameType) || errors.Is(err, io.EOF) {
			t.Fatalf("Read = %v, want ErrBadFrameType", err)
		}
	})
	t.Run("a declared length above MaxFrame", func(t *testing.T) {
		sr, _ := NewStreamReader(bytes.NewReader([]byte("O\xff\xff\xff\xff")), 'O')
		if _, err := sr.Read(make([]byte, 8)); !errors.Is(err, ErrFrameTooLarge) || errors.Is(err, io.EOF) {
			t.Fatalf("Read = %v, want ErrFrameTooLarge", err)
		}
	})
}

func TestStreamReaderWrongFrameType(t *testing.T) {
	for _, wire := range [][]byte{
		frameEncode('S', []byte("abc")),
		frameEncode('S', nil), // an End_Frame of another stream does not end this one
		append(frameEncode('O', []byte("ab")), frameEncode('S', []byte("cd"))...),
	} {
		cr := newCountingReader(bytes.NewReader(wire))
		sr, _ := NewStreamReader(cr, 'O')
		_, err := io.ReadAll(sr)
		if !errors.Is(err, ErrWrongFrameType) || errors.Is(err, io.EOF) || err == io.EOF {
			t.Fatalf("ReadAll of %q = %v, want ErrWrongFrameType and not io.EOF", wire, err)
		}
	}
}

func TestStreamReaderErrorsAreSticky(t *testing.T) {
	boom := errors.New("boom")
	cases := map[string]io.Reader{
		"reader error":      io.MultiReader(bytes.NewReader(frameEncode('O', []byte("ab"))), iotest.ErrReader(boom)),
		"end before end":    bytes.NewReader(frameEncode('O', []byte("ab"))),
		"wrong type":        bytes.NewReader(frameEncode('S', []byte("ab"))),
		"bad type byte":     bytes.NewReader([]byte("Q\x00\x00\x00\x00")),
		"length too large":  bytes.NewReader([]byte("O\xff\xff\xff\xff")),
		"truncated payload": bytes.NewReader(frameEncode('O', []byte("abcd"))[:7]),
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			cr := newCountingReader(r)
			sr, _ := NewStreamReader(cr, 'O')
			buf := make([]byte, 16)
			var first error
			for range 4 {
				_, err := sr.Read(buf)
				if err != nil {
					first = err
					break
				}
			}
			if first == nil || first == io.EOF {
				t.Fatalf("no error other than io.EOF: %v", first)
			}
			reads, consumed := cr.reads, cr.n
			for i := range 3 {
				n, err := sr.Read(buf)
				if n != 0 || err != first {
					t.Fatalf("Read %d after the error = %d, %v; want 0 and the same error %v", i, n, err, first)
				}
			}
			if cr.reads != reads || cr.n != consumed {
				t.Fatalf("later Reads touched the reader: %d more calls, %d more bytes", cr.reads-reads, cr.n-consumed)
			}
		})
	}
}

// TestStreamReaderTruncatedAtEveryOffset cuts small streams at every offset below their length, the offset that cuts off
// only the End_Frame and the offset 0 included, and requires bytes that are a prefix of the data and then an error that is
// not io.EOF (Requirement 7 criterion 10).
func TestStreamReaderTruncatedAtEveryOffset(t *testing.T) {
	for _, data := range []string{"", "a", "hello world", string(bytes.Repeat([]byte("xyz"), 5))} {
		wire := streamEncode('S', []byte(data))
		for cut := range len(wire) {
			sr, _ := NewStreamReader(bytes.NewReader(wire[:cut]), 'S')
			got, err := io.ReadAll(sr)
			if err == nil || errors.Is(err, io.EOF) || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("data %q cut at %d of %d: error %v, want one that wraps io.ErrUnexpectedEOF and not io.EOF", data, cut, len(wire), err)
			}
			if !bytes.HasPrefix([]byte(data), got) {
				t.Fatalf("data %q cut at %d: read %q, not a prefix of the data", data, cut, got)
			}
		}
	}
}
