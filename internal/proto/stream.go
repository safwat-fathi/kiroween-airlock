package proto

import (
	"errors"
	"fmt"
	"io"
)

// streamChunkSize is the Stream_Chunk_Size: the most payload bytes one Frame of a stream carries (256 KiB). A Write of
// more bytes is cut into Frames of exactly this size and one last Frame of 1 to this many bytes.
const streamChunkSize = 256 << 10

// StreamWriter turns a sequence of Write calls into a Stream: Frames of one Frame_Type, each with a non-empty payload of
// at most 256 KiB, ended by one empty End_Frame that Close writes. It implements io.WriteCloser.
//
// A StreamWriter owns no connection. Close never closes the underlying writer. It is not safe for concurrent use, and
// two writers must not share one underlying writer without a lock around each Write and Close call, because a stream
// of several Frames is more than one Write on the underlying writer.
type StreamWriter struct {
	w io.Writer
	t FrameType

	// err is nil while the writer is open. After Close it is ErrStreamClosed. After a failed WriteFrame it is
	// ErrStreamClosed joined with the cause, so that no later Write or Close touches w and no End_Frame follows a Frame
	// that failed.
	err error
}

// NewStreamWriter returns a StreamWriter for Frames of type t on w. It writes nothing. A t that is not a Frame_Type gives
// an error that wraps ErrBadFrameType and a nil StreamWriter.
func NewStreamWriter(w io.Writer, t FrameType) (*StreamWriter, error) {
	if !t.Valid() {
		return nil, fmt.Errorf("%w: 0x%02x", ErrBadFrameType, byte(t))
	}
	return &StreamWriter{w: w, t: t}, nil
}

// Write sends p as Frames of the stream's type, in order: every Frame but the last carries exactly 256 KiB and the last
// carries 1 to 256 KiB. All Frames are written before it returns n = len(p) and a nil error. A Write of 0 bytes writes
// nothing and returns 0, nil, because an empty Frame is the End_Frame.
//
// A WriteFrame failure returns an error that wraps the cause with %w and the number of bytes of the Frames that were
// written whole. The writer then refuses every later Write and Close with an error that matches ErrStreamClosed and the
// cause, and writes nothing, so a stream that was cut short never ends with an End_Frame. A Write or Close after Close
// returns ErrStreamClosed and writes nothing.
func (s *StreamWriter) Write(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	written := 0
	for len(p) > 0 {
		n := min(len(p), streamChunkSize)
		if err := WriteFrame(s.w, s.t, p[:n]); err != nil {
			s.err = errors.Join(ErrStreamClosed, err)
			return written, fmt.Errorf("proto: write stream frame: %w", err)
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

// Close writes exactly one End_Frame, an empty Frame of the stream's type, and returns nil. It does not close the
// underlying writer. A Close after Close, or after a failed Write, returns an error that matches ErrStreamClosed and
// writes nothing. If the End_Frame itself fails to write, Close returns an error that wraps the cause and the writer is
// closed for good.
func (s *StreamWriter) Close() error {
	if s.err != nil {
		return s.err
	}
	if err := WriteFrame(s.w, s.t, nil); err != nil {
		s.err = errors.Join(ErrStreamClosed, err)
		return fmt.Errorf("proto: write stream end frame: %w", err)
	}
	s.err = ErrStreamClosed
	return nil
}

// StreamReader reads the payload of a Stream back as an io.Reader. It returns io.EOF only after it has read the End_Frame,
// so a stream that the connection cut anywhere, even exactly before the End_Frame, is an error and never a short read.
//
// A StreamReader does not demultiplex: it is made for one Frame_Type and a Frame of another type is an error. It does not
// enforce MaxSeedHost or MaxSeedGuest; the caller counts bytes. It is not safe for concurrent use.
type StreamReader struct {
	r io.Reader
	t FrameType

	pending []byte // unread payload of the last Frame read
	done    bool   // the End_Frame was read
	err     error  // the first error other than io.EOF; every later Read returns it
}

// NewStreamReader returns a StreamReader for Frames of type t on r. It reads nothing. A t that is not a Frame_Type gives
// an error that wraps ErrBadFrameType and a nil StreamReader.
func NewStreamReader(r io.Reader, t FrameType) (*StreamReader, error) {
	if !t.Valid() {
		return nil, fmt.Errorf("%w: 0x%02x", ErrBadFrameType, byte(t))
	}
	return &StreamReader{r: r, t: t}, nil
}

// Read copies stream payload into p. It serves the unread bytes of the current Frame first and reads a new Frame only
// when none is left, so it never reads past the Frame it needs.
//
// An End_Frame gives 0, io.EOF, and every later Read gives io.EOF without touching the underlying reader. That is the
// only io.EOF it returns. The underlying reader ending before the End_Frame gives an error that wraps io.ErrUnexpectedEOF
// and does not match io.EOF. A Frame of another type gives an error that wraps ErrWrongFrameType, and any other error
// from the Frame layer is wrapped with %w. Every such error is sticky: later Reads return it again and read nothing.
//
// A Read with an empty p returns 0, nil after the checks above and reads nothing, even when no payload is pending, so a
// caller that polls with an empty buffer cannot move the stream forward and cannot be made to wait on the connection.
func (s *StreamReader) Read(p []byte) (int, error) {
	if s.done {
		return 0, io.EOF
	}
	if s.err != nil {
		return 0, s.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(s.pending) == 0 {
		t, payload, err := ReadFrame(s.r)
		switch {
		case err == io.EOF:
			// ReadFrame returns io.EOF itself only at a Clean_Boundary, which here is before the End_Frame.
			s.err = fmt.Errorf("proto: stream ended before its end frame: %w", io.ErrUnexpectedEOF)
			return 0, s.err
		case err != nil:
			s.err = fmt.Errorf("proto: read stream frame: %w", err)
			return 0, s.err
		case t != s.t:
			s.err = fmt.Errorf("%w: got 0x%02x, want 0x%02x", ErrWrongFrameType, byte(t), byte(s.t))
			return 0, s.err
		case len(payload) == 0:
			s.done = true
			return 0, io.EOF
		}
		s.pending = payload
	}
	n := copy(p, s.pending)
	s.pending = s.pending[n:]
	return n, nil
}
