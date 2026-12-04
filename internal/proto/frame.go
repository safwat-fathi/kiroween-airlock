package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Wire layout of one Frame:
//
//	byte 0     Frame_Type, one of the 13 values in frameTypes
//	bytes 1-4  payload length, big-endian uint32, 0 to MaxFrame
//	bytes 5... payload, exactly the declared length
const frameHeaderLen = 5

// FrameType is the first byte of a Frame. Exactly 13 byte values are valid; see Valid.
//
// The 13 types are deliberately not named here. What each one carries belongs to the control protocol, which is built on
// this package. Callers declare their own named constants of type FrameType.
type FrameType byte

// frameTypes is the set of valid Frame_Types: R S I Z W O E X C A Y T F.
var frameTypes = [13]byte{'R', 'S', 'I', 'Z', 'W', 'O', 'E', 'X', 'C', 'A', 'Y', 'T', 'F'}

// Valid reports whether t is one of the 13 Frame_Types. WriteFrame, ReadFrame, NewStreamWriter and NewStreamReader all
// use this one check.
func (t FrameType) Valid() bool {
	for _, b := range frameTypes {
		if byte(t) == b {
			return true
		}
	}
	return false
}

// WriteFrame writes one Frame, a header followed by payload, to w in exactly one Write call, so that writers that
// serialize on a mutex never interleave the bytes of two Frames.
//
// It returns ErrBadFrameType for a type that is not a Frame_Type and then ErrFrameTooLarge for a payload longer than
// MaxFrame, in both cases before any Write call. An error from w is wrapped with %w. A short write with a nil error
// returns an error that wraps io.ErrShortWrite. The payload is copied into a new buffer, so WriteFrame neither changes
// the caller's slice nor keeps a reference to it.
func WriteFrame(w io.Writer, t FrameType, payload []byte) error {
	if !t.Valid() {
		return fmt.Errorf("%w: 0x%02x", ErrBadFrameType, byte(t))
	}
	if len(payload) > MaxFrame {
		return fmt.Errorf("%w: %d bytes, limit %d", ErrFrameTooLarge, len(payload), MaxFrame)
	}

	buf := make([]byte, frameHeaderLen+len(payload))
	buf[0] = byte(t)
	binary.BigEndian.PutUint32(buf[1:frameHeaderLen], uint32(len(payload)))
	copy(buf[frameHeaderLen:], payload)

	n, err := w.Write(buf)
	if err != nil {
		return fmt.Errorf("proto: write frame: %w", err)
	}
	if n < len(buf) {
		return fmt.Errorf("proto: write frame: %w", io.ErrShortWrite)
	}
	return nil
}

// ReadFrame reads exactly one Frame from r: the five header bytes and then the declared payload, and no byte beyond.
// Everything r delivers is untrusted.
//
// It returns io.EOF itself only when r reports end of input before any header byte arrives, a clean boundary. A header
// cut after 1 to 4 bytes, or a payload cut short (including one with no payload byte at all), returns an error that wraps
// io.ErrUnexpectedEOF and never io.EOF. A type byte that is not a Frame_Type returns ErrBadFrameType, and a declared
// length above MaxFrame returns ErrFrameTooLarge; both are decided from the header alone, before any payload byte is read
// and before any buffer is sized from the length. Any other error from r is wrapped with %w.
//
// The returned payload is a new slice for every call, of exactly the declared length (empty, not nil, for a length of 0).
func ReadFrame(r io.Reader) (FrameType, []byte, error) {
	var hdr [frameHeaderLen]byte
	n, err := readFull(r, hdr[:])
	if err != nil {
		switch err {
		case io.EOF:
			// readFull returns io.EOF only when it read no byte.
			return 0, nil, io.EOF
		case io.ErrUnexpectedEOF:
			return 0, nil, fmt.Errorf("proto: truncated frame header (%d of %d bytes): %w", n, frameHeaderLen, io.ErrUnexpectedEOF)
		default:
			return 0, nil, fmt.Errorf("proto: read frame header: %w", err)
		}
	}

	t := FrameType(hdr[0])
	if !t.Valid() {
		return 0, nil, fmt.Errorf("%w: 0x%02x", ErrBadFrameType, hdr[0])
	}
	length := binary.BigEndian.Uint32(hdr[1:frameHeaderLen])
	if length > MaxFrame {
		return 0, nil, fmt.Errorf("%w: declared %d bytes, limit %d", ErrFrameTooLarge, length, MaxFrame)
	}

	// length is at most MaxFrame here, so this allocation is bounded.
	payload := make([]byte, length)
	if length > 0 {
		if _, err := readFull(r, payload); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				// The header was complete, so end of input here, even with no payload byte read, is a cut frame.
				return 0, nil, fmt.Errorf("proto: truncated frame payload (declared %d bytes): %w", length, io.ErrUnexpectedEOF)
			}
			return 0, nil, fmt.Errorf("proto: read frame payload: %w", err)
		}
	}
	return t, payload, nil
}

// readFull fills buf from r. It returns io.EOF only when it read no byte and r reported end of input, and
// io.ErrUnexpectedEOF when r reported end of input after some bytes. It treats an error that wraps io.EOF the same as
// io.EOF itself, so that such an error can never come out of a half-read frame wrapped and still match io.EOF.
func readFull(r io.Reader, buf []byte) (int, error) {
	n, err := io.ReadFull(r, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF && errors.Is(err, io.EOF) {
		if n == 0 {
			return n, io.EOF
		}
		return n, io.ErrUnexpectedEOF
	}
	return n, err
}
