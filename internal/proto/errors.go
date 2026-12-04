package proto

import "errors"

// Sentinel errors. Callers compare with errors.Is; this package wraps them (and any underlying I/O error) with %w.
var (
	// ErrFrameTooLarge reports a Frame payload, or a declared payload length, above MaxFrame, and an encoded Request
	// longer than MaxFrame.
	ErrFrameTooLarge = errors.New("proto: frame payload exceeds MaxFrame")

	// ErrBadFrameType reports a type byte that is not one of the 13 Frame_Types.
	ErrBadFrameType = errors.New("proto: byte is not a Frame_Type")

	// ErrStreamClosed reports use of a closed StreamWriter, including one stopped for good by a failed write.
	ErrStreamClosed = errors.New("proto: stream is closed")

	// ErrWrongFrameType reports a Frame read by a StreamReader whose type is not the stream's Frame_Type.
	ErrWrongFrameType = errors.New("proto: frame is not the stream's Frame_Type")

	// ErrInvalidRequest is wrapped by every DecodeRequest failure: malformed JSON, an unknown key, more than one
	// top-level value, trailing bytes, or a field outside its range. Its text, and the text of every decode error,
	// never carries a submitted value.
	ErrInvalidRequest = errors.New("proto: invalid Request")
)
