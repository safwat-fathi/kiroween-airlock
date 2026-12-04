package proto

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

// CloneSpec is the value of the "clone" key of a Request: the budget of a clone-mode run. A Request that carries one
// is a clone-mode request. Both keys are always encoded, including a 0.
type CloneSpec struct {
	Bytes   int64 `json:"bytes"`
	Entries int64 `json:"entries"`
}

// Request describes the command that the guest runs. Argv and Dir are always encoded. Every other key is left out of
// the encoding while its field holds the zero value.
type Request struct {
	Argv    []string          `json:"argv"`
	Dir     string            `json:"dir"`
	Env     map[string]string `json:"env,omitempty"`
	TTY     bool              `json:"tty,omitempty"`
	Rows    int               `json:"rows,omitempty"`
	Cols    int               `json:"cols,omitempty"`
	SeedLen int64             `json:"seed_len,omitempty"`
	Clone   *CloneSpec        `json:"clone,omitempty"`
}

// maxTermSize is the largest value of Request.Rows and Request.Cols that DecodeRequest accepts.
const maxTermSize = 65535

// EncodeRequest returns the JSON encoding of r. Equal Requests give equal bytes, because encoding/json writes map keys
// in sorted order, and a nil Env and an empty one both leave the "env" key out.
//
// Every string of r (each Argv element, Dir, each Env name and value) must be valid UTF-8. encoding/json would replace
// invalid bytes with U+FFFD and so change which file or argument the guest sees, so EncodeRequest returns an error and
// no bytes instead. An encoding longer than MaxFrame returns an error that wraps ErrFrameTooLarge and no bytes. The error
// text never contains a string of r.
func EncodeRequest(r Request) ([]byte, error) {
	for i, a := range r.Argv {
		if !utf8.ValidString(a) {
			return nil, fmt.Errorf("proto: encode Request: argv[%d] is not valid UTF-8", i)
		}
	}
	if !utf8.ValidString(r.Dir) {
		return nil, errors.New("proto: encode Request: dir is not valid UTF-8")
	}
	for k, v := range r.Env {
		if !utf8.ValidString(k) {
			return nil, errors.New("proto: encode Request: an env name is not valid UTF-8")
		}
		if !utf8.ValidString(v) {
			return nil, errors.New("proto: encode Request: an env value is not valid UTF-8")
		}
	}
	b, err := json.Marshal(r)
	if err != nil {
		// Unreachable for a Request that passed the checks above; json.Marshal has nothing else to refuse here.
		return nil, fmt.Errorf("proto: encode Request: %w", err)
	}
	if len(b) > MaxFrame {
		return nil, fmt.Errorf("%w: encoded Request is %d bytes, limit %d", ErrFrameTooLarge, len(b), MaxFrame)
	}
	return b, nil
}

// requestKeys are the JSON key paths that a decode error may name. An error text is built only from this list, never
// from the input, so a key of the guest's choosing cannot reach it.
var requestKeys = map[string]bool{
	"argv": true, "dir": true, "env": true, "tty": true, "rows": true, "cols": true, "seed_len": true,
	"clone": true, "clone.bytes": true, "clone.entries": true,
}

// requestError returns an ErrInvalidRequest error with fixed text: what is wrong, never the value that was submitted.
func requestError(what string) error {
	return fmt.Errorf("%w: %s", ErrInvalidRequest, what)
}

// DecodeRequest parses data, which must be exactly one JSON object and nothing else: the first byte is '{' and no byte,
// whitespace included, follows the object. That is the literal reading of Requirement 5 criterion 9. The object may
// hold only the keys of Request and CloneSpec. A numeric field must be a JSON integer, so a string, a fraction or an
// exponent is refused. Then argv must be non-empty, rows and cols in 0 to 65,535, seed_len in 0 to MaxSeedHost, and
// clone.bytes and clone.entries at least 0.
//
// encoding/json matches a key to its field without regard to letter case, so a key that differs from a defined key
// only in case is accepted and means that field. The input is untrusted and may carry anything in argv, dir and env, so
// every error wraps ErrInvalidRequest, has fixed text that names the JSON key and the kind of defect, and never
// includes encoding/json's own text (it echoes unknown key names) or a submitted value.
func DecodeRequest(data []byte) (Request, error) {
	if len(data) == 0 || data[0] != '{' {
		return Request{}, requestError("input is not a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var req Request
	if err := dec.Decode(&req); err != nil {
		return Request{}, decodeFailure(err)
	}
	if dec.InputOffset() != int64(len(data)) {
		return Request{}, requestError("input has data after the JSON object")
	}

	switch {
	case len(req.Argv) == 0:
		return Request{}, requestError("argv is empty or missing")
	case req.Rows < 0 || req.Rows > maxTermSize:
		return Request{}, requestError("rows is outside 0 to 65535")
	case req.Cols < 0 || req.Cols > maxTermSize:
		return Request{}, requestError("cols is outside 0 to 65535")
	case req.SeedLen < 0 || req.SeedLen > MaxSeedHost:
		return Request{}, requestError("seed_len is outside 0 to MaxSeedHost")
	case req.Clone != nil && req.Clone.Bytes < 0:
		return Request{}, requestError("clone.bytes is negative")
	case req.Clone != nil && req.Clone.Entries < 0:
		return Request{}, requestError("clone.entries is negative")
	}
	return req, nil
}

// decodeFailure turns an error of json.Decoder into an ErrInvalidRequest error with fixed text. A type error names its
// key, taken from the decoder's field path. That path also holds the guest's own text (an env name as in "env.NAME", an
// array index as in "argv.1"), so the key is the whole path when it is one of requestKeys and otherwise the part before
// the first dot, and it is used only when it is one of requestKeys.
func decodeFailure(err error) error {
	var typeErr *json.UnmarshalTypeError
	var syntaxErr *json.SyntaxError
	switch {
	case errors.As(err, &typeErr):
		key := typeErr.Field
		if !requestKeys[key] {
			key, _, _ = strings.Cut(key, ".")
		}
		if requestKeys[key] {
			return requestError(key + " has the wrong JSON type or is not an integer")
		}
		return requestError("a key has the wrong JSON type or is not an integer")
	case errors.As(err, &syntaxErr), errors.Is(err, io.ErrUnexpectedEOF):
		return requestError("input is not valid JSON")
	default:
		// DisallowUnknownFields reports a key that Request does not define with a plain error, and that is all that is left.
		return requestError("input has a key that Request does not define")
	}
}
