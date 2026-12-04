package journal

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Undo record kinds. The kind names the record: what the journal saw happen to the entry.
const (
	undoKindModify = "modify"
	undoKindRemove = "remove"
	undoKindCreate = "create"
	undoKindRename = "rename"
)

// Undo record entry types. The type names the entry: what the path held.
const (
	undoTypeFile    = "file"
	undoTypeDir     = "dir"
	undoTypeSymlink = "symlink"
)

var (
	// errUndoDecode is wrapped by every decodeUndo failure. Callers map it to ErrUndoLog. Its message and its
	// wrappers carry a fixed reason and never any text from the line, because a line holds guest-chosen names.
	errUndoDecode = errors.New("journal: undo record cannot be decoded")

	// errUndoEncode is wrapped by every encodeUndo failure. Nothing is written when it is returned.
	errUndoEncode = errors.New("journal: undo record cannot be encoded")
)

// undoRecord is one line of undo.jsonl. A record holds only the keys its Kind and Type allow (see undoWantKeys), so
// the fields that do not apply stay at their zero value and are left out of the encoding.
//
// Mode, Size and Pre are pointers so that a missing key (nil) and a zero value (pointer to 0) stay different, and
// the unsigned types make a negative number fail to decode. Kind is the record and Type is the entry. Mode holds
// permission bits; Rollback applies only the low nine (mode & 0o777), so the decoder does not range-check it.
//
// The field order is the key order on disk.
type undoRecord struct {
	Kind   string  `json:"kind"`
	Path   string  `json:"path,omitempty"`
	Type   string  `json:"type,omitempty"`
	Mode   *uint32 `json:"mode,omitempty"`
	Size   *uint64 `json:"size,omitempty"`
	Pre    *uint64 `json:"pre,omitempty"`
	Target string  `json:"target,omitempty"`
	From   string  `json:"from,omitempty"`
	To     string  `json:"to,omitempty"`
}

// undoKeys is a set of undoRecord keys.
type undoKeys uint16

const (
	undoKeyKind undoKeys = 1 << iota
	undoKeyPath
	undoKeyType
	undoKeyMode
	undoKeySize
	undoKeyPre
	undoKeyTarget
	undoKeyFrom
	undoKeyTo
)

// undoWantKeys is the per-kind and per-type table of the design: for each record shape, the keys it must carry and
// the only keys it may carry (the two sets are equal). On failure it returns a fixed reason.
//
//	modify or remove, file       kind path type mode size pre
//	modify or remove, dir        kind path type mode
//	modify or remove, symlink    kind path type target
//	create, any of the 3 types   kind path type
//	rename                       kind from to
func undoWantKeys(kind, typ string) (undoKeys, string) {
	const entry = undoKeyKind | undoKeyPath | undoKeyType
	switch kind {
	case undoKindRename:
		return undoKeyKind | undoKeyFrom | undoKeyTo, ""
	case undoKindModify, undoKindRemove, undoKindCreate:
		switch typ {
		case "":
			return 0, "missing required key"
		case undoTypeFile:
			if kind == undoKindCreate {
				return entry, ""
			}
			return entry | undoKeyMode | undoKeySize | undoKeyPre, ""
		case undoTypeDir:
			if kind == undoKindCreate {
				return entry, ""
			}
			return entry | undoKeyMode, ""
		case undoTypeSymlink:
			if kind == undoKindCreate {
				return entry, ""
			}
			return entry | undoKeyTarget, ""
		default:
			return 0, "unknown type"
		}
	default:
		return 0, "unknown kind"
	}
}

// keys reports which keys the record carries. A string key counts as carried when it is not empty and a number key
// when its pointer is not nil. Kind always counts, because the encoder always writes it.
func (r undoRecord) keys() undoKeys {
	k := undoKeyKind
	if r.Path != "" {
		k |= undoKeyPath
	}
	if r.Type != "" {
		k |= undoKeyType
	}
	if r.Mode != nil {
		k |= undoKeyMode
	}
	if r.Size != nil {
		k |= undoKeySize
	}
	if r.Pre != nil {
		k |= undoKeyPre
	}
	if r.Target != "" {
		k |= undoKeyTarget
	}
	if r.From != "" {
		k |= undoKeyFrom
	}
	if r.To != "" {
		k |= undoKeyTo
	}
	return k
}

// checkUndo validates rec against the table and returns a fixed reason, or "" when the record is valid. The reason
// never contains record content. An empty path, target, from or to is a missing required key, and one on a shape
// that does not allow the key counts as no key at all (the decoder's canonical comparison rejects the line).
func checkUndo(rec undoRecord) string {
	want, reason := undoWantKeys(rec.Kind, rec.Type)
	if reason != "" {
		return reason
	}
	have := rec.keys()
	if have&^want != 0 {
		return "key not allowed for this kind and type"
	}
	if want&^have != 0 {
		return "missing or empty required key"
	}
	if rec.Pre != nil && *rec.Pre < 1 {
		return "pre below 1"
	}
	return ""
}

// validUTF8 reports whether every string in the record is valid UTF-8.
func (r undoRecord) validUTF8() bool {
	return utf8.ValidString(r.Kind) && utf8.ValidString(r.Path) && utf8.ValidString(r.Type) &&
		utf8.ValidString(r.Target) && utf8.ValidString(r.From) && utf8.ValidString(r.To)
}

// encodeUndo returns rec as one JSON object followed by exactly one '\n'. Every '\n' inside a string is escaped by
// the JSON encoder, so that last byte is the only newline. The caller writes the result with a single Write.
//
// It returns an error wrapping errUndoEncode, and no bytes, for a record that does not match the table of
// undoWantKeys and for a string that is not valid UTF-8. The encoder would replace such bytes with U+FFFD, and a
// Rollback that acted on the changed path would miss the real one (Decision D-3). Nothing is ever written by this
// function. HTML escaping is off, as in the audit encoder, so '<', '>' and '&' appear as themselves.
func encodeUndo(rec undoRecord) ([]byte, error) {
	if !rec.validUTF8() {
		return nil, fmt.Errorf("%w: string is not valid UTF-8", errUndoEncode)
	}
	if reason := checkUndo(rec); reason != "" {
		return nil, fmt.Errorf("%w: %s", errUndoEncode, reason)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rec); err != nil {
		return nil, fmt.Errorf("%w: %w", errUndoEncode, err)
	}
	return buf.Bytes(), nil
}

// decodeUndo decodes one line of undo.jsonl. It accepts the line as encodeUndo returned it, or with its terminating
// '\n' already removed by the reader; a second '\n' or any other byte after the object is an error.
//
// It is strict, and every failure wraps errUndoDecode with a fixed reason: malformed JSON, an unknown field (the
// decoder disallows them), a wrong value type (a negative or fractional number for mode, size or pre), bytes after
// the object, an unknown kind or type, a missing or empty required key, a key the kind and type do not allow, and a
// pre below 1.
//
// The last check re-encodes the decoded record with encodeUndo and requires the bytes to equal the line. A
// duplicate key (the Go decoder keeps the last), a key in a different case (the Go decoder matches keys without
// regard to case), a different key order, white space, a number or string written another way, a key set to null or
// to an empty string where the shape does not allow it, and bytes that are not valid UTF-8 all fail this check, as
// the audit verifier's canonical comparison does. So a line that decodes is exactly a line encodeUndo can write.
func decodeUndo(line []byte) (undoRecord, error) {
	body := bytes.TrimSuffix(line, []byte{'\n'})

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var rec undoRecord
	if err := dec.Decode(&rec); err != nil {
		return undoRecord{}, undoDecodeError("malformed JSON, unknown field or wrong value type")
	}
	if _, err := dec.Token(); err != io.EOF {
		return undoRecord{}, undoDecodeError("bytes after the object")
	}
	if reason := checkUndo(rec); reason != "" {
		return undoRecord{}, undoDecodeError(reason)
	}
	canon, err := encodeUndo(rec)
	if err != nil {
		return undoRecord{}, undoDecodeError("record cannot be encoded")
	}
	if !bytes.Equal(canon[:len(canon)-1], body) {
		return undoRecord{}, undoDecodeError("non-canonical encoding")
	}
	return rec, nil
}

// undoDecodeError wraps errUndoDecode with a fixed reason.
func undoDecodeError(reason string) error {
	return fmt.Errorf("%w: %s", errUndoDecode, reason)
}

// preName returns the file name of Pre_Image number n inside the Pre_Image_Dir: n as at least six decimal digits.
// It is the only way the journal builds a Pre_Image name. It takes a number and never a string, so no part of a name
// comes from guest text. Pre_Image numbers start at 1.
func preName(n uint64) string {
	return fmt.Sprintf("%06d", n)
}
