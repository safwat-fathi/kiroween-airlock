package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

// Genesis is the Prev of the first record in every log.
const Genesis = "airlock-audit-v1"

// LineCap is the longest line Append writes and Verify accepts, in bytes, counting the terminating '\n'.
const LineCap = 1 << 20

// Decision values. Only an exact DecisionAllow skips the fsync in Append; every other string, the empty string and
// near-misses such as "Allow" included, is synced.
const (
	DecisionAllow        = "allow"
	DecisionDeny         = "deny"
	DecisionCanary       = "canary"
	DecisionHidden       = "hidden"
	DecisionJournalError = "journal-error"
)

// Record is one audit event and one line of the log.
//
// The caller supplies Time, Phase, Op, Path, Decision and Detail. Append overwrites Seq, Prev and Hash. Every field
// is always present in the encoding (no omitempty), and the field order here is the key order on disk. Hash must stay
// the last field: encodeLine is encodeBody with the hash inserted before the closing brace, and Verify relies on that
// to re-encode a decoded record and compare it with the bytes it read.
type Record struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Phase    string    `json:"phase"`
	Op       string    `json:"op"`
	Path     string    `json:"path"`
	Decision string    `json:"decision"`
	Detail   string    `json:"detail"`
	Prev     string    `json:"prev"`
	Hash     string    `json:"hash"`
}

// recordBody is Record without Hash, with the same field order and tags. It is what chainHash covers.
type recordBody struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Phase    string    `json:"phase"`
	Op       string    `json:"op"`
	Path     string    `json:"path"`
	Decision string    `json:"decision"`
	Detail   string    `json:"detail"`
	Prev     string    `json:"prev"`
}

// encodeBody returns the Record_Body: the JSON object of r without Hash, with no trailing newline. The encoding is
// deterministic, so the same record always gives the same bytes. Append and Verify both obtain the bytes that
// chainHash covers from this function and from no other.
func encodeBody(r Record) ([]byte, error) {
	b, err := encodeJSON(recordBody{
		Seq:      r.Seq,
		Time:     r.Time,
		Phase:    r.Phase,
		Op:       r.Op,
		Path:     r.Path,
		Decision: r.Decision,
		Detail:   r.Detail,
		Prev:     r.Prev,
	})
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b, []byte{'\n'}), nil
}

// encodeLine returns the line for r: the JSON object with Hash included, followed by exactly one '\n'. Every '\n'
// inside a string field is escaped by the JSON encoder, so the final byte is the only newline in the result.
func encodeLine(r Record) ([]byte, error) {
	return encodeJSON(r)
}

// chainHash returns the lower-case hexadecimal SHA-256 of the bytes of prev followed by body.
func chainHash(prev string, body []byte) string {
	buf := make([]byte, 0, len(prev)+len(body))
	buf = append(buf, prev...)
	buf = append(buf, body...)
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

// encodeJSON marshals v with HTML escaping off, so '<', '>' and '&' are written as themselves. json.Encoder ends its
// output with one '\n'. It replaces bytes that are not valid UTF-8 in a string with U+FFFD, and it returns an error
// for a time outside the years 0 to 9999.
func encodeJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
