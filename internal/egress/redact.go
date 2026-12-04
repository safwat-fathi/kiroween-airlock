package egress

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"

	"airlock/internal/policy"
)

// This file holds the upstream error-body handling of Factotum (Requirements 2.11, 16.1 to 16.3). An upstream that
// rejects a request often echoes the credential it was sent. The echo must reach neither the audit log nor the
// guest, so the start of every error body is redacted before the response status is written.

// redactionMarker replaces every occurrence of the resolved secret in the peeked part of an upstream error body
// (Requirement 16.1).
const redactionMarker = "[REDACTED]"

// errRedactNoResponse is returned by redactErrorBody for a nil response. httputil.ReverseProxy turns an error from
// ModifyResponse into its ErrorHandler, which writes 502, so the Handler fails closed.
var errRedactNoResponse = errors.New("egress: redact: no upstream response")

// redactErrorBody is the body of the ModifyResponse hook of the Factotum ReverseProxy. secret is the resolved
// credential that the request carried, and the caller guarantees it is not empty (Requirement 14.5). phase and
// target go into the Deny_Event, and emit may be nil. ReverseProxy calls ModifyResponse before it writes the
// response status, so the event always precedes the status (Requirement 2.9).
//
// When resp.StatusCode is below 400 the function reads no body byte, emits nothing and leaves resp untouched
// (Requirement 16.3).
//
// For a status of 400 or more the function:
//
//  1. reads at most errorPeekLimit bytes of resp.Body, the peek;
//  2. replaces every occurrence of secret in the peek with redactionMarker;
//  3. emits one Deny_Event, component "factotum", whose Detail is "upstream status <code>: <redacted peek>"
//     (Requirement 16.1);
//  4. replaces resp.Body with the redacted peek followed by the upstream bytes that were not read, and sets
//     resp.ContentLength to -1 and removes the Content-Length header, so that the header never disagrees with the
//     delivered body (Requirement 16.2). The original bytes of the peek are never delivered (C-3).
//
// Limits, all of which follow the requirements and are not fixed here:
//   - A secret that starts after the peek, or that straddles its end, is not redacted (C-3).
//   - Only the literal bytes of secret are found. A re-encoded echo (JSON escapes, percent escapes) is not.
//   - A body that carries a Content-Encoding is not decoded, so a secret inside it is not found. Factotum strips
//     the guest Accept-Encoding, which leaves net/http's Transport to ask for gzip and decode the reply itself
//     before this function sees it.
//   - A secret that is part of the redactionMarker text cannot be redacted, since the marker would contain it.
//
// A read error in the middle of the peek is not an error of this function. The bytes read so far are redacted and
// delivered, and the next read of the new body returns the read error, so the guest sees a failed transfer and not
// a short body that looks complete.
func redactErrorBody(resp *http.Response, secret string, emit func(Event), phase policy.Phase, target string) error {
	if resp == nil {
		return errRedactNoResponse
	}
	if resp.StatusCode < http.StatusBadRequest {
		return nil
	}

	orig := resp.Body
	if orig == nil {
		orig = http.NoBody
	}

	// io.CopyN reports io.EOF only when the body ended before the limit, and passes every other read error through
	// unchanged, including io.ErrUnexpectedEOF from a cut-off transfer. A limit of 0 or less reads nothing.
	var peek bytes.Buffer
	_, err := io.CopyN(&peek, orig, int64(max(errorPeekLimit, 0)))

	var rest io.Reader
	switch {
	case err == nil:
		// The limit was reached. Whatever is left stays in orig.
		rest = orig
	case errors.Is(err, io.EOF):
		// The whole body fits in the peek.
		rest = http.NoBody
	default:
		// The read failed. Deliver what arrived, then the same error.
		rest = errReader{err: err}
	}

	redacted := peek.Bytes()
	if secret != "" {
		redacted = redactSecret(redacted, []byte(secret))
	}

	// emitDeny does not truncate Detail, so the snippet of up to errorPeekLimit bytes reaches the caller whole.
	emitDeny(emit, Event{
		Component: componentFactotum,
		Phase:     phase,
		Target:    target,
		Detail:    "upstream status " + strconv.Itoa(resp.StatusCode) + ": " + string(redacted),
	})

	resp.Body = &redactedBody{
		Reader: io.MultiReader(bytes.NewReader(redacted), rest),
		Closer: orig,
	}
	resp.ContentLength = -1
	resp.Header.Del("Content-Length")
	return nil
}

// redactSecret returns b with each occurrence of secret replaced by redactionMarker. Occurrences that overlap, such
// as "aba" twice in "ababa", are replaced as one run, so that no part of the secret is left behind. Occurrences
// that do not overlap, including ones that touch, each get their own marker, which is the result of
// bytes.ReplaceAll. It returns b itself when there is no occurrence, and it returns b unchanged for an empty secret,
// because an empty secret matches everywhere and hides nothing.
func redactSecret(b, secret []byte) []byte {
	if len(secret) == 0 {
		return b
	}
	var out []byte
	copied := 0                // b[:copied] is already in out
	runStart, runEnd := -1, -1 // the run of overlapping occurrences being built; -1 when there is none
	closeRun := func() {
		if runStart < 0 {
			return
		}
		out = append(out, b[copied:runStart]...)
		out = append(out, redactionMarker...)
		copied = runEnd
	}
	for from := 0; ; {
		i := bytes.Index(b[from:], secret)
		if i < 0 {
			break
		}
		start := from + i
		if runStart >= 0 && start < runEnd {
			runEnd = start + len(secret)
		} else {
			closeRun()
			runStart, runEnd = start, start+len(secret)
		}
		// Search again one byte on, so that an occurrence that overlaps this one is found as well.
		from = start + 1
	}
	closeRun()
	if out == nil {
		return b
	}
	return append(out, b[copied:]...)
}

// redactedBody is the replacement response body: it reads from the redacted peek and the unread rest, and closes
// the original upstream body.
type redactedBody struct {
	io.Reader
	io.Closer
}

// errReader returns err on every read.
type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }
