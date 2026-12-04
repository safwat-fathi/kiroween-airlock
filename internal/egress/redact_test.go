package egress

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"airlock/internal/policy"
)

// Tests of redact.go: the redaction of an upstream error body (Requirements 16.1 to 16.3, 31.5). The pure function is
// tested on hand-built responses, and the whole path is tested through the Handler against a Mock_Upstream that echoes
// the credential it was sent.

const redactSecretValue = "sk-redact-0123456789abcdef"

// countingBody is a response body that counts the bytes read from it and notes that it was closed.
type countingBody struct {
	r      io.Reader
	read   int
	closed bool
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

func (c *countingBody) Close() error {
	c.closed = true
	return nil
}

func newErrorResponse(status int, body string) (*http.Response, *countingBody) {
	cb := &countingBody{r: strings.NewReader(body)}
	return &http.Response{
		StatusCode:    status,
		Header:        http.Header{"Content-Length": {strconv.Itoa(len(body))}, "Content-Type": {"text/plain"}},
		Body:          cb,
		ContentLength: int64(len(body)),
	}, cb
}

// runRedact calls redactErrorBody and returns the delivered body, the events, and the response.
func runRedact(t *testing.T, status int, body, secret string) (delivered string, events []Event, resp *http.Response, orig *countingBody) {
	t.Helper()
	resp, orig = newErrorResponse(status, body)
	err := redactErrorBody(resp, secret, func(ev Event) { events = append(events, ev) }, policy.AgentCode, "/provider/modelco/x")
	if err != nil {
		t.Fatalf("redactErrorBody: %v", err)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read the delivered body: %v", err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	return string(b), events, resp, orig
}

// TestRedactErrorBody is the table for Requirements 16.1 and 16.2: the secret in the first errorPeekLimit bytes is
// replaced, the Event holds the same redacted text, and the bytes after the peek arrive.
func TestRedactErrorBody(t *testing.T) {
	s := redactSecretValue
	pad := func(n int) string { return strings.Repeat("a", n) }
	tests := []struct {
		name string
		body string
		want string
	}{
		{"a body that holds no secret", "plain error", "plain error"},
		{"an empty body", "", ""},
		{"the secret alone", s, "[REDACTED]"},
		{"the secret at the start", s + " rest", "[REDACTED] rest"},
		{"the secret at the end", "echo: " + s, "echo: [REDACTED]"},
		{"the secret in the middle", "bad key " + s + " given", "bad key [REDACTED] given"},
		{"the secret twice", s + "," + s, "[REDACTED],[REDACTED]"},
		{"two secrets that touch", s + s, "[REDACTED][REDACTED]"},
		{"a body shorter than the secret", s[:len(s)-1], s[:len(s)-1]},
		{"a prefix of the secret", s[:10] + " x", s[:10] + " x"},
		{"the secret at the very start of the peek", s + pad(errorPeekLimit-len(s)), "[REDACTED]" + pad(errorPeekLimit-len(s))},
		{"the secret ending at the last byte of the peek", pad(errorPeekLimit-len(s)) + s, pad(errorPeekLimit-len(s)) + "[REDACTED]"},
		{"bytes after the peek arrive", pad(errorPeekLimit) + "TAIL" + pad(1000), pad(errorPeekLimit) + "TAIL" + pad(1000)},
		{"the secret in the peek and bytes after it", s + pad(errorPeekLimit) + "TAIL", "[REDACTED]" + pad(errorPeekLimit) + "TAIL"},
		{"JSON error that echoes the key", `{"error":{"message":"invalid key ` + s + `"}}`, `{"error":{"message":"invalid key [REDACTED]"}}`},
	}
	for _, tc := range tests {
		for _, status := range []int{400, 401, 403, 404, 429, 500, 502, 599} {
			t.Run(tc.name+" status "+strconv.Itoa(status), func(t *testing.T) {
				got, events, resp, orig := runRedact(t, status, tc.body, s)
				if got != tc.want {
					t.Errorf("delivered body %q, want %q", got, tc.want)
				}
				if len(events) != 1 {
					t.Fatalf("events %+v, want exactly one", events)
				}
				ev := events[0]
				wantDetail := "upstream status " + strconv.Itoa(status) + ": " + redactedPeek(tc.body, s)
				if ev.Detail != wantDetail {
					t.Errorf("event detail %q, want %q", ev.Detail, wantDetail)
				}
				if ev.Component != componentFactotum || ev.Phase != policy.AgentCode || ev.Target != "/provider/modelco/x" || ev.Decision != decisionDeny {
					t.Errorf("event %+v is not a Factotum Deny_Event for the request", ev)
				}
				// No row puts a whole secret outside the peek, so none may reach the guest or the event.
				if strings.Contains(got, s) || strings.Contains(ev.Detail, s) {
					t.Errorf("the secret reached the guest or the event: body %q, detail %q", got, ev.Detail)
				}
				// Requirement 16.2: the header agrees with the body, which here means that there is no header.
				if resp.ContentLength != -1 || resp.Header.Get("Content-Length") != "" {
					t.Errorf("ContentLength %d, header %q; want -1 and none", resp.ContentLength, resp.Header.Get("Content-Length"))
				}
				if resp.Header.Get("Content-Type") != "text/plain" {
					t.Errorf("another header changed: %v", resp.Header)
				}
				if !orig.closed {
					t.Error("closing the new body did not close the upstream body")
				}
			})
		}
	}
}

// redactedPeek is the model of the Event text: the first errorPeekLimit bytes of body with the secret replaced.
func redactedPeek(body, secret string) string {
	peek := body[:min(len(body), errorPeekLimit)]
	return strings.ReplaceAll(peek, secret, redactionMarker)
}

// TestRedactSecretStraddlingThePeekIsNotRedacted records the limit of Requirement 16.4 and decision C-3: only a secret
// that starts and ends inside the first errorPeekLimit bytes is found. The test names the limit, so that a change to it
// is a decision and not an accident.
func TestRedactSecretStraddlingThePeekIsNotRedacted(t *testing.T) {
	s := redactSecretValue
	body := strings.Repeat("a", errorPeekLimit-5) + s
	got, events, _, _ := runRedact(t, 401, body, s)
	if got != body {
		t.Errorf("the delivered body changed: %q", got)
	}
	if len(events) != 1 || strings.Contains(events[0].Detail, s) {
		// The event holds only the first errorPeekLimit bytes, which end inside the secret.
		t.Errorf("events %+v: the peek must not hold the whole secret", events)
	}
	if !strings.Contains(events[0].Detail, s[:5]) {
		t.Errorf("the peek should end inside the secret: %q", events[0].Detail)
	}

	// The control: the same body with the secret moved to end at the last byte of the peek is redacted.
	body = strings.Repeat("a", errorPeekLimit-len(s)) + s + "tail"
	if got, _, _, _ := runRedact(t, 401, body, s); strings.Contains(got, s) {
		t.Errorf("a secret that ends at the last byte of the peek was not redacted: %q", got)
	}
}

// TestRedactSuccessStatusIsUntouched shows Requirement 16.3: a status below 400 reads no body byte, emits no Event and
// leaves the response as it was, even when the body echoes the secret.
func TestRedactSuccessStatusIsUntouched(t *testing.T) {
	body := "echo " + redactSecretValue
	for _, status := range []int{100, 101, 200, 201, 204, 206, 301, 302, 304, 399} {
		resp, orig := newErrorResponse(status, body)
		origBody := resp.Body
		var events []Event
		if err := redactErrorBody(resp, redactSecretValue, func(ev Event) { events = append(events, ev) }, policy.AgentCode, "/x"); err != nil {
			t.Fatalf("status %d: %v", status, err)
		}
		if len(events) != 0 {
			t.Errorf("status %d: events %+v, want none", status, events)
		}
		if orig.read != 0 {
			t.Errorf("status %d: read %d body bytes, want 0", status, orig.read)
		}
		if resp.Body != origBody || resp.ContentLength != int64(len(body)) || resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
			t.Errorf("status %d: the response changed: ContentLength %d, header %q", status, resp.ContentLength, resp.Header.Get("Content-Length"))
		}
		if got, _ := io.ReadAll(resp.Body); string(got) != body {
			t.Errorf("status %d: body %q, want it unchanged", status, got)
		}
	}

	// The boundary: 400 is the first status that is redacted.
	if got, events, _, _ := runRedact(t, 400, body, redactSecretValue); strings.Contains(got, redactSecretValue) || len(events) != 1 {
		t.Errorf("status 400: body %q, events %+v; want a redacted body and one event", got, events)
	}
}

// TestRedactReadsOnlyThePeek shows that the function reads at most errorPeekLimit bytes before it returns, and that
// the rest of a long body is not read until the guest side asks for it.
func TestRedactReadsOnlyThePeek(t *testing.T) {
	body := strings.Repeat("b", 5*errorPeekLimit)
	resp, orig := newErrorResponse(500, body)
	if err := redactErrorBody(resp, redactSecretValue, nil, policy.AgentCode, "/x"); err != nil {
		t.Fatal(err)
	}
	if orig.read != errorPeekLimit {
		t.Errorf("read %d bytes before the body was consumed, want exactly %d", orig.read, errorPeekLimit)
	}
	if got, _ := io.ReadAll(resp.Body); string(got) != body || orig.read != len(body) {
		t.Errorf("delivered %d bytes, upstream bytes read %d; want %d and %d", len(got), orig.read, len(body), len(body))
	}
}

// TestRedactDeliversNoOriginalPeek shows decision C-3: the bytes of the peek that held the secret never reach the
// guest, even if the guest reads the body in tiny pieces.
func TestRedactDeliversNoOriginalPeek(t *testing.T) {
	body := "key " + redactSecretValue + " is bad" + strings.Repeat(".", 500)
	resp, _ := newErrorResponse(401, body)
	if err := redactErrorBody(resp, redactSecretValue, nil, policy.AgentCode, "/x"); err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	buf := make([]byte, 1)
	for {
		n, err := resp.Body.Read(buf)
		got.Write(buf[:n])
		if err != nil {
			break
		}
	}
	if strings.Contains(got.String(), redactSecretValue) || !strings.HasPrefix(got.String(), "key [REDACTED] is bad") {
		t.Errorf("delivered %q", got.String())
	}
}

// TestRedactReadErrorInThePeek shows that a failed transfer reaches the guest as a failed transfer: the bytes that
// arrived are delivered redacted, and the next read returns the same error.
func TestRedactReadErrorInThePeek(t *testing.T) {
	boom := errors.New("egress test: connection reset")
	body := io.MultiReader(strings.NewReader("bad key "+redactSecretValue), errReader{err: boom})
	resp := &http.Response{StatusCode: 401, Header: http.Header{}, Body: io.NopCloser(body), ContentLength: -1}
	var events []Event
	if err := redactErrorBody(resp, redactSecretValue, func(ev Event) { events = append(events, ev) }, policy.AgentCode, "/x"); err != nil {
		t.Fatalf("redactErrorBody: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	if string(got) != "bad key [REDACTED]" || !errors.Is(err, boom) {
		t.Errorf("delivered %q, error %v; want the redacted bytes and %v", got, err, boom)
	}
	if len(events) != 1 || events[0].Detail != "upstream status 401: bad key [REDACTED]" {
		t.Errorf("events %+v", events)
	}
}

// TestRedactEdgeCases covers the inputs that a caller can get wrong: a nil response, a nil body, a nil emit function,
// and an empty secret.
func TestRedactEdgeCases(t *testing.T) {
	if err := redactErrorBody(nil, redactSecretValue, nil, policy.AgentCode, "/x"); !errors.Is(err, errRedactNoResponse) {
		t.Errorf("nil response: error %v, want %v", err, errRedactNoResponse)
	}

	resp := &http.Response{StatusCode: 502, Header: http.Header{}}
	var events []Event
	if err := redactErrorBody(resp, redactSecretValue, func(ev Event) { events = append(events, ev) }, policy.AgentCode, "/x"); err != nil {
		t.Fatalf("nil body: %v", err)
	}
	if got, err := io.ReadAll(resp.Body); err != nil || len(got) != 0 {
		t.Errorf("nil body: delivered %q, %v; want an empty body", got, err)
	}
	if len(events) != 1 || events[0].Detail != "upstream status 502: " {
		t.Errorf("nil body: events %+v", events)
	}

	// A nil emit function is allowed and does not panic.
	if got, _, _, _ := runRedact(t, 500, "x "+redactSecretValue, redactSecretValue); got != "x [REDACTED]" {
		t.Errorf("body %q", got)
	}
	resp, _ = newErrorResponse(500, "x "+redactSecretValue)
	if err := redactErrorBody(resp, redactSecretValue, nil, policy.AgentCode, "/x"); err != nil {
		t.Fatalf("nil emit: %v", err)
	}

	// An empty secret matches everywhere and hides nothing: the body is delivered as it is.
	if got, events, _, _ := runRedact(t, 500, "abc", ""); got != "abc" || len(events) != 1 {
		t.Errorf("empty secret: body %q, events %+v", got, events)
	}
}

// TestRedactSecretFunction is the table for the replacement itself.
func TestRedactSecretFunction(t *testing.T) {
	tests := []struct{ in, secret, want string }{
		{"", "k", ""},
		{"abc", "", "abc"},
		{"abc", "k", "abc"},
		{"k", "k", "[REDACTED]"},
		{"kk", "k", "[REDACTED][REDACTED]"},
		{"akbkc", "k", "a[REDACTED]b[REDACTED]c"},
		{"ababa", "aba", "[REDACTED]"},   // overlapping occurrences are one run, so no part of the secret is left behind
		{"abababa", "aba", "[REDACTED]"}, // a longer chain of overlaps
		{"abaXaba", "aba", "[REDACTED]X[REDACTED]"},
		{"aabaa", "aba", "a[REDACTED]a"},
		{"abab", "ab", "[REDACTED][REDACTED]"}, // touching, not overlapping: one marker each
		{"xxxx", "xx", "[REDACTED]"},           // the occurrence between the first and the third overlaps both, so the run is one
		{"xxx", "xx", "[REDACTED]"},            // overlapping
		{"ab", "abc", "ab"},
	}
	for _, tc := range tests {
		if got := string(redactSecret([]byte(tc.in), []byte(tc.secret))); got != tc.want {
			t.Errorf("redactSecret(%q, %q) = %q, want %q", tc.in, tc.secret, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Through the Handler
// ---------------------------------------------------------------------------------------------------------------

// echoKeyHandler answers every request with status and a body that echoes the X-Api-Key it received, which is the
// credential of the modelco route.
func echoKeyHandler(status int, before, after string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, before+r.Header.Get("X-Api-Key")+after)
	}
}

// TestFactotumRedactsUpstreamErrors shows Requirements 16.1 and 16.2 end to end: a 401 that echoes the secret reaches
// the guest and the Event with the marker in place of the secret, and the response header agrees with the body.
func TestFactotumRedactsUpstreamErrors(t *testing.T) {
	secret := testSecretValue(testCredModelCo)
	f := newFactotumFixture(t)
	f.mock.SetHandler(echoKeyHandler(http.StatusUnauthorized, "invalid x-api-key: ", " (check your key)"))

	res := f.send(t, newGuestRequest("GET", fControl))
	if res.Code != http.StatusUnauthorized {
		t.Fatalf("status %d, want the upstream status 401", res.Code)
	}
	if strings.Contains(res.Body.String(), secret) {
		t.Fatalf("the secret reached the guest: %q", res.Body.String())
	}
	if want := "invalid x-api-key: [REDACTED] (check your key)"; res.Body.String() != want {
		t.Errorf("guest body %q, want %q", res.Body.String(), want)
	}
	if cl := res.Header().Get("Content-Length"); cl != "" && cl != strconv.Itoa(res.Body.Len()) {
		t.Errorf("Content-Length %q does not match the delivered body of %d bytes", cl, res.Body.Len())
	}
	ev := f.h.RequireOneDeny(t, componentFactotum, fControl)
	if strings.Contains(ev.Detail, secret) || ev.Detail != "upstream status 401: invalid x-api-key: [REDACTED] (check your key)" {
		t.Errorf("event detail %q", ev.Detail)
	}
}

// TestFactotumRedactionOverHTTP does the same through a real server, where Content-Length matters: the guest client
// reads the whole body, and the length it sees is the length of the delivered body.
func TestFactotumRedactionOverHTTP(t *testing.T) {
	secret := testSecretValue(testCredModelCo)
	long := strings.Repeat("z", 2*errorPeekLimit)
	f := newFactotumFixture(t)
	f.mock.SetHandler(echoKeyHandler(http.StatusBadRequest, "", " "+long))
	srv := serveOverHTTP(t, f.h.Wrap(f.h.Concrete()))

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/provider/modelco/x", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.HTTPClient().Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	want := "[REDACTED] " + long
	if resp.StatusCode != http.StatusBadRequest || string(body) != want {
		t.Fatalf("status %d, body of %d bytes; want 400 and %d bytes with the secret redacted", resp.StatusCode, len(body), len(want))
	}
	if resp.ContentLength >= 0 && resp.ContentLength != int64(len(body)) {
		t.Errorf("Content-Length %d does not match the %d delivered bytes", resp.ContentLength, len(body))
	}
	if strings.Contains(string(body), secret) {
		t.Error("the secret reached the guest")
	}
}

// TestFactotumSuccessIsNotRedacted shows Requirement 16.3 end to end: a 200 emits no Event and its body is relayed as it
// came, with its own Content-Length.
func TestFactotumSuccessIsNotRedacted(t *testing.T) {
	f := newFactotumFixture(t)
	f.mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "11")
		_, _ = io.WriteString(w, "hello world")
	})
	res := f.send(t, newGuestRequest("GET", fControl))
	if res.Code != http.StatusOK || res.Body.String() != "hello world" || res.Header().Get("Content-Length") != "11" {
		t.Fatalf("status %d, body %q, Content-Length %q", res.Code, res.Body.String(), res.Header().Get("Content-Length"))
	}
	if f.h.Events.Len() != 0 {
		t.Errorf("events %+v, want none", f.h.Events.Events())
	}
}

// TestFactotumBearerSecretIsRedacted shows that the secret of a route with an AuthScheme is redacted as well: the
// upstream echoes the whole Authorization value, and the secret in it is replaced while the scheme stays.
func TestFactotumBearerSecretIsRedacted(t *testing.T) {
	secret := testSecretValue(testCredBearerCo)
	f := newFactotumFixture(t)
	f.mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "rejected "+r.Header.Get("Authorization"))
	})
	res := f.send(t, newGuestRequest("GET", "/provider/bearerco/x"))
	if res.Code != http.StatusForbidden || res.Body.String() != "rejected Bearer [REDACTED]" {
		t.Fatalf("status %d, body %q", res.Code, res.Body.String())
	}
	if ev := f.h.Events.Events(); len(ev) != 1 || strings.Contains(ev[0].Detail, secret) {
		t.Errorf("events %+v", ev)
	}
}
