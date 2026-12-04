package egress

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 25: Upstream error-body redaction
//
// For any resolved secret and any upstream error body (status 400 or more) in which the secret starts and ends within
// the first 300 bytes, neither the emitted Event nor the guest-visible response body contains the secret.
//
// Each iteration draws a secret over [a-z0-9] (4 to 40 bytes), 1 to 3 places for it, upper case and space filler
// between the places (so the occurrences neither overlap nor merge with the filler into a new one), an optional flush
// that moves the last occurrence to end exactly at byte 300, and a tail of 0 to 800 "#" bytes after the peek. The
// Mock_Upstream answers with a drawn status from 400 to 599 and this body, and the secret comes to the Handler through
// Secret_Func, so the whole Factotum path runs. The model is strings.ReplaceAll over the body and over its first 300
// bytes: the guest must receive exactly the replaced body, and the Event detail must be "upstream status <code>: " and
// the replaced first 300 bytes, which fits Requirements 16.1 and 16.2. The delivered Content-Length, when present,
// matches the delivered body. Counters fail the run unless an occurrence at byte 0, an occurrence that ends at byte 300,
// several occurrences, and a body longer than 300 bytes occurred.
//
// **Validates: Requirements 16.1, 16.2, 16.4**

func TestProp25ErrorBodyRedaction(t *testing.T) {
	rig := newFactotumRig(t, testHostModelCo, testHostBearerCo)
	permit := testPermit(t)
	fill := rapid.StringMatching(`[A-Z ]{1,40}`)
	var atStart, atLimit, several, long int

	rapid.Check(t, func(rt *rapid.T) {
		secret := rapid.StringMatching(`[a-z0-9]{4,40}`).Draw(rt, "secret")
		status := rapid.IntRange(400, 599).Draw(rt, "status")
		n := rapid.IntRange(1, 3).Draw(rt, "occurrences")
		lead := rapid.StringMatching(`[A-Z ]{0,40}`).Draw(rt, "lead")
		fills := make([]string, n-1)
		for i := range fills {
			fills[i] = fill.Draw(rt, "filler")
		}
		trail := rapid.StringMatching(`[A-Z ]{0,40}`).Draw(rt, "trail")
		if rapid.Bool().Draw(rt, "flush to the limit") {
			used := len(lead) + n*len(secret) + len(strings.Join(fills, ""))
			lead += strings.Repeat("Q", errorPeekLimit-used)
			trail = ""
		}
		var b strings.Builder
		b.WriteString(lead)
		for i := 0; i < n; i++ {
			if i > 0 {
				b.WriteString(fills[i-1])
			}
			b.WriteString(secret)
		}
		body := b.String() + trail
		if len(body) > errorPeekLimit {
			rt.Fatalf("generator bug: the occurrences end after byte %d", errorPeekLimit)
		}
		body += strings.Repeat("#", rapid.IntRange(0, 800).Draw(rt, "tail length"))

		rig.Mock.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		})
		h, handler := rig.fresh(t, permit, withSecretFunc(func(string) (string, error) { return secret, nil }))
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, &http.Request{Method: "GET", URL: &url.URL{Path: "/provider/modelco/x"}, Header: http.Header{}, Body: http.NoBody, Host: "guest"})

		want := strings.ReplaceAll(body, secret, "[REDACTED]")
		if res.Code != status || res.Body.String() != want {
			rt.Fatalf("status %d (want %d), guest body %q, want %q", res.Code, status, res.Body.String(), want)
		}
		ev := oneDeny(rt, h, componentFactotum, "/provider/modelco/x")
		wantDetail := "upstream status " + strconv.Itoa(status) + ": " + strings.ReplaceAll(body[:min(len(body), errorPeekLimit)], secret, "[REDACTED]")
		if ev.Detail != wantDetail {
			rt.Fatalf("event detail %q, want %q", ev.Detail, wantDetail)
		}
		if strings.Contains(ev.Detail, secret) || strings.Contains(res.Body.String(), secret) {
			rt.Fatalf("the secret %q reached the event or the guest", secret)
		}
		if cl := res.Header().Get("Content-Length"); cl != "" && cl != strconv.Itoa(res.Body.Len()) {
			rt.Fatalf("Content-Length %q, delivered %d bytes", cl, res.Body.Len())
		}

		if strings.HasPrefix(body, secret) {
			atStart++
		}
		if len(body) >= errorPeekLimit && body[errorPeekLimit-len(secret):errorPeekLimit] == secret {
			atLimit++
		}
		if n > 1 {
			several++
		}
		if len(body) > errorPeekLimit {
			long++
		}
	})
	if atStart == 0 || atLimit == 0 || several == 0 || long == 0 {
		vacuous(t, "vacuous run: occurrence at byte 0 %d, ending at the limit %d, several occurrences %d, bodies over the limit %d", atStart, atLimit, several, long)
	}
}
