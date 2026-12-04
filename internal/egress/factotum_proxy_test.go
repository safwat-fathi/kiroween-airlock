package egress

import (
	"bufio"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tests of factotum_proxy.go: what an approved Factotum request looks like at the upstream, and how the upstream's
// answer is relayed (Requirements 7.1, 7.5, 15.1 to 15.6).

// guestCredentialRequest builds a request that carries every header of Guest_Credential_Headers, with values that
// start with "guest-". isGuestValue finds them again at the upstream.
func guestCredentialRequest(target string, extra ...string) *http.Request {
	req := newGuestRequest(http.MethodPost, target,
		"Authorization", "Bearer guest-authorization",
		"Proxy-Authorization", "Basic guest-proxy-authorization",
		"X-Api-Key", "guest-x-api-key",
		"Api-Key", "guest-api-key",
		"Cookie", "session=guest-cookie",
		"Cookie2", "guest-cookie2",
		"Forwarded", "for=guest-forwarded",
		"X-Forwarded-For", "guest-xff",
		"X-Forwarded-Host", "guest-xfh",
		"X-Forwarded-Proto", "guest-xfp",
		"X-Forwarded-Custom", "guest-xf-custom",
		"X-Real-Ip", "guest-real-ip",
		"Accept-Encoding", "gzip, guest-encoding",
		"Content-Type", "application/json",
		"Accept", "application/json",
		"X-Custom", "kept",
	)
	for i := 0; i+1 < len(extra); i += 2 {
		req.Header.Set(extra[i], extra[i+1])
	}
	req.Body = io.NopCloser(strings.NewReader(`{"q":1}`))
	req.ContentLength = int64(len(`{"q":1}`))
	return req
}

func headerHoldsGuestValue(h http.Header) (string, bool) {
	for name, values := range h {
		for _, v := range values {
			if strings.Contains(v, "guest-") {
				return name + ": " + v, true
			}
		}
	}
	return "", false
}

// TestFactotumInjectsCredential shows Requirements 15.1 and 15.2: every guest credential header is removed whatever
// the value, the AuthHeader of the route arrives once with the secret (with AuthScheme and one space when the route
// has one), and the guest's other headers and its body are forwarded.
func TestFactotumInjectsCredential(t *testing.T) {
	tests := []struct {
		name       string
		target     string
		authHeader string
		want       string
	}{
		{"no scheme", "/provider/modelco/v1/messages", "X-Api-Key", testSecretValue(testCredModelCo)},
		{"with a scheme", "/provider/bearerco/messages", "Authorization", "Bearer " + testSecretValue(testCredBearerCo)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFactotumFixture(t)
			res := f.send(t, guestCredentialRequest(tc.target))
			if res.Code != http.StatusOK {
				t.Fatalf("status %d, want 200", res.Code)
			}
			got, ok := f.mock.Last()
			if !ok || f.mock.Count() != 1 {
				t.Fatalf("upstream requests %d, want 1", f.mock.Count())
			}
			if line, bad := headerHoldsGuestValue(got.Header); bad {
				t.Errorf("a guest credential value reached the upstream: %s", line)
			}
			values := got.Header.Values(tc.authHeader)
			if len(values) != 1 || values[0] != tc.want {
				t.Errorf("%s at the upstream = %q, want exactly [%q]", tc.authHeader, values, tc.want)
			}
			for _, name := range []string{"Proxy-Authorization", "Cookie", "Cookie2", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host",
				"X-Forwarded-Proto", "X-Forwarded-Custom", "X-Real-Ip", "Accept-Encoding", "Api-Key"} {
				if tc.authHeader == name {
					continue
				}
				if v := got.Header.Values(name); len(v) != 0 {
					t.Errorf("%s reached the upstream: %q", name, v)
				}
			}
			if tc.authHeader != "X-Api-Key" && len(got.Header.Values("X-Api-Key")) != 0 {
				t.Errorf("the guest's X-Api-Key reached a route that authenticates with %s", tc.authHeader)
			}
			// The controls: what the guest may choose still arrives.
			if got.Header.Get("Content-Type") != "application/json" || got.Header.Get("Accept") != "application/json" || got.Header.Get("X-Custom") != "kept" {
				t.Errorf("a guest header that is not a credential was dropped: %v", got.Header)
			}
			if string(got.Body) != `{"q":1}` || got.Method != http.MethodPost {
				t.Errorf("upstream saw %s with body %q", got.Method, got.Body)
			}
		})
	}
}

// TestFactotumCredentialHeaderCaseVariants shows that the removal does not depend on the letter case of a guest
// header name, including names in a header map that net/http did not build.
func TestFactotumCredentialHeaderCaseVariants(t *testing.T) {
	f := newFactotumFixture(t)
	req := newGuestRequest("GET", "/provider/modelco/x")
	for _, name := range []string{"authorization", "AUTHORIZATION", "x-api-key", "X-API-KEY", "api-key", "COOKIE", "x-forwarded-for", "X-FORWARDED-ANYTHING", "x-real-ip", "ACCEPT-ENCODING", "proxy-authorization", "PROXY-FOO"} {
		req.Header[name] = []string{"guest-" + name}
	}
	if res := f.send(t, req); res.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", res.Code)
	}
	got, _ := f.mock.Last()
	if line, bad := headerHoldsGuestValue(got.Header); bad {
		t.Errorf("a guest credential value reached the upstream: %s", line)
	}
	if v := got.Header.Values("X-Api-Key"); len(v) != 1 || v[0] != testSecretValue(testCredModelCo) {
		t.Errorf("X-Api-Key at the upstream = %q, want exactly the secret", v)
	}
}

// TestFactotumConnectionTokenCannotStripCredential shows that a guest Connection header that names the AuthHeader does
// not remove the injected header: the standard library removes the headers that Connection names before Rewrite runs,
// and the credential is injected after.
func TestFactotumConnectionTokenCannotStripCredential(t *testing.T) {
	for _, tc := range []struct{ target, header, want string }{
		{"/provider/modelco/x", "x-api-key", testSecretValue(testCredModelCo)},
		{"/provider/bearerco/x", "authorization", "Bearer " + testSecretValue(testCredBearerCo)},
	} {
		f := newFactotumFixture(t)
		req := guestCredentialRequest(tc.target, "Connection", tc.header+", close")
		if res := f.send(t, req); res.Code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200", tc.target, res.Code)
		}
		got, _ := f.mock.Last()
		if v := got.Header.Values(tc.header); len(v) != 1 || v[0] != tc.want {
			t.Errorf("%s: %s at the upstream = %q, want exactly [%q]", tc.target, tc.header, v, tc.want)
		}
		if got.Header.Get("Connection") != "" {
			t.Errorf("%s: the Connection header reached the upstream: %q", tc.target, got.Header.Get("Connection"))
		}
	}
}

// TestFactotumHostHeader shows Requirement 15.3: the outgoing Host is the host of the Upstream, whatever the guest
// sent.
func TestFactotumHostHeader(t *testing.T) {
	f := newFactotumFixture(t)
	req := newGuestRequest("GET", "/provider/bearerco/x", "Host", "evil.test.example")
	req.Host = "evil.test.example"
	if res := f.send(t, req); res.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", res.Code)
	}
	if got, _ := f.mock.Last(); got.Host != testHostBearerCo {
		t.Errorf("upstream Host %q, want %q", got.Host, testHostBearerCo)
	}
	if addrs := f.rec.Addrs(); len(addrs) != 1 || addrs[0] != testHostBearerCo+":443" {
		t.Errorf("dialed %v, want only the Upstream host", addrs)
	}
}

// TestFactotumRelaysRedirect shows Requirement 15.5: a redirect from the upstream reaches the guest with its Location,
// and the upstream sees exactly one request.
func TestFactotumRelaysRedirect(t *testing.T) {
	f := newFactotumFixture(t)
	f.mock.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "https://"+testHostModelCo+"/elsewhere")
		w.WriteHeader(http.StatusFound)
	})
	res := f.send(t, newGuestRequest("GET", "/provider/modelco/start"))
	if res.Code != http.StatusFound || res.Header().Get("Location") != "https://"+testHostModelCo+"/elsewhere" {
		t.Fatalf("status %d, Location %q; want the redirect relayed", res.Code, res.Header().Get("Location"))
	}
	if f.mock.Count() != 1 || f.rec.Count() != 1 {
		t.Errorf("upstream requests %d, dials %d; want 1, 1", f.mock.Count(), f.rec.Count())
	}
	if f.h.Events.Len() != 0 {
		t.Errorf("a relayed redirect emitted events: %+v", f.h.Events.Events())
	}
}

// TestFactotumRelaysSuccessAndHeaders shows that a 2xx reply is relayed with its headers and body, emits nothing and
// reads no body ahead of the stream.
func TestFactotumRelaysSuccessAndHeaders(t *testing.T) {
	f := newFactotumFixture(t)
	f.mock.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Reply", "yes")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})
	res := f.send(t, newGuestRequest("GET", "/provider/modelco/x"))
	if res.Code != http.StatusOK || res.Body.String() != `{"ok":true}` || res.Header().Get("X-Reply") != "yes" {
		t.Fatalf("status %d, body %q, headers %v", res.Code, res.Body.String(), res.Header())
	}
	if f.h.Events.Len() != 0 {
		t.Errorf("events %+v, want none", f.h.Events.Events())
	}
}

// TestFactotumTransportFailureGives502 shows Requirement 15.6 for a failure in the transport: the upstream closes the
// connection without a reply, the guest gets 502 and one event, and the control with a working upstream succeeds.
func TestFactotumTransportFailureGives502(t *testing.T) {
	f := newFactotumFixture(t)
	f.mock.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			_ = conn.Close()
		}
	})
	res := f.send(t, newGuestRequest("GET", "/provider/modelco/x"))
	if res.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", res.Code)
	}
	if ev := f.h.RequireOneDeny(t, componentFactotum, "/provider/modelco/x"); ev.Detail != reasonFactotumUpstream {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonFactotumUpstream)
	}

	f.mock.Respond(http.StatusOK, "fine")
	f.h.Events.Reset()
	if res := f.send(t, newGuestRequest("GET", "/provider/modelco/x")); res.Code != http.StatusOK {
		t.Fatalf("control: status %d, want 200", res.Code)
	}
}

// TestFactotumRefusedAddressGives502 shows Requirement 15.6 for a refusal by SafeDial: the dial seam is the production
// one, the upstream host resolves to the loopback interface, and the Handler answers 502 with one event that names the
// address rule, while the loopback listener sees no connection (Requirements 7.1, 7.3).
func TestFactotumRefusedAddressGives502(t *testing.T) {
	doc := strings.ReplaceAll(testPermitTOML, "https://api.modelco.test.example/", "https://localhost/")
	h := newEgressTestConfig(t, mustPermit(t, doc))
	mock := newTLSMockUpstream(t, "localhost")
	// No useDial: the trampoline calls SafeDial.DialContext, the production value of the seam.
	res := serve(t, h.Handler(), newGuestRequest("GET", "/provider/modelco/x"))
	if res.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", res.Code)
	}
	if ev := h.RequireOneDeny(t, componentFactotum, "/provider/modelco/x"); ev.Detail != reasonFactotumNonPublicIP {
		t.Errorf("event detail %q, want %q", ev.Detail, reasonFactotumNonPublicIP)
	}
	if mock.Conns() != 0 || mock.Count() != 0 {
		t.Errorf("the loopback listener saw %d connections and %d requests, want 0, 0", mock.Conns(), mock.Count())
	}
}

// TestFactotumUpstreamCertificate shows Requirement 7.5: an upstream whose certificate comes from an authority that
// the Handler does not trust, or that is issued for another name, gives 502 and one event, and the trusted upstream
// succeeds.
func TestFactotumUpstreamCertificate(t *testing.T) {
	t.Run("untrusted authority", func(t *testing.T) {
		h := newEgressTestConfig(t, testPermit(t))
		mock := newTLSMockUpstreamWithCA(t, newTestCA(t), testHostModelCo) // the CA is never given to useTestCA
		useDial(t, map[string]string{testHostModelCo + ":443": mock.Addr()})
		res := serve(t, h.Handler(), newGuestRequest("GET", "/provider/modelco/x"))
		if res.Code != http.StatusBadGateway {
			t.Fatalf("status %d, want 502", res.Code)
		}
		h.RequireOneDeny(t, componentFactotum, "/provider/modelco/x")
		if mock.Count() != 0 {
			t.Errorf("the upstream received %d requests over a connection that failed verification", mock.Count())
		}
	})

	t.Run("wrong name", func(t *testing.T) {
		h := newEgressTestConfig(t, testPermit(t))
		mock := newTLSMockUpstream(t, "other.test.example") // the CA is trusted, the name is not the Upstream's
		useDial(t, map[string]string{testHostModelCo + ":443": mock.Addr()})
		res := serve(t, h.Handler(), newGuestRequest("GET", "/provider/modelco/x"))
		if res.Code != http.StatusBadGateway {
			t.Fatalf("status %d, want 502", res.Code)
		}
		h.RequireOneDeny(t, componentFactotum, "/provider/modelco/x")
		if mock.Count() != 0 {
			t.Errorf("the upstream received %d requests over a connection that failed verification", mock.Count())
		}
	})

	t.Run("control: trusted authority and the right name", func(t *testing.T) {
		f := newFactotumFixture(t)
		if res := f.send(t, newGuestRequest("GET", "/provider/modelco/x")); res.Code != http.StatusOK || f.mock.Count() != 1 {
			t.Fatalf("status %d, upstream requests %d; want 200 and 1", res.Code, f.mock.Count())
		}
		if got, _ := f.mock.Last(); !got.TLS {
			t.Error("the request did not arrive over TLS")
		}
	})
}

// TestFactotumStreamsWithoutDelay shows Requirement 15.4: a chunk that the upstream flushes reaches the guest before
// the upstream has finished its reply. The upstream holds the rest of its reply until the test has read the first
// chunk, and every wait has a deadline. The standard library flushes a text/event-stream reply by itself, so the
// other rows use a content type and a stated length that only an explicit flush interval would stream.
func TestFactotumStreamsWithoutDelay(t *testing.T) {
	for _, tc := range []struct {
		name, contentType, first, second string
		sized                            bool // the reply states its length, so the standard library does not flush it
	}{
		{"server-sent events", "text/event-stream", "data: first\n", "data: second\n", false},
		{"newline-delimited JSON", "application/x-ndjson", "{\"n\":1}\n", "{\"n\":2}\n", false},
		{"reply with a stated length", "application/json", "{\"n\":1}\n", "{\"n\":2}\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFactotumFixture(t)
			release := make(chan struct{})
			f.mock.SetHandler(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				if tc.sized {
					w.Header().Set("Content-Length", strconv.Itoa(len(tc.first)+len(tc.second)))
				}
				_, _ = io.WriteString(w, tc.first)
				w.(http.Flusher).Flush()
				select {
				case <-release:
				case <-time.After(10 * time.Second):
					return
				}
				_, _ = io.WriteString(w, tc.second)
			})
			srv := serveOverHTTP(t, f.h.Wrap(f.h.Concrete()))

			req, err := http.NewRequest(http.MethodGet, srv.URL+"/provider/modelco/stream", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := srv.HTTPClient().Do(req)
			if err != nil {
				t.Fatalf("request: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status %d, want 200", resp.StatusCode)
			}

			br := bufio.NewReader(resp.Body)
			type lineResult struct {
				line string
				err  error
			}
			read := func() lineResult {
				ch := make(chan lineResult, 1)
				go func() {
					l, err := br.ReadString('\n')
					ch <- lineResult{l, err}
				}()
				select {
				case r := <-ch:
					return r
				case <-time.After(5 * time.Second):
					return lineResult{err: io.ErrNoProgress}
				}
			}
			if r := read(); r.err != nil || r.line != tc.first {
				t.Fatalf("first chunk: %q, %v; it must arrive before the upstream finishes", r.line, r.err)
			}
			close(release)
			if r := read(); r.err != nil || r.line != tc.second {
				t.Fatalf("second chunk: %q, %v", r.line, r.err)
			}
		})
	}
}

// TestFactotumCustomAuthHeader shows that the AuthHeader of a route is removed from the guest's request even when it is
// not one of the fixed credential header names: a guest that sends the route's own header name gets no say in its
// value, and the upstream sees the secret once.
func TestFactotumCustomAuthHeader(t *testing.T) {
	doc := strings.Replace(testPermitTOML, `auth_header = "x-api-key"`, `auth_header = "x-model-key"`, 1)
	if doc == testPermitTOML {
		t.Fatal("the permit text has no x-api-key route to change")
	}
	h := newEgressTestConfig(t, mustPermit(t, doc))
	mock := newTLSMockUpstream(t)
	useDial(t, map[string]string{testHostModelCo + ":443": mock.Addr()})

	req := newGuestRequest("GET", "/provider/modelco/x", "X-Model-Key", "guest-model-key")
	req.Header["x-model-key"] = []string{"guest-lower-model-key"}
	if res := serve(t, h.Handler(), req); res.Code != http.StatusOK {
		t.Fatalf("status %d, want 200", res.Code)
	}
	got, _ := mock.Last()
	if v := got.Header.Values("X-Model-Key"); len(v) != 1 || v[0] != testSecretValue(testCredModelCo) {
		t.Errorf("X-Model-Key at the upstream = %q, want exactly the secret", v)
	}
	if line, bad := headerHoldsGuestValue(got.Header); bad {
		t.Errorf("a guest value reached the upstream: %s", line)
	}
}

// TestFactotumMethodsAndBody shows that a POST body reaches the upstream and that HEAD and GET are forwarded as
// themselves.
func TestFactotumMethodsAndBody(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
		f := newFactotumFixture(t)
		req := newGuestRequest(method, "/provider/modelco/x")
		if method == http.MethodPost {
			req.Body = io.NopCloser(strings.NewReader("payload"))
			req.ContentLength = int64(len("payload"))
		}
		if res := f.send(t, req); res.Code != http.StatusOK {
			t.Fatalf("%s: status %d, want 200", method, res.Code)
		}
		got, _ := f.mock.Last()
		if got.Method != method {
			t.Errorf("upstream saw %s, want %s", got.Method, method)
		}
		if method == http.MethodPost && string(got.Body) != "payload" {
			t.Errorf("upstream body %q, want %q", got.Body, "payload")
		}
	}
}

// TestFactotumQueryIsForwardedUnchanged checks Requirement 11.4: the guest query string reaches the upstream byte for
// byte, and the path is the Upstream path joined with Route_Rest.
func TestFactotumQueryIsForwardedUnchanged(t *testing.T) {
	for _, query := range []string{"a=1", "a=1&b=two%20words", "x=%2Fy&z=", "flag"} {
		f := newFactotumFixture(t)
		req := newGuestRequest(http.MethodGet, "/provider/modelco/x?"+query)
		if res := f.send(t, req); res.Code != http.StatusOK {
			t.Fatalf("query %q: status %d, want 200", query, res.Code)
		}
		got, _ := f.mock.Last()
		if got.RawQuery != query {
			t.Errorf("query %q: the upstream saw %q", query, got.RawQuery)
		}
	}
}
