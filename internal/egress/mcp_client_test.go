package egress

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// Tests of mcp_client.go: the Upstream_Session, the headers, the replies and the limits (Requirements 18.5 to 18.8 and
// 21). Each failure row asserts the status, one Deny_Event that names the server (component mcp) and holds no upstream
// byte, and that the next call, with the failure removed, reaches the upstream and succeeds (Requirement 31.3).

const callBody = `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`

func methodCount(methods []string, m string) int {
	n := 0
	for _, x := range methods {
		if x == m {
			n++
		}
	}
	return n
}

// TestMCPBootstrap shows Requirements 18.5 and 18.7: the first call that needs the upstream sends initialize, which asks
// for 2025-11-25, then notifications/initialized, then the call; every later request carries MCP-Protocol-Version and
// the Mcp-Session-Id that the upstream assigned; and the next call sends only itself.
func TestMCPBootstrap(t *testing.T) {
	f := newMCPFixture(t)
	f.mock.Configure(func(c *mcpMockConfig) { c.Version = "2025-06-18"; c.SessionID = "sess-123" })

	if a := decodeAnswer(t, f.post(t, "docs", callBody)); a.Status != 200 || a.Code != 0 || a.ID != "7" {
		t.Fatalf("first call: status %d answer %q", a.Status, a.Raw)
	}
	want := []string{"initialize", "notifications/initialized", "tools/call"}
	if got := f.mock.Methods(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("upstream messages %v, want %v", got, want)
	}
	msgs := f.mock.Messages()
	if !strings.Contains(string(msgs[0].Params), `"protocolVersion":"2025-11-25"`) {
		t.Errorf("initialize params %s; want a request for 2025-11-25", msgs[0].Params)
	}
	if msgs[0].Header.Get("Mcp-Protocol-Version") != "" || msgs[0].Header.Get("Mcp-Session-Id") != "" {
		t.Errorf("initialize carried session headers: %v", msgs[0].Header)
	}
	for _, m := range msgs[1:] {
		if m.Header.Get("Mcp-Protocol-Version") != "2025-06-18" || m.Header.Get("Mcp-Session-Id") != "sess-123" {
			t.Errorf("%s: headers %v; want the negotiated version and the session id", m.Method, m.Header)
		}
	}
	if len(msgs[1].Keys) != 2 || msgs[1].ID != "" {
		t.Errorf("notification keys %v id %q; want jsonrpc and method only", msgs[1].Keys, msgs[1].ID)
	}

	f.mock.Reset()
	if a := decodeAnswer(t, f.post(t, "docs", callBody)); a.Status != 200 {
		t.Fatalf("second call: status %d", a.Status)
	}
	if got := f.mock.Methods(); strings.Join(got, ",") != "tools/call" {
		t.Errorf("second call sent %v, want only tools/call", got)
	}
	if h := f.mock.Messages()[0].Header; h.Get("Mcp-Protocol-Version") != "2025-06-18" || h.Get("Mcp-Session-Id") != "sess-123" {
		t.Errorf("second call headers %v", h)
	}

	// A server that assigns no session id gets no Mcp-Session-Id header.
	g := newMCPFixture(t)
	g.post(t, "docs", callBody)
	for _, m := range g.mock.Messages() {
		if _, ok := m.Header["Mcp-Session-Id"]; ok {
			t.Errorf("%s: a session id header without a session id: %v", m.Method, m.Header)
		}
	}
}

// TestMCPUpstreamVersion shows Requirement 18.6: an upstream that answers initialize with a version that is not one of
// the three gives 502 and no session, and the next call bootstraps again.
func TestMCPUpstreamVersion(t *testing.T) {
	for _, v := range []string{"2024-11-05", "2099-01-01", "", "2025-11-25 ", "latest"} {
		f := newMCPFixture(t)
		f.mock.Configure(func(c *mcpMockConfig) { c.Version = v })
		if v == "" {
			f.mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"capabilities":{}}}`)
			})
		}
		res := f.post(t, "docs", callBody)
		if res.Code != http.StatusBadGateway {
			t.Errorf("version %q: status %d, want 502", v, res.Code)
			continue
		}
		if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != reasonMCPVersion {
			t.Errorf("version %q: event detail %q", v, ev.Detail)
		}
		if f.mock.Count() != 1 {
			t.Errorf("version %q: upstream requests %d, want only the initialize", v, f.mock.Count())
		}

		// The next call bootstraps again, and with a good version it succeeds.
		f.mock.Reset()
		f.h.Events.Reset()
		f.mock.SetHandler(f.mock.handle)
		f.mock.Configure(func(c *mcpMockConfig) { c.Version = "2025-11-25" })
		if a := decodeAnswer(t, f.post(t, "docs", callBody)); a.Status != 200 || methodCount(f.mock.Methods(), "initialize") != 1 {
			t.Errorf("version %q: next call status %d, messages %v", v, a.Status, f.mock.Methods())
		}
	}
}

// TestMCPConcurrentBootstrap shows Requirement 18.8: calls that arrive together send one initialize and one
// notification between them. It runs under -race.
func TestMCPConcurrentBootstrap(t *testing.T) {
	f := newMCPFixture(t)
	const n = 4
	var wg sync.WaitGroup
	codes := make([]int, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := httptest.NewRecorder()
			req := newGuestRequest("POST", "/mcp/docs")
			req.Body = io.NopCloser(strings.NewReader(callBody))
			f.handler.ServeHTTP(res, req)
			codes[i] = res.Code
		}()
	}
	wg.Wait()
	for i, c := range codes {
		if c != 200 {
			t.Errorf("call %d: status %d", i, c)
		}
	}
	m := f.mock.Methods()
	if methodCount(m, "initialize") != 1 || methodCount(m, "notifications/initialized") != 1 || methodCount(m, "tools/call") != n {
		t.Errorf("upstream messages %v; want 1 initialize, 1 notification and %d calls", m, n)
	}
}

// TestMCPHeaders shows Requirement 21.2: the upstream gets exactly the five headers of the requirement, and the
// Authorization header only when the server has a credential. Guest headers of every kind stay behind.
func TestMCPHeaders(t *testing.T) {
	allowed := map[string]bool{"Content-Type": true, "Accept": true, "Mcp-Protocol-Version": true, "Mcp-Session-Id": true, "Authorization": true, "Content-Length": true}
	guest := []string{
		"Authorization", "Bearer guest-token", "Cookie", "guest-cookie", "X-Api-Key", "guest-key", "X-Forwarded-For", "6.6.6.6",
		"Mcp-Session-Id", "guest-session", "Mcp-Protocol-Version", "1999-01-01", "User-Agent", "guest-agent", "Accept", "text/html",
		"Content-Type", "text/plain", "Origin", "https://evil.test.example", "X-Custom", "guest-custom", "Proxy-Authorization", "guest-proxy",
	}
	for _, tc := range []struct {
		server, auth string
	}{{"docs", "Bearer " + testSecretValue(testCredMCPDocs)}, {"open", ""}} {
		t.Run(tc.server, func(t *testing.T) {
			f := newMCPFixture(t)
			f.mock.Configure(func(c *mcpMockConfig) { c.SessionID = "up-session" })
			body := strings.Replace(callBody, `"search"`, `"echo"`, 1)
			if tc.server == "docs" {
				body = callBody
			}
			res := f.post(t, tc.server, body, guest...)
			if res.Code != 200 {
				t.Fatalf("status %d: %s", res.Code, res.Body.String())
			}
			msgs := f.mock.Messages()
			if len(msgs) != 3 {
				t.Fatalf("upstream messages %v", f.mock.Methods())
			}
			for _, m := range msgs {
				for name, vals := range m.Header {
					if !allowed[name] {
						t.Errorf("%s: header %s reached the upstream: %q", m.Method, name, vals)
					}
					for _, v := range vals {
						if strings.Contains(v, "guest-") || strings.Contains(v, "1999") || strings.Contains(v, "evil") || v == "text/plain" || v == "text/html" {
							t.Errorf("%s: a guest value reached the upstream in %s: %q", m.Method, name, v)
						}
					}
				}
				if got := m.Header.Get("Authorization"); got != tc.auth {
					t.Errorf("%s: Authorization %q, want %q", m.Method, got, tc.auth)
				}
				if m.Header.Get("Content-Type") != "application/json" || m.Header.Get("Accept") != "application/json, text/event-stream" {
					t.Errorf("%s: Content-Type %q, Accept %q", m.Method, m.Header.Get("Content-Type"), m.Header.Get("Accept"))
				}
				if _, ok := m.Header["User-Agent"]; ok {
					t.Errorf("%s: a User-Agent header reached the upstream", m.Method)
				}
			}
			if msgs[1].Header.Get("Mcp-Session-Id") != "up-session" {
				t.Errorf("the session id of the upstream was not used: %v", msgs[1].Header)
			}
			if tc.server == "docs" && f.h.Secrets.CountFor(testCredMCPDocs) != 1 || tc.server == "open" && f.h.Secrets.Count() != 0 {
				t.Errorf("secret calls %v", f.h.Secrets.Calls())
			}
		})
	}
}

// TestMCPSecretFailure shows Requirement 21.3: a secret that cannot be resolved gives 502 with an event that names the
// reference, and nothing is sent upstream. A later call with a good secret succeeds.
func TestMCPSecretFailure(t *testing.T) {
	f := newMCPFixture(t)
	f.h.Secrets.SetErr(testCredMCPDocs, errors.New("egress test: secret failure marker"))
	res := f.post(t, "docs", callBody)
	if res.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", res.Code)
	}
	ev := f.h.RequireOneDeny(t, componentMCP, "docs")
	if ev.Detail != reasonMCPCredential+testCredMCPDocs || strings.Contains(ev.Detail+res.Body.String(), "marker") {
		t.Errorf("event detail %q, body %q", ev.Detail, res.Body.String())
	}
	if f.mock.Count() != 0 || f.rec.Count() != 0 {
		t.Errorf("upstream requests %d, dials %d; want 0, 0", f.mock.Count(), f.rec.Count())
	}
	f.h.Secrets.Set(testCredMCPDocs, "tsv-good")
	f.h.Events.Reset()
	if res := f.post(t, "docs", callBody); res.Code != 200 {
		t.Fatalf("control: status %d", res.Code)
	}
}

// TestMCPUpstreamFailures shows Requirements 21.1, 21.5 and 21.10: every upstream failure gives 502 with one event and no
// upstream byte anywhere, discards the session, and is followed by a call that bootstraps again and succeeds.
func TestMCPUpstreamFailures(t *testing.T) {
	const marker = "UPSTREAM-BODY-MARKER-77"
	big := int64(512)
	tests := []struct {
		name   string
		config func(c *mcpMockConfig)
		limit  bool // lower the reply cap
		detail string
	}{
		{"301 redirect", func(c *mcpMockConfig) { c.Redirect = "https://" + testHostMCPOpen + "/elsewhere" }, false, reasonMCPStatus},
		{"500 with a body", func(c *mcpMockConfig) { c.Status = 500; c.StatusBody = marker }, false, reasonMCPStatus},
		{"401 with a body", func(c *mcpMockConfig) { c.Status = 401; c.StatusBody = `{"error":"` + marker + `"}` }, false, reasonMCPStatus},
		{"404 with a body", func(c *mcpMockConfig) { c.Status = 404; c.StatusBody = marker }, false, reasonMCPStatus},
		{"429 with a body", func(c *mcpMockConfig) { c.Status = 429; c.StatusBody = marker }, false, reasonMCPStatus},
		{"text/plain reply", func(c *mcpMockConfig) { c.Content = "text/plain" }, false, reasonMCPReply},
		{"text/html reply", func(c *mcpMockConfig) { c.Content = "text/html" }, false, reasonMCPReply},
		{"JSON reply over the cap", func(c *mcpMockConfig) { c.Oversize = 2000 }, true, reasonMCPReplyCap},
		{"SSE reply over the cap", func(c *mcpMockConfig) { c.SSE = true; c.Oversize = 2000 }, true, reasonMCPReplyCap},
	}
	for _, tc := range tests {
		for _, warm := range []bool{false, true} {
			name := tc.name + ", failing at the session setup"
			if warm {
				name = tc.name + ", failing after the session was open"
			}
			t.Run(name, func(t *testing.T) {
				if tc.limit {
					withLimit(t, &mcpReplyCap, big)
				}
				f := newMCPFixture(t)
				if warm {
					// One good call opens the session, so that the failure comes from a call that uses it.
					if res := f.post(t, "docs", callBody); res.Code != 200 {
						t.Fatalf("warm-up: status %d", res.Code)
					}
					f.mock.Reset()
				}
				f.mock.Configure(tc.config)
				res := f.post(t, "docs", callBody)
				if res.Code != http.StatusBadGateway {
					t.Fatalf("status %d, want 502", res.Code)
				}
				ev := f.h.RequireOneDeny(t, componentMCP, "docs")
				if ev.Detail != tc.detail {
					t.Errorf("event detail %q, want %q", ev.Detail, tc.detail)
				}
				if strings.Contains(res.Body.String()+ev.Detail+ev.Target, marker) || strings.Contains(res.Body.String(), "ok") {
					t.Errorf("an upstream byte reached the guest or the event: %q %+v", res.Body.String(), ev)
				}
				if tc.name == "301 redirect" && f.mock.Count() != 1 {
					t.Errorf("a redirect was followed: %d upstream requests", f.mock.Count())
				}
				if warm && tc.name != "301 redirect" && f.mock.Count() != 1 {
					t.Errorf("upstream requests %d, want only the failing call", f.mock.Count())
				}

				// The session was discarded: with the failure removed, the next call bootstraps again and succeeds.
				f.mock.Configure(func(c *mcpMockConfig) { *c = mcpMockConfig{} })
				f.mock.Reset()
				f.h.Events.Reset()
				if a := decodeAnswer(t, f.post(t, "docs", callBody)); a.Status != 200 || a.Code != 0 {
					t.Fatalf("control: status %d answer %q", a.Status, a.Raw)
				}
				if !containsString(f.mock.Methods(), "initialize") {
					t.Errorf("control: messages %v; the session should have been opened again", f.mock.Methods())
				}
			})
		}
	}
}

// TestMCPNonResponseReplies shows Requirement 21.4: a reply that is JSON but not the response to the request gives 502.
func TestMCPNonResponseReplies(t *testing.T) {
	replies := map[string]string{
		"a notification":                           `{"jsonrpc":"2.0","method":"notifications/message"}`,
		"a request":                                `{"jsonrpc":"2.0","id":2,"method":"sampling/createMessage"}`,
		"a request that also has a result":         `{"jsonrpc":"2.0","id":2,"method":"sampling/createMessage","result":{}}`,
		"a response with an id of another request": `{"jsonrpc":"2.0","id":999,"result":{}}`,
		"a response with a string id":              `{"jsonrpc":"2.0","id":"2","result":{}}`,
		"a response without id":                    `{"jsonrpc":"2.0","result":{}}`,
		"a response with neither result nor error": `{"jsonrpc":"2.0","id":2}`,
		"a response with both result and error":    `{"jsonrpc":"2.0","id":2,"result":{},"error":{"code":1,"message":"m"}}`,
		"a batch":                                  `[{"jsonrpc":"2.0","id":2,"result":{}}]`,
		"jsonrpc 1.0":                              `{"jsonrpc":"1.0","id":2,"result":{}}`,
		"text":                                     `hello`,
		"empty":                                    ``,
	}
	for name, reply := range replies {
		for _, sse := range []bool{false, true} {
			f := newMCPFixture(t)
			// The first request is the initialize, which must succeed; the call, id 2, gets the odd reply.
			f.mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(b)))
				if !strings.Contains(string(b), "tools/call") {
					f.mock.handle(w, r)
					return
				}
				if sse {
					w.Header().Set("Content-Type", "text/event-stream")
					_, _ = io.WriteString(w, "data: "+strings.ReplaceAll(reply, "\n", "")+"\n\n")
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, reply)
			})
			if res := f.post(t, "docs", callBody); res.Code != http.StatusBadGateway {
				t.Errorf("%s (sse %v): status %d, want 502", name, sse, res.Code)
			}
		}
	}
}

// TestMCPReplyFormats shows Requirements 21.4 and 21.6: a JSON reply and an event stream both give the answer, and the
// requests and notifications that the server sends in the stream are neither answered nor passed to the guest.
func TestMCPReplyFormats(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  func(c *mcpMockConfig)
	}{
		{"JSON", func(c *mcpMockConfig) {}},
		{"JSON with parameters in the media type", func(c *mcpMockConfig) { c.Content = "application/json; charset=utf-8" }},
		{"event stream", func(c *mcpMockConfig) { c.SSE = true }},
		{"event stream with noise", func(c *mcpMockConfig) { c.SSE = true; c.Noise = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMCPFixture(t)
			f.mock.Configure(tc.cfg)
			a := decodeAnswer(t, f.post(t, "docs", callBody))
			if a.Status != 200 || a.Code != 0 || a.ID != "7" || !strings.Contains(string(a.Result), `"text":"ok"`) {
				t.Fatalf("status %d answer %q", a.Status, a.Raw)
			}
			if strings.Contains(a.Raw, "notifications") || strings.Contains(a.Raw, "sampling") || strings.Contains(a.Raw, "other") {
				t.Errorf("a server message reached the guest: %s", a.Raw)
			}
			// Nothing was sent in answer to a server request: the only messages are the gateway's own.
			if got := f.mock.Methods(); strings.Join(got, ",") != "initialize,notifications/initialized,tools/call" {
				t.Errorf("upstream messages %v", got)
			}
			if f.h.Events.Len() != 0 {
				t.Errorf("events %+v, want none", f.h.Events.Events())
			}
		})
	}
}

// TestMCPTimeout shows Requirement 21.7: a call that runs past the timeout gives 504 and one event, frees its place, and
// the next call succeeds.
func TestMCPTimeout(t *testing.T) {
	withLimit(t, &mcpCallTimeout, 300*time.Millisecond)
	withLimit(t, &mcpConcurrencyLimit, 1)
	f := newMCPFixture(t)
	hold := make(chan struct{})
	f.mock.Configure(func(c *mcpMockConfig) { c.Hold = hold })

	start := time.Now()
	res := f.post(t, "docs", callBody)
	if res.Code != http.StatusGatewayTimeout {
		t.Fatalf("status %d, want 504", res.Code)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the call took %v with a timeout of 300ms", d)
	}
	if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != reasonMCPTimeout {
		t.Errorf("event detail %q", ev.Detail)
	}

	// The place is free again, though the limit is one: the next call is not answered with 429.
	close(hold)
	f.mock.Configure(func(c *mcpMockConfig) { c.Hold = nil })
	f.h.Events.Reset()
	if res := f.post(t, "docs", callBody); res.Code != 200 {
		t.Fatalf("control: status %d, want 200 (a place was not freed?)", res.Code)
	}
}

// TestMCPConcurrencyLimit shows Requirement 21.8: with every place taken, another call gets 429 and sends nothing, and a
// completed call frees its place.
func TestMCPConcurrencyLimit(t *testing.T) {
	withLimit(t, &mcpConcurrencyLimit, 1)
	f := newMCPFixture(t)
	hold := make(chan struct{})
	f.mock.Configure(func(c *mcpMockConfig) { c.Hold = hold })

	done := make(chan int, 1)
	go func() {
		res := httptest.NewRecorder()
		req := newGuestRequest("POST", "/mcp/docs")
		req.Body = io.NopCloser(strings.NewReader(callBody))
		f.handler.ServeHTTP(res, req)
		done <- res.Code
	}()
	deadline := time.Now().Add(10 * time.Second)
	for f.mock.Entered() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the first call never reached the upstream")
		}
		time.Sleep(5 * time.Millisecond)
	}

	before := f.mock.Entered()
	res := f.post(t, "docs", callBody)
	if res.Code != http.StatusTooManyRequests {
		t.Errorf("status %d, want 429", res.Code)
	}
	if f.mock.Entered() != before {
		t.Errorf("a call that was refused with 429 sent something upstream")
	}
	if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != reasonMCPBusy {
		t.Errorf("event detail %q", ev.Detail)
	}
	// The other server has its own places.
	if a := decodeAnswer(t, f.post(t, "open", `{"jsonrpc":"2.0","id":1,"method":"ping"}`)); a.Status != 200 {
		t.Errorf("a local answer was refused while the server was busy: %d", a.Status)
	}

	close(hold)
	f.mock.Configure(func(c *mcpMockConfig) { c.Hold = nil })
	if code := <-done; code != 200 {
		t.Errorf("the first call: status %d, want 200", code)
	}
	f.h.Events.Reset()
	if res := f.post(t, "docs", callBody); res.Code != 200 {
		t.Errorf("after the first call finished: status %d, want 200", res.Code)
	}
}

// TestMCPRequestBudget shows Requirement 21.9: the budget counts the JSON-RPC requests that the gateway sends to a
// server, initialize included, and not the notification; a spent budget gives 403 and sends nothing; and the answers
// that the gateway gives on its own spend nothing.
func TestMCPRequestBudget(t *testing.T) {
	withLimit(t, &mcpRequestBudget, 3)
	f := newMCPFixture(t)

	for i := 0; i < 20; i++ {
		f.rpc(t, "docs", "ping", "1", ``)
		f.rpc(t, "docs", "initialize", "1", ``)
	}
	if f.mock.Count() != 0 {
		t.Fatalf("local answers sent %d upstream requests", f.mock.Count())
	}

	// initialize and the first tools/list use two; the second tools/list uses the third. A budget that counted the
	// notification would be spent by now.
	for i := 1; i <= 2; i++ {
		if a := f.rpc(t, "docs", "tools/list", "1", ``); a.Status != 200 {
			t.Fatalf("tools/list %d: status %d answer %q", i, a.Status, a.Raw)
		}
	}
	f.mock.Reset()
	f.h.Events.Reset()
	res := f.post(t, "docs", validListBody)
	if res.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", res.Code)
	}
	if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != reasonMCPBudget {
		t.Errorf("event detail %q", ev.Detail)
	}
	if f.mock.Count() != 0 {
		t.Errorf("a call refused with 403 sent %d upstream requests", f.mock.Count())
	}
	// The budget is per server: the other server still has all of its budget.
	if a := f.rpc(t, "open", "tools/list", "1", ``); a.Status != 200 {
		t.Errorf("the other server: status %d", a.Status)
	}
}

// TestMCPBudgetCountsInitialize shows that a budget of one is spent by the initialize alone: the call that follows it
// is refused.
func TestMCPBudgetCountsInitialize(t *testing.T) {
	withLimit(t, &mcpRequestBudget, 1)
	f := newMCPFixture(t)
	if res := f.post(t, "docs", validListBody); res.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", res.Code)
	}
	if got := f.mock.Methods(); strings.Join(got, ",") != "initialize,notifications/initialized" {
		t.Errorf("upstream messages %v; want the initialize that spent the budget and its notification, and no call", got)
	}
}

// TestMCPProductionDialRefusesLoopback shows that the gateway dials through the Dial_Seam: with the production dial, a
// server whose host resolves to the loopback interface gets 502 and the listener sees no connection.
func TestMCPProductionDialRefusesLoopback(t *testing.T) {
	doc := strings.Replace(testPermitTOML, "https://mcp.open.test.example/", "https://localhost/", 1)
	h := newEgressTestConfig(t, mustPermit(t, doc))
	mock := newTLSMockUpstream(t, "localhost")
	res := serve(t, h.Handler(), func() *http.Request {
		req := newGuestRequest("POST", "/mcp/open")
		req.Body = io.NopCloser(strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		return req
	}())
	if res.Code != http.StatusBadGateway {
		t.Fatalf("status %d, want 502", res.Code)
	}
	if ev := h.RequireOneDeny(t, componentMCP, "open"); ev.Detail != reasonMCPNonPublic {
		t.Errorf("event detail %q", ev.Detail)
	}
	if mock.Conns() != 0 {
		t.Errorf("the loopback listener saw %d connections", mock.Conns())
	}
}

// TestMCPSessionIDValidation shows that a session id that is not visible ASCII is not stored: the call gives 502 and no
// session is left.
func TestMCPSessionIDValidation(t *testing.T) {
	for name, id := range map[string]string{"space": "has space", "tab": "a\tb", "too long": strings.Repeat("s", 257), "non-ASCII": "caf\u00e9"} {
		f := newMCPFixture(t)
		f.mock.Configure(func(c *mcpMockConfig) { c.SessionID = id })
		if res := f.post(t, "docs", callBody); res.Code != http.StatusBadGateway {
			t.Errorf("%s: status %d, want 502", name, res.Code)
			continue
		}
		if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != reasonMCPSessionID {
			t.Errorf("%s: event detail %q", name, ev.Detail)
		}
		if got := f.mock.Methods(); strings.Join(got, ",") != "initialize" {
			t.Errorf("%s: upstream messages %v; the notification must not follow an unusable session id", name, got)
		}
	}
	f := newMCPFixture(t)
	f.mock.Configure(func(c *mcpMockConfig) { c.SessionID = strings.Repeat("s", 256) })
	if res := f.post(t, "docs", callBody); res.Code != 200 {
		t.Errorf("a session id of 256 bytes: status %d, want 200", res.Code)
	}
}

// TestMCPStaleFailureKeepsNewSession shows that the failure of a call that used an old session does not discard the
// session that a later call opened. Call A holds at the upstream, call B fails and discards the session, call C opens a
// new one, and then A fails: the next call must find the new session and send no initialize.
func TestMCPStaleFailureKeepsNewSession(t *testing.T) {
	f := newMCPFixture(t)
	release := make(chan struct{})
	f.mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(b)))
		switch {
		case strings.Contains(string(b), `"q":"slow"`):
			select {
			case <-release:
			case <-time.After(20 * time.Second):
			}
			w.WriteHeader(http.StatusInternalServerError)
		case strings.Contains(string(b), `"q":"fail"`):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			f.mock.handle(w, r)
		}
	})
	call := func(q string) int {
		return f.post(t, "docs", strings.Replace(callBody, `"x"`, `"`+q+`"`, 1)).Code
	}

	if c := call("ok"); c != 200 {
		t.Fatalf("warm-up: status %d", c)
	}
	done := make(chan int, 1)
	go func() { done <- call("slow") }()
	deadline := time.Now().Add(10 * time.Second)
	for f.mock.Count() < 4 {
		if time.Now().After(deadline) {
			t.Fatal("the slow call never reached the upstream")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if c := call("fail"); c != http.StatusBadGateway {
		t.Fatalf("failing call: status %d, want 502", c)
	}
	if c := call("ok"); c != 200 {
		t.Fatalf("call that opens the new session: status %d", c)
	}
	close(release)
	if c := <-done; c != http.StatusBadGateway {
		t.Fatalf("slow call: status %d, want 502", c)
	}

	before := len(f.mock.Messages())
	if c := call("ok"); c != 200 {
		t.Fatalf("last call: status %d", c)
	}
	for _, m := range f.mock.Messages()[before:] {
		if m.Method == "initialize" {
			t.Errorf("the stale failure discarded the new session: the last call sent an initialize")
		}
	}
}
