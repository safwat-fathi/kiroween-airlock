package egress

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"airlock/internal/policy"
)

// The MCP mock server (task 9.4). It is a TLS Mock_Upstream that speaks enough of the MCP streamable HTTP transport
// for the gateway tests: it records every JSON-RPC message that it receives with the headers of its request, answers
// initialize, notifications/initialized, tools/list and tools/call from a script, and can reply as JSON or as
// text/event-stream (with noise events before the response), pause, return a status, redirect, send an oversize
// reply, or announce a chosen protocol version.
//
//	func newMCPFixture(t testing.TB, opts ...configOption) *mcpFixture
//	func (f *mcpFixture) post(t testing.TB, server, body string, header ...string) *serveResult
//	func (f *mcpFixture) rpc(t testing.TB, server, method, id, params string) rpcAnswer
//	func (m *mcpMock) Configure(fn func(c *mcpMockConfig))
//	func (m *mcpMock) Messages() []mcpRecorded
//	func (m *mcpMock) Methods() []string
//	func (m *mcpMock) MaxInFlight() int
//	func (m *mcpMock) Reset()

// mcpMockConfig is the script of the mock. The zero value answers like a well-behaved server that speaks 2025-11-25.
type mcpMockConfig struct {
	Version    string          // protocolVersion that initialize answers; "" is 2025-11-25
	SessionID  string          // Mcp-Session-Id that initialize assigns; "" assigns none
	Tools      json.RawMessage // the tools array of tools/list; nil is two tools, "search" and "fetch"
	NextCursor string          // when set, tools/list also answers with this nextCursor
	CallResult json.RawMessage // the result of tools/call; nil is a text result
	CallError  json.RawMessage // when set, tools/call answers with this error object instead of a result
	SSE        bool            // reply as text/event-stream
	Noise      bool            // with SSE: notifications, a server request and a response with another id come first
	Status     int             // when not 0, every request is answered with this status and StatusBody
	StatusBody string
	Redirect   string // when set, every request is answered with 301 and this Location
	Content    string // when set, the Content-Type of the reply
	Oversize   int    // bytes of padding that make the reply larger
	Hold       chan struct{}
}

// mcpRecorded is one JSON-RPC message that the mock received.
type mcpRecorded struct {
	Method string
	ID     string   // raw id, "" for a notification
	Keys   []string // the top-level keys of the message
	Params json.RawMessage
	Raw    []byte
	Header http.Header
	Host   string
	Path   string
}

type mcpMock struct {
	*mockUpstream

	mu       sync.Mutex
	cfg      mcpMockConfig
	msgs     []mcpRecorded
	inflight int
	maxIn    int
	entered  atomic.Int64
}

func newMCPMock(t testing.TB) *mcpMock {
	t.Helper()
	m := &mcpMock{mockUpstream: newTLSMockUpstream(t)}
	m.SetHandler(m.handle)
	return m
}

func (m *mcpMock) Configure(fn func(c *mcpMockConfig)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(&m.cfg)
}

func (m *mcpMock) Messages() []mcpRecorded {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]mcpRecorded(nil), m.msgs...)
}

func (m *mcpMock) Methods() []string {
	var out []string
	for _, msg := range m.Messages() {
		out = append(out, msg.Method)
	}
	return out
}

// MaxInFlight is the most requests that were inside the handler at the same time.
func (m *mcpMock) MaxInFlight() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.maxIn
}

// Entered is the number of requests that have reached the handler.
func (m *mcpMock) Entered() int { return int(m.entered.Load()) }

func (m *mcpMock) Reset() {
	m.mockUpstream.Reset()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.msgs = nil
	m.maxIn = 0
	m.entered.Store(0)
}

func (m *mcpMock) handle(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	cfg := m.cfg
	m.inflight++
	m.maxIn = max(m.maxIn, m.inflight)
	m.mu.Unlock()
	m.entered.Add(1)
	defer func() {
		m.mu.Lock()
		m.inflight--
		m.mu.Unlock()
	}()

	raw, _ := io.ReadAll(r.Body)
	var obj map[string]json.RawMessage
	_ = json.Unmarshal(raw, &obj)
	rec := mcpRecorded{Raw: raw, Header: r.Header.Clone(), Host: r.Host, Path: r.URL.Path, ID: string(obj["id"]), Params: obj["params"]}
	_ = json.Unmarshal(obj["method"], &rec.Method)
	for k := range obj {
		rec.Keys = append(rec.Keys, k)
	}
	m.mu.Lock()
	m.msgs = append(m.msgs, rec)
	m.mu.Unlock()

	if cfg.Hold != nil {
		select {
		case <-cfg.Hold:
		case <-r.Context().Done():
			return
		case <-time.After(30 * time.Second):
			return
		}
	}
	if cfg.Redirect != "" {
		w.Header().Set("Location", cfg.Redirect)
		w.WriteHeader(http.StatusMovedPermanently)
		return
	}
	if cfg.Status != 0 {
		w.WriteHeader(cfg.Status)
		_, _ = io.WriteString(w, cfg.StatusBody)
		return
	}
	if rec.Method == "notifications/initialized" {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	var result json.RawMessage
	var errObj json.RawMessage
	switch rec.Method {
	case "initialize":
		v := cfg.Version
		if v == "" {
			v = "2025-11-25"
		}
		result = json.RawMessage(fmt.Sprintf(`{"protocolVersion":%q,"capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"0"}}`, v))
		if cfg.SessionID != "" {
			w.Header().Set("Mcp-Session-Id", cfg.SessionID)
		}
	case "tools/list":
		tools := cfg.Tools
		if tools == nil {
			tools = json.RawMessage(`[{"name":"search","description":"d"},{"name":"fetch"}]`)
		}
		result = json.RawMessage(`{"tools":` + string(tools) + `}`)
		if cfg.NextCursor != "" {
			result = json.RawMessage(`{"tools":` + string(tools) + `,"nextCursor":"` + cfg.NextCursor + `","extra":1}`)
		}
	case "tools/call":
		if cfg.CallError != nil {
			errObj = cfg.CallError
		} else if cfg.CallResult != nil {
			result = cfg.CallResult
		} else {
			result = json.RawMessage(`{"content":[{"type":"text","text":"ok"}]}`)
		}
	default:
		errObj = json.RawMessage(`{"code":-32601,"message":"no"}`)
	}
	response := `{"jsonrpc":"2.0","id":` + string(rec.ID0()) + `,`
	if errObj != nil {
		response += `"error":` + string(errObj) + `}`
	} else {
		response += `"result":` + string(result) + `}`
	}
	if cfg.Oversize > 0 {
		// Pad with a field that the gateway ignores, so that the reply stays valid JSON.
		response = strings.TrimSuffix(response, "}") + `,"pad":"` + strings.Repeat("p", cfg.Oversize) + `"}`
	}

	if cfg.SSE {
		w.Header().Set("Content-Type", orDefault(cfg.Content, "text/event-stream"))
		w.WriteHeader(http.StatusOK)
		if cfg.Noise {
			_, _ = io.WriteString(w, ": comment\n\n")
			_, _ = io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{\"x\":1}}\n\n")
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":\"srv-1\",\"method\":\"sampling/createMessage\",\"params\":{}}\n\n")
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"id\":99999,\"result\":{\"other\":true}}\n\n")
			_, _ = io.WriteString(w, "data: not json\n\n")
		}
		_, _ = io.WriteString(w, "data: "+response+"\n\n")
		if cfg.Noise {
			_, _ = io.WriteString(w, "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/after\"}\n\n")
		}
		return
	}
	w.Header().Set("Content-Type", orDefault(cfg.Content, "application/json"))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, response)
}

// ID0 is the raw id of the recorded message, or null for a message without one.
func (r mcpRecorded) ID0() string {
	if r.ID == "" {
		return "null"
	}
	return r.ID
}

func orDefault(s, d string) string {
	if s != "" {
		return s
	}
	return d
}

// mcpFixture is a Handler for testPermit with both MCP servers routed to one mcpMock over TLS.
type mcpFixture struct {
	h       *egressHarness
	handler http.Handler
	mock    *mcpMock
	rec     *dialRecorder
}

func newMCPFixture(t testing.TB, opts ...configOption) *mcpFixture {
	t.Helper()
	h := newEgressTestConfig(t, testPermit(t), opts...)
	mock := newMCPMock(t)
	rec := useDial(t, map[string]string{testHostMCPDocs + ":443": mock.Addr(), testHostMCPOpen + ":443": mock.Addr()})
	return &mcpFixture{h: h, handler: h.Handler(), mock: mock, rec: rec}
}

// post sends body to /mcp/<server> as a POST. header holds name and value pairs.
func (f *mcpFixture) post(t testing.TB, server, body string, header ...string) *serveResult {
	t.Helper()
	req := newGuestRequest(http.MethodPost, "/mcp/"+server, header...)
	req.Body = io.NopCloser(strings.NewReader(body))
	req.ContentLength = int64(len(body))
	return serve(t, f.handler, req)
}

// rpcAnswer is a decoded JSON-RPC answer.
type rpcAnswer struct {
	Status int
	Raw    string
	ID     string // raw id
	Result json.RawMessage
	Code   int // 0 when the answer has no error
	Msg    string
}

func decodeAnswer(t testing.TB, res *serveResult) rpcAnswer {
	t.Helper()
	a := rpcAnswer{Status: res.Code, Raw: res.Body.String()}
	if a.Raw == "" {
		return a
	}
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &msg); err != nil {
		t.Fatalf("the answer is not JSON: %q (%v)", a.Raw, err)
	}
	a.ID, a.Result = string(msg.ID), msg.Result
	if msg.Error != nil {
		a.Code, a.Msg = msg.Error.Code, msg.Error.Message
	}
	return a
}

// rpc sends {"jsonrpc":"2.0","id":<id>,"method":<method>,"params":<params>} (params omitted when empty).
func (f *mcpFixture) rpc(t testing.TB, server, method, id, params string) rpcAnswer {
	t.Helper()
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"jsonrpc":"2.0","id":%s,"method":%q`, id, method)
	if params != "" {
		fmt.Fprintf(&b, `,"params":%s`, params)
	}
	b.WriteString("}")
	return decodeAnswer(t, f.post(t, server, b.String()))
}

// mcpRig is the fixed part of an MCP property: one mcpMock behind both MCP hosts. A property builds it once and calls
// fresh for each iteration, which gives the iteration its own harness and Handler (so its own Upstream_Sessions and
// counters), a mock with its script cleared, and an empty dial recorder.
//
//	func newMCPRig(t testing.TB) *mcpRig
//	func (r *mcpRig) fresh(t testing.TB, permit policy.Permit, opts ...configOption) (*egressHarness, http.Handler)
type mcpRig struct {
	Mock *mcpMock
	Dial *dialRecorder
}

func newMCPRig(t testing.TB) *mcpRig {
	t.Helper()
	mock := newMCPMock(t)
	return &mcpRig{Mock: mock, Dial: useDial(t, map[string]string{testHostMCPDocs + ":443": mock.Addr(), testHostMCPOpen + ":443": mock.Addr()})}
}

func (r *mcpRig) fresh(t testing.TB, permit policy.Permit, opts ...configOption) (*egressHarness, http.Handler) {
	t.Helper()
	r.Mock.Configure(func(c *mcpMockConfig) { *c = mcpMockConfig{} })
	r.Mock.SetHandler(r.Mock.handle)
	r.Mock.Reset()
	r.Dial.Reset()
	h := newEgressTestConfig(t, permit, opts...)
	return h, h.Handler()
}

// mcpPost sends body to /mcp/<server> through handler with a decoded path, the way a property needs to, and returns the
// recorder. header may be nil.
func mcpPost(handler http.Handler, server, body string, header http.Header) *httptest.ResponseRecorder {
	if header == nil {
		header = http.Header{}
	}
	req := &http.Request{Method: "POST", URL: &url.URL{Path: "/mcp/" + server}, Header: header, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Host: "guest"}
	res := httptest.NewRecorder()
	handler.ServeHTTP(res, req)
	return res
}

// nopBody returns a request body that reads s.
func nopBody(s string) io.ReadCloser { return io.NopCloser(strings.NewReader(s)) }

// policyParse parses a permit document. It is mustPermit for a property, which reports through rt and not through t.
func policyParse(doc string) (policy.Permit, error) { return policy.Parse([]byte(doc)) }
