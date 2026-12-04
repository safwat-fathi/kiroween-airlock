package egress

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// Tests of mcp.go and mcp_tools.go: the checks of Requirements 17 to 20 and what the gateway answers on its own.
// Upstream behaviour (sessions, headers, replies, limits) is tested in mcp_client_test.go.
//
// Every refusal row asserts the HTTP status, the JSON-RPC code, the echo of the id (the exact bytes the guest wrote),
// one Deny_Event (component mcp, target the server name or the path), and zero upstream requests. Each row has a
// control: after the row, a valid tools/list request goes through the same fixture and must reach the upstream, so that a
// row cannot pass because the upstream was unreachable (Requirement 31.3).

const validListBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`

// requireControl sends the valid request and asserts that the upstream received a tools/list.
func requireControl(t *testing.T, f *mcpFixture) {
	t.Helper()
	f.h.Events.Reset()
	f.mock.Reset()
	res := f.post(t, "docs", validListBody)
	if res.Code != http.StatusOK || !containsString(f.mock.Methods(), "tools/list") {
		t.Fatalf("control: status %d, upstream messages %v; want 200 and a tools/list", res.Code, f.mock.Methods())
	}
	if f.h.Events.Len() != 0 {
		t.Fatalf("control: events %+v, want none", f.h.Events.Events())
	}
}

type mcpRefusal struct {
	name   string
	method string
	target string
	body   string
	status int
	code   int    // JSON-RPC error code; 0 for an answer without a body
	id     string // the id that the answer must carry
	detail string
	event  string // Event.Target
}

func mcpRefusalRows() []mcpRefusal {
	const docs = "/mcp/docs"
	var rows []mcpRefusal
	for _, p := range []string{"/mcp", "/mcp/", "/mcp/a/b", "/mcp/nope", "/mcp/DOCS", "/mcp/Docs", "/mcp/docs/", "/mcp/docs%2Fx", "/mcp/docs%20", "/mcp/doc", "/mcp/docss", "/mcp/open/x", "/mcp/%64ocs/x"} {
		decoded, _ := pctDecode(p)
		rows = append(rows, mcpRefusal{name: "path " + p, method: "POST", target: p, body: validListBody, status: 404, detail: reasonMCPNoServer, event: decoded})
	}
	for _, m := range []string{"GET", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "post"} {
		rows = append(rows, mcpRefusal{name: "method " + m, method: m, target: docs, body: validListBody, status: 405, detail: reasonMCPMethod, event: "docs"})
	}
	for _, body := range []string{``, `{`, `nope`, `{"a":1}{"b":2}`, `{"jsonrpc":"2.0",}`, `[`, "\x00", `{"id":1,"method":"ping"} x`} {
		rows = append(rows, mcpRefusal{name: "invalid JSON " + body, method: "POST", target: docs, body: body, status: 400, code: -32700, id: "null", detail: reasonMCPNotJSON, event: "docs"})
	}
	envelope := []string{
		`[]`, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, `1`, `"x"`, `null`, `true`,
		`{"id":1,"method":"ping"}`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":2.0,"id":1,"method":"ping"}`,
		`{"jsonrpc":null,"id":1,"method":"ping"}`,
		`{"JSONRPC":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"method":5}`,
		`{"jsonrpc":"2.0","id":1,"method":null}`,
		`{"jsonrpc":"2.0","id":1,"method":["ping"]}`,
		`{"jsonrpc":"2.0","id":1}`,
		`{"jsonrpc":"2.0","id":1,"Method":"ping"}`,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":[1],"method":"ping"}`,
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":false,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":null,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{"a":1},"method":"nope"}`,
	}
	for _, body := range envelope {
		rows = append(rows, mcpRefusal{name: "envelope " + body, method: "POST", target: docs, body: body, status: 400, code: -32600, id: "null", detail: reasonMCPEnvelope, event: "docs"})
	}
	for _, id := range []string{`"a"`, `7`, `1.0`, `-5`, `1e2`, `""`, `"é"`, `12345678901234567890`} {
		rows = append(rows, mcpRefusal{name: "unknown method, id " + id, method: "POST", target: docs, body: `{"jsonrpc":"2.0","id":` + id + `,"method":"resources/list"}`,
			status: 200, code: -32601, id: id, detail: reasonMCPUnknownMethod, event: "docs"})
	}
	for _, m := range []string{"", "Ping", "INITIALIZE", "tools/List", "tools/list ", "tools", "notifications/initialized", "completion/complete"} {
		mb, _ := json.Marshal(m)
		rows = append(rows, mcpRefusal{name: "unknown method " + m, method: "POST", target: docs, body: `{"jsonrpc":"2.0","id":3,"method":` + string(mb) + `}`,
			status: 200, code: -32601, id: "3", detail: reasonMCPUnknownMethod, event: "docs"})
	}
	return rows
}

func TestMCPRefusals(t *testing.T) {
	for _, row := range mcpRefusalRows() {
		t.Run(row.name, func(t *testing.T) {
			f := newMCPFixture(t)
			req := newGuestRequest(row.method, row.target)
			req.Body = io.NopCloser(strings.NewReader(row.body))
			req.ContentLength = int64(len(row.body))
			a := decodeAnswer(t, serve(t, f.handler, req))
			if a.Status != row.status || a.Code != row.code {
				t.Fatalf("status %d code %d, want %d and %d (body %q)", a.Status, a.Code, row.status, row.code, a.Raw)
			}
			if row.code != 0 && a.ID != row.id {
				t.Errorf("answer id %q, want %q", a.ID, row.id)
			}
			ev := f.h.RequireOneDeny(t, componentMCP, row.event)
			if ev.Detail != row.detail {
				t.Errorf("event detail %q, want %q", ev.Detail, row.detail)
			}
			if f.mock.Count() != 0 || f.rec.Count() != 0 || f.h.Secrets.Count() != 0 {
				t.Errorf("upstream requests %d, dials %d, secret calls %d; want 0, 0, 0", f.mock.Count(), f.rec.Count(), f.h.Secrets.Count())
			}
			requireControl(t, f)
		})
	}
}

// TestMCPNotifications shows Requirement 17.6: a message without an id gets 202 and an empty body, with no Event and
// nothing sent upstream, whatever its method.
func TestMCPNotifications(t *testing.T) {
	f := newMCPFixture(t)
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"search"}}`,
		`{"jsonrpc":"2.0","method":"tools/list"}`,
		`{"jsonrpc":"2.0","method":"nonsense"}`,
		`{"jsonrpc":"2.0","method":"ping","params":[1]}`,
	} {
		res := f.post(t, "docs", body)
		if res.Code != http.StatusAccepted || res.Body.Len() != 0 {
			t.Errorf("%s: status %d, body %q; want 202 and an empty body", body, res.Code, res.Body.String())
		}
	}
	if f.h.Events.Len() != 0 || f.mock.Count() != 0 || f.h.Secrets.Count() != 0 {
		t.Errorf("events %+v, upstream requests %d, secret calls %d; want none", f.h.Events.Events(), f.mock.Count(), f.h.Secrets.Count())
	}
	requireControl(t, f)
}

// TestMCPRequestCap shows Requirement 17.3 and the check order around it: with the cap lowered to 64 bytes, a body of 64
// bytes is read and decoded, and a body of 65 bytes gets 413 with nothing sent and no secret resolved, even when it is
// not JSON, and whatever its Content-Length.
func TestMCPRequestCap(t *testing.T) {
	withLimit(t, &mcpRequestCap, 64)
	pad := func(n int) string {
		head := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"p":"`
		tail := `"}}`
		return head + strings.Repeat("x", n-len(head)-len(tail)) + tail
	}
	f := newMCPFixture(t)

	for _, size := range []int{64, 63} {
		body := pad(size)
		if len(body) != size {
			t.Fatalf("generator bug: %d bytes", len(body))
		}
		a := decodeAnswer(t, f.post(t, "docs", body))
		if a.Status != http.StatusOK || strings.TrimSpace(string(a.Result)) != "{}" {
			t.Errorf("%d bytes: status %d body %q; want the answer to ping", size, a.Status, a.Raw)
		}
	}
	for name, body := range map[string]string{"one byte over": pad(65), "far over": pad(500), "not JSON and over": strings.Repeat("z", 65)} {
		f.h.Events.Reset()
		res := f.post(t, "docs", body)
		if res.Code != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: status %d, want 413", name, res.Code)
		}
		if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != reasonMCPTooBig {
			t.Errorf("%s: event detail %q", name, ev.Detail)
		}
	}

	// An unknown length (a chunked body) is cut at the cap as well.
	f.h.Events.Reset()
	req := newGuestRequest("POST", "/mcp/docs")
	req.Body = io.NopCloser(strings.NewReader(pad(65)))
	req.ContentLength = -1
	if res := serve(t, f.handler, req); res.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("unknown length: status %d, want 413", res.Code)
	}
	if f.mock.Count() != 0 || f.h.Secrets.Count() != 0 {
		t.Errorf("upstream requests %d, secret calls %d; want 0, 0", f.mock.Count(), f.h.Secrets.Count())
	}
}

// TestMCPInitializeAndPing shows Requirements 18.2 to 18.4: the gateway answers locally, with the version that the guest
// asked for when it is one of the three, with 2025-11-25 otherwise, and with the capability tools only.
func TestMCPInitializeAndPing(t *testing.T) {
	f := newMCPFixture(t)
	tests := []struct{ name, params, want string }{
		{"2025-03-26", `{"protocolVersion":"2025-03-26"}`, "2025-03-26"},
		{"2025-06-18", `{"protocolVersion":"2025-06-18"}`, "2025-06-18"},
		{"2025-11-25", `{"protocolVersion":"2025-11-25"}`, "2025-11-25"},
		{"unknown version", `{"protocolVersion":"2099-01-01"}`, "2025-11-25"},
		{"older unknown version", `{"protocolVersion":"2024-11-05"}`, "2025-11-25"},
		{"version with a space", `{"protocolVersion":"2025-06-18 "}`, "2025-11-25"},
		{"no protocolVersion", `{"capabilities":{}}`, "2025-11-25"},
		{"version that is not a string", `{"protocolVersion":20250618}`, "2025-11-25"},
		{"params that is not an object", `[1]`, "2025-11-25"},
		{"no params", ``, "2025-11-25"},
	}
	for _, tc := range tests {
		a := f.rpc(t, "docs", "initialize", "1", tc.params)
		var res struct {
			ProtocolVersion string
			Capabilities    map[string]json.RawMessage
			ServerInfo      map[string]string
		}
		if err := json.Unmarshal(a.Result, &res); err != nil || a.Status != 200 || a.Code != 0 {
			t.Fatalf("%s: status %d, answer %q, %v", tc.name, a.Status, a.Raw, err)
		}
		if res.ProtocolVersion != tc.want {
			t.Errorf("%s: version %q, want %q", tc.name, res.ProtocolVersion, tc.want)
		}
		if len(res.Capabilities) != 1 || res.Capabilities["tools"] == nil || res.ServerInfo["name"] == "" {
			t.Errorf("%s: capabilities %v, serverInfo %v; want tools only and a serverInfo", tc.name, res.Capabilities, res.ServerInfo)
		}
	}
	for _, id := range []string{`"p"`, `4`, `2.50`} {
		if a := f.rpc(t, "docs", "ping", id, ``); a.Status != 200 || strings.TrimSpace(string(a.Result)) != "{}" || a.ID != id {
			t.Errorf("ping id %s: status %d answer %q", id, a.Status, a.Raw)
		}
	}
	if f.mock.Count() != 0 || f.rec.Count() != 0 || f.h.Secrets.Count() != 0 || f.h.Events.Len() != 0 {
		t.Errorf("upstream requests %d, dials %d, secret calls %d, events %d; want 0, 0, 0, 0", f.mock.Count(), f.rec.Count(), f.h.Secrets.Count(), f.h.Events.Len())
	}
	requireControl(t, f)
}

// TestMCPToolsList shows Requirement 19.
func TestMCPToolsList(t *testing.T) {
	names := func(a rpcAnswer) []string {
		var res struct{ Tools []struct{ Name string } }
		if err := json.Unmarshal(a.Result, &res); err != nil {
			t.Fatalf("answer %q: %v", a.Raw, err)
		}
		var out []string
		for _, tl := range res.Tools {
			out = append(out, tl.Name)
		}
		return out
	}

	t.Run("guest params and nextCursor are dropped", func(t *testing.T) {
		f := newMCPFixture(t)
		f.mock.Configure(func(c *mcpMockConfig) { c.NextCursor = "more" })
		a := f.rpc(t, "docs", "tools/list", `"L1"`, `{"cursor":"guest-cursor","_meta":{"x":1}}`)
		if a.Status != 200 || a.ID != `"L1"` || strings.Join(names(a), ",") != "search,fetch" {
			t.Fatalf("status %d, answer %q", a.Status, a.Raw)
		}
		var keys map[string]json.RawMessage
		_ = json.Unmarshal(a.Result, &keys)
		if len(keys) != 1 {
			t.Errorf("result fields %v, want only tools", keys)
		}
		list := f.mock.Messages()[len(f.mock.Messages())-1]
		if list.Method != "tools/list" || len(list.Params) != 0 || strings.Contains(string(list.Raw), "guest-cursor") {
			t.Errorf("upstream message %s; want a tools/list with no params", list.Raw)
		}
	})

	t.Run("filtering is exact, in order, and keeps whole entries", func(t *testing.T) {
		f := newMCPFixture(t)
		f.mock.Configure(func(c *mcpMockConfig) {
			c.Tools = json.RawMessage(`[{"name":"zzz"},{"name":"fetch","inputSchema":{"type":"object"}},{"name":"Search"},{"name":"search "},{"name":"ｓearch"},
				{"name":"search","description":"d"},{"description":"no name"},{"name":5},{"name":null},"search",5,null,[],{"name":"*"},{"name":""}]`)
		})
		a := f.rpc(t, "docs", "tools/list", "1", ``)
		if got := strings.Join(names(a), ","); got != "fetch,search" {
			t.Fatalf("tools %q, want fetch,search (answer %s)", got, a.Raw)
		}
		if !strings.Contains(a.Raw, `"inputSchema":{"type":"object"}`) || !strings.Contains(a.Raw, `"description":"d"`) {
			t.Errorf("an allowed entry lost a field: %s", a.Raw)
		}
	})

	t.Run("an empty result is an empty array", func(t *testing.T) {
		f := newMCPFixture(t)
		f.mock.Configure(func(c *mcpMockConfig) { c.Tools = json.RawMessage(`[{"name":"x"},{"name":"y"}]`) })
		if a := f.rpc(t, "docs", "tools/list", "1", ``); a.Status != 200 || strings.TrimSpace(string(a.Result)) != `{"tools":[]}` {
			t.Errorf("status %d, answer %q; want an empty tools array", a.Status, a.Raw)
		}
		f.mock.Configure(func(c *mcpMockConfig) { c.Tools = json.RawMessage(`[]`) })
		if a := f.rpc(t, "docs", "tools/list", "1", ``); a.Status != 200 || strings.TrimSpace(string(a.Result)) != `{"tools":[]}` {
			t.Errorf("an empty upstream list: status %d, answer %q", a.Status, a.Raw)
		}
	})

	t.Run("the entry * matches only a tool named *", func(t *testing.T) {
		doc := strings.Replace(testPermitTOML, `tools = ["echo"]`, `tools = ["*"]`, 1)
		f := newMCPFixture(t)
		f.h.Config.Permit = mustPermit(t, doc)
		f.handler = f.h.Handler()
		f.mock.Configure(func(c *mcpMockConfig) {
			c.Tools = json.RawMessage(`[{"name":"echo"},{"name":"*"},{"name":"**"},{"name":"x"}]`)
		})
		if a := f.rpc(t, "open", "tools/list", "1", ``); strings.Join(names(a), ",") != "*" {
			t.Errorf("tools %q, want only *: %s", names(a), a.Raw)
		}
		f.mock.Configure(func(c *mcpMockConfig) { c.CallResult = nil })
		if a := f.rpc(t, "open", "tools/call", "2", `{"name":"echo"}`); a.Code != -32602 {
			t.Errorf("a call of echo under the entry *: code %d, want -32602", a.Code)
		}
		if a := f.rpc(t, "open", "tools/call", "3", `{"name":"*"}`); a.Code != 0 || a.Status != 200 {
			t.Errorf("a call of *: status %d answer %q", a.Status, a.Raw)
		}
	})

	for name, tools := range map[string]string{"no tools field": "", "tools that is not an array": `{"a":1}`, "tools that is null": `null`} {
		t.Run("upstream result with "+name, func(t *testing.T) {
			f := newMCPFixture(t)
			f.mock.Configure(func(c *mcpMockConfig) { c.Tools = json.RawMessage(tools) })
			if tools == "" {
				f.mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					if strings.Contains(string(body), `"initialize"`) {
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25"}}`)
						return
					}
					if strings.Contains(string(body), "notifications/") {
						w.WriteHeader(202)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"nextCursor":"x"}}`)
				})
			}
			res := f.post(t, "docs", validListBody)
			if res.Code != http.StatusBadGateway {
				t.Fatalf("status %d, want 502 (body %q)", res.Code, res.Body.String())
			}
			if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != reasonMCPNoTools {
				t.Errorf("event detail %q", ev.Detail)
			}
		})
	}
}

// TestMCPToolsCall shows Requirement 20.
func TestMCPToolsCall(t *testing.T) {
	paramRows := []struct{ name, params, detail string }{
		{"no params", ``, reasonMCPParams},
		{"params array", `[1]`, reasonMCPParams},
		{"params string", `"search"`, reasonMCPParams},
		{"params number", `5`, reasonMCPParams},
		{"params null", `null`, reasonMCPParams},
		{"no name", `{"arguments":{}}`, reasonMCPParams},
		{"name number", `{"name":5}`, reasonMCPParams},
		{"name null", `{"name":null}`, reasonMCPParams},
		{"name object", `{"name":{"a":1}}`, reasonMCPParams},
		{"name array", `{"name":["search"]}`, reasonMCPParams},
		{"Name in another case", `{"Name":"search"}`, reasonMCPParams},
		{"tool not allowed", `{"name":"delete"}`, reasonMCPToolDenied + "delete"},
		{"tool in another case", `{"name":"Search"}`, reasonMCPToolDenied + "Search"},
		{"tool with a space", `{"name":"search "}`, reasonMCPToolDenied + "search "},
		{"tool of the other server", `{"name":"echo"}`, reasonMCPToolDenied + "echo"},
		{"empty tool name", `{"name":""}`, reasonMCPToolDenied},
		{"arguments null", `{"name":"search","arguments":null}`, reasonMCPArguments},
		{"arguments array", `{"name":"search","arguments":[1]}`, reasonMCPArguments},
		{"arguments string", `{"name":"search","arguments":"q"}`, reasonMCPArguments},
		{"arguments number", `{"name":"search","arguments":5}`, reasonMCPArguments},
		{"arguments true", `{"name":"search","arguments":true}`, reasonMCPArguments},
		{"arguments after a disallowed tool", `{"name":"delete","arguments":[1]}`, reasonMCPToolDenied + "delete"},
	}
	for _, row := range paramRows {
		t.Run(row.name, func(t *testing.T) {
			f := newMCPFixture(t)
			a := f.rpc(t, "docs", "tools/call", `"c-1"`, row.params)
			if a.Status != 200 || a.Code != -32602 || a.ID != `"c-1"` {
				t.Fatalf("status %d code %d id %s; want 200, -32602 and the id (answer %q)", a.Status, a.Code, a.ID, a.Raw)
			}
			if ev := f.h.RequireOneDeny(t, componentMCP, "docs"); ev.Detail != row.detail {
				t.Errorf("event detail %q, want %q", ev.Detail, row.detail)
			}
			if f.mock.Count() != 0 || f.rec.Count() != 0 || f.h.Secrets.Count() != 0 {
				t.Errorf("upstream requests %d, dials %d, secret calls %d; want 0, 0, 0", f.mock.Count(), f.rec.Count(), f.h.Secrets.Count())
			}
			requireControl(t, f)
		})
	}

	t.Run("a refused call spends no budget", func(t *testing.T) {
		withLimit(t, &mcpRequestBudget, 3) // initialize, one tools/list, one tools/call
		f := newMCPFixture(t)
		for i := 0; i < 5; i++ {
			f.rpc(t, "docs", "tools/call", "1", `{"name":"delete"}`)
			f.rpc(t, "docs", "tools/call", "1", `{"name":"search","arguments":5}`)
		}
		if a := f.rpc(t, "docs", "tools/list", "1", ``); a.Status != 200 {
			t.Fatalf("tools/list: status %d", a.Status)
		}
		if a := f.rpc(t, "docs", "tools/call", "2", `{"name":"search"}`); a.Status != 200 || a.Code != 0 {
			t.Fatalf("tools/call: status %d answer %q; the refused calls must not have spent the budget", a.Status, a.Raw)
		}
	})

	t.Run("the upstream message holds only what the gateway builds", func(t *testing.T) {
		f := newMCPFixture(t)
		body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","extra":1,"_meta":{"progressToken":"t"},"params":{"name":"search","_meta":{"a":1},"arguments":{"q":"x","nested":{"_meta":2}},"task":{"ttl":1}}}`
		a := decodeAnswer(t, f.post(t, "docs", body))
		if a.Status != 200 || a.Code != 0 || a.ID != "9" {
			t.Fatalf("status %d answer %q", a.Status, a.Raw)
		}
		msgs := f.mock.Messages()
		call := msgs[len(msgs)-1]
		if call.Method != "tools/call" || call.ID == "9" || strings.Contains(string(call.Raw), "_meta\":{\"a") || strings.Contains(string(call.Raw), "progressToken") || strings.Contains(string(call.Raw), "ttl") {
			t.Errorf("upstream message %s", call.Raw)
		}
		var params struct {
			Name      string
			Arguments json.RawMessage
		}
		_ = json.Unmarshal(call.Params, &params)
		if params.Name != "search" || string(params.Arguments) != `{"q":"x","nested":{"_meta":2}}` || strings.Join(call.Keys, ",") == "" {
			t.Errorf("upstream params %s", call.Params)
		}
		if got := len(call.Keys); got != 4 {
			t.Errorf("upstream message keys %v, want jsonrpc, id, method and params", call.Keys)
		}
	})

	t.Run("a call without arguments sends no arguments", func(t *testing.T) {
		f := newMCPFixture(t)
		f.rpc(t, "docs", "tools/call", "1", `{"name":"fetch"}`)
		msgs := f.mock.Messages()
		if p := string(msgs[len(msgs)-1].Params); p != `{"name":"fetch"}` {
			t.Errorf("upstream params %s", p)
		}
	})

	t.Run("the answer carries the id of the guest and the upstream result or error", func(t *testing.T) {
		f := newMCPFixture(t)
		f.mock.Configure(func(c *mcpMockConfig) { c.CallResult = json.RawMessage(`{"content":[],"isError":false,"x":1}`) })
		a := f.rpc(t, "docs", "tools/call", `1.0`, `{"name":"search"}`)
		if a.ID != "1.0" || string(a.Result) != `{"content":[],"isError":false,"x":1}` {
			t.Errorf("answer %q", a.Raw)
		}
		f.mock.Configure(func(c *mcpMockConfig) {
			c.CallError = json.RawMessage(`{"code":-32000,"message":"tool failed","data":{"k":1}}`)
		})
		a = f.rpc(t, "docs", "tools/call", `"e"`, `{"name":"search"}`)
		if a.Status != 200 || a.ID != `"e"` || a.Code != -32000 || a.Msg != "tool failed" || !strings.Contains(a.Raw, `"data":{"k":1}`) || f.h.Events.Len() != 0 {
			t.Errorf("an upstream error: answer %q, events %+v", a.Raw, f.h.Events.Events())
		}
	})

	t.Run("a long tool name is cut to 128 bytes in the message and the Event", func(t *testing.T) {
		f := newMCPFixture(t)
		long := strings.Repeat("n", 300)
		a := f.rpc(t, "docs", "tools/call", "1", `{"name":"`+long+`"}`)
		if a.Code != -32602 || !strings.Contains(a.Msg, strings.Repeat("n", maxEventFieldBytes)) || strings.Contains(a.Msg, strings.Repeat("n", maxEventFieldBytes+1)) {
			t.Errorf("message %q: want the name cut to %d bytes", a.Msg, maxEventFieldBytes)
		}
		evs := f.h.Events.Events()
		if len(evs) != 1 || len(evs[0].Detail) > maxEventFieldBytes || len(evs[0].Target) > maxEventFieldBytes || strings.Contains(evs[0].Detail, strings.Repeat("n", maxEventFieldBytes+1)) {
			t.Errorf("events %+v", evs)
		}
	})

	t.Run("no argument byte reaches an Event or an error message", func(t *testing.T) {
		const marker = "ARGMARKER-9f3a"
		f := newMCPFixture(t)
		for _, params := range []string{
			`{"name":"delete","arguments":{"k":"` + marker + `"}}`,
			`{"name":"search","arguments":["` + marker + `"]}`,
			`{"name":"search","arguments":"` + marker + `"}`,
			`{"arguments":{"k":"` + marker + `"}}`,
		} {
			a := f.rpc(t, "docs", "tools/call", "1", params)
			if strings.Contains(a.Raw, marker) {
				t.Errorf("the answer holds the marker: %s", a.Raw)
			}
		}
		for _, ev := range f.h.Events.Events() {
			if strings.Contains(ev.Detail+ev.Target, marker) {
				t.Errorf("an event holds the marker: %+v", ev)
			}
		}
		if f.h.Events.Len() != 4 {
			t.Errorf("events %d, want 4", f.h.Events.Len())
		}
	})
}
