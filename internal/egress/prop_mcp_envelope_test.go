package egress

import (
	"encoding/json"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 28: MCP JSON-RPC envelope validation is total
//
// For any body that is not valid JSON the gateway answers 400 with code -32700 and id null, and for any valid JSON that is
// not one object, lacks "jsonrpc":"2.0", has a method that is not a string, or has an id that is present and neither a
// string nor a number, it answers 400 with code -32600 and id null. Nothing goes upstream. A body with a good envelope and
// no id is a notification: 202, empty, nothing upstream.
//
// **Validates: Requirements 17.4, 17.5, 17.8**
func TestProp28MCPEnvelope(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		class := rapid.SampledFrom([]string{
			"not JSON", "truncated", "scalar", "array", "no jsonrpc", "wrong version", "numeric version", "no method", "method not a string",
			"id bad", "notification",
		}).Draw(rt, "class")
		junk := rapid.StringMatching(`[a-z{}\[\]",:]{1,12}`).Draw(rt, "junk")
		badValue := rapid.SampledFrom([]string{`null`, `true`, `false`, `{}`, `[]`, `{"a":1}`, `[1]`}).Draw(rt, "bad value")
		var body string
		wantCode := -32600
		want := 400
		switch class {
		case "not JSON":
			body, wantCode = "{"+junk+"x", -32700
		case "truncated":
			body, wantCode = `{"jsonrpc":"2.0","id":1,"method":"ping`, -32700
		case "scalar":
			body = rapid.SampledFrom([]string{`1`, `"text"`, `true`, `null`, `1.5`}).Draw(rt, "scalar")
		case "array":
			body = rapid.SampledFrom([]string{`[]`, `[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, `[[]]`}).Draw(rt, "array")
		case "no jsonrpc":
			body = `{"id":1,"method":"ping"}`
		case "wrong version":
			body = `{"jsonrpc":` + rapid.SampledFrom([]string{`"1.0"`, `"2.0 "`, `"2"`, `""`, `"2.00"`}).Draw(rt, "version") + `,"id":1,"method":"ping"}`
		case "numeric version":
			body = `{"jsonrpc":2.0,"id":1,"method":"ping"}`
		case "no method":
			body = `{"jsonrpc":"2.0","id":1}`
		case "method not a string":
			body = `{"jsonrpc":"2.0","id":1,"method":` + rapid.SampledFrom([]string{`1`, `null`, `true`, `{}`, `[]`}).Draw(rt, "method") + `}`
		case "id bad":
			body = `{"jsonrpc":"2.0","id":` + badValue + `,"method":"ping"}`
		default:
			body, want = `{"jsonrpc":"2.0","method":"notifications/initialized"}`, 202
		}
		seen[class]++

		h, handler := rig.fresh(t, permit)
		res := mcpPost(handler, "docs", body, nil)
		if res.Code != want || rig.Mock.Count() != 0 {
			rt.Fatalf("%s: body %q: status %d (want %d), upstream requests %d", class, body, res.Code, want, rig.Mock.Count())
		}
		if want == 202 {
			if res.Body.Len() != 0 || h.Events.Len() != 0 {
				rt.Fatalf("notification: body %q, events %+v", res.Body.String(), h.Events.Events())
			}
			return
		}
		var msg struct {
			ID    json.RawMessage `json:"id"`
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &msg); err != nil {
			rt.Fatalf("%s: the answer %q is not JSON: %v", class, res.Body.String(), err)
		}
		if msg.Error.Code != wantCode || strings.TrimSpace(string(msg.ID)) != "null" {
			rt.Fatalf("%s: body %q: code %d (want %d), id %s (want null)", class, body, msg.Error.Code, wantCode, msg.ID)
		}
		oneDeny(rt, h, componentMCP, "docs")
	})
	for _, k := range []string{"not JSON", "truncated", "scalar", "array", "no jsonrpc", "wrong version", "numeric version", "no method", "method not a string", "id bad", "notification"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q body", k)
		}
	}
}
