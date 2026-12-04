package egress

import (
	"encoding/json"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 29: Unknown JSON-RPC methods are rejected with the guest's id
//
// For any method string that is not initialize, ping, tools/list or tools/call (near misses in letter case, spacing and
// suffix included), the gateway answers 200 with a JSON-RPC error of code -32601 that carries the id of the request, and
// sends nothing upstream.
//
// **Validates: Requirements 17.7**
func TestProp29MCPUnknownMethod(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	known := map[string]bool{"initialize": true, "ping": true, "tools/list": true, "tools/call": true}
	nearMisses := []string{"Initialize", "PING", "ping ", " ping", "tools/list/", "tools/", "tools", "tools/Call", "", "resources/list", "notifications/initialized", "initialize\n"}
	near := 0

	rapid.Check(t, func(rt *rapid.T) {
		method := rapid.OneOf(rapid.SampledFrom(nearMisses), rapid.StringMatching(`[A-Za-z/_. -]{0,16}`)).Draw(rt, "method")
		if known[method] {
			rt.Skip("a known method")
		}
		id := rapid.SampledFrom([]string{`1`, `0`, `-7`, `1.5`, `"a"`, `""`, `"id with space"`, `12345678901234567890`}).Draw(rt, "id")
		for _, n := range nearMisses {
			if n == method {
				near++
			}
		}
		quoted, _ := json.Marshal(method)
		body := `{"jsonrpc":"2.0","id":` + id + `,"method":` + string(quoted) + `}`

		_, handler := rig.fresh(t, permit)
		res := mcpPost(handler, "docs", body, nil)
		var msg struct {
			ID    json.RawMessage `json:"id"`
			Error struct {
				Code int `json:"code"`
			} `json:"error"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &msg); err != nil {
			rt.Fatalf("method %q: the answer %q is not JSON: %v", method, res.Body.String(), err)
		}
		if res.Code != 200 || msg.Error.Code != -32601 || string(msg.ID) != id || rig.Mock.Count() != 0 {
			rt.Fatalf("method %q id %s: status %d, code %d, id %s, upstream requests %d; want 200, -32601, the id, 0", method, id, res.Code, msg.Error.Code, msg.ID, rig.Mock.Count())
		}
	})
	if near == 0 {
		vacuous(t, "vacuous run: no near miss of a known method was drawn")
	}
}
