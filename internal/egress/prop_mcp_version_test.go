package egress

import (
	"encoding/json"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 30: Protocol-version negotiation falls back to the newest version
//
// For any protocolVersion that a guest sends in initialize (a known version, another string, a non-string, or none), the
// gateway answers locally with that version when it is one of the three MCP_Versions and with 2025-11-25 otherwise. For
// any version that an upstream answers with at session setup, a version that is not one of the three gives 502 and
// discards the session, so that the next call sets a new one up, and a known version is accepted.
//
// **Validates: Requirements 18.3, 18.6**
func TestProp30MCPVersionNegotiation(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	versions := map[string]bool{"2025-03-26": true, "2025-06-18": true, "2025-11-25": true}
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		// The guest side.
		asked := rapid.OneOf(
			rapid.SampledFrom([]string{"2025-03-26", "2025-06-18", "2025-11-25", "2024-11-05", "2025-11-26", "", " 2025-11-25", "latest"}),
			rapid.StringMatching(`[0-9a-z-]{0,12}`),
		).Draw(rt, "asked")
		quoted, _ := json.Marshal(asked)
		params := rapid.SampledFrom([]string{`{"protocolVersion":` + string(quoted) + `}`, `{}`, `{"protocolVersion":5}`, `{"protocolVersion":null}`, ``}).Draw(rt, "params")
		want := "2025-11-25"
		if params == `{"protocolVersion":`+string(quoted)+`}` && versions[asked] {
			want = asked
			seen["known"]++
		} else {
			seen["fallback"]++
		}
		_, handler := rig.fresh(t, permit)
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize"}`
		if params != "" {
			body = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":` + params + `}`
		}
		res := mcpPost(handler, "docs", body, nil)
		var msg struct {
			Result struct {
				ProtocolVersion string `json:"protocolVersion"`
			} `json:"result"`
		}
		if err := json.Unmarshal(res.Body.Bytes(), &msg); err != nil || res.Code != 200 || msg.Result.ProtocolVersion != want || rig.Mock.Count() != 0 {
			rt.Fatalf("initialize %s: status %d, answer %q, upstream requests %d; want version %s from the gateway itself", params, res.Code, res.Body.String(), rig.Mock.Count(), want)
		}

		// The upstream side.
		answered := rapid.OneOf(rapid.SampledFrom([]string{"2025-03-26", "2025-06-18", "2025-11-25", "2024-11-05", "2026-01-01", "x"}), rapid.StringMatching(`[0-9a-z-]{1,12}`)).Draw(rt, "answered")
		rig.Mock.Configure(func(c *mcpMockConfig) { c.Version = answered })
		call := `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`
		res = mcpPost(handler, "docs", call, nil)
		if versions[answered] {
			seen["upstream known"]++
			if res.Code != 200 {
				rt.Fatalf("upstream version %s: status %d, want 200", answered, res.Code)
			}
			return
		}
		seen["upstream unknown"]++
		if res.Code != 502 {
			rt.Fatalf("upstream version %q: status %d, want 502", answered, res.Code)
		}
		if got := rig.Mock.Methods(); len(got) != 1 || got[0] != "initialize" {
			rt.Fatalf("upstream version %q: the gateway sent %v, want only initialize", answered, got)
		}
		rig.Mock.Configure(func(c *mcpMockConfig) { c.Version = "" })
		rig.Mock.Reset()
		if res = mcpPost(handler, "docs", call, nil); res.Code != 200 {
			rt.Fatalf("the call after the failed setup: status %d, want 200", res.Code)
		}
		if got := rig.Mock.Methods(); len(got) == 0 || got[0] != "initialize" {
			rt.Fatalf("the call after the failed setup sent %v, want a new initialize first", got)
		}
	})
	for _, k := range []string{"known", "fallback", "upstream known", "upstream unknown"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q case", k)
		}
	}
}
