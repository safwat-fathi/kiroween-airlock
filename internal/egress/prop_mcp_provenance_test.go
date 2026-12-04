package egress

import (
	"encoding/json"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 39: Only gateway-built messages leave the host to an MCP server
//
// For any guest JSON-RPC request body up to MCP_Request_Cap bytes, including extra top-level fields, "_meta", nested
// "arguments" structures and unknown methods, every request that a Mock_Upstream receives is one of exactly four shapes
// (initialize, notifications/initialized, tools/list, tools/call), built by the gateway with only the fields that the
// gateway sets, and never a guest field verbatim. The one value of the guest that the gateway forwards is the arguments
// object of an allowed tools/call, and the tool name.
//
// Each iteration draws a body for the server "docs": a method (tools/list, tools/call, ping, initialize, an unknown
// method, or a notification without an id), an id (number, string, a marker string), and the members "params" and extra
// top-level fields, each carrying a marker "GUESTMARK-...". The params of a tools/call hold an allowed name, arguments
// that nest objects and arrays with markers, "_meta", and extra keys; the params of a tools/list hold a cursor and
// "_meta". The checks apply to every message that the upstream recorded. Its top-level keys are one of the four sets of
// the gateway: {jsonrpc,id,method,params} for initialize, {jsonrpc,method} for the notification, {jsonrpc,id,method} for
// tools/list, and {jsonrpc,id,method,params} for tools/call; the params of a tools/call have only "name" and
// "arguments"; the id is a small integer that the gateway made; and no marker is in the message, except inside the
// arguments of a tools/call. Counters fail the run unless each method, a notification, an unknown method, extra
// top-level fields, "_meta" and nested arguments were drawn.
//
// **Validates: Requirements 20.4, 22.1, 22.4**

func TestProp39MCPProvenance(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	seen := map[string]int{}
	keysOf := func(s []string) string {
		c := append([]string(nil), s...)
		for i := range c {
			for j := i + 1; j < len(c); j++ {
				if c[j] < c[i] {
					c[i], c[j] = c[j], c[i]
				}
			}
		}
		return strings.Join(c, ",")
	}

	rapid.Check(t, func(rt *rapid.T) {
		method := rapid.SampledFrom([]string{"tools/list", "tools/call", "ping", "initialize", "x/GUESTMARK-method", "notification"}).Draw(rt, "method")
		seen[method]++
		mark := func(label string) string {
			return "GUESTMARK-" + label + "-" + rapid.StringMatching(`[a-z0-9]{0,4}`).Draw(rt, label)
		}
		obj := func(label string) map[string]any {
			return map[string]any{mark(label + " k"): mark(label + " v"), "nested": []any{map[string]any{"deep": mark(label + " deep")}, 1, nil}}
		}

		msg := map[string]any{"jsonrpc": "2.0"}
		if method == "notification" {
			msg["method"] = rapid.SampledFrom([]string{"notifications/initialized", "notifications/GUESTMARK"}).Draw(rt, "notification method")
		} else {
			msg["method"] = method
			msg["id"] = rapid.SampledFrom([]any{1, 7.5, "GUESTMARK-id", "s-2", -3}).Draw(rt, "id")
		}
		params := map[string]any{}
		switch method {
		case "tools/call":
			params["name"] = rapid.SampledFrom([]string{"search", "fetch"}).Draw(rt, "tool")
			if rapid.Bool().Draw(rt, "arguments") {
				params["arguments"] = obj("arguments")
				seen["nested arguments"]++
			}
		case "tools/list":
			params["cursor"] = mark("cursor")
		default:
			params["protocolVersion"] = mark("version")
		}
		if rapid.Bool().Draw(rt, "params meta") {
			params["_meta"] = obj("meta")
			seen["_meta"]++
		}
		if rapid.Bool().Draw(rt, "params extra") {
			params[mark("extra key")] = obj("extra")
		}
		msg["params"] = params
		if rapid.Bool().Draw(rt, "top-level extra") {
			msg[mark("top key")] = obj("top")
			msg["_meta"] = obj("top meta")
			seen["extra top-level"]++
		}
		body, err := json.Marshal(msg)
		if err != nil {
			rt.Fatalf("marshal: %v", err)
		}

		_, handler := rig.fresh(t, permit)
		mcpPost(handler, "docs", string(body), nil)

		for _, m := range rig.Mock.Messages() {
			shape := keysOf(m.Keys)
			switch m.Method {
			case "initialize", "tools/call":
				if shape != "id,jsonrpc,method,params" {
					rt.Fatalf("%s has the keys %v; body %s", m.Method, m.Keys, body)
				}
			case "tools/list":
				if shape != "id,jsonrpc,method" {
					rt.Fatalf("tools/list has the keys %v; body %s", m.Keys, body)
				}
			case "notifications/initialized":
				if shape != "jsonrpc,method" {
					rt.Fatalf("the notification has the keys %v; body %s", m.Keys, body)
				}
			default:
				rt.Fatalf("a message of the method %q reached the upstream; body %s", m.Method, body)
			}
			if m.ID != "" {
				if n := strings.Trim(m.ID, "0123456789"); n != "" || len(m.ID) > 4 {
					rt.Fatalf("%s: the id %s was not made by the gateway; body %s", m.Method, m.ID, body)
				}
			}
			text := string(m.Raw)
			if m.Method == "tools/call" {
				var env map[string]json.RawMessage
				var p map[string]json.RawMessage
				if json.Unmarshal(m.Raw, &env) != nil || json.Unmarshal(env["params"], &p) != nil {
					rt.Fatalf("tools/call is not an object with an object params: %s", m.Raw)
				}
				for k := range p {
					if k != "name" && k != "arguments" {
						rt.Fatalf("tools/call params has the key %q: %s", k, m.Raw)
					}
				}
				delete(p, "arguments")
				env["params"], _ = json.Marshal(p)
				b, _ := json.Marshal(env)
				text = string(b)
			}
			if strings.Contains(text, "GUESTMARK") {
				rt.Fatalf("%s: a guest value reached the upstream outside the arguments: %s", m.Method, m.Raw)
			}
		}
	})
	for _, k := range []string{"tools/list", "tools/call", "ping", "initialize", "x/GUESTMARK-method", "notification", "nested arguments", "_meta", "extra top-level"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
