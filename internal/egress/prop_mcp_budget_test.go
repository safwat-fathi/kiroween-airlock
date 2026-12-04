package egress

import (
	"net/http"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 37: MCP request budget is enforced as a running count
//
// For any sequence of calls to one MCP_Server, calls reach the upstream until the MCP_Request_Budget is spent, counting
// the initialize of the session (the notification is not a request and is not counted), after which every call that needs
// the upstream is refused with 403 and sends nothing upstream. The answers that the gateway gives on its own spend
// nothing, and the budget of a server is its own.
//
// The budget is lowered to a draw from 1 to 6. Each iteration draws a sequence of 0 to 14 messages to the servers "docs"
// and "open", each one of: tools/list, tools/call with an allowed tool, ping, initialize, a notification, an unknown
// method, and a body that is not JSON. The model is a pair (spent, open) for each server: a call that needs the
// upstream first opens the session when there is none (one unit, and the initialize and notification are sent), and
// then spends one unit for itself; when a unit is missing the call answers 403 with one Deny_Event of the budget reason
// and sends nothing beyond what the model says. The check after every message is its status, and after the sequence the
// requests that the upstream has seen, counted without the notifications, equal the units that the model spent, for both
// servers together, and never exceed twice the budget. Counters fail the run unless some call was refused with 403, some
// call succeeded, the budget was spent by the initialize alone and local answers were mixed in.
//
// **Validates: Requirements 21.9**

func TestProp37MCPBudget(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	seen := map[string]int{}

	type message struct{ name, server, body string }
	build := func(kind, server string) message {
		tool := map[string]string{"docs": "search", "open": "echo"}[server]
		bodies := map[string]string{
			"tools/list":     `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			"tools/call":     `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"` + tool + `"}}`,
			"ping":           `{"jsonrpc":"2.0","id":3,"method":"ping"}`,
			"initialize":     `{"jsonrpc":"2.0","id":4,"method":"initialize","params":{}}`,
			"notification":   `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			"unknown method": `{"jsonrpc":"2.0","id":5,"method":"resources/list"}`,
			"not JSON":       `{`,
		}
		return message{kind, server, bodies[kind]}
	}
	kinds := []string{"tools/list", "tools/call", "ping", "initialize", "notification", "unknown method", "not JSON"}

	rapid.Check(t, func(rt *rapid.T) {
		budget := rapid.IntRange(1, 6).Draw(rt, "budget")
		old := mcpRequestBudget
		mcpRequestBudget = int64(budget)
		defer func() { mcpRequestBudget = old }()

		n := rapid.IntRange(0, 14).Draw(rt, "length")
		h, handler := rig.fresh(t, permit)
		type state struct {
			spent int
			open  bool
		}
		model := map[string]*state{"docs": {}, "open": {}}
		totalSpent := 0

		for i := range n {
			server := rapid.SampledFrom([]string{"docs", "open"}).Draw(rt, "server")
			m := build(rapid.SampledFrom(kinds).Draw(rt, "kind"), server)
			st := model[server]
			needsUpstream := m.name == "tools/list" || m.name == "tools/call"

			before := rig.Mock.Count()
			h.Events.Reset()
			res := mcpPost(handler, server, m.body, nil)
			sent := rig.Mock.Count() - before

			if !needsUpstream {
				seen["local"]++
				if sent != 0 {
					rt.Fatalf("step %d (%s): a local answer sent %d upstream requests", i, m.name, sent)
				}
				continue
			}
			wantSent, want := 0, http.StatusOK
			if !st.open {
				if st.spent < budget {
					st.spent++
					totalSpent++
					st.open = true
					wantSent += 2 // the initialize and the notification
					if st.spent == budget {
						seen["spent by the initialize"]++
					}
				} else {
					want = http.StatusForbidden
				}
			}
			if want == http.StatusOK {
				if st.spent < budget {
					st.spent++
					totalSpent++
					wantSent++
				} else {
					want = http.StatusForbidden
				}
			}
			if sent != wantSent {
				rt.Fatalf("step %d (%s, %s): %d upstream requests, want %d (budget %d, spent %d)", i, m.name, server, sent, wantSent, budget, st.spent)
			}
			if want == http.StatusForbidden {
				seen["refused"]++
				if res.Code != http.StatusForbidden {
					rt.Fatalf("step %d (%s, %s): status %d, want 403 (budget %d)", i, m.name, server, res.Code, budget)
				}
				if ev := oneDeny(rt, h, componentMCP, server); ev.Detail != reasonMCPBudget {
					rt.Fatalf("step %d: event detail %q", i, ev.Detail)
				}
			} else {
				seen["succeeded"]++
				if res.Code != http.StatusOK || strings.Contains(res.Body.String(), `"error"`) || h.Events.Len() != 0 {
					rt.Fatalf("step %d (%s, %s): status %d body %q events %+v", i, m.name, server, res.Code, res.Body.String(), h.Events.Events())
				}
			}
		}

		requests := 0
		for _, msg := range rig.Mock.Messages() {
			if msg.ID != "" {
				requests++
			}
		}
		if requests != totalSpent || requests > 2*budget {
			rt.Fatalf("the upstream saw %d requests, the model spent %d, budget %d", requests, totalSpent, budget)
		}
	})
	for _, k := range []string{"refused", "succeeded", "spent by the initialize", "local"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
