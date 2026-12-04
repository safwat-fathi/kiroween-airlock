package egress

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 38: A non-2xx MCP upstream status never leaks its body
//
// For any upstream status that is not 2xx and any body that holds a planted marker, the gateway answers 502, and the marker
// is in neither the guest-visible response nor any Event nor any output of the process.
//
// **Validates: Requirements 21.10**
func TestProp38MCPUpstreamStatus(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	const marker = "UPSTREAMBODYMARK-"
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		status := rapid.OneOf(rapid.IntRange(300, 308), rapid.IntRange(400, 599)).Draw(rt, "status")
		if status == 304 {
			rt.Skip("a status that net/http answers without a body")
		}
		body := rapid.StringMatching(`[ -~]{0,40}`).Draw(rt, "padding") + marker + rapid.StringMatching(`[a-z0-9]{1,10}`).Draw(rt, "tail")
		seen[string(rune('0'+status/100))+"xx"]++

		h, handler := rig.fresh(t, permit)
		rig.Mock.Configure(func(c *mcpMockConfig) { c.Status, c.StatusBody = status, body })
		stop := captureOutput(t)
		r := mcpPost(handler, "docs", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil)
		out := stop()
		code, res := r.Code, r.Body.String()+r.Header().Get("Location")
		if code != 502 {
			rt.Fatalf("upstream status %d: the guest got %d, want 502", status, code)
		}
		if strings.Contains(res, marker) || strings.Contains(out, marker) {
			rt.Fatalf("upstream status %d: the marker reached the guest or the process output (%q, %q)", status, res, out)
		}
		for _, ev := range h.Events.Events() {
			if strings.Contains(ev.Component+ev.Target+ev.Detail, marker) {
				rt.Fatalf("upstream status %d: the marker reached an Event: %+v", status, ev)
			}
		}
	})
	for _, k := range []string{"3xx", "4xx", "5xx"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %s status", k)
		}
	}
}
