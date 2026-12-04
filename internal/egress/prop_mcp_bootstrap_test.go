package egress

import (
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 31: MCP upstream session bootstrap is single-flight per server
//
// For any number of concurrent calls to one MCP_Server that needs a new Upstream_Session, the upstream sees exactly one
// initialize and one notifications/initialized, and then one request for each call. After a failed setup the next call
// sets up again. Run under -race.
//
// **Validates: Requirements 18.8**
func TestProp31MCPBootstrapSingleFlight(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	many := 0

	rapid.Check(t, func(rt *rapid.T) {
		calls := rapid.IntRange(1, 4).Draw(rt, "calls") // the concurrency limit is four
		_, handler := rig.fresh(t, permit)

		statuses := make([]int, calls)
		var wg sync.WaitGroup
		for i := range calls {
			wg.Add(1)
			go func() {
				defer wg.Done()
				statuses[i] = mcpPost(handler, "docs", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil).Code
			}()
		}
		wg.Wait()
		for i, s := range statuses {
			if s != 200 {
				rt.Fatalf("call %d of %d: status %d, want 200", i, calls, s)
			}
		}
		count := map[string]int{}
		for _, m := range rig.Mock.Methods() {
			count[m]++
		}
		if count["initialize"] != 1 || count["notifications/initialized"] != 1 || count["tools/list"] != calls {
			rt.Fatalf("%d concurrent calls: the upstream saw %v, want one initialize, one notification and %d tools/list", calls, count, calls)
		}
		if calls > 1 {
			many++
		}

		// After a failed setup the next call sets up again.
		_, handler = rig.fresh(t, permit)
		rig.Mock.Configure(func(c *mcpMockConfig) { c.Status = 500 })
		if s := mcpPost(handler, "docs", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil).Code; s != 502 {
			rt.Fatalf("failed setup: status %d, want 502", s)
		}
		rig.Mock.Configure(func(c *mcpMockConfig) { c.Status = 0 })
		rig.Mock.Reset()
		if s := mcpPost(handler, "docs", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil).Code; s != 200 {
			rt.Fatalf("the call after a failed setup: status %d, want 200", s)
		}
		if got := rig.Mock.Methods(); len(got) != 3 || got[0] != "initialize" {
			rt.Fatalf("the call after a failed setup sent %v, want initialize, the notification and tools/list", got)
		}
	})
	if many == 0 {
		vacuous(t, "vacuous run: no iteration had more than one concurrent call")
	}
}
