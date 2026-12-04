package egress

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Feature: egress, Property 36: MCP per-server concurrency limit holds and recycles
//
// For any number of calls issued together to one MCP_Server, at most MCP_Concurrency_Limit are in flight at the upstream,
// the excess are refused with 429 and send nothing upstream, and every call that completes, fails or times out frees its
// place for a later call. It runs under -race.
//
// Each iteration draws a limit from 1 to 4, a number of calls from the limit to the limit plus 4, and how the held calls
// end: the upstream releases them (200), the upstream answers them with a 500 (502), or the call timeout, lowered to
// 150 ms, passes (504). The session is opened first with one normal call, so that every accepted call reaches the
// upstream. Then the calls are issued together while the upstream holds every request. The run waits until the
// excess calls have all been answered, and then checks: exactly (calls - limit) answers are 429, each with one
// Deny_Event of the busy reason, the upstream has seen exactly "limit" requests and at most "limit" at once, and nothing else was
// sent. Then the held calls end as drawn, and the same number of calls is issued again with the hold removed: every
// one succeeds, which shows that the places were freed. Counters fail the run unless each way of ending, an excess of
// at least one call and a limit above one were drawn.
//
// **Validates: Requirements 21.8**

func TestProp36MCPConcurrency(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	seen := map[string]int{}
	const body = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`

	rapid.Check(t, func(rt *rapid.T) {
		limit := rapid.IntRange(1, 4).Draw(rt, "limit")
		calls := rapid.IntRange(limit, limit+4).Draw(rt, "calls")
		ending := rapid.SampledFrom([]string{"release", "fail", "timeout"}).Draw(rt, "ending")
		seen[ending]++
		if calls > limit {
			seen["excess"]++
		}
		if limit > 1 {
			seen["limit above one"]++
		}

		oldLimit, oldTimeout := mcpConcurrencyLimit, mcpCallTimeout
		mcpConcurrencyLimit = limit
		defer func() { mcpConcurrencyLimit, mcpCallTimeout = oldLimit, oldTimeout }()

		h, handler := rig.fresh(t, permit)
		if res := mcpPost(handler, "docs", body, nil); res.Code != http.StatusOK {
			rt.Fatalf("warm-up: status %d", res.Code)
		}
		rig.Mock.Reset()
		hold := make(chan struct{})
		// The mock holds a request before it answers, so a status set now is what a held call gets when it is released.
		rig.Mock.Configure(func(c *mcpMockConfig) {
			c.Hold = hold
			if ending == "fail" {
				c.Status = http.StatusInternalServerError
			}
		})
		if ending == "timeout" {
			mcpCallTimeout = 150 * time.Millisecond
		}

		issue := func(n int) []chan int {
			out := make([]chan int, n)
			for i := range out {
				out[i] = make(chan int, 1)
				go func() { out[i] <- mcpPost(handler, "docs", body, nil).Code }()
			}
			return out
		}
		results := issue(calls)

		// The excess calls answer at once. Collect those answers, which are the first (calls-limit) to arrive.
		refused := 0
		var held []chan int
		deadline := time.Now().Add(20 * time.Second)
		pending := append([]chan int(nil), results...)
		for refused < calls-limit {
			if time.Now().After(deadline) {
				rt.Fatalf("only %d of %d excess calls were answered", refused, calls-limit)
			}
			next := pending[:0]
			for _, ch := range pending {
				select {
				case code := <-ch:
					if code != http.StatusTooManyRequests {
						rt.Fatalf("an early answer had status %d, want 429 (ending %s)", code, ending)
					}
					refused++
				default:
					next = append(next, ch)
				}
			}
			pending = next
			time.Sleep(time.Millisecond)
		}
		held = pending
		if len(held) != limit {
			rt.Fatalf("%d calls are held, want %d", len(held), limit)
		}
		if ending != "timeout" {
			for rig.Mock.Entered() < limit {
				if time.Now().After(deadline) {
					rt.Fatalf("only %d calls reached the upstream, want %d", rig.Mock.Entered(), limit)
				}
				time.Sleep(time.Millisecond)
			}
			if rig.Mock.Entered() != limit || rig.Mock.MaxInFlight() != limit {
				rt.Fatalf("upstream saw %d requests, at most %d at once; want %d and %d", rig.Mock.Entered(), rig.Mock.MaxInFlight(), limit, limit)
			}
		}
		busy := 0
		for _, ev := range h.Events.Events() {
			if ev.Detail == reasonMCPBusy && ev.Decision == decisionDeny {
				busy++
			}
		}
		if busy != calls-limit {
			rt.Fatalf("%d busy events, want %d (events %+v)", busy, calls-limit, h.Events.Events())
		}

		// End the held calls as drawn.
		want := http.StatusOK
		switch ending {
		case "release":
			close(hold)
		case "fail":
			close(hold)
			want = http.StatusBadGateway
		default:
			want = http.StatusGatewayTimeout
		}
		for _, ch := range held {
			select {
			case code := <-ch:
				if code != want {
					rt.Fatalf("a held call ended with %d, want %d (%s)", code, want, ending)
				}
			case <-time.After(20 * time.Second):
				rt.Fatalf("a held call never ended (%s)", ending)
			}
		}
		if ending == "timeout" {
			close(hold)
		}

		// The places are free: the same number of calls succeeds together.
		mcpCallTimeout = oldTimeout
		rig.Mock.Configure(func(c *mcpMockConfig) { *c = mcpMockConfig{} })
		var wg sync.WaitGroup
		codes := make([]int, limit)
		for i := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res := httptest.NewRecorder()
				res = mcpPost(handler, "docs", body, nil)
				codes[i] = res.Code
			}()
		}
		wg.Wait()
		for i, c := range codes {
			if c != http.StatusOK {
				rt.Fatalf("after the held calls ended (%s), call %d of %d had status %d, want 200", ending, i, limit, c)
			}
		}
	})
	for _, k := range []string{"release", "fail", "timeout", "excess", "limit above one"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
