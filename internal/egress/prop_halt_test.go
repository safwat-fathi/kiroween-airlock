package egress

import (
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 3: Halt is absolute
//
// For any request of any of the five kinds, when Config.Halted reports true the Handler answers 503, makes no dial, calls
// Secret_Func zero times and emits no event; the same request with Halted reporting false is served (the control).
//
// One full-Config Handler is served over a real listener, with the real branches and every upstream mapped to a mock, and
// each iteration draws a kind, a request of it (drawFiveRequest of Property 2) and a halt state, and sets the switch before
// it sends. The check for a halted request is the status 503 and zero dials, secret calls and events; for an unhalted one
// it is a status below 400, a request at an upstream or a dial (a CONNECT is counted by its dial, because the upstream counts its connection a moment later), and no event. In both states Halted is called exactly once for the request.
// Counters fail the run unless each of the five kinds was drawn halted and unhalted.
//
// **Validates: Requirements 3.4**

func TestProp3HaltIsAbsolute(t *testing.T) {
	isolateEnv(t)
	rec, reached := fiveUpstreams(t)
	h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
	srv := serveOverHTTP(t, h.Handler())
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		kind := rapid.SampledFrom(fiveKinds).Draw(rt, "kind")
		halted := rapid.Bool().Draw(rt, "halted")
		req := drawFiveRequest(rt, kind)
		if halted {
			seen[kind+" halted"]++
		} else {
			seen[kind+" running"]++
		}

		h.Halt.Set(halted)
		h.Halt.calls.Store(0)
		h.Events.Reset()
		h.Secrets.Reset()
		rec.Reset()
		before := reached()

		status := sendFive(t, srv, req)
		if got := h.Halt.Calls(); got != 1 {
			rt.Fatalf("%+v: Halted was called %d times, want 1", req, got)
		}
		if halted {
			if status != 503 || rec.Count() != 0 || reached() != before || h.Secrets.Count() != 0 || h.Events.Len() != 0 {
				rt.Fatalf("%+v halted: status %d, dials %d, upstream requests %d, secret calls %d, events %+v; want 503 and nothing else",
					req, status, rec.Count(), reached()-before, h.Secrets.Count(), h.Events.Events())
			}
			return
		}
		if status >= 400 || reached() == before && rec.Count() == 0 || h.Events.Len() != 0 {
			rt.Fatalf("%+v running: status %d, upstream requests %d, dials %d, events %+v; want success", req, status, reached()-before, rec.Count(), h.Events.Events())
		}
		// An upstream counts a connection a moment after the dial, so wait for it. A late count would else be
		// read as the next iteration's request.
		waitFor(t, "the upstream to count the request", func() bool { return reached() > before })
	})
	for _, k := range fiveKinds {
		if seen[k+" halted"] == 0 || seen[k+" running"] == 0 {
			vacuous(t, "vacuous run: kind %q halted %d times, running %d times", k, seen[k+" halted"], seen[k+" running"])
		}
	}
}
