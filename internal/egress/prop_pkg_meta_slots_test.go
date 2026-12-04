package egress

import (
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Feature: egress, Property 46: Metadata fetch concurrency is bounded
//
// For any number of concurrent metadata requests and any number of slots, at most that many fetches are in the upstream at
// the same time, and every request is answered once a slot is free. The registry holds each request for a few
// milliseconds so that requests overlap. Run under -race.
//
// **Validates: Requirements 26.1**
func TestProp46PkgMetaSlots(t *testing.T) {
	rig := newPkgRig(t)
	overlapped := 0

	rapid.Check(t, func(rt *rapid.T) {
		slots := rapid.IntRange(1, 4).Draw(rt, "slots")
		requests := rapid.IntRange(1, 10).Draw(rt, "requests")
		withLimit(t, &pkgMetaSlots, slots)

		_, handler := rig.fresh(t)
		var inflight, peak atomic.Int64
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			n := inflight.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(5 * time.Millisecond)
			inflight.Add(-1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		})

		var wg sync.WaitGroup
		codes := make([]int, requests)
		for i := range requests {
			wg.Add(1)
			go func() {
				defer wg.Done()
				codes[i] = pkgGet(t, handler, "/pkg/npm/left-pad").Code
			}()
		}
		wg.Wait()
		for i, c := range codes {
			if c != 200 {
				rt.Fatalf("request %d of %d with %d slots: status %d, want 200", i, requests, slots, c)
			}
		}
		if int(peak.Load()) > slots {
			rt.Fatalf("%d requests with %d slots: %d fetches ran at once", requests, slots, peak.Load())
		}
		if requests > slots && int(peak.Load()) == slots {
			overlapped++
		}
	})
	if overlapped == 0 {
		vacuous(t, "vacuous run: the slots were never all in use")
	}
}
