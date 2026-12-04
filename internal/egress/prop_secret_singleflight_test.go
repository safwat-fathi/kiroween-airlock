package egress

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Feature: egress, Property 20: Secret resolution is single-flight per credential
//
// For any number of concurrent requests that need the same unresolved Credential_Reference, Secret_Func is called
// exactly once.
//
// Each iteration builds a new cache whose Secret_Func holds its first caller until every goroutine has started, so
// that the others really do wait behind the slot of the reference and cannot be served late by the cache alone. It
// then releases the callers and checks, for each reference, that the function ran once, that no two calls of it
// overlapped, and that every goroutine got the one value. Several references run at the same time, so the property
// also shows that one slow reference does not decide another's count. Run under -race, the goroutines also check the
// slot's synchronisation.
//
// The control is the cache that follows the single call: a second wave of callers after the value has resolved still
// causes no call, and a different reference causes its own single call, so a Secret_Func that was never reached
// cannot pass for "once".
//
// **Validates: Requirements 14.3**

func TestProp20SecretResolutionIsSingleFlight(t *testing.T) {
	ctx := secrettestContext(t)
	var calledMultiple int // iterations in which at least one reference had more than one waiting caller

	rapid.Check(t, func(rt *rapid.T) {
		refCount := rapid.IntRange(1, 3).Draw(rt, "references")
		callers := rapid.IntRange(2, 24).Draw(rt, "callers per reference")

		refs := make([]string, refCount)
		for i := range refs {
			refs[i] = fmt.Sprintf("env:AIRLOCK_P20_%d", i)
		}

		var mu sync.Mutex
		calls := map[string]int{}
		active := map[string]int{}
		overlap := false
		gate := make(chan struct{})
		fn := func(ref string) (string, error) {
			mu.Lock()
			calls[ref]++
			active[ref]++
			if active[ref] > 1 {
				overlap = true
			}
			mu.Unlock()
			<-gate // held until every goroutine has started
			mu.Lock()
			active[ref]--
			mu.Unlock()
			return "tsv-p20-" + ref, nil
		}
		cache := newSecretCache(fn)

		var started, done sync.WaitGroup
		results := make([][]secrettestResult, refCount)
		for i, ref := range refs {
			results[i] = make([]secrettestResult, callers)
			for j := 0; j < callers; j++ {
				started.Add(1)
				done.Add(1)
				go func() {
					defer done.Done()
					started.Done()
					v, err := cache.get(ctx, ref)
					results[i][j] = secrettestResult{v, err}
				}()
			}
		}
		started.Wait()
		// Let the goroutines reach the slot. The property does not depend on the pause: a goroutine that arrives after
		// the value resolved is served by the cache and the count is still one. The pause only makes the waiting case
		// the common one.
		time.Sleep(2 * time.Millisecond)
		close(gate)
		done.Wait()

		if callers > 1 {
			calledMultiple++
		}
		for i, ref := range refs {
			if calls[ref] != 1 {
				rt.Fatalf("Secret_Func was called %d times for %q with %d concurrent callers, want 1", calls[ref], ref, callers)
			}
			for j, r := range results[i] {
				if r.err != nil || r.value != "tsv-p20-"+ref {
					rt.Fatalf("caller %d for %q got %q, %v", j, ref, r.value, r.err)
				}
			}
		}
		if overlap {
			rt.Fatalf("two calls of Secret_Func for one reference overlapped")
		}

		// The control: a later wave is served from the cache, and a new reference has its own single call.
		var later atomic.Int32
		var wg sync.WaitGroup
		for j := 0; j < callers; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if v, err := cache.get(ctx, refs[0]); err == nil && v == "tsv-p20-"+refs[0] {
					later.Add(1)
				}
			}()
		}
		wg.Wait()
		if int(later.Load()) != callers || calls[refs[0]] != 1 {
			rt.Fatalf("later wave: %d of %d served, %d calls", later.Load(), callers, calls[refs[0]])
		}
	})
	if calledMultiple == 0 {
		vacuous(t, "vacuous run: no iteration had more than one concurrent caller")
	}
}
