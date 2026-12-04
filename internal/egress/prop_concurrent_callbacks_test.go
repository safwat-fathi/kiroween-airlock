package egress

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 4: Concurrent callback safety
//
// For any number of concurrent requests of every kind against one Handler, run under the race detector, the Halted
// callback is called exactly once per request, Emit is called exactly once per request that is answered with an error status and not at all for a
// served one, and Secret_Func is called exactly once for each distinct Credential_Reference that a served request used and
// got an answer for (and never more than once for any reference).
//
// Each iteration builds one Handler from a full Config with the real branches, and draws 2 to 8 goroutines of 1 to 8
// requests each. A request is of one of the five kinds and is either served or refused: a refused one is a CONNECT, a plain
// request, a Factotum, MCP or package request that the permit does not allow (an unknown host, provider, server or kind
// name); a served one is a plain request to a Connect_Host, a Factotum request to a provider, an MCP tools/list to a server,
// or a package request (a CONNECT is only refused here, because a recorder cannot be hijacked). The requests are built before
// the goroutines start, and each goroutine records its statuses in its own slice. The check is that every refused request
// got a status of 400 or above, that a served one got a status below 400 or, for MCP only, 429 (the gateway admits a bounded
// number of calls at once), that Halted was called once per request, that the events are exactly one per request that got an
// error status, each with a component, a phase and the decision "deny", and that Secret_Func was
// called once for each distinct reference among the served Factotum and MCP requests. Counters fail the run unless refused
// and served requests of every kind that can be served, and concurrent runs of more than one goroutine, were drawn.
//
// **Validates: Requirements 2.8**

type callbackRequest struct {
	kind    string
	refused bool
	ref     string // the Credential_Reference that a served request resolves, or ""
	req     *http.Request
}

func buildCallbackRequest(t testing.TB, kind string, refused bool, pick int) callbackRequest {
	cr := callbackRequest{kind: kind, refused: refused}
	switch kind {
	case "connect":
		cr.req = directConnectRequest("evil.example:443")
	case "plain":
		host := testHostConnect
		if refused {
			host = "evil.example"
		}
		cr.req = directProxyRequest(t, "GET", "http://"+host+"/x", nil, nil)
	case "factotum":
		name, ref := "modelco", testCredModelCo
		if pick%2 == 1 {
			name, ref = "bearerco", testCredBearerCo
		}
		if refused {
			name, ref = "nobody", ""
		}
		cr.req, cr.ref = pkgReq(t, "GET", "/provider/"+name+"/v1/x"), ref
		if refused {
			cr.ref = ""
		}
	case "mcp":
		name, ref := "open", ""
		if pick%2 == 1 {
			name, ref = "docs", testCredMCPDocs
		}
		if refused {
			name, ref = "nobody", ""
		}
		cr.req = &http.Request{Method: "POST", URL: pkgReq(t, "POST", "/mcp/"+name).URL, Header: http.Header{}, Body: nopBody(validListBody), ContentLength: int64(len(validListBody)), Host: "guest"}
		cr.ref = ref
	default:
		target := "/pkg/npm/left-pad"
		if refused {
			target = "/pkg/nokind/x"
		}
		cr.req = pkgReq(t, "GET", target)
	}
	return cr
}

func TestProp4ConcurrentCallbacks(t *testing.T) {
	isolateEnv(t)
	_, _ = fiveUpstreams(t)
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		goroutines := rapid.IntRange(2, 8).Draw(rt, "goroutines")
		if goroutines > 2 {
			seen["many goroutines"]++
		}
		batches := make([][]callbackRequest, goroutines)
		total := 0
		refs := map[string]bool{}
		for g := range batches {
			n := rapid.IntRange(1, 8).Draw(rt, "requests")
			for i := 0; i < n; i++ {
				kind := rapid.SampledFrom(fiveKinds).Draw(rt, "kind")
				refused := kind == "connect" || rapid.Bool().Draw(rt, "refused")
				cr := buildCallbackRequest(t, kind, refused, rapid.IntRange(0, 1).Draw(rt, "pick"))
				if refused {
					seen[kind+" refused"]++
				} else {
					seen[kind+" served"]++
					if cr.ref != "" {
						refs[cr.ref] = true
					}
				}
				batches[g] = append(batches[g], cr)
				total++
			}
		}

		// A new Handler for each iteration: the secret cache keeps a resolved secret for the life of its Handler, so the
		// count of Secret_Func calls is a count per Handler.
		h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
		handler := h.Handler()
		statuses := make([][]int, goroutines)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for g := range batches {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				for _, cr := range batches[g] {
					rec := httptest.NewRecorder()
					handler.ServeHTTP(rec, cr.req)
					statuses[g] = append(statuses[g], rec.Code)
				}
			}()
		}
		close(start)
		wg.Wait()

		// Every refused request got an error status. A served request may also get one, because the MCP gateway admits a
		// bounded number of calls at once and refuses the rest with 429 (Requirement 21.8): then it is a refusal like any
		// other, with its event. The count of events is therefore the count of requests that got an error status.
		errors := 0
		served := map[string]bool{} // the references that a served request used and got an answer for
		for g := range batches {
			for i, cr := range batches[g] {
				code := statuses[g][i]
				if code >= 400 {
					errors++
				} else if cr.ref != "" {
					served[cr.ref] = true
				}
				if cr.refused && code < 400 || !cr.refused && code >= 400 && !(cr.kind == "mcp" && code == http.StatusTooManyRequests) {
					rt.Fatalf("%s request (refused %v, ref %q) got status %d; events %+v", cr.kind, cr.refused, cr.ref, code, h.Events.Events())
				}
			}
		}
		if got := h.Halt.Calls(); got != total {
			rt.Fatalf("Halted was called %d times for %d requests", got, total)
		}
		events := h.Events.Events()
		if len(events) != errors {
			rt.Fatalf("%d events for %d requests with an error status: %+v", len(events), errors, events)
		}
		for _, ev := range events {
			if ev.Component == "" || ev.Phase == 0 || ev.Decision != "deny" {
				rt.Fatalf("malformed event %+v", ev)
			}
		}
		calls := map[string]int{}
		for _, ref := range h.Secrets.Calls() {
			calls[ref]++
		}
		for ref := range refs {
			if calls[ref] > 1 || served[ref] && calls[ref] != 1 {
				rt.Fatalf("Secret_Func was called %d times for %q (answered %v), want 1; all calls %v", calls[ref], ref, served[ref], h.Secrets.Calls())
			}
		}
		if h.Secrets.Count() > len(refs) {
			rt.Fatalf("Secret_Func was called %d times for %d distinct references: %v", h.Secrets.Count(), len(refs), h.Secrets.Calls())
		}
	})
	for _, k := range []string{"plain served", "factotum served", "mcp served", "pkg served", "connect refused", "plain refused", "factotum refused", "mcp refused", "pkg refused", "many goroutines"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
