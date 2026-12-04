package egress

import (
	"net/http"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 27: MCP request body size is enforced before any other effect
//
// For any request body size, the MCP_Gateway reads and processes the body only when its size is at most MCP_Request_Cap.
// Otherwise it responds 413, resolves no secret and sends nothing upstream.
//
// The cap is lowered to 200 bytes. Each iteration draws a size from 0 to 260, with the sizes around the cap (199, 200,
// 201) drawn often, and builds a body of exactly that size: a tools/call request to the "docs" server, which has a
// credential, whose arguments are padded with "x" to the size; and, for sizes below the shortest such request, a prefix
// of it, which is invalid JSON. The model is the comparison of the size with the cap. A body over the cap must give 413
// with one Deny_Event and no secret call, no dial and no upstream message, even though the longer bodies are valid JSON
// that would have been forwarded. A body of the cap or less is processed: 200 and one tools/call at the upstream when it
// is a whole request, and 400 with code -32700 when it is a prefix. Counters fail the run unless sizes below, at and
// above the cap, and the exact cap of 200 bytes, were drawn.
//
// **Validates: Requirements 17.3**

func TestProp27MCPBodySize(t *testing.T) {
	const cap = 200
	withLimit(t, &mcpRequestCap, int64(cap))
	rig := newMCPRig(t)
	permit := testPermit(t)

	head := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search","arguments":{"p":"`
	tail := `"}}}`
	minLen := len(head) + len(tail)
	var below, atCap, above, prefixes int

	rapid.Check(t, func(rt *rapid.T) {
		size := rapid.OneOf(rapid.IntRange(0, cap+60), rapid.SampledFrom([]int{0, 1, minLen - 1, minLen, cap - 1, cap, cap + 1, cap + 2})).Draw(rt, "size")
		var body string
		if size >= minLen {
			body = head + strings.Repeat("x", size-minLen) + tail
		} else {
			body = (head + tail)[:size]
		}
		if len(body) != size {
			rt.Fatalf("generator bug: %d bytes for size %d", len(body), size)
		}

		h, handler := rig.fresh(t, permit)
		res := mcpPost(handler, "docs", body, nil)

		switch {
		case size > cap:
			above++
			if res.Code != http.StatusRequestEntityTooLarge {
				rt.Fatalf("size %d: status %d, want 413", size, res.Code)
			}
			if ev := oneDeny(rt, h, componentMCP, "docs"); ev.Detail != reasonMCPTooBig {
				rt.Fatalf("size %d: event detail %q", size, ev.Detail)
			}
			if h.Secrets.Count() != 0 || rig.Dial.Count() != 0 || rig.Mock.Count() != 0 {
				rt.Fatalf("size %d: secret calls %d, dials %d, upstream requests %d; want 0, 0, 0", size, h.Secrets.Count(), rig.Dial.Count(), rig.Mock.Count())
			}
		case size >= minLen:
			below++
			if size == cap {
				atCap++
			}
			if res.Code != http.StatusOK || !containsString(rig.Mock.Methods(), "tools/call") || h.Events.Len() != 0 {
				rt.Fatalf("size %d: status %d, upstream messages %v; want 200 and a tools/call", size, res.Code, rig.Mock.Methods())
			}
		default:
			prefixes++
			if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "-32700") || rig.Mock.Count() != 0 {
				rt.Fatalf("size %d: status %d body %q; want 400 with -32700", size, res.Code, res.Body.String())
			}
		}
	})
	if below == 0 || atCap == 0 || above == 0 || prefixes == 0 {
		vacuous(t, "vacuous run: whole requests under the cap %d, at the cap %d, over the cap %d, prefixes %d", below, atCap, above, prefixes)
	}
}
