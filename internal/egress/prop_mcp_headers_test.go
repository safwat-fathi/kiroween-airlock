package egress

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 34: MCP upstream client never forwards a guest header
//
// For any set of guest request headers, every request that a Mock_Upstream receives for an upstream MCP call holds only
// Content-Type, Accept, MCP-Protocol-Version, Mcp-Session-Id and, when the server has a credential, Authorization, and
// never a guest-supplied header of any name or value.
//
// Each iteration draws 0 to 12 guest headers. A name comes from a list of the headers that matter (Authorization,
// Mcp-Session-Id, MCP-Protocol-Version, Content-Type, Accept, Cookie, X-Api-Key, X-Forwarded-For, User-Agent, Origin,
// Proxy-Authorization, Accept-Encoding, Content-Length, Transfer-Encoding, Connection, Upgrade, Te and others) or from a
// random token, in a random letter case. Each value starts with a marker, "GV<n>-", and carries random visible text. The
// request goes to the server "docs", which has a credential, or "open", which has none, as a tools/call, so that the
// gateway sends an initialize, the notification and the call. The check applies to all three messages: the header
// names are inside the allowed set of the requirement (plus the length that the HTTP client adds), no value holds a
// marker, Authorization is the Bearer secret of the server and nothing else, the version header is the negotiated version
// and the session header is the one that the upstream assigned. Counters fail the run unless both servers, a guest
// Authorization, a guest Mcp-Session-Id and random token names were all drawn.
//
// **Validates: Requirements 21.2**

func TestProp34MCPUpstreamHeaders(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	allowed := map[string]bool{"Content-Type": true, "Accept": true, "Mcp-Protocol-Version": true, "Mcp-Session-Id": true, "Authorization": true, "Content-Length": true}
	names := []string{
		"Authorization", "Mcp-Session-Id", "MCP-Protocol-Version", "Content-Type", "Accept", "Cookie", "X-Api-Key", "X-Forwarded-For",
		"User-Agent", "Origin", "Proxy-Authorization", "Accept-Encoding", "Content-Length", "Transfer-Encoding", "Connection",
		"Upgrade", "Te", "Referer", "Forwarded", "X-Real-Ip", "Accept-Language", "Cache-Control", "Via",
	}
	counts := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		server := rapid.SampledFrom([]string{"docs", "open"}).Draw(rt, "server")
		counts[server]++
		n := rapid.IntRange(0, 12).Draw(rt, "header count")
		header := http.Header{}
		for i := range n {
			var name string
			if rapid.Bool().Draw(rt, "known name") {
				name = rapid.SampledFrom(names).Draw(rt, "name")
			} else {
				name = rapid.StringMatching(`[A-Za-z][A-Za-z0-9-]{0,12}`).Draw(rt, "token")
				counts["token"]++
			}
			switch strings.ToLower(name) {
			case "authorization":
				counts["authorization"]++
			case "mcp-session-id":
				counts["session"]++
			}
			value := "GV" + strconv.Itoa(i) + "-" + rapid.StringMatching(`[!-~]{0,12}`).Draw(rt, "value")
			header.Add(caseVariant(rt, name, "name case"), value)
		}

		_, handler := rig.fresh(t, permit)
		rig.Mock.Configure(func(c *mcpMockConfig) { c.SessionID = "assigned-by-upstream" })
		tool := map[string]string{"docs": "search", "open": "echo"}[server]
		res := mcpPost(handler, server, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+tool+`"}}`, header)
		if res.Code != http.StatusOK || strings.Contains(res.Body.String(), `"error"`) {
			rt.Fatalf("status %d, body %q", res.Code, res.Body.String())
		}
		wantAuth := ""
		if server == "docs" {
			wantAuth = "Bearer " + testSecretValue(testCredMCPDocs)
		}
		msgs := rig.Mock.Messages()
		if len(msgs) != 3 {
			rt.Fatalf("upstream messages %v, want three", rig.Mock.Methods())
		}
		for i, m := range msgs {
			for name, vals := range m.Header {
				if !allowed[name] {
					rt.Fatalf("%s: header %s reached the upstream: %q", m.Method, name, vals)
				}
				for _, v := range vals {
					if strings.Contains(v, "GV") {
						rt.Fatalf("%s: a guest value reached the upstream in %s: %q", m.Method, name, v)
					}
				}
			}
			if got := m.Header.Get("Authorization"); got != wantAuth {
				rt.Fatalf("%s: Authorization %q, want %q", m.Method, got, wantAuth)
			}
			if m.Header.Get("Content-Type") != "application/json" || m.Header.Get("Accept") != "application/json, text/event-stream" {
				rt.Fatalf("%s: Content-Type %q, Accept %q", m.Method, m.Header.Get("Content-Type"), m.Header.Get("Accept"))
			}
			if i > 0 && (m.Header.Get("Mcp-Protocol-Version") != "2025-11-25" || m.Header.Get("Mcp-Session-Id") != "assigned-by-upstream") {
				rt.Fatalf("%s: version %q, session %q", m.Method, m.Header.Get("Mcp-Protocol-Version"), m.Header.Get("Mcp-Session-Id"))
			}
			if i == 0 && (m.Header.Get("Mcp-Protocol-Version") != "" || m.Header.Get("Mcp-Session-Id") != "") {
				rt.Fatalf("initialize carried session headers: %v", m.Header)
			}
		}
	})
	for _, k := range []string{"docs", "open", "authorization", "session", "token"} {
		if counts[k] == 0 {
			vacuous(t, "vacuous run: no %q was drawn", k)
		}
	}
}
