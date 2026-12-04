package egress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 26: MCP server-name dispatch is exact-match only
//
// For any configured MCP_Server name and any request path under /mcp/, the request reaches that server's gateway code if
// and only if the text after /mcp/ holds no "/" and equals the configured name byte for byte. A case variant, a
// Unicode-normalized variant and a trailing-whitespace variant of the name do not match.
//
// Each iteration draws a configured name ("docs" or "open") and alters it: no change, a letter-case variant, a
// leading or trailing space, tab, newline or NUL, a fullwidth form of its first letter (a Unicode compatibility
// variant), a combining accent, a "/" before, inside or after it, an extra segment, a dot segment, and arbitrary text.
// The Handler is called with the decoded path. The model is one comparison: the text after "/mcp/" is equal to a
// configured name. A request that matches must be answered by the gateway (a ping answer, 200); any other must get 404
// with one Deny_Event whose detail is the "no server" reason, and send nothing upstream. Counters fail the run unless
// both servers matched and every kind of variant was refused.
//
// **Validates: Requirements 17.1**

func TestProp26MCPServerNameDispatch(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	configured := []string{"docs", "open"}
	matched := map[string]int{}
	refused := map[string]int{}

	kinds := []string{
		"exact", "case", "leading space", "trailing space", "tab", "newline", "NUL", "fullwidth", "accent", "slash before",
		"slash after", "slash inside", "extra segment", "dot segment", "empty", "prefix of name", "name plus letter", "arbitrary",
	}
	// variant builds the text after /mcp/. upper alters letter case, and free is the text for the "arbitrary" kind.
	variant := func(kind, base string, upper func(string) string, free string) string {
		switch kind {
		case "exact":
			return base
		case "case":
			return upper(base)
		case "leading space":
			return " " + base
		case "trailing space":
			return base + " "
		case "tab":
			return base + "\t"
		case "newline":
			return base + "\n"
		case "NUL":
			return base + "\x00"
		case "fullwidth":
			if base[0] == 'o' {
				return "\uff4f" + base[1:]
			}
			return "\uff44" + base[1:]
		case "accent":
			return base + "\u0301"
		case "slash before":
			return "/" + base
		case "slash after":
			return base + "/"
		case "slash inside":
			return base[:2] + "/" + base[2:]
		case "extra segment":
			return base + "/seg"
		case "dot segment":
			return "../" + base
		case "empty":
			return ""
		case "prefix of name":
			return base[:len(base)-1]
		case "name plus letter":
			return base + "s"
		default:
			return free
		}
	}
	check := func(f fataler, kind, base string, upper func(string) string, free string) {
		name := variant(kind, base, upper, free)
		want := false
		for _, c := range configured {
			if name == c {
				want = true
			}
		}
		h, handler := rig.fresh(t, permit)
		req := &http.Request{Method: "POST", URL: &url.URL{Path: "/mcp/" + name}, Header: http.Header{}, Host: "guest", Body: nopBody(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)}
		res := httptest.NewRecorder()
		handler.ServeHTTP(res, req)

		if want {
			matched[name]++
			if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"result":{}`) || h.Events.Len() != 0 {
				f.Fatalf("name %q: status %d body %q events %+v; want the answer of the gateway", name, res.Code, res.Body.String(), h.Events.Events())
			}
			return
		}
		refused[kind]++
		if res.Code != http.StatusNotFound {
			f.Fatalf("name %q (%s): status %d, want 404", name, kind, res.Code)
		}
		ev := oneDeny(f, h, componentMCP, truncateField("/mcp/"+name))
		if ev.Detail != reasonMCPNoServer || rig.Mock.Count() != 0 || h.Secrets.Count() != 0 {
			f.Fatalf("name %q: detail %q, upstream requests %d, secret calls %d", name, ev.Detail, rig.Mock.Count(), h.Secrets.Count())
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		base := rapid.SampledFrom(configured).Draw(rt, "configured name")
		kind := rapid.SampledFrom(kinds).Draw(rt, "variant")
		check(rt, kind, base, func(s string) string { return caseVariant(rt, s, "name") }, rapid.String().Draw(rt, "arbitrary"))
	})
	// Every kind runs against every configured name on every run, so that no kind depends on the generator.
	for _, kind := range kinds {
		for _, base := range configured {
			check(t, kind, base, strings.ToUpper, "free text")
		}
	}

	for _, c := range configured {
		if matched[c] == 0 {
			vacuous(t, "vacuous run: the name %q never matched", c)
		}
	}
	for _, kind := range []string{"case", "leading space", "trailing space", "fullwidth", "accent", "slash after", "extra segment", "empty", "prefix of name", "name plus letter"} {
		if refused[kind] == 0 {
			vacuous(t, "vacuous run: no %q variant was refused", kind)
		}
	}
}
