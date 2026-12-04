package egress

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Feature: egress, Property 5: Guest-chosen strings are truncated before they reach an Event
//
// For any host, path, server name or tool name of 0 to 4,096 bytes that a guest sends through the real branches, every
// Event that the Handler emits holds that string cut to at most 128 bytes, the cut falls on a UTF-8 boundary, and what is
// left is the longest prefix that fits. A tool name that the gateway echoes in an error message or in an Event detail is cut
// the same way.
//
// Each iteration draws a kind of guest string and a string of 0 to 4,096 bytes whose length is drawn so that the values at
// 127, 128 and 129 bytes, and just over each multiple of 128, come up often. For a host the string is lower-case ASCII
// (a CONNECT target and a plain-HTTP URL); for a path, a server name and a tool name it is built from the runes "a", a
// two-byte, a three-byte and a four-byte rune, so the cut falls inside a rune often. The path goes to the Factotum and to the
// package proxy under an unknown name, the server name goes to /mcp/<name>, and the tool name goes in a tools/call to a
// server that does not list it. The model is written here: cutModel walks the runes and keeps whole ones while they fit, and
// the expected text of each Event is the cut of what the branch is documented to put there (the target of a CONNECT with
// ":443", the host of a plain request, the decoded path, the server name, the tool name in the Detail after the fixed
// reason). The check is that exactly one Event came, that its Target and Detail are the model's, that they are valid UTF-8
// when the input was, that no Target is longer than 128 bytes, and that no part of the string beyond the cut is in the
// Event, the error message or the status text. Counters fail the run unless every kind was drawn with a string over the limit,
// a string just under the limit, and a cut that fell inside a multi-byte rune.
//
// **Validates: Requirements 2.10, 20.6**

// cutModel returns the longest prefix of s that is at most 128 bytes long and ends on a rune boundary.
func cutModel(s string) string {
	n := 0
	for i, r := range s {
		size := utf8.RuneLen(r)
		if r == utf8.RuneError {
			size = 1
		}
		if i+size > 128 {
			break
		}
		n = i + size
	}
	return s[:n]
}

func TestProp5EventTruncation(t *testing.T) {
	isolateEnv(t)
	_, _ = fiveUpstreams(t)
	h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true))
	handler := h.Handler()
	runes := []string{"a", "é", "€", "\U0001F600"}
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		kind := rapid.SampledFrom([]string{"connect", "plain", "factotum", "pkg", "mcp server", "mcp tool"}).Draw(rt, "kind")
		length := rapid.OneOf(rapid.IntRange(0, 4096), rapid.IntRange(120, 140), rapid.Map(rapid.IntRange(1, 32), func(k int) int { return k*128 + 1 }), rapid.Just(128)).Draw(rt, "length")
		if kind == "plain" {
			length = max(length, 1) // an empty host makes the URL a path, which goes to the Factotum
		}
		var g strings.Builder
		for g.Len() < length {
			if kind == "connect" || kind == "plain" {
				g.WriteByte("abcdefghijklmnopqrstuvwxyz0123456789"[rapid.IntRange(0, 35).Draw(rt, "host char")])
			} else {
				g.WriteString(runes[rapid.IntRange(0, 3).Draw(rt, "rune")])
			}
		}
		guest := g.String()
		if len(guest) > 128 {
			seen[kind+" over"]++
		} else if len(guest) >= 120 { // within one rune of the limit; a string of multi-byte runes is rarely exactly 128 bytes
			seen[kind+" at"]++
		}

		h.Events.Reset()
		var res *serveResult
		var wantTarget, wantDetailSuffix string
		switch kind {
		case "connect":
			res = serve(t, handler, directConnectRequest(guest+":443"))
			wantTarget = guest + ":443"
		case "plain":
			u := &url.URL{Scheme: "http", Host: guest, Path: "/x"}
			req := &http.Request{Method: "GET", URL: u, Header: http.Header{}, Body: http.NoBody, Host: guest}
			res = serve(t, handler, req)
			wantTarget = guest
		case "factotum":
			res = serve(t, handler, &http.Request{Method: "GET", URL: &url.URL{Path: "/provider/" + guest + "/x"}, Header: http.Header{}, Body: http.NoBody, Host: "guest"})
			wantTarget = "/provider/" + guest + "/x"
		case "pkg":
			res = serve(t, handler, &http.Request{Method: "GET", URL: &url.URL{Path: "/pkg/" + guest + "/x"}, Header: http.Header{}, Body: http.NoBody, Host: "guest"})
			wantTarget = "/pkg/" + guest + "/x"
		case "mcp server":
			res = serve(t, handler, &http.Request{Method: "POST", URL: &url.URL{Path: "/mcp/" + guest}, Header: http.Header{}, Body: nopBody(validListBody), ContentLength: int64(len(validListBody)), Host: "guest"})
			wantTarget = "/mcp/" + guest
		default:
			body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":` + jsonString(guest) + `,"arguments":{}}}`
			res = &serveResult{ResponseRecorder: mcpPost(handler, "open", body, nil)}
			wantTarget = "open"
			wantDetailSuffix = guest
		}
		if res.Code < 200 {
			rt.Fatalf("%s: status %d", kind, res.Code)
		}

		events := h.Events.Events()
		if len(events) != 1 {
			rt.Fatalf("%s (%d bytes): %d events %+v", kind, len(guest), len(events), events)
		}
		ev := events[0]
		if want := cutModel(wantTarget); ev.Target != want {
			rt.Fatalf("%s (%d bytes): Target %q, want %q", kind, len(guest), ev.Target, want)
		}
		if len(ev.Target) > 128 {
			rt.Fatalf("%s: Target has %d bytes", kind, len(ev.Target))
		}
		if !utf8.ValidString(ev.Target) || !utf8.ValidString(ev.Detail) {
			rt.Fatalf("%s: an event field is not valid UTF-8: %+v", kind, ev)
		}
		if wantDetailSuffix != "" {
			cut := cutModel(wantDetailSuffix)
			// The name is cut to 128 bytes, and refuse then cuts the whole Detail, the fixed reason included, to 128 again.
			if want := cutModel(reasonMCPToolDenied + cut); ev.Detail != want || len(ev.Detail) > 128 {
				rt.Fatalf("tool (%d bytes): Detail %q, want %q", len(guest), ev.Detail, want)
			}
			if !strings.Contains(res.Body.String(), "tool is not allowed: "+jsonEscape(cut)) {
				rt.Fatalf("tool: the error message does not hold the cut name: %q", res.Body.String())
			}
			if len(cut) < len(guest) {
				next, _ := utf8.DecodeRuneInString(guest[len(cut):])
				if strings.Contains(res.Body.String(), "tool is not allowed: "+jsonEscape(cut+string(next))) {
					rt.Fatalf("tool: the message holds more than the cut name")
				}
			}
		}
		if len(guest) > 128 && cutModel(guest) != guest[:128] {
			seen[kind+" rune cut"]++
		}
	})
	for _, k := range []string{"connect", "plain", "factotum", "pkg", "mcp server", "mcp tool"} {
		if seen[k+" over"] == 0 || seen[k+" at"] == 0 {
			vacuous(t, "vacuous run: %q over the limit %d times, at it %d times", k, seen[k+" over"], seen[k+" at"])
		}
	}
	if seen["factotum rune cut"] == 0 || seen["mcp tool rune cut"] == 0 {
		vacuous(t, "vacuous run: no cut fell inside a multi-byte rune: %v", seen)
	}
}

// jsonEscape returns s as it is written inside a JSON string, without the quotes.
func jsonEscape(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// jsonString returns s as a JSON string literal.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
