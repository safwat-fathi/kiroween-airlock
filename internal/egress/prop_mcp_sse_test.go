package egress

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 35: SSE reply reading finds the matching response and ignores the rest
//
// For any sequence of SSE events (comments, notifications, requests that the server should not send, responses with
// another id, text that is not JSON) placed in any order, with exactly one JSON-RPC response whose id matches the
// outgoing request at any position, the MCP_Gateway returns that one response and nothing else, as long as the matching
// event ends within MCP_Reply_Cap bytes; a reply that runs past the cap before the response ends, and a reply with an
// unrecognized content type, yield 502.
//
// The upstream here is a handler that answers tools/call with a stream that the iteration built, and the rest with the
// normal mock. An iteration draws 0 to 7 noise events and the position of the matching event among them; the
// noise is one of: a comment, a notification, a request with another id, a request with the same id as the wanted
// response, a response with another id, a response whose id is the wanted number as a string, text that is not JSON, and
// a batch; each is written as "data:" with or without a space, with an "event:" line, an "id:" line or a "retry:" line
// before it, and with LF or CRLF line ends. The matching response may be split into two data lines. Every event holds a
// unique marker. Because the stream is known, the iteration computes the byte count p up to and including the blank line
// that ends the matching event, and runs the same stream three times: with the reply cap at p (the answer must be the
// result of the matching response, with its marker, and no noise marker anywhere), with the cap at p-1 (502, no marker of
// the stream anywhere in the body or the Event) and with the content type text/plain (502). Counters fail the run
// unless each kind of noise, both positions at the start and the end, a split response and CRLF were drawn.
//
// **Validates: Requirements 21.4, 21.5**

func TestProp35MCPSSEReading(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	kinds := []string{"comment", "notification", "request", "request with the wanted id", "response with another id", "string id", "not JSON", "batch"}
	seen := map[string]int{}
	const result = "RESULT-MARK"

	type noise struct {
		kind   string
		prefix string // lines before the data line
		space  bool
	}

	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(0, 7).Draw(rt, "noise count")
		pos := rapid.IntRange(0, n).Draw(rt, "position")
		crlf := rapid.Bool().Draw(rt, "crlf")
		split := rapid.Bool().Draw(rt, "split response")
		matchSpace := rapid.Bool().Draw(rt, "space after colon of the response")
		for k, on := range map[string]bool{"crlf": crlf, "split": split, "first": pos == 0, "last": pos == n} {
			if on {
				seen[k]++
			}
		}
		noises := make([]noise, n)
		for i := range noises {
			noises[i] = noise{
				kind:   rapid.SampledFrom(kinds).Draw(rt, "noise kind"),
				prefix: rapid.SampledFrom([]string{"", "event: message\n", "id: 5\n", "retry: 3000\n", "event: ping\nid: 9\n"}).Draw(rt, "prefix"),
				space:  rapid.Bool().Draw(rt, "space after colon"),
			}
			seen[noises[i].kind]++
		}

		// build returns the stream for the response id, and the byte count through the end of the matching event.
		build := func(id string) (stream string, p int) {
			var sb strings.Builder
			put := func(piece string) {
				if crlf {
					piece = strings.ReplaceAll(piece, "\n", "\r\n")
				}
				sb.WriteString(piece)
			}
			event := func(prefix string, space bool, data string) string {
				d := "data:"
				if space {
					d = "data: "
				}
				return prefix + d + data + "\n\n"
			}
			for i := 0; i <= n; i++ {
				if i == pos {
					resp := `{"jsonrpc":"2.0","id":` + id + `,"result":{"content":[{"type":"text","text":"` + result + `"}]}}`
					if split {
						resp = strings.Replace(resp, `"jsonrpc":"2.0",`, "\"jsonrpc\":\"2.0\",\ndata: ", 1)
					}
					put(event("", matchSpace, resp))
					p = sb.Len()
				}
				if i == n {
					break
				}
				nz, num := noises[i], strconv.Itoa(i)
				tag := `"NOISE-` + num + `"`
				switch nz.kind {
				case "comment":
					put(": NOISE-" + num + "\n\n")
				case "notification":
					put(event(nz.prefix, nz.space, `{"jsonrpc":"2.0","method":"notifications/message","params":{"m":`+tag+`}}`))
				case "request":
					put(event(nz.prefix, nz.space, `{"jsonrpc":"2.0","id":"srv-`+num+`","method":"sampling/createMessage","params":{"m":`+tag+`}}`))
				case "request with the wanted id":
					extra := ""
					if i%2 == 1 {
						extra = `,"result":{"m":` + tag + `}` // a request that also has a result is still not a response
					}
					put(event(nz.prefix, nz.space, `{"jsonrpc":"2.0","id":`+id+`,"method":"roots/list"`+extra+`,"params":{"m":`+tag+`}}`))
				case "response with another id":
					put(event(nz.prefix, nz.space, `{"jsonrpc":"2.0","id":`+strconv.Itoa(900+i)+`,"result":{"m":`+tag+`}}`))
				case "string id":
					put(event(nz.prefix, nz.space, `{"jsonrpc":"2.0","id":"`+id+`","result":{"m":`+tag+`}}`))
				case "not JSON":
					put(event(nz.prefix, nz.space, "NOISE-"+num+" is not json"))
				default:
					put(event(nz.prefix, nz.space, `[{"jsonrpc":"2.0","id":`+id+`,"result":{"m":`+tag+`}}]`))
				}
			}
			return sb.String(), p
		}
		_, p := build("3")

		// run opens the session with a normal reply, then lowers the cap and sends the call whose reply is the stream.
		run := func(cap int64, contentType string) (*httptest.ResponseRecorder, *egressHarness) {
			h, handler := rig.fresh(t, permit)
			if res := mcpPost(handler, "docs", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil); res.Code != http.StatusOK {
				rt.Fatalf("warm-up: status %d", res.Code)
			}
			h.Events.Reset()
			normal := rig.Mock.handle
			rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				r.Body = io.NopCloser(strings.NewReader(string(b)))
				if !strings.Contains(string(b), "tools/call") {
					normal(w, r)
					return
				}
				var m struct{ ID json.RawMessage }
				_ = json.Unmarshal(b, &m)
				stream, _ := build(string(m.ID))
				w.Header().Set("Content-Type", contentType)
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, stream)
			})
			old := mcpReplyCap
			mcpReplyCap = cap
			defer func() { mcpReplyCap = old }()
			res := mcpPost(handler, "docs", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search"}}`, nil)
			return res, h
		}

		// The cap is exactly the bytes through the matching event: the answer is the matching response.
		res, h := run(int64(p), "text/event-stream")
		body := res.Body.String()
		if res.Code != http.StatusOK || strings.Count(body, result) != 1 || strings.Contains(body, "NOISE-") || h.Events.Len() != 0 {
			rt.Fatalf("cap %d: status %d, body %q, events %+v", p, res.Code, body, h.Events.Events())
		}
		// One byte less: the cap is passed before the response is complete.
		res, h = run(int64(p-1), "text/event-stream")
		if res.Code != http.StatusBadGateway {
			rt.Fatalf("cap %d: status %d, want 502", p-1, res.Code)
		}
		if ev := oneDeny(rt, h, componentMCP, "docs"); ev.Detail != reasonMCPReplyCap || strings.Contains(res.Body.String()+ev.Detail, result) || strings.Contains(res.Body.String(), "NOISE-") {
			rt.Fatalf("cap %d: event %+v, body %q", p-1, ev, res.Body.String())
		}
		// A content type that is not JSON or an event stream.
		res, h = run(int64(p)+1000, "text/plain")
		if res.Code != http.StatusBadGateway || strings.Contains(res.Body.String(), result) || strings.Contains(res.Body.String(), "NOISE-") {
			rt.Fatalf("text/plain: status %d, body %q", res.Code, res.Body.String())
		}
		if ev := oneDeny(rt, h, componentMCP, "docs"); ev.Detail != reasonMCPReply {
			rt.Fatalf("text/plain: event %+v", ev)
		}
	})
	for _, k := range append([]string{"crlf", "split", "first", "last"}, kinds...) {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
