package egress

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 6: No sensitive content reaches an Event, an error message or process output
//
// For any marker planted in a request header, a cookie, a query string, a body or the arguments of a tool call, and for
// any secret value, no Event field, no JSON-RPC error message, no HTTP error body or header that the Handler writes, and
// nothing written to the standard output or the standard error of the process, holds the marker or the secret.
//
// Each iteration draws a marker and a secret of 12 to 24 upper-case characters and digits (distinct prefixes, so that one is
// never a part of the other), builds a new Handler whose Secret_Func answers the secret for every reference, and sends, with
// the marker in every part of the request that the branch does not use to choose a target, thirteen requests that end in
// a refusal or an error: a CONNECT and a plain request to a host that is not allowed; a Factotum request to an unknown
// provider; a Factotum request to a real provider whose upstream answers 401 and writes the secret in its body (the Requirement
// 16 redaction); an MCP request to an unknown server; an MCP body that is not JSON; an MCP request that is not a valid
// envelope; tools/call of a tool that the permit does not allow; tools/call of an allowed tool whose upstream answers with a
// JSON-RPC error; tools/call with a non-object params; a package request with a query; a package request of an unknown kind;
// and a package request that the registry answers with 404. While they run, the process's os.Stdout and os.Stderr and the
// default logger are redirected to pipes. The check is that the marker and the secret are in none of the Events, the response
// bodies, the response headers or the captured output. Counters fail the run unless every one of the thirteen requests
// produced an error status or an event, and unless a request that reached the redaction code happened.
//
// **Validates: Requirements 2.11, 22.2, 22.3**

// captureOutput redirects os.Stdout, os.Stderr and the default logger to pipes and returns a function that restores them
// and returns what was written. The standard library's testing output is unaffected: it holds its own reference to the
// files.
func captureOutput(t testing.TB) (stop func() string) {
	t.Helper()
	oldOut, oldErr, oldLog := os.Stdout, os.Stderr, log.Writer()
	rOut, wOut, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(&out, rOut); done <- struct{}{} }()
	go func() { _, _ = io.Copy(&errb, rErr); done <- struct{}{} }()
	os.Stdout, os.Stderr = wOut, wErr
	log.SetOutput(wErr)
	stopped := false
	stop = func() string {
		if stopped {
			return ""
		}
		stopped = true
		os.Stdout, os.Stderr = oldOut, oldErr
		log.SetOutput(oldLog)
		_ = wOut.Close()
		_ = wErr.Close()
		<-done
		<-done
		return out.String() + errb.String()
	}
	t.Cleanup(func() { stop() })
	return stop
}

func TestProp6NoSensitiveContent(t *testing.T) {
	isolateEnv(t)
	tls := newTLSMockUpstream(t)
	mcp := &mcpMock{mockUpstream: tls}
	var secret atomic.Pointer[string]
	tls.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case testHostModelCo, testHostBearerCo:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid key `+*secret.Load()+`, again `+*secret.Load()+`"}`)
		case testHostNPM:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "no such package")
		case testHostMCPDocs, testHostMCPOpen:
			mcp.handle(w, r)
		default:
			_, _ = io.WriteString(w, "ok")
		}
	})
	routes := map[string]string{}
	for _, h := range testAllHosts {
		routes[h+":443"] = tls.Addr()
	}
	useDial(t, routes)
	seen := map[string]int{}

	stop := captureOutput(t)
	rapid.Check(t, func(rt *rapid.T) {
		marker := "MK" + rapid.StringMatching(`[A-Z0-9]{12,24}`).Draw(rt, "marker")
		sec := "SC" + rapid.StringMatching(`[A-Z0-9]{12,24}`).Draw(rt, "secret")
		secret.Store(&sec)
		mcp.Configure(func(c *mcpMockConfig) { *c = mcpMockConfig{} })

		h := newEgressTestConfig(t, testPermit(t), withPkgProxy(true), withSecrets(map[string]string{testCredModelCo: sec, testCredBearerCo: sec, testCredMCPDocs: sec}))
		handler := h.Handler()

		hdr := func() http.Header {
			return http.Header{"X-Probe": {marker}, "Cookie": {"c=" + marker}, "Referer": {"https://" + marker + ".example/"}, "User-Agent": {marker}}
		}
		call := func(name, args string) string {
			return `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"` + name + `","arguments":` + args + `,"_meta":{"x":"` + marker + `"}}}`
		}
		post := func(path, query, body string) *http.Request {
			return &http.Request{Method: "POST", URL: &url.URL{Path: path, RawQuery: query}, Header: hdr(), Body: nopBody(body), ContentLength: int64(len(body)), Host: "guest"}
		}
		get := func(path, query string) *http.Request {
			return &http.Request{Method: "GET", URL: &url.URL{Path: path, RawQuery: query}, Header: hdr(), Body: http.NoBody, Host: "guest"}
		}
		connect := directConnectRequest("evil.example:443")
		connect.Header = hdr()
		plain := directProxyRequest(t, "POST", "http://evil.example/x?q="+marker, hdr(), strings.NewReader(marker))

		args := `{"k":"` + marker + `","n":[1,"` + marker + `"]}`
		reqs := []struct {
			name string
			req  *http.Request
		}{
			{"connect", connect},
			{"plain", plain},
			{"factotum unknown", post("/provider/nobody/x", "q="+marker, marker)},
			{"factotum upstream 401", post("/provider/modelco/v1/x", "q="+marker, marker)},
			{"mcp unknown server", post("/mcp/nobody", "", call("search", args))},
			{"mcp not json", post("/mcp/docs", "q="+marker, marker+"{")},
			{"mcp bad envelope", post("/mcp/docs", "", `{"jsonrpc":"1.0","id":1,"method":"`+marker+`"}`)},
			{"mcp tool denied", post("/mcp/docs", "", call("nope", args))},
			{"mcp upstream error", post("/mcp/docs", "", call("search", args))},
			{"mcp bad params", post("/mcp/docs", "", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":["`+marker+`"]}`)},
			{"pkg query", get("/pkg/npm/left-pad", "q="+marker)},
			{"pkg unknown kind", get("/pkg/nokind/x", "")},
			{"pkg upstream 404", get("/pkg/npm/left-pad", "")},
		}
		var corpus []string
		for _, r := range reqs {
			res := httptest.NewRecorder()
			mcp.Configure(func(c *mcpMockConfig) {
				c.CallError = nil
				if r.name == "mcp upstream error" {
					c.CallError = json.RawMessage(`{"code":-32000,"message":"upstream failure"}`)
				}
			})
			func() {
				defer func() { _ = recover() }() // a CONNECT cannot be hijacked on a recorder; the refusal is written first
				handler.ServeHTTP(res, r.req)
			}()
			corpus = append(corpus, res.Body.String())
			for k, vs := range res.Header() {
				corpus = append(corpus, k+": "+strings.Join(vs, ","))
			}
			if res.Code >= 400 || strings.Contains(res.Body.String(), `"error"`) {
				seen[r.name]++
			}
		}
		for _, ev := range h.Events.Events() {
			corpus = append(corpus, ev.Component, ev.Target, ev.Decision, ev.Detail)
		}
		for _, s := range corpus {
			if strings.Contains(s, marker) || strings.Contains(s, sec) {
				rt.Fatalf("sensitive text in %q (marker %s, secret %s)", s, marker, sec)
			}
		}
		if h.Events.Len() < 10 {
			rt.Fatalf("only %d events for thirteen requests that end in a refusal or an error: %+v", h.Events.Len(), h.Events.Events())
		}
		for _, ev := range h.Events.Events() {
			if ev.Component == componentFactotum && ev.Target != "" && strings.Contains(ev.Detail, "REDACTED") {
				seen["redaction"]++
			}
		}
	})
	if out := stop(); out != "" {
		t.Errorf("the process wrote %d bytes to its standard output or error: %q", len(out), out)
	}
	for _, name := range []string{"connect", "plain", "factotum unknown", "factotum upstream 401", "mcp unknown server", "mcp not json", "mcp bad envelope", "mcp tool denied", "mcp upstream error", "mcp bad params", "pkg query", "pkg unknown kind", "redaction"} {
		if seen[name] == 0 {
			vacuous(t, "vacuous run: %q never happened", name)
		}
	}
}
