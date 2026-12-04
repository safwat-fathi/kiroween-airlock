package egress

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 7: A secret never reaches an unauthorized sink
//
// For any set of routes, each with its own Credential_Reference and secret, the value of a secret never appears in the
// package cache directory, in an Event, in a response to the guest, or in a request to a host other than the upstream of the
// route that owns it.
//
// Each iteration draws 1 to 3 providers (the credential goes in a header named x-api-key or authorization with a scheme or
// none), 0 to 2 MCP servers with a credential, and a secret for each of them (distinct, 16 to 32 characters, with a prefix
// that no other secret has as a prefix), writes the permit document for them with one registry for the package proxy, and
// builds a Handler with the package cache on. Every route has its own host. For every provider the guest sends a request that
// the upstream serves and one whose path contains "/err", for which the upstream answers 401 and writes the credential header
// it received into the body (the redaction of Requirement 16 must remove it); for every MCP server a tools/list and a
// tools/call; and for the registry an artifact request twice (a miss that writes the cache and a hit). The check is on
// everything that was sent or stored: no recorded upstream request holds a secret, in any header, the path, the query or the
// body, unless it went to the host of the route that owns that secret and the secret is in the header that the route names;
// no Event field, response body or response header holds any secret; and no file in the cache directory holds one. Counters
// fail the run unless the credential reached its own host, a redacted upstream error occurred, an MCP server with a credential
// was used, and the cache directory held an entry.
//
// **Validates: Requirements 14.2**

type sinkRoute struct {
	name, host, ref, secret, header, scheme string
	mcp                                     bool
}

func TestProp7SecretSinks(t *testing.T) {
	isolateEnv(t)
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		np := rapid.IntRange(1, 3).Draw(rt, "providers")
		nm := rapid.IntRange(0, 2).Draw(rt, "mcp servers")
		var routes []sinkRoute
		var doc strings.Builder
		doc.WriteString("[egress]\nconnect_hosts = [\"tunnel.test.example\"]\n\n")
		doc.WriteString("[[egress.registries]]\nname = \"npm\"\n\n  [[egress.registries.routes]]\n  prefix = \"/pkg/npm/\"\n  upstream = \"https://registry.npm.test.example/\"\n\n")
		secretAt := func(i int) string {
			return fmt.Sprintf("SKEY%d", i) + rapid.StringMatching(`[A-Za-z0-9]{16,28}`).Draw(rt, "secret")
		}
		for i := 0; i < np; i++ {
			header := rapid.SampledFrom([]string{"x-api-key", "authorization"}).Draw(rt, "header")
			scheme := ""
			if header == "authorization" && rapid.Bool().Draw(rt, "scheme") {
				scheme = "Bearer"
			}
			r := sinkRoute{name: fmt.Sprintf("prov%d", i), host: fmt.Sprintf("api.prov%d.test.example", i), ref: fmt.Sprintf("env:AIRLOCK_PROV%d", i), secret: secretAt(i), header: header, scheme: scheme}
			routes = append(routes, r)
			fmt.Fprintf(&doc, "[[egress.providers]]\nname = %q\nprefix = \"/provider/%s/\"\nupstream = \"https://%s/\"\nauth_header = %q\n", r.name, r.name, r.host, r.header)
			if r.scheme != "" {
				fmt.Fprintf(&doc, "auth_scheme = %q\n", r.scheme)
			}
			fmt.Fprintf(&doc, "credential = %q\n\n", r.ref)
		}
		for i := 0; i < nm; i++ {
			r := sinkRoute{name: fmt.Sprintf("srv%d", i), host: fmt.Sprintf("mcp.srv%d.test.example", i), ref: fmt.Sprintf("env:AIRLOCK_SRV%d", i), secret: secretAt(10 + i), mcp: true}
			routes = append(routes, r)
			fmt.Fprintf(&doc, "[[mcp]]\nname = %q\nurl = \"https://%s/\"\ntools = [\"search\"]\ncredential = %q\n\n", r.name, r.host, r.ref)
		}
		permit, err := policyParse(doc.String())
		if err != nil {
			rt.Fatalf("permit: %v\n%s", err, doc.String())
		}

		names := []string{testHostNPM}
		secrets := map[string]string{}
		for _, r := range routes {
			names = append(names, r.host)
			secrets[r.ref] = r.secret
		}
		tls := newTLSMockUpstream(t, names...)
		mcp := &mcpMock{mockUpstream: tls}
		tls.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasPrefix(r.Host, "mcp."):
				mcp.handle(w, r)
			case strings.Contains(r.URL.Path, "/err"):
				cred := r.Header.Get("X-Api-Key") + r.Header.Get("Authorization")
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, "rejected credential "+cred+" for "+r.Host)
			case r.Host == testHostNPM:
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = io.WriteString(w, "artifact bytes")
			default:
				_, _ = io.WriteString(w, "ok")
			}
		})
		dialRoutes := map[string]string{}
		for _, n := range names {
			dialRoutes[n+":443"] = tls.Addr()
		}
		useDial(t, dialRoutes)

		h := newEgressTestConfig(t, permit, withPkgProxy(true), withPkgCache(1<<20), withSecrets(secrets))
		handler := h.Handler()

		var corpus []string
		record := func(res interface {
			Result() *http.Response
		}) {
			resp := res.Result()
			b, _ := io.ReadAll(resp.Body)
			corpus = append(corpus, string(b))
			for k, vs := range resp.Header {
				corpus = append(corpus, k+": "+strings.Join(vs, ","))
			}
		}
		for _, r := range routes {
			if r.mcp {
				seen["mcp credential"]++
				record(mcpPost(handler, r.name, validListBody, nil))
				record(mcpPost(handler, r.name, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}`, nil))
				continue
			}
			record(serve(t, handler, pkgReq(t, "GET", "/provider/"+r.name+"/v1/ok")).ResponseRecorder)
			res := serve(t, handler, pkgReq(t, "GET", "/provider/"+r.name+"/v1/err"))
			if res.Code == http.StatusUnauthorized && strings.Contains(res.Body.String(), "rejected credential") {
				seen["redacted error"]++
			}
			record(res.ResponseRecorder)
		}
		for i := 0; i < 2; i++ {
			record(pkgGet(t, handler, "/pkg/npm/left-pad/-/left-pad-1.0.0.tgz").ResponseRecorder)
		}
		for _, ev := range h.Events.Events() {
			corpus = append(corpus, ev.Component, ev.Target, ev.Decision, ev.Detail)
		}
		entries, _ := os.ReadDir(h.Config.PkgCacheDir)
		for _, e := range entries {
			b, _ := os.ReadFile(filepath.Join(h.Config.PkgCacheDir, e.Name()))
			corpus = append(corpus, string(b))
			seen["cache file"]++
		}

		for _, text := range corpus {
			for _, r := range routes {
				if strings.Contains(text, r.secret) {
					rt.Fatalf("the secret of %s is in a guest response, an Event or the cache: %q", r.name, text)
				}
			}
		}
		for _, req := range tls.Requests() {
			var sinks []string
			for k, vs := range req.Header {
				for _, v := range vs {
					sinks = append(sinks, k+"\x00"+v)
				}
			}
			sinks = append(sinks, "path\x00"+req.Path, "query\x00"+req.RawQuery, "body\x00"+string(req.Body))
			for _, s := range sinks {
				for _, r := range routes {
					if !strings.Contains(s, r.secret) {
						continue
					}
					name, _, _ := strings.Cut(s, "\x00")
					if asciiLower(req.Host) != r.host || (!r.mcp && !strings.EqualFold(name, r.header)) && !(r.mcp && strings.EqualFold(name, "Authorization")) {
						rt.Fatalf("the secret of %s reached %q in %q (host %q)", r.name, name, s, req.Host)
					}
					seen["credential at its own host"]++
				}
			}
		}
	})
	for _, k := range []string{"credential at its own host", "redacted error", "mcp credential", "cache file"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
