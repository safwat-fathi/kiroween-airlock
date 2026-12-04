package egress

import (
	"context"
	"errors"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"airlock/internal/policy"
)

// This file holds the forwarding half of Factotum (Requirement 15): the reverse proxy that sends an approved request
// to its one upstream, with the guest's credential headers removed and the real credential put in. factotum.go decides
// whether a request may be sent; nothing here decides that.

// The fixed reasons that the Factotum branch puts in Event.Detail. They hold no guest text.
const (
	reasonFactotumUpstream    = "upstream request failed"
	reasonFactotumNonPublicIP = "upstream address is not a public IP"
)

// factotumJob is what factotum.go hands to the proxy for one request, through the request context: the route that
// matched, the parsed Upstream, the Route_Rest, the resolved secret and the name that an event gives the request. The
// proxy is shared by every request, so nothing per request can sit in it.
type factotumJob struct {
	route    policy.ProviderRoute
	upstream *url.URL
	rest     string
	secret   string
	target   string
}

type factotumJobKey struct{}

// factotumJobOf returns the job that ctx carries, and false when it carries none.
func factotumJobOf(ctx context.Context) (*factotumJob, bool) {
	job, ok := ctx.Value(factotumJobKey{}).(*factotumJob)
	return job, ok && job != nil
}

// guestCredentialHeaders are the headers that Factotum removes from every request, by lower case name, whatever the
// value (Guest_Credential_Headers, Requirement 15.1). Every X-Forwarded-* header is removed as well, and so is the
// AuthHeader of the matched route.
var guestCredentialHeaders = map[string]bool{
	"authorization":       true,
	"proxy-authorization": true,
	"x-api-key":           true,
	"api-key":             true,
	"cookie":              true,
	"cookie2":             true,
	"forwarded":           true,
	"x-real-ip":           true,
	"accept-encoding":     true,
}

// stripGuestCredentials removes every Guest_Credential_Headers header, and the header named authHeader, from h. The
// names compare without regard to letter case, so a header map whose keys are not in canonical form is cleaned as
// well. It also removes the headers that name a proxy hop (stripProxyHeaders), which no provider API needs.
func stripGuestCredentials(h http.Header, authHeader string) {
	authHeader = strings.ToLower(authHeader)
	for name := range h {
		lower := strings.ToLower(name)
		if guestCredentialHeaders[lower] || strings.HasPrefix(lower, "x-forwarded-") || lower == authHeader {
			delete(h, name)
		}
	}
	stripProxyHeaders(h)
}

// injectCredential sets the header that names the route's credential: the secret itself, or the scheme, one space and
// the secret (Requirement 15.2). Set replaces any value, so the header holds one value, exactly once.
func injectCredential(h http.Header, route policy.ProviderRoute, secret string) {
	value := secret
	if route.AuthScheme != "" {
		value = route.AuthScheme + " " + secret
	}
	h.Set(route.AuthHeader, value)
}

// newFactotumProxy builds the one httputil.ReverseProxy of the Factotum branch (Requirement 15).
//
//   - Rewrite and not Director, so the standard library removes the hop-by-hop headers first. A guest Connection
//     header that names the AuthHeader therefore cannot strip the header that Rewrite injects afterwards.
//   - The upstream URL is built from the matched route's Upstream and the Route_Rest by concatenation, and the guest's
//     raw query goes through unchanged: the standard library would otherwise drop the parameters that net/url cannot
//     parse, and the override checks of factotum.go looked at the raw text.
//   - The outgoing Host is the host of the Upstream, whatever the guest sent (Requirement 15.3).
//   - FlushInterval -1 flushes after every write, so server-sent events arrive without delay (15.4).
//   - The transport comes from newTransport and never follows a redirect, so a redirect reaches the guest (15.5).
//   - A transport failure, including a refusal with ErrNonPublicIP, gives 502 and one event (15.6).
//   - ModifyResponse redacts an upstream error body (redact.go).
func newFactotumProxy(h *handler) *httputil.ReverseProxy {
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			job, ok := factotumJobOf(pr.In.Context())
			if !ok {
				// The branch always sets a job. A request without one has nothing to say about where it goes, so it
				// goes nowhere: an empty host fails in the transport and the ErrorHandler answers 502.
				pr.Out.URL.Host = ""
				return
			}
			out := pr.Out
			out.URL.Scheme = job.upstream.Scheme
			out.URL.Host = job.upstream.Host
			out.URL.Path = joinUpstreamPath(job.upstream.Path, job.rest)
			out.URL.RawPath = ""
			out.URL.RawQuery = pr.In.URL.RawQuery
			out.Host = job.upstream.Host
			stripGuestCredentials(out.Header, job.route.AuthHeader)
			injectCredential(out.Header, job.route, job.secret)
		},
		FlushInterval: -1,
		Transport:     newTransport(),
		ErrorLog:      discardLog,
		ModifyResponse: func(resp *http.Response) error {
			job, ok := factotumJobOf(resp.Request.Context())
			if !ok {
				return errRedactNoResponse
			}
			return redactErrorBody(resp, job.secret, h.emit, h.phase, job.target)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			detail := reasonFactotumUpstream
			if errors.Is(err, ErrNonPublicIP) {
				detail = reasonFactotumNonPublicIP
			}
			target := ""
			if job, ok := factotumJobOf(r.Context()); ok {
				target = job.target
			}
			refuse(w, h.emit, http.StatusBadGateway, Event{
				Component: componentFactotum,
				Phase:     h.phase,
				Target:    target,
				Detail:    detail,
			})
		},
	}
}

// joinUpstreamPath joins the path of an Upstream and a Route_Rest by concatenation, with no path.Clean
// (Requirement 11.4). An Upstream with no path gives a path that still starts with a slash.
func joinUpstreamPath(upstreamPath, rest string) string {
	p := upstreamPath + rest
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}
