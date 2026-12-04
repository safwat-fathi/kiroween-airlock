package egress

import (
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
)

// This file holds the plain-HTTP branch (Requirement 10): a proxy request for an http:// URL, which a package
// manager or a tool without TLS may send to the Handler. It is no wider than the CONNECT branch: the same host rules,
// the one port 80, and no header that names the proxy.

const (
	// httpProxyScheme is the one scheme that a plain-HTTP proxy request may carry (Requirement 10.1).
	httpProxyScheme = "http"

	// httpProxyPort is the one port that a plain-HTTP request may name and the one port the Handler dials
	// (Requirement 10.2). It is compared as text, so "080" is refused like any other port.
	httpProxyPort = "80"
)

// The fixed reasons that the plain-HTTP branch puts in Event.Detail. They hold no guest text. The refusals of the host
// classifier use the reasonHost* constants of hostmatch.go.
const (
	reasonHTTPScheme      = "scheme is not http"
	reasonHTTPPort        = "port is not 80"
	reasonHTTPUpstream    = "upstream request failed"
	reasonHTTPNonPublicIP = "upstream address is not a public IP"
)

// hopByHopHeaders are the headers that describe one connection and not the request (RFC 9110 section 7.6.1), by
// lower case name. The standard library removes them before Rewrite runs, but it adds Te and Upgrade back for a
// request that asked for trailers or a protocol switch, so Rewrite removes them again (Requirement 10.5).
var hopByHopHeaders = map[string]bool{
	"connection": true, "keep-alive": true, "proxy-authenticate": true, "proxy-authorization": true,
	"proxy-connection": true, "te": true, "trailer": true, "transfer-encoding": true, "upgrade": true,
}

// stripProxyHeaders removes from h every hop-by-hop header, and every header whose name begins with "Proxy-". The
// names compare without regard to letter case, so a header map that net/http did not build, and whose keys are not in
// canonical form, is cleaned as well (Requirement 10.5).
func stripProxyHeaders(h http.Header) {
	for name := range h {
		lower := strings.ToLower(name)
		if hopByHopHeaders[lower] || strings.HasPrefix(lower, "proxy-") {
			delete(h, name)
		}
	}
}

// splitURLHost splits the Host of a request URL into its host and port. hasPort is true when the text has a colon
// after the host, even when nothing follows it, so "host:" counts as a port that is present and is not 80. A bracketed
// IPv6 literal keeps its brackets in host; the classifier refuses it either way.
func splitURLHost(hostport string) (host, port string, hasPort bool) {
	if strings.HasPrefix(hostport, "[") {
		end := strings.IndexByte(hostport, ']')
		if end < 0 {
			return hostport, "", false
		}
		rest := hostport[end+1:]
		switch {
		case rest == "":
			return hostport[:end+1], "", false
		case rest[0] == ':':
			return hostport[:end+1], rest[1:], true
		default:
			return hostport, "", false
		}
	}
	if i := strings.LastIndexByte(hostport, ':'); i >= 0 {
		return hostport[:i], hostport[i+1:], true
	}
	return hostport, "", false
}

// newPlainBranch builds the handler for plain-HTTP proxy requests, those that are not CONNECT and carry a URL host
// (Requirement 10).
//
// The checks run in this order, and the first that refuses decides. Every refusal is a 403 with one Deny_Event
// (component http, target the URL host as the guest wrote it, a fixed reason), no dial and no forwarding:
//
//  1. the scheme is not http (Requirement 10.1);
//  2. a port is present and is not 80 (10.2);
//  3. admitHost refuses the host, with the same rules as CONNECT (10.3).
//
// An admitted request is forwarded by an httputil.ReverseProxy that dials the lowercase host on port 80 through the
// dial seam, with the Host header set to the URL host whatever the guest sent (10.4), without any Proxy-* or
// hop-by-hop header (10.5). The transport never follows a redirect, so a redirect response reaches the guest (10.6).
// A failed dial or transport gives 502 and an event (10.7).
func newPlainBranch(h *handler) http.HandlerFunc {
	proxy := &httputil.ReverseProxy{
		// Rewrite and not Director, so the standard library removes the hop-by-hop headers first and adds no
		// X-Forwarded-* header of its own.
		Rewrite: func(pr *httputil.ProxyRequest) {
			host, _, _ := splitURLHost(pr.In.URL.Host)
			out := pr.Out
			out.URL.Scheme = httpProxyScheme
			out.URL.Host = net.JoinHostPort(asciiLower(host), httpProxyPort)
			// The standard library drops the query parameters that net/url cannot parse. A proxy sends the query as the
			// guest wrote it.
			out.URL.RawQuery = pr.In.URL.RawQuery
			out.Host = pr.In.URL.Host
			stripProxyHeaders(out.Header)
		},
		Transport: newTransport(),
		ErrorLog:  discardLog,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			detail := reasonHTTPUpstream
			if errors.Is(err, ErrNonPublicIP) {
				detail = reasonHTTPNonPublicIP
			}
			refuse(w, h.emit, http.StatusBadGateway, Event{
				Component: componentHTTP,
				Phase:     h.phase,
				Target:    r.Host, // the request that ReverseProxy hands over is the outgoing one; Rewrite put the guest's URL host here
				Detail:    detail,
			})
		},
	}

	return func(w http.ResponseWriter, r *http.Request) {
		deny := func(detail string) {
			refuse(w, h.emit, http.StatusForbidden, Event{
				Component: componentHTTP,
				Phase:     h.phase,
				Target:    r.URL.Host,
				Decision:  decisionDeny,
				Detail:    detail,
			})
		}

		if r.URL.Scheme != httpProxyScheme {
			deny(reasonHTTPScheme)
			return
		}
		host, port, hasPort := splitURLHost(r.URL.Host)
		if hasPort && port != httpProxyPort {
			deny(reasonHTTPPort)
			return
		}
		if ok, reason := admitHost(host, h.hostSets()); !ok {
			deny(reason)
			return
		}
		proxy.ServeHTTP(w, r)
	}
}
