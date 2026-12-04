package egress

import (
	"context"
	"net/http"
	"net/url"
	"strings"

	"airlock/internal/policy"
)

// This file holds the checks of Factotum, the credential broker for model providers (Requirements 11 to 14). A
// request that passes every check is handed to the reverse proxy of factotum_proxy.go, which adds the real
// credential. The checks run before any secret is read, so a refused request costs no Keychain access and opens no
// upstream connection.

// The fixed reasons that the Factotum branch puts in Event.Detail. They hold no guest text.
const (
	reasonFactotumNoRoute        = "no provider route"
	reasonFactotumDotSegment     = "path has a . or .. segment"
	reasonFactotumMethod         = "method is not GET, HEAD or POST"
	reasonFactotumOverrideHeader = "method override header"
	reasonFactotumOverrideParam  = "method override parameter"
	reasonFactotumBadQuery       = "query does not unescape"
	reasonFactotumPathRestricted = "path is outside the allowed prefixes of the route"
	reasonFactotumBadUpstream    = "route upstream is not an https URL"

	// reasonFactotumCredential is followed by the Credential_Reference. The reference is a name from the Permit, and
	// the text carries no error and no secret (Requirement 14.5).
	reasonFactotumCredential = "credential unavailable: "
)

// matchProvider returns the index of the route whose Prefix is the longest byte-exact prefix of path, and the rest of
// the path after that prefix (Requirement 11.1). ok is false when no prefix matches. Letter case, a missing trailing
// slash and an encoded dot all make a prefix fail to match, because the comparison is on bytes of the decoded path.
func matchProvider(routes []policy.ProviderRoute, path string) (index int, rest string, ok bool) {
	best := -1
	for i, route := range routes {
		if !strings.HasPrefix(path, route.Prefix) {
			continue
		}
		if best < 0 || len(route.Prefix) > len(routes[best].Prefix) {
			best = i
		}
	}
	if best < 0 {
		return 0, "", false
	}
	return best, path[len(routes[best].Prefix):], true
}

// hasDotSegment reports whether any "/"-separated segment of rest is "." or "..". rest is the decoded path, so an
// encoded dot has already become a dot (Requirement 11.3).
func hasDotSegment(rest string) bool {
	for _, seg := range strings.Split(rest, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// isMethodOverrideHeader reports whether name is a Method_Override_Header: the name, with its ASCII letters lowercased
// and each "_" written as "-", contains "method-override" or equals "x-http-method" or "x-method" (Requirement 12.2).
func isMethodOverrideHeader(name string) bool {
	n := strings.ReplaceAll(asciiLower(name), "_", "-")
	return strings.Contains(n, "method-override") || n == "x-http-method" || n == "x-method"
}

// isMethodOverrideKey reports whether a query key is "_method" or "$httpMethod", without regard to letter case
// (Requirement 12.3).
func isMethodOverrideKey(key string) bool {
	k := asciiLower(key)
	return k == "_method" || k == "$httpmethod"
}

// queryVerdict is the result of scanQuery.
type queryVerdict int

const (
	queryOK        queryVerdict = iota // no override parameter, and every key and value unescapes
	queryOverride                      // a Method_Override_Param is present
	queryBadEscape                     // a key or a value does not unescape
)

// scanQuery applies Requirements 12.3 and 12.4 to a raw query. It splits the text into pairs at "&" and at ";", takes
// the key as the text before the first "=", and tests the key in its raw form and in its unescaped form. A key or a
// value that does not unescape gives queryBadEscape. An override parameter gives queryOverride and wins over a bad
// escape, whatever the order of the pairs.
func scanQuery(rawQuery string) queryVerdict {
	verdict := queryOK
	for _, pair := range strings.FieldsFunc(rawQuery, func(r rune) bool { return r == '&' || r == ';' }) {
		key, value, _ := strings.Cut(pair, "=")
		if isMethodOverrideKey(key) {
			return queryOverride
		}
		unescapedKey, kerr := url.QueryUnescape(key)
		_, verr := url.QueryUnescape(value)
		if kerr != nil || verr != nil {
			verdict = queryBadEscape
			continue
		}
		if isMethodOverrideKey(unescapedKey) {
			return queryOverride
		}
	}
	return verdict
}

// pathAllowed reports whether rest begins with one of the prefixes (Requirement 13.1). An empty list allows every
// path, which is the case of a route without a Path_Restriction (13.3).
func pathAllowed(rest string, prefixes []string) bool {
	if len(prefixes) == 0 {
		return true
	}
	for _, p := range prefixes {
		if strings.HasPrefix(rest, p) {
			return true
		}
	}
	return false
}

// newFactotumBranch builds the handler for every request that no earlier dispatch rule claims: the credential
// broker for model providers (Requirements 11 to 16).
//
// The checks run in this order, and the first that refuses decides. Each refusal is one Deny_Event (component
// factotum, target the decoded request path, a fixed reason) and a status, with no Secret_Func call and no dial,
// except the last, which is the secret itself:
//
//  1. no route whose Prefix is a prefix of the decoded path: 404 (Requirement 11.2);
//  2. a "." or ".." segment in Route_Rest after decoding: 404 (11.3);
//  3. a method other than GET, HEAD or POST: 405 (12.1);
//  4. a Method_Override_Header: 400 (12.2);
//  5. a Method_Override_Param, or a query key or value that does not unescape: 400 (12.3, 12.4);
//  6. Route_Rest outside the route's Path_Restriction: 403 (13.1, 13.2);
//  7. the secret of the route's Credential does not resolve: 502, with an event that names the reference (14.5).
//
// A request that passes is sent by the reverse proxy of factotum_proxy.go to the route's Upstream and to no other
// host.
func newFactotumBranch(h *handler) http.HandlerFunc {
	proxy := newFactotumProxy(h)

	// The Upstream URLs are parsed once. A route whose Upstream does not parse, or is not https, is served with 502, so
	// a credential never leaves the host in plain text.
	upstreams := make([]*url.URL, len(h.providers))
	for i, route := range h.providers {
		if u, err := url.Parse(route.Upstream); err == nil && u.Scheme == "https" && u.Host != "" {
			upstreams[i] = u
		}
	}

	return func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		deny := func(status int, detail string) {
			refuse(w, h.emit, status, Event{
				Component: componentFactotum,
				Phase:     h.phase,
				Target:    path,
				Decision:  decisionDeny,
				Detail:    detail,
			})
		}

		index, rest, ok := matchProvider(h.providers, path)
		if !ok {
			deny(http.StatusNotFound, reasonFactotumNoRoute)
			return
		}
		route := h.providers[index]

		if hasDotSegment(rest) {
			deny(http.StatusNotFound, reasonFactotumDotSegment)
			return
		}

		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodPost:
			// The only methods a model API needs.
		default:
			deny(http.StatusMethodNotAllowed, reasonFactotumMethod)
			return
		}

		for name := range r.Header {
			if isMethodOverrideHeader(name) {
				deny(http.StatusBadRequest, reasonFactotumOverrideHeader)
				return
			}
		}
		switch scanQuery(r.URL.RawQuery) {
		case queryOK:
		case queryOverride:
			deny(http.StatusBadRequest, reasonFactotumOverrideParam)
			return
		case queryBadEscape:
			deny(http.StatusBadRequest, reasonFactotumBadQuery)
			return
		default:
			deny(http.StatusBadRequest, reasonFactotumBadQuery)
			return
		}

		if !pathAllowed(rest, h.providerPathPrefixes[route.Provider]) {
			deny(http.StatusForbidden, reasonFactotumPathRestricted)
			return
		}

		if upstreams[index] == nil {
			deny(http.StatusBadGateway, reasonFactotumBadUpstream)
			return
		}

		// Everything that can refuse the request has run. Only now is the secret read.
		secret, err := h.secrets.get(r.Context(), route.Credential)
		if err != nil {
			// The reference names the credential. The error is not copied: the text of an error that Config.Secret
			// returns is not under this package's control.
			deny(http.StatusBadGateway, reasonFactotumCredential+route.Credential)
			return
		}

		job := &factotumJob{route: route, upstream: upstreams[index], rest: rest, secret: secret, target: truncateField(path)}
		proxy.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), factotumJobKey{}, job)))
	}
}
