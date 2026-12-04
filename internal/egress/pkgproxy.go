package egress

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// This file holds the Pkg_Proxy (Requirements 23 to 26): the request to the registry, the redirect rule for the GitHub
// kinds, and the metadata path, which is read into memory, rewritten and delivered. pkgstream.go holds the artifact
// path and pkgstore.go the cache.

// githubRedirectHost is the one host that a GitHub redirect may name (GitHub_Redirect_Allowlist).
const githubRedirectHost = "codeload.github.com"

// pkgRelayHeaders are the upstream headers that reach the guest. Nothing else does, so no cookie, no redirect
// target and no header that describes the registry's connection is relayed.
var pkgRelayHeaders = []string{"Content-Type", "Content-Disposition", "Cache-Control"}

// pkgProxy is the state of the Pkg_Proxy that the requests share.
type pkgProxy struct {
	h        *handler
	client   *http.Client
	store    *pkgStore // nil when the cache is off
	rewriter *pkgRewriter
	slots    chan struct{} // Pkg_Meta_Slots: one entry per metadata operation in progress
	codeload bool          // the Permit holds a Registry_Route whose Host is codeload.github.com
}

// newPkgBranch builds the handler for /pkg/ requests. The dispatch reaches it only while the Pkg_Proxy is active
// (Requirements 4.3, 4.7, 23 to 28). The number of metadata slots is read here, once.
func newPkgBranch(h *handler) http.HandlerFunc {
	p := &pkgProxy{
		h: h,
		client: &http.Client{
			Transport:     newTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		store:    newPkgStore(h.pkgCacheDir, h.pkgCacheMax),
		rewriter: newPkgRewriter(h.registries),
		slots:    make(chan struct{}, max(pkgMetaSlots, 1)),
	}
	for _, r := range h.registries {
		if asciiLower(r.Host) == githubRedirectHost {
			p.codeload = true
		}
	}
	return p.serve
}

// refuse answers with a status and one Deny_Event of component pkg.
func (p *pkgProxy) refuse(w http.ResponseWriter, status int, target, detail string) {
	refuse(w, p.h.emit, status, Event{Component: componentPkg, Phase: p.h.phase, Target: target, Detail: detail})
}

// serve runs a /pkg/ request: the admission checks of Requirement 23, then a cache hit for an artifact, then the
// registry.
func (p *pkgProxy) serve(w http.ResponseWriter, r *http.Request) {
	req, refusal := p.h.admitPkg(r.Method, r.URL.Path, r.URL.RawQuery)
	if refusal != nil {
		p.refuse(w, refusal.status, r.URL.Path, refusal.reason)
		return
	}
	head := r.Method == http.MethodHead

	if req.artifact {
		if f, meta, ok := p.store.lookup(cacheKey(req.path)); ok {
			if !serveEntry(w, f, meta, head) {
				panic(http.ErrAbortHandler) // the file was shorter than its record; the guest must not take it for whole
			}
			return
		}
	} else {
		// A metadata operation holds a slot from the fetch to the last byte, or until the guest leaves.
		select {
		case p.slots <- struct{}{}:
			defer func() { <-p.slots }()
		case <-r.Context().Done():
			return
		}
	}

	target, err := upstreamURL(req)
	if err != nil {
		p.refuse(w, http.StatusBadGateway, req.route.Host, reasonPkgBadUpstream)
		return
	}
	resp, failed := p.fetch(r, req, target)
	if failed != nil {
		p.refuse(w, http.StatusBadGateway, failed.target, failed.detail)
		return
	}
	defer resp.Body.Close()

	if req.artifact {
		p.serveArtifact(w, r, req, resp, head)
	} else {
		p.serveMeta(w, req, resp, head)
	}
}

// upstreamURL builds the URL of the registry request: the Upstream of the route, with the path of the Upstream and then
// each segment of rest, escaped by this function. No byte of the guest request line is copied: every segment already
// matched the Pkg_Path_Pattern, and is escaped again here (Requirement 24.2).
func upstreamURL(req pkgRequest) (*url.URL, error) {
	base, err := url.Parse(req.route.Upstream)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, fmt.Errorf("package route upstream %q is not an https URL", req.route.Registry)
	}
	segments := strings.Split(req.rest, "/")
	for i, seg := range segments {
		segments[i] = url.PathEscape(seg)
	}
	text := "https://" + base.Host + strings.TrimSuffix(base.EscapedPath(), "/") + "/" + strings.Join(segments, "/")
	u, err := url.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("package upstream URL: %w", err)
	}
	return u, nil
}

// failure is a refused fetch: the host that the event names and the fixed reason.
type failure struct{ target, detail string }

func isRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

// fetch sends the request to the registry and follows the redirects that Requirement 25 allows. The first request
// carries the guest Accept header and the headers that the Handler builds. Each later hop is a GET with no guest header.
func (p *pkgProxy) fetch(r *http.Request, req pkgRequest, first *url.URL) (*http.Response, *failure) {
	cur, method, hops := first, r.Method, 0
	accept := r.Header.Values("Accept")
	for {
		out, err := http.NewRequestWithContext(r.Context(), method, cur.String(), nil)
		if err != nil {
			return nil, &failure{cur.Host, reasonPkgUpstream}
		}
		// An identity body keeps Content-Length and the stored size honest: the transport adds no Accept-Encoding of its own.
		out.Header.Set("Accept-Encoding", "identity")
		if hops == 0 {
			for _, v := range accept {
				out.Header.Add("Accept", v)
			}
		}
		resp, err := p.client.Do(out)
		if err != nil {
			detail := reasonPkgUpstream
			if errors.Is(err, ErrNonPublicIP) {
				detail = reasonPkgNonPublicIP
			}
			return nil, &failure{cur.Host, detail}
		}
		if !isRedirect(resp.StatusCode) {
			return resp, nil
		}
		location := resp.Header.Get("Location")
		_ = resp.Body.Close()

		if req.kind != pkgKindGHZip && req.kind != pkgKindGHCodeload {
			return nil, &failure{cur.Host, reasonPkgRedirect}
		}
		next, host, ok := p.redirectTarget(cur, location, hops)
		if !ok {
			return nil, &failure{host, reasonPkgRedirect}
		}
		cur, method = next, http.MethodGet
		hops++
	}
}

// redirectTarget decides whether a GitHub redirect from cur to location may be followed (Requirement 25.1). It returns
// the URL to request, and the host to name in the event when the answer is no. Every condition is checked on the URL
// after resolution against cur: the scheme, the host (compared without regard to ASCII letter case), the port, the user
// information, a route of the Permit for the host, the Pkg_Path_Pattern of gh-codeload for the decoded path, and the
// number of hops already followed.
func (p *pkgProxy) redirectTarget(cur *url.URL, location string, hops int) (next *url.URL, host string, ok bool) {
	ref, err := url.Parse(location)
	if err != nil {
		return nil, cur.Host, false
	}
	next = cur.ResolveReference(ref)
	host = next.Host // net/url keeps the user information out of Host, so the event never names it
	if host == "" {
		host = cur.Host // a reference with no host, such as "https:", names the host that sent it
	}
	rest, hasRoot := strings.CutPrefix(next.Path, "/")
	matches, _ := pkgMatch(pkgKindGHCodeload, rest)
	switch {
	case next.Scheme != "https",
		asciiLower(next.Hostname()) != githubRedirectHost,
		next.Port() != "" && next.Port() != "443",
		next.User != nil,
		!p.codeload,
		!hasRoot || !matches,
		hops >= redirectHopLimit:
		return nil, host, false
	default:
		// The hop goes to the allowlisted host in its plain form, whatever letter case or port text the Location used.
		next.Scheme, next.Host = "https", githubRedirectHost
		next.Fragment, next.RawFragment = "", ""
		return next, host, true
	}
}

// relayHeaders copies the headers that the guest may see from an upstream response.
func relayHeaders(w http.ResponseWriter, resp *http.Response) {
	for _, name := range pkgRelayHeaders {
		if v := resp.Header.Get(name); v != "" {
			w.Header().Set(name, v)
		}
	}
}

// serveMeta delivers a Metadata_Path response (Requirement 26): at most maxPkgMetaBytes read into memory, every
// registry URL rewritten to the Handler, Content-Length set to the new length and the headers that describe the old body
// removed. Nothing is stored. A response over the cap, or one that cannot be read, gives 502 before any body byte.
func (p *pkgProxy) serveMeta(w http.ResponseWriter, req pkgRequest, resp *http.Response, head bool) {
	if head {
		relayHeaders(w, resp)
		w.WriteHeader(resp.StatusCode)
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPkgMetaBytes+1))
	if err != nil {
		p.refuse(w, http.StatusBadGateway, req.route.Host, reasonPkgMetaRead)
		return
	}
	if int64(len(body)) > maxPkgMetaBytes {
		p.refuse(w, http.StatusBadGateway, req.route.Host, reasonPkgMetaTooBig)
		return
	}
	out := p.rewriter.rewriteMeta(body)
	relayHeaders(w, resp) // Content-Encoding, ETag, Content-MD5 and Digest are not on the relay list
	w.Header().Set("Content-Length", strconv.Itoa(len(out)))
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(out)
}
