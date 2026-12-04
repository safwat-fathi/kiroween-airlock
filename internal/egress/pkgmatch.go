package egress

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"airlock/internal/policy"
)

// This file holds the admission gate of the Pkg_Proxy (Requirements 23 and 24.1): the six Pkg_Kinds, the anchored
// Pkg_Path_Pattern of each, and the checks that decide whether a request for /pkg/<sub>/<rest> may reach a registry.

// pkgKind is a Pkg_Kind (Requirement 24.1).
type pkgKind string

const (
	pkgKindNPM        pkgKind = "npm"
	pkgKindPyPI       pkgKind = "pypi"
	pkgKindFilesPyPI  pkgKind = "files-pypi"
	pkgKindPackagist  pkgKind = "packagist"
	pkgKindGHZip      pkgKind = "gh-zip"
	pkgKindGHCodeload pkgKind = "gh-codeload"
)

// The fixed reasons that the Pkg_Proxy puts in Event.Detail. They hold no guest text.
const (
	reasonPkgMethod      = "method is not GET or HEAD"
	reasonPkgDotSegment  = "path has a dot segment"
	reasonPkgNoRoute     = "no package route of this kind"
	reasonPkgQuery       = "query string is not allowed"
	reasonPkgPattern     = "path does not match the package path shape"
	reasonPkgUpstream    = "upstream request failed"
	reasonPkgNonPublicIP = "upstream address is not a public IP"
	reasonPkgRedirect    = "upstream redirect is not allowed"
	reasonPkgBadUpstream = "upstream of the route is not usable"
	reasonPkgMetaTooBig  = "metadata response is over the size cap"
	reasonPkgMetaRead    = "metadata response could not be read"
)

// segment is the character class of one path segment. A segment is never empty; the "." and ".." segments are
// refused by hasPkgDotSegment, which pkgMatch applies as well, so that the pattern is complete on its own.
const segment = `[A-Za-z0-9._~@+-]+`

// pkgPatterns holds the anchored Pkg_Path_Pattern of each kind, compiled once. \A and \z anchor the whole of <rest>.
var pkgPatterns = map[pkgKind]*regexp.Regexp{
	pkgKindNPM:        regexp.MustCompile(`\A(?:@` + segment + `/` + segment + `|` + segment + `)(?:/-/` + segment + `\.tgz)?\z`),
	pkgKindPyPI:       regexp.MustCompile(`\A(?:simple/|simple/` + segment + `/|pypi/` + segment + `/json|pypi/` + segment + `/` + segment + `/json)\z`),
	pkgKindFilesPyPI:  regexp.MustCompile(`\Apackages/` + segment + `(?:/` + segment + `)*\z`),
	pkgKindPackagist:  regexp.MustCompile(`\A(?:packages\.json|p2/` + segment + `/` + segment + `\.json|p2/` + segment + `/` + segment + `~dev\.json)\z`),
	pkgKindGHZip:      regexp.MustCompile(`\Arepos/` + segment + `/` + segment + `/zipball/` + segment + `(?:/` + segment + `)*\z`),
	pkgKindGHCodeload: regexp.MustCompile(`\A` + segment + `/` + segment + `/(?:zip|legacy\.zip)/` + segment + `(?:/` + segment + `)*\z`),
}

// npmTarball is the Artifact_Path shape of npm: the file under /-/.
var npmTarball = regexp.MustCompile(`\A(?:@` + segment + `/` + segment + `|` + segment + `)/-/` + segment + `\.tgz\z`)

// hasPkgDotSegment reports whether any "/"-separated segment of s is "." or "..".
func hasPkgDotSegment(s string) bool {
	for _, seg := range strings.Split(s, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// pkgMatch reports whether rest, the decoded text after /pkg/<sub>/, matches the whole Pkg_Path_Pattern of kind, and
// whether the path it names is an Artifact_Path (Requirement 23.5). An unknown kind matches nothing.
func pkgMatch(kind pkgKind, rest string) (ok, artifact bool) {
	re := pkgPatterns[kind]
	if re == nil || hasPkgDotSegment(rest) || !re.MatchString(rest) {
		return false, false
	}
	switch kind {
	case pkgKindNPM:
		return true, npmTarball.MatchString(rest)
	case pkgKindPyPI, pkgKindPackagist:
		return true, false
	case pkgKindFilesPyPI, pkgKindGHZip, pkgKindGHCodeload:
		return true, true
	default:
		return false, false
	}
}

// pkgRequest is an admitted request.
type pkgRequest struct {
	kind     pkgKind
	rest     string // the decoded text after /pkg/<sub>/
	path     string // the decoded path, the input of the Cache_Key
	route    policy.RegistryRoute
	upstream *url.URL // the parsed Upstream of route
	artifact bool
}

// pkgRefusal is a refused request: the status and the fixed reason.
type pkgRefusal struct {
	status int
	reason string
}

// admitPkg applies Requirement 23 criteria 1 to 5, in that order, and decides nothing else. It reads no file, calls
// no secret function and opens no connection (criterion 6). decodedPath is the request path as net/http decoded it, so
// an encoded dot, an encoded slash and "@scope%2fname" have already been decoded.
func (h *handler) admitPkg(method, decodedPath, rawQuery string) (pkgRequest, *pkgRefusal) {
	var req pkgRequest
	switch method {
	case http.MethodGet, http.MethodHead:
	default:
		return req, &pkgRefusal{http.StatusMethodNotAllowed, reasonPkgMethod}
	}

	after, _ := strings.CutPrefix(decodedPath, pkgPathPrefix)
	if hasPkgDotSegment(after) {
		return req, &pkgRefusal{http.StatusBadRequest, reasonPkgDotSegment}
	}

	sub, rest, _ := strings.Cut(after, "/")
	kind := pkgKind(sub)
	if pkgPatterns[kind] == nil {
		return req, &pkgRefusal{http.StatusNotFound, reasonPkgNoRoute}
	}
	name := sub
	if alias, ok := h.pkgKindAliases[sub]; ok {
		name = alias
	}
	found := false
	for _, route := range h.registries {
		if route.Prefix == pkgPathPrefix+name+"/" {
			req.route, found = route, true
			break
		}
	}
	if !found {
		return req, &pkgRefusal{http.StatusNotFound, reasonPkgNoRoute}
	}

	if rawQuery != "" {
		return req, &pkgRefusal{http.StatusBadRequest, reasonPkgQuery}
	}
	ok, artifact := pkgMatch(kind, rest)
	if !ok {
		return req, &pkgRefusal{http.StatusNotFound, reasonPkgPattern}
	}

	req.kind, req.rest, req.path, req.artifact = kind, rest, decodedPath, artifact
	return req, nil
}
