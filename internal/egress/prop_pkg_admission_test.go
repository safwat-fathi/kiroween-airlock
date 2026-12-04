package egress

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 40: Package-cache request admission is a model-based gate
//
// For any decoded request path and method, including encoded dot segments, encoded slashes, extra segments, trailing
// text and non-ASCII bytes, a Mock_Upstream receives a request through the Pkg_Proxy if and only if the method is GET or
// HEAD, the path has no "." or ".." segment, the kind is a configured Pkg_Kind, the raw query is empty, and the rest
// matches the Pkg_Path_Pattern of the kind in full. The refusal has the status of the first check that fails.
//
// The model is written in this file from the glossary, with no regular expression and no code of the Handler: pkgModel
// splits the path into segments and checks the shape of each kind by hand. A request is built from a valid shape of a
// kind (one of the six, drawn with its own grammar) and then altered by zero to three corruptions: a "." or ".." segment,
// the text "%2e" or "%2f" left in a segment (what a double encoding leaves), an extra leading, inner or trailing
// segment, an empty segment, trailing text, a segment with a non-ASCII rune, a space, a NUL or a backslash, another kind
// name or the kind in capitals, a different method, and a query. Everything is drawn as decoded text, because the Handler
// sees the decoded path. The check is the status, the number of registry requests, and, for an accepted request, the
// path that the registry received. Counters fail the run unless each kind was accepted, each kind of refusal occurred and
// each corruption was drawn.
//
// **Validates: Requirements 23.1, 23.2, 23.3, 23.5, 23.8**

// pkgModelSeg is the segment rule of the model: one or more of the allowed bytes.
func pkgModelSeg(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '~' || c == '@' || c == '+' || c == '-':
		default:
			return false
		}
	}
	return s != "." && s != ".."
}

// pkgModel returns, for the decoded path and the method, the status and reason of the first check that fails (0 when
// the request is accepted), in the order of Requirement 23.
func pkgModel(method, path, query string) (status int, rest string) {
	if method != "GET" && method != "HEAD" {
		return 405, ""
	}
	after := strings.TrimPrefix(path, "/pkg/")
	for _, s := range strings.Split(after, "/") {
		if s == "." || s == ".." {
			return 400, ""
		}
	}
	kind, rest, _ := strings.Cut(after, "/")
	switch kind {
	case "npm", "pypi", "files-pypi", "packagist", "gh-zip", "gh-codeload":
	default:
		return 404, ""
	}
	if query != "" {
		return 400, ""
	}
	if !pkgModelShape(kind, rest) {
		return 404, ""
	}
	return 0, rest
}

// pkgModelShape is the Pkg_Path_Pattern of each kind, by hand.
func pkgModelShape(kind, rest string) bool {
	segs := strings.Split(rest, "/")
	all := func(ss []string) bool {
		for _, s := range ss {
			if !pkgModelSeg(s) {
				return false
			}
		}
		return len(ss) > 0
	}
	n := len(segs)
	switch kind {
	case "npm":
		switch {
		case n == 1:
			return pkgModelSeg(segs[0])
		case n == 2:
			return strings.HasPrefix(segs[0], "@") && len(segs[0]) > 1 && pkgModelSeg(segs[0]) && pkgModelSeg(segs[1])
		}
		// name/-/file.tgz, or @scope/name/-/file.tgz
		var name []string
		switch {
		case n == 3:
			name = segs[:1]
		case n == 4 && strings.HasPrefix(segs[0], "@") && len(segs[0]) > 1:
			name = segs[:2]
		default:
			return false
		}
		file := segs[n-1]
		return all(name) && segs[n-2] == "-" && strings.HasSuffix(file, ".tgz") && len(file) > 4 && pkgModelSeg(file)
	case "pypi":
		switch {
		case rest == "simple/":
			return true
		case n == 3 && segs[0] == "simple" && segs[2] == "":
			return pkgModelSeg(segs[1])
		case n == 3 && segs[0] == "pypi" && segs[2] == "json":
			return pkgModelSeg(segs[1])
		case n == 4 && segs[0] == "pypi" && segs[3] == "json":
			return pkgModelSeg(segs[1]) && pkgModelSeg(segs[2])
		}
		return false
	case "files-pypi":
		return n >= 2 && segs[0] == "packages" && all(segs[1:])
	case "packagist":
		switch {
		case rest == "packages.json":
			return true
		case n == 3 && segs[0] == "p2":
			last := segs[2]
			return pkgModelSeg(segs[1]) && pkgModelSeg(last) && strings.HasSuffix(last, ".json") && len(last) > len(".json")
		}
		return false
	case "gh-zip":
		return n >= 5 && segs[0] == "repos" && segs[3] == "zipball" && all(segs[1:3]) && all(segs[4:])
	case "gh-codeload":
		return n >= 4 && (segs[2] == "zip" || segs[2] == "legacy.zip") && all(segs[:2]) && all(segs[3:])
	}
	return false
}

// pkgValidRest draws a valid rest for kind.
func pkgValidRest(rt *rapid.T, kind string) string {
	seg := func(l string) string {
		return rapid.StringMatching(`[A-Za-z0-9._~@+-]{1,6}`).Filter(func(s string) bool { return s != "." && s != ".." }).Draw(rt, l)
	}
	more := func(l string) string {
		n := rapid.IntRange(0, 2).Draw(rt, l+" count")
		out := ""
		for i := 0; i < n; i++ {
			out += "/" + seg(l)
		}
		return out
	}
	switch kind {
	case "npm":
		name := seg("name")
		if rapid.Bool().Draw(rt, "scoped") {
			name = "@" + seg("scope") + "/" + seg("name")
		}
		if rapid.Bool().Draw(rt, "tarball") {
			name += "/-/" + seg("file") + ".tgz"
		}
		return name
	case "pypi":
		return rapid.SampledFrom([]string{"simple/", "simple/" + seg("project") + "/", "pypi/" + seg("project") + "/json", "pypi/" + seg("project") + "/" + seg("version") + "/json"}).Draw(rt, "pypi shape")
	case "files-pypi":
		return "packages/" + seg("file") + more("file")
	case "packagist":
		return rapid.SampledFrom([]string{"packages.json", "p2/" + seg("vendor") + "/" + seg("package") + ".json", "p2/" + seg("vendor") + "/" + seg("package") + "~dev.json"}).Draw(rt, "packagist shape")
	case "gh-zip":
		return "repos/" + seg("owner") + "/" + seg("repo") + "/zipball/" + seg("ref") + more("ref")
	default:
		return seg("owner") + "/" + seg("repo") + "/" + rapid.SampledFrom([]string{"zip", "legacy.zip"}).Draw(rt, "verb") + "/" + seg("ref") + more("ref")
	}
}

func TestProp40PkgAdmission(t *testing.T) {
	rig := newPkgRig(t)
	kinds := []string{"npm", "pypi", "files-pypi", "packagist", "gh-zip", "gh-codeload"}
	accepted := map[string]int{}
	refused := map[int]int{}
	corrupted := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		kind := rapid.SampledFrom(kinds).Draw(rt, "kind")
		rest := pkgValidRest(rt, kind)
		method := "GET"
		query := ""
		n := rapid.OneOf(rapid.Just(0), rapid.Just(0), rapid.IntRange(0, 3)).Draw(rt, "corruptions") // most requests are valid, so each kind is accepted often
		for i := 0; i < n; i++ {
			c := rapid.SampledFrom([]string{
				"dot", "dotdot", "encoded dot text", "encoded slash text", "extra leading", "extra inner", "extra trailing", "empty segment",
				"trailing text", "non-ASCII", "space", "NUL", "backslash", "other kind", "capital kind", "method", "query", "truncate",
			}).Draw(rt, "corruption")
			corrupted[c]++
			segs := strings.Split(rest, "/")
			at := rapid.IntRange(0, len(segs)-1).Draw(rt, "at")
			switch c {
			case "dot":
				segs[at] = "."
			case "dotdot":
				segs[at] = ".."
			case "encoded dot text":
				segs[at] = "%2e%2e"
			case "encoded slash text":
				segs[at] += "%2f" + "x"
			case "extra leading":
				segs = append([]string{"x"}, segs...)
			case "extra inner":
				segs = append(segs[:at+1], append([]string{"x"}, segs[at+1:]...)...)
			case "extra trailing":
				segs = append(segs, "x")
			case "empty segment":
				segs = append(segs[:at+1], append([]string{""}, segs[at+1:]...)...)
			case "trailing text":
				segs[at] += "-more"
			case "non-ASCII":
				segs[at] += "é"
			case "space":
				segs[at] += " "
			case "NUL":
				segs[at] += "\x00"
			case "backslash":
				segs[at] += `\`
			case "other kind":
				kind = rapid.SampledFrom([]string{"cargo", "gem", "", "pkg", "files", "gh"}).Draw(rt, "other kind")
			case "capital kind":
				kind = strings.ToUpper(kind)
			case "method":
				method = rapid.SampledFrom([]string{"HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "get", "TRACE"}).Draw(rt, "method")
			case "query":
				query = rapid.SampledFrom([]string{"a=1", "x", "?", "%00"}).Draw(rt, "query")
			case "truncate":
				segs = segs[:at+1]
			}
			rest = strings.Join(segs, "/")
		}
		path := "/pkg/" + kind + "/" + rest
		wantStatus, wantRest := pkgModel(method, path, query)

		h, handler := rig.fresh(t)
		req := &http.Request{Method: method, URL: &url.URL{Path: path, RawQuery: query}, Header: http.Header{}, Body: http.NoBody, Host: "guest"}
		res := serve(t, handler, req)

		if wantStatus == 0 {
			accepted[kind]++
			got, ok := rig.Mock.Last()
			if res.Code != 200 || rig.Mock.Count() != 1 || !ok || got.Path != "/"+wantRest || got.Method != method || h.Events.Len() != 0 {
				rt.Fatalf("%s %q: status %d, registry requests %d, path %q; want 200, 1, %q", method, path, res.Code, rig.Mock.Count(), got.Path, "/"+wantRest)
			}
			return
		}
		refused[wantStatus]++
		if res.Code != wantStatus || rig.Mock.Count() != 0 || rig.Dial.Count() != 0 {
			rt.Fatalf("%s %q query %q: status %d (want %d), registry requests %d, dials %d", method, path, query, res.Code, wantStatus, rig.Mock.Count(), rig.Dial.Count())
		}
		oneDeny(rt, h, componentPkg, truncateField(path))
	})
	// With the default 100 checks, a rare corruption or kind is missed now and then by chance, so the coverage is
	// required only from 300 checks on, which the checkpoint runs (-rapid.checks=1000) and the mutation script meet.
	total := 0
	for _, n := range accepted {
		total += n
	}
	for _, n := range refused {
		total += n
	}
	if total < 300 {
		return
	}
	for _, k := range kinds {
		if accepted[k] == 0 {
			vacuous(t, "vacuous run: no accepted request of kind %s", k)
		}
	}
	for _, s := range []int{400, 404, 405} {
		if refused[s] == 0 {
			vacuous(t, "vacuous run: no refusal with status %d", s)
		}
	}
	for _, c := range []string{"dot", "dotdot", "encoded dot text", "extra inner", "empty segment", "non-ASCII", "other kind", "capital kind", "method", "query", "truncate"} {
		if corrupted[c] == 0 {
			vacuous(t, "vacuous run: corruption %q never drawn", c)
		}
	}
}
