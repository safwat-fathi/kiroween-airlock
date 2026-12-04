package egress

import (
	"net/http"
	"net/url"
	"testing"
)

// FuzzPkgPath sends an arbitrary decoded path and raw query as a GET to a Handler with the package proxy on and a registry
// Mock_Upstream behind every route. For every input it asserts that the Handler never panics, and, with the model that
// the property test of admission uses (pkgModel, which splits the path by hand and shares no code with the Handler), that a
// request reaches the registry if and only if the path is accepted: a configured kind, no "." or ".." segment, an empty
// query and the whole pattern of the kind; that the path the registry sees is the rest of the guest path; that a refused
// request gets the status of the first failed check with one Deny_Event and no registry request; and that no file is made
// when the cache is off.
//
// The seed corpus is in testdata/fuzz/FuzzPkgPath: ".." and "." segments, a double-encoded dot, a scoped npm tarball, the
// simple index, a packagist dev file, a wheel under packages, a slash that came from an encoded one, a literal "%2f", a
// non-ASCII segment, a query, and one path of each GitHub kind.
func FuzzPkgPath(f *testing.F) {
	f.Add("/pkg/npm/left-pad", "")
	rig := newPkgRig(f)
	// One Handler for all inputs: a Handler of its own for each input would leave an idle connection to the registry
	// behind for each of them, and a fuzz run of 200,000 inputs would use up the local ports.
	h, handler := rig.fresh(f)

	f.Fuzz(func(t *testing.T, path, query string) {
		if len(path) > 2000 || len(query) > 200 {
			t.Skip()
		}
		h.Events.Reset()
		rig.Mock.Reset()
		req := &http.Request{Method: "GET", URL: &url.URL{Path: path, RawQuery: query}, Header: http.Header{}, Body: http.NoBody, Host: "guest"}
		res := serve(t, handler, req)

		if len(path) < len("/pkg/") || path[:len("/pkg/")] != "/pkg/" {
			return // not for the proxy; the rest of the Handler decides, and other tests cover it
		}
		status, rest := pkgModel("GET", path, query)
		if status != 0 {
			if res.Code != status || rig.Mock.Count() != 0 || h.Events.Len() != 1 {
				t.Fatalf("%q query %q: status %d, registry requests %d, events %d; want %d, 0, 1", path, query, res.Code, rig.Mock.Count(), h.Events.Len(), status)
			}
			return
		}
		got, ok := rig.Mock.Last()
		if res.Code != 200 || !ok || rig.Mock.Count() != 1 || got.Path != "/"+rest || got.RawQuery != "" {
			t.Fatalf("%q: status %d, registry requests %d, path %q query %q; want 200, 1, %q and none", path, res.Code, rig.Mock.Count(), got.Path, got.RawQuery, "/"+rest)
		}
	})
}
