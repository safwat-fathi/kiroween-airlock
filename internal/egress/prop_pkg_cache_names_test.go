package egress

import (
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 49: Cache file names never carry a guest byte
//
// For any guest-supplied request path, including paths crafted to resemble file-system metacharacters, every file the
// Pkg_Proxy creates in the Cache_Dir has a name matching ^[0-9a-f]{64}\.(bin|meta|tmp)$, derived only from the Cache_Key
// and a fixed suffix.
//
// Each iteration serves one request through a Handler whose Cache_Dir is a "cache" directory inside an otherwise empty
// parent. The path is drawn from the valid shapes of the six kinds (pkgValidRest) with their segments replaced, at random,
// by names made to look like file-system trouble ("..x", ".hidden", "-", "~", "@", "+", names of 1 to 250 characters, the
// name of a Cache_Entry, "con", "nul", a name that ends in ".bin" or ".meta" or ".tmp"), or from arbitrary text that the
// Handler refuses ("../../etc/passwd", "%2e%2e/x", backslashes, NULs, newlines, non-ASCII, very long runs), with or without
// a query. The check is that the parent holds nothing except the cache directory (no file was made outside it), that every
// file in the cache directory has a name of the pattern, and that its name is the Cache_Key of the decoded path of the
// request and a suffix (the key is the SHA-256 of the path, computed here with crypto/sha256). Counters fail the run unless a
// request left files and a refused one left none.
//
// **Validates: Requirements 28.2**

var cacheNamePattern = regexp.MustCompile(`^[0-9a-f]{64}\.(bin|meta|tmp)$`)

func TestProp49CacheNames(t *testing.T) {
	rig := newPkgRig(t)
	kinds := []string{"npm", "pypi", "files-pypi", "packagist", "gh-zip", "gh-codeload"}
	trouble := []string{"..x", ".hidden", "-", "~", "@", "+", "con", "nul", "a.bin", "a.meta", "a.tmp", strings.Repeat("a", 64) + ".bin", "x.tgz", "..", "."}
	junk := []string{"../../etc/passwd", "%2e%2e/x", `a\b`, "a\x00b", "a\nb", "café", strings.Repeat("a", 5000), "//", "/", " ", "a b"}
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		kind := rapid.SampledFrom(kinds).Draw(rt, "kind")
		var path string
		if rapid.Bool().Draw(rt, "valid shape") {
			segs := strings.Split(pkgValidRest(rt, kind), "/")
			for i := range segs {
				if segs[i] != "" && rapid.IntRange(0, 3).Draw(rt, "replace") == 0 {
					switch rapid.IntRange(0, 2).Draw(rt, "replacement") {
					case 0:
						segs[i] = rapid.SampledFrom(trouble).Draw(rt, "trouble")
					case 1:
						segs[i] = strings.Repeat("a", rapid.IntRange(1, 250).Draw(rt, "length"))
					default:
						segs[i] = rapid.StringMatching(`[A-Za-z0-9._~@+-]{1,12}`).Draw(rt, "name")
					}
				}
			}
			path = "/pkg/" + kind + "/" + strings.Join(segs, "/")
		} else {
			path = "/pkg/" + kind + "/" + rapid.SampledFrom(junk).Draw(rt, "junk") + rapid.StringMatching(`[ -~]{0,10}`).Draw(rt, "tail")
		}
		query := rapid.SampledFrom([]string{"", "", "", "a=1"}).Draw(rt, "query")

		parent := t.TempDir()
		dir := parent + "/cache"
		h, handler := rig.fresh(t, withPkgCacheDir(dir, 1<<20))
		req := &http.Request{Method: "GET", URL: &url.URL{Path: path, RawQuery: query}, Header: http.Header{}, Body: http.NoBody, Host: "guest"}
		serve(t, handler, req)

		parentEntries, err := os.ReadDir(parent)
		if err != nil {
			rt.Fatal(err)
		}
		for _, e := range parentEntries {
			if e.Name() != "cache" {
				rt.Fatalf("path %q: %q was made outside the cache directory", path, e.Name())
			}
		}
		names := cacheNames(t, dir)
		if len(names) == 0 {
			if h.Events.Len() > 0 {
				seen["refused"]++
			}
			return
		}
		seen["files"]++
		key := cacheKey(path)
		for _, n := range names {
			if !cacheNamePattern.MatchString(n) || !strings.HasPrefix(n, key+".") {
				rt.Fatalf("path %q: file name %q is not %s plus a fixed suffix", path, n, key)
			}
		}
	})
	if seen["files"] == 0 || seen["refused"] == 0 {
		vacuous(t, "vacuous run: %v", seen)
	}
}
