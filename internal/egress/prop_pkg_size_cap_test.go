package egress

import (
	"bytes"
	"net/http"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 47: Artifact size handling respects the cache size cap
//
// For any announced and actual artifact body size relative to Max_Pkg_Cache_Bytes, the Pkg_Proxy stores a cache entry
// if and only if the final body size is within the cap, and the guest always receives the complete body regardless of
// whether it was stored.
//
// The cap is lowered to 200 bytes. Each iteration draws a body size from 0 to 450 (the values around the cap, 199 to
// 201, are drawn on their own), a way to send it (a Content-Length, or no length with chunks of 1 to 97 bytes that the
// Mock_Upstream flushes one by one), and a content type. The model is the final size against the cap: stored when it is
// at most 200. The check is that the guest got the whole body with status 200 and no abort, that the cache directory holds
// exactly one .bin and one .meta for a stored entry and nothing at all for the others (no .tmp), and that a stored entry
// is then a hit that sends no registry request. Counters fail the run unless stored and not-stored bodies, both ways of
// sending, and the three sizes at the cap were each drawn.
//
// **Validates: Requirements 27.2**

func TestProp47ArtifactSizeCap(t *testing.T) {
	const capBytes = 200
	withLimit(t, &maxPkgCacheBytes, capBytes)
	rig := newPkgRig(t)
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		size := rapid.OneOf(rapid.IntRange(0, 450), rapid.SampledFrom([]int{capBytes - 1, capBytes, capBytes + 1})).Draw(rt, "size")
		announce := rapid.Bool().Draw(rt, "announce")
		chunk := rapid.IntRange(1, 97).Draw(rt, "chunk")
		contentType := rapid.SampledFrom([]string{"application/zip", "application/octet-stream", ""}).Draw(rt, "content type")
		body := artifactBody(size)
		for _, k := range []int{capBytes - 1, capBytes, capBytes + 1} {
			if size == k {
				seen["at the cap"]++
			}
		}
		if announce {
			seen["announced"]++
		} else {
			seen["chunked"]++
		}

		h, handler := rig.fresh(t, withPkgCache(1<<20))
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			if contentType != "" {
				w.Header().Set("Content-Type", contentType)
			}
			if announce {
				w.Header().Set("Content-Length", itoa(size))
			}
			w.WriteHeader(200)
			for off := 0; off < len(body); off += chunk {
				_, _ = w.Write(body[off:min(off+chunk, len(body))])
				if !announce {
					w.(http.Flusher).Flush()
				}
			}
		})
		res := pkgGet(t, handler, artifactTarget)
		if res.Code != 200 || res.Aborted || !bytes.Equal(res.Body.Bytes(), body) {
			rt.Fatalf("size %d (announced %v): status %d, %d bytes, aborted %v", size, announce, res.Code, res.Body.Len(), res.Aborted)
		}
		names := cacheNames(t, h.Config.PkgCacheDir)
		if size <= capBytes {
			seen["stored"]++
			if len(names) != 2 || countSuffix(names, ".bin") != 1 || countSuffix(names, ".meta") != 1 {
				rt.Fatalf("size %d: cache files %v, want one .bin and one .meta", size, names)
			}
			rig.Mock.Reset()
			again := pkgGet(t, handler, artifactTarget)
			if again.Code != 200 || !bytes.Equal(again.Body.Bytes(), body) || rig.Mock.Count() != 0 {
				rt.Fatalf("size %d: the stored entry was not a hit: status %d, %d bytes, registry requests %d", size, again.Code, again.Body.Len(), rig.Mock.Count())
			}
			return
		}
		seen["not stored"]++
		if len(names) != 0 {
			rt.Fatalf("size %d over the cap: cache files %v", size, names)
		}
	})
	for _, k := range []string{"stored", "not stored", "announced", "chunked", "at the cap"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q case", k)
		}
	}
}
