package egress

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 50: Cache hit/miss classification matches the stated validity rule
//
// For any constructed state of a cache entry's .bin and .meta files (both present and consistent, one missing, sizes
// mismatched, or .meta undecodable), a request for that Artifact_Path is served from the cache without an upstream call
// if and only if both files exist, .meta decodes, and the recorded size equals the .bin file's size; an invalid entry's
// files are both removed.
//
// Each iteration writes, into a fresh Cache_Dir, the files of the key of artifactTarget: a .bin of 0 to 40 bytes or none,
// and a .meta that is absent, one of six undecodable texts (garbage, empty, cut short, a JSON array, a size written as
// text, a size that is a JSON object), or a record whose size is the size of the .bin plus an offset from -3 to 3 (zero is
// the consistent case), or a record with no size field. A second, valid entry of another key is written as well. The model
// is written here: a hit when the .bin exists, the .meta exists, it decodes, and the recorded size (0 when the field is
// absent) is the size of the .bin. On a hit the check is status 200, the body of the .bin, the recorded Content-Type, and no
// registry request. On a miss the registry answers 503, so that nothing is stored, and the check is one registry request,
// the status 503, no file of the key left in the directory (both are removed) and the other entry untouched. Counters fail the
// run unless hits, and misses of each of the three kinds (a missing file, a size mismatch, an undecodable record) were each
// drawn.
//
// **Validates: Requirements 28.3, 28.4**

func TestProp50CacheValidity(t *testing.T) {
	rig := newPkgRig(t)
	key := cacheKey(artifactTarget)
	bad := []string{"garbage", "", `{"status":200,"contentT`, `[5]`, `{"status":200,"contentType":"x","size":"5"}`, `{"status":200,"contentType":"x","size":{}}`}
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		hasBin := rapid.Bool().Draw(rt, "bin present")
		binSize := rapid.OneOf(rapid.Just(0), rapid.IntRange(0, 40)).Draw(rt, "bin size")
		metaKind := rapid.SampledFrom([]string{"absent", "undecodable", "sized", "sized", "no size"}).Draw(rt, "meta")
		bin := artifactBody(binSize)

		hit := false
		var metaText string
		switch metaKind {
		case "undecodable":
			metaText = rapid.SampledFrom(bad).Draw(rt, "undecodable")
		case "sized":
			offset := rapid.IntRange(-3, 3).Draw(rt, "offset")
			metaText = `{"status":200,"contentType":"application/x-test","size":` + itoa(binSize+offset) + `}`
			hit = hasBin && offset == 0
			if hasBin && offset != 0 {
				seen["mismatch"]++
			}
		case "no size":
			metaText = `{"status":200,"contentType":"application/x-test"}`
			hit = hasBin && binSize == 0
			if hasBin && binSize != 0 {
				seen["mismatch"]++
			}
		}
		if metaKind == "undecodable" && hasBin {
			seen["undecodable"]++
		}
		if !hasBin || metaKind == "absent" {
			seen["missing"]++
		}
		if hit {
			seen["hit"]++
		}

		h, handler := rig.fresh(t, withPkgCache(1<<20))
		dir := h.Config.PkgCacheDir
		if err := os.MkdirAll(dir, 0o700); err != nil {
			rt.Fatal(err)
		}
		write := func(name string, data []byte) {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
				rt.Fatal(err)
			}
		}
		if hasBin {
			write(key+".bin", bin)
		}
		if metaKind != "absent" {
			write(key+".meta", []byte(metaText))
		}
		other := key64('e')
		write(other+".bin", []byte("keep"))
		write(other+".meta", []byte(`{"status":200,"contentType":"t","size":4}`))

		rig.Mock.Respond(503, "unavailable")
		res := pkgGet(t, handler, artifactTarget)
		if hit {
			if res.Code != 200 || !bytes.Equal(res.Body.Bytes(), bin) || res.Header().Get("Content-Type") != "application/x-test" || rig.Mock.Count() != 0 {
				rt.Fatalf("bin %v/%d, meta %s %q: want a hit; status %d, %d bytes, registry requests %d", hasBin, binSize, metaKind, metaText, res.Code, res.Body.Len(), rig.Mock.Count())
			}
			return
		}
		if res.Code != 503 || rig.Mock.Count() != 1 {
			rt.Fatalf("bin %v/%d, meta %s %q: want a miss; status %d, registry requests %d", hasBin, binSize, metaKind, metaText, res.Code, rig.Mock.Count())
		}
		for _, n := range cacheNames(t, dir) {
			if n != other+".bin" && n != other+".meta" {
				rt.Fatalf("bin %v/%d, meta %s %q: %s was not removed", hasBin, binSize, metaKind, metaText, n)
			}
		}
		if got, err := os.ReadFile(filepath.Join(dir, other+".bin")); err != nil || string(got) != "keep" {
			rt.Fatalf("the other entry was touched: %q %v", got, err)
		}
	})
	for _, k := range []string{"hit", "missing", "mismatch", "undecodable"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q case", k)
		}
	}
}
