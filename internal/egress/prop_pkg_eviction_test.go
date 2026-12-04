package egress

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Feature: egress, Property 51: Cache eviction keeps the total size bounded and evicts the oldest first
//
// For any sequence of 1 to 40 stores with body sizes from 1 to 4,096 bytes and a Pkg_Cache_Max from 1 to 16,384, the
// total cache size never exceeds Pkg_Cache_Max immediately after a store, never exceeds the Evict_Target after an
// eviction runs, and every entry an eviction removes is among the oldest remaining entries by the stated tie-break (.meta
// modification time, then Cache_Key).
//
// Each iteration uses a real directory and a store with a drawn Pkg_Cache_Max, and makes 1 to 40 stores of distinct keys
// (a key is 32 copies of a drawn two-digit hex string, so the order of the names is not the order of the stores) with drawn
// body sizes. Before each store the .meta file of every entry already there gets a drawn modification time, one of six
// seconds in 2023, so that ties happen and the order of the stores is not the order of the times; the new entry is always
// the newest, as its time is the real one. The model is written here from the requirements: the entries after the store are
// those before it and the new one; when the total size of their .bin and .meta files is above Pkg_Cache_Max, entries are
// removed oldest first, by .meta time and then by key, with the .meta size taken from the text of the record, each time
// the total is still above the Evict_Target (Pkg_Cache_Max times 9 divided by 10, integer division), and the new entry is
// the last to go. The check is that the files in the directory are exactly the model's, that the total never exceeds
// Pkg_Cache_Max after a store, that it does not exceed the Evict_Target after an eviction, and that no .tmp file is left.
// Counters fail the run unless stores with no eviction, stores with an eviction, an eviction of several entries and a store
// whose own entry was evicted were each drawn.
//
// **Validates: Requirements 28.5, 28.6, 28.8**

func TestProp51Eviction(t *testing.T) {
	isolateEnv(t)
	seen := map[string]int{}

	type ent struct {
		key       string
		bin, meta int64
		mtime     int // seconds after the base time; the new entry has the largest value
	}

	rapid.Check(t, func(rt *rapid.T) {
		max := int64(rapid.OneOf(rapid.IntRange(1, 16384), rapid.IntRange(1, 600)).Draw(rt, "max"))
		n := rapid.IntRange(1, 40).Draw(rt, "stores")
		ids := rapid.SliceOfNDistinct(rapid.IntRange(0, 255), n, n, func(i int) int { return i }).Draw(rt, "keys")
		dir := filepath.Join(t.TempDir(), "cache")
		s := newPkgStore(dir, max)
		base := time.Date(2023, 1, 1, 0, 0, 0, 0, time.UTC)

		var live []ent
		for i := 0; i < n; i++ {
			key := strings.Repeat(string("0123456789abcdef"[ids[i]/16])+string("0123456789abcdef"[ids[i]%16]), 32)
			size := rapid.IntRange(1, 4096).Draw(rt, "size")
			for j := range live {
				live[j].mtime = rapid.IntRange(0, 5).Draw(rt, "mtime")
				at := base.Add(time.Duration(live[j].mtime) * time.Second)
				if err := os.Chtimes(filepath.Join(dir, live[j].key+".meta"), at, at); err != nil {
					rt.Fatal(err)
				}
			}

			w, ok := s.begin(key)
			if !ok {
				rt.Fatalf("begin(%s) refused", key)
			}
			if _, err := w.Write(artifactBody(size)); err != nil {
				rt.Fatal(err)
			}
			if err := w.commit(200, "t"); err != nil {
				rt.Fatal(err)
			}
			metaSize := int64(len(`{"status":200,"contentType":"t","size":`) + len(itoa(size)) + len(`}`))
			model := append(append([]ent(nil), live...), ent{key: key, bin: int64(size), meta: metaSize, mtime: 1 << 20})
			var total int64
			for _, e := range model {
				total += e.bin + e.meta
			}
			evicted := 0
			if total > max {
				sort.Slice(model, func(a, b int) bool {
					if model[a].mtime != model[b].mtime {
						return model[a].mtime < model[b].mtime
					}
					return model[a].key < model[b].key
				})
				target := max * 9 / 10
				for len(model) > 0 && total > target {
					total -= model[0].bin + model[0].meta
					model = model[1:]
					evicted++
				}
				seen["evicting store"]++
				if evicted > 1 {
					seen["several evicted"]++
				}
				if len(model) == 0 || model[len(model)-1].key != key {
					seen["own entry evicted"]++ // the new entry has the largest time, so it can go only when all others have
				}
			} else {
				seen["quiet store"]++
			}

			// The files of the directory against the model.
			want := map[string]bool{}
			for _, e := range model {
				want[e.key+".bin"], want[e.key+".meta"] = true, true
			}
			var onDisk int64
			for _, name := range cacheNames(t, dir) {
				if !want[name] {
					rt.Fatalf("store %d (max %d): %s is in the directory and not in the model %v", i, max, short([]string{name}), want)
				}
				delete(want, name)
				info, err := os.Stat(filepath.Join(dir, name))
				if err != nil {
					rt.Fatal(err)
				}
				onDisk += info.Size()
			}
			if len(want) != 0 {
				rt.Fatalf("store %d (max %d): the model keeps %d files that are gone", i, max, len(want))
			}
			if onDisk > max {
				rt.Fatalf("store %d: total %d is over Pkg_Cache_Max %d", i, onDisk, max)
			}
			if evicted > 0 && onDisk > max*9/10 {
				rt.Fatalf("store %d: total %d is over the Evict_Target %d after an eviction", i, onDisk, max*9/10)
			}
			live = live[:0]
			for _, e := range model {
				live = append(live, e)
			}
		}
	})
	for _, k := range []string{"quiet store", "evicting store", "several evicted", "own entry evicted"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q", k)
		}
	}
}
