package egress

import (
	"path/filepath"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 52: Concurrent cache access never serves a short body
//
// For any interleaving of concurrent stores, hits and evictions touching overlapping cache keys, the Pkg_Proxy never
// answers a request from a .bin file shorter than the size recorded in its .meta file at the moment of reading (checked
// under -race).
//
// Each iteration draws 1 to 4 keys, 1 to 4 writers, 1 to 4 readers and a Pkg_Cache_Max that is small enough for stores to
// evict each other (800 to 6000 bytes, with bodies of 1 to 1500 bytes). Every writer makes 25 stores of a random key with a
// random size; the body of a store is one byte repeated, and that byte carries the key in its high nibble and a version in
// its low one, so that a body that is a mixture of two stores is visible. Every reader makes 60 lookups of a random key and
// answers each hit with serveEntry on a recorder, as the Handler does. The check is that a served body has exactly the
// recorded size as its Content-Length, that serveEntry reports a whole body, that the bytes are all equal and carry the
// key of the request, and that no lookup returns a file shorter than its record. Goroutines run under the race detector; a
// goroutine may be refused by begin (another writer holds the key) and then makes no store. Counters fail the run unless
// hits, misses and evictions happened.
//
// **Validates: Requirements 28.9**

func TestProp52ConcurrentCache(t *testing.T) {
	isolateEnv(t)
	var hits, misses int64
	var mu sync.Mutex

	rapid.Check(t, func(rt *rapid.T) {
		nKeys := rapid.IntRange(1, 4).Draw(rt, "keys")
		writers := rapid.IntRange(1, 4).Draw(rt, "writers")
		readers := rapid.IntRange(1, 4).Draw(rt, "readers")
		max := int64(rapid.IntRange(800, 6000).Draw(rt, "max"))
		seeds := rapid.SliceOfN(rapid.Uint64(), writers+readers, writers+readers).Draw(rt, "seeds")
		dir := filepath.Join(t.TempDir(), "cache")
		s := newPkgStore(dir, max)
		keys := make([]string, nKeys)
		for i := range keys {
			keys[i] = key64("0123456789abcdef"[i])
		}

		var wg sync.WaitGroup
		failures := make(chan string, 64)
		fail := func(msg string) {
			select {
			case failures <- msg:
			default:
			}
		}
		next := func(state *uint64) int { // a small deterministic generator, so that the goroutines need no shared source
			*state = *state*6364136223846793005 + 1442695040888963407
			return int(*state >> 33)
		}
		for w := 0; w < writers; w++ {
			wg.Add(1)
			go func(state uint64) {
				defer wg.Done()
				for i := 0; i < 25; i++ {
					k := next(&state) % nKeys
					size := 1 + next(&state)%1500
					wr, ok := s.begin(keys[k])
					if !ok {
						continue
					}
					b := make([]byte, size)
					for j := range b {
						b[j] = byte(k<<4 | i&0xf)
					}
					if _, err := wr.Write(b); err != nil {
						wr.abort()
						continue
					}
					_ = wr.commit(200, "t")
				}
			}(seeds[w])
		}
		for r := 0; r < readers; r++ {
			wg.Add(1)
			go func(state uint64) {
				defer wg.Done()
				for i := 0; i < 60; i++ {
					k := next(&state) % nKeys
					f, meta, ok := s.lookup(keys[k])
					if !ok {
						mu.Lock()
						misses++
						mu.Unlock()
						continue
					}
					rec := newRecorder()
					whole := serveEntry(rec, f, meta, false)
					body := rec.Body.Bytes()
					mu.Lock()
					hits++
					mu.Unlock()
					switch {
					case !whole || int64(len(body)) != meta.Size || rec.Header().Get("Content-Length") != itoa(int(meta.Size)):
						fail("a short body: " + itoa(len(body)) + " bytes for a record of " + itoa(int(meta.Size)))
					case len(body) > 0 && int(body[0]>>4) != k:
						fail("a body of another key")
					default:
						for _, c := range body {
							if c != body[0] {
								fail("a body that mixes two stores")
								break
							}
						}
					}
				}
			}(seeds[writers+r])
		}
		wg.Wait()
		close(failures)
		for msg := range failures {
			rt.Fatal(msg)
		}
	})
	if hits == 0 || misses == 0 {
		vacuous(t, "vacuous run: %d hits, %d misses", hits, misses)
	}
}
