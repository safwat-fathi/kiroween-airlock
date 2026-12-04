package egress

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests of pkgstream.go and of the cache wiring of pkgproxy.go (Requirement 27, and Requirement 28 as a request sees it).

const artifactTarget = "/pkg/files-pypi/packages/ab/cd/pkg-1.0.whl"

// artifactBody returns n bytes that are not all one value, so that a body that is shifted or cut is not equal.
func artifactBody(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*7 + i/251)
	}
	return b
}

// serveBody makes the mock answer every request with body and a content type.
func serveBody(rig *pkgRig, body []byte, contentType string) {
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Length", itoa(len(body)))
		w.WriteHeader(200)
		if r.Method != "HEAD" {
			_, _ = w.Write(body)
		}
	})
}

// cutBody makes the mock announce announced bytes, send the first sent bytes of body and close the connection.
func cutBody(rig *pkgRig, body []byte, announced, sent int) {
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: " + itoa(announced) + "\r\n\r\n")
		_, _ = buf.Write(body[:sent])
		_ = buf.Flush()
	})
}

// TestPkgArtifactMissThenHit shows Requirements 27.1, 27.4 and 28.3: the first request streams the body from the registry
// and stores it, and later requests, a HEAD among them, are answered from disk with no registry connection.
func TestPkgArtifactMissThenHit(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgCache(1<<20))
	body := artifactBody(100_000)
	serveBody(rig, body, "application/zip")

	res := pkgGet(t, handler, artifactTarget)
	if res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) || res.Header().Get("Content-Type") != "application/zip" || res.Header().Get("Content-Length") != "100000" {
		t.Fatalf("miss: status %d, %d body bytes, headers %v", res.Code, res.Body.Len(), res.Header())
	}
	names := cacheNames(t, h.Config.PkgCacheDir)
	key := cacheKey(artifactTarget)
	if len(names) != 2 || names[0] != key+".bin" || names[1] != key+".meta" {
		t.Fatalf("cache files %v, want %s.bin and %s.meta", names, key, key)
	}
	if rig.Mock.Count() != 1 {
		t.Fatalf("registry requests %d, want 1", rig.Mock.Count())
	}
	meta, _ := os.ReadFile(filepath.Join(h.Config.PkgCacheDir, key+".meta"))
	if string(meta) != `{"status":200,"contentType":"application/zip","size":100000}` {
		t.Errorf("record %s", meta)
	}

	rig.Mock.Reset()
	rig.Dial.Reset()
	for i := 0; i < 3; i++ {
		hit := pkgGet(t, handler, artifactTarget)
		if hit.Code != 200 || !bytes.Equal(hit.Body.Bytes(), body) || hit.Header().Get("Content-Type") != "application/zip" || hit.Header().Get("Content-Length") != "100000" {
			t.Fatalf("hit %d: status %d, %d body bytes, headers %v", i, hit.Code, hit.Body.Len(), hit.Header())
		}
	}
	head := serve(t, handler, pkgReq(t, "HEAD", artifactTarget))
	if head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != "100000" || head.Header().Get("Content-Type") != "application/zip" {
		t.Errorf("HEAD hit: status %d, body %d bytes, headers %v", head.Code, head.Body.Len(), head.Header())
	}
	if rig.Mock.Count() != 0 || rig.Mock.Conns() != 0 || rig.Dial.Count() != 0 {
		t.Errorf("a hit opened an upstream connection: requests %d, connections %d, dials %d", rig.Mock.Count(), rig.Mock.Conns(), rig.Dial.Count())
	}
	if h.Events.Len() != 0 {
		t.Errorf("events %+v", h.Events.Events())
	}

	// A new Handler over the same directory serves the same entry.
	rig2h, handler2 := rig.fresh(t, withPkgCacheDir(h.Config.PkgCacheDir, 1<<20))
	again := pkgGet(t, handler2, artifactTarget)
	if again.Code != 200 || !bytes.Equal(again.Body.Bytes(), body) || rig.Mock.Count() != 0 {
		t.Errorf("a new Handler: status %d, registry requests %d", again.Code, rig.Mock.Count())
	}
	_ = rig2h
}

// TestPkgArtifactHeadMissIsNotStored shows that a HEAD that finds no entry goes to the registry as a HEAD and stores
// nothing, and that metadata is never stored.
func TestPkgArtifactHeadMissIsNotStored(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgCache(1<<20))
	serveBody(rig, artifactBody(5000), "application/zip")
	res := serve(t, handler, pkgReq(t, "HEAD", artifactTarget))
	if res.Code != 200 || res.Body.Len() != 0 || res.Header().Get("Content-Length") != "5000" {
		t.Errorf("status %d, body %d bytes, headers %v", res.Code, res.Body.Len(), res.Header())
	}
	if got, _ := rig.Mock.Last(); got.Method != "HEAD" {
		t.Errorf("registry method %q", got.Method)
	}
	if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
		t.Errorf("a HEAD stored %v", names)
	}
}

// TestPkgArtifactOtherStatusesAreNotStored shows Requirement 27.5: only a 200 to a GET is stored.
func TestPkgArtifactOtherStatusesAreNotStored(t *testing.T) {
	rig := newPkgRig(t)
	for _, status := range []int{201, 204, 206, 400, 401, 403, 404, 410, 429, 500, 503} {
		h, handler := rig.fresh(t, withPkgCache(1<<20))
		body := ""
		if status != 204 {
			body = "status " + itoa(status)
		}
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		})
		res := pkgGet(t, handler, artifactTarget)
		if res.Code != status || res.Body.String() != body {
			t.Errorf("status %d: answered %d with %q", status, res.Code, res.Body.String())
		}
		if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
			t.Errorf("status %d: stored %v", status, names)
		}
		if again := pkgGet(t, handler, artifactTarget); again.Code != status || rig.Mock.Count() != 2 {
			t.Errorf("status %d: the second request was not sent to the registry", status)
		}
	}
}

// TestPkgCacheOff shows Requirement 28.7: with no directory, or a limit of 0 or less, nothing is read or written and every
// request goes to the registry.
func TestPkgCacheOff(t *testing.T) {
	rig := newPkgRig(t)
	dir := filepath.Join(t.TempDir(), "off")
	for name, opts := range map[string][]configOption{
		"default":        nil,
		"zero limit":     {withPkgCacheDir(dir, 0)},
		"negative limit": {withPkgCacheDir(dir, -5)},
		"no directory":   {withPkgCacheDir("", 1<<20)},
	} {
		_, handler := rig.fresh(t, opts...)
		serveBody(rig, artifactBody(1000), "application/zip")
		for i := 0; i < 2; i++ {
			if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || res.Body.Len() != 1000 {
				t.Fatalf("%s: status %d, %d bytes", name, res.Code, res.Body.Len())
			}
		}
		if rig.Mock.Count() != 2 {
			t.Errorf("%s: %d registry requests, want 2", name, rig.Mock.Count())
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the directory was made: %v", err)
	}
}

// TestPkgArtifactSizeCap shows Requirement 27.2 with the cap lowered to 100 bytes: an announced length over the cap
// creates no temporary file, a body that grows past it removes the temporary file and keeps streaming, and a body of exactly
// the cap is stored. In every case the guest gets every byte.
func TestPkgArtifactSizeCap(t *testing.T) {
	withLimit(t, &maxPkgCacheBytes, 100)
	rig := newPkgRig(t)

	// Announced length over the cap: begin is never called, so not even the directory exists.
	h, handler := rig.fresh(t, withPkgCache(1<<20))
	body := artifactBody(101)
	serveBody(rig, body, "application/zip")
	if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) {
		t.Fatalf("announced over the cap: status %d, %d bytes", res.Code, res.Body.Len())
	}
	if _, err := os.Stat(h.Config.PkgCacheDir); !os.IsNotExist(err) {
		t.Errorf("a temporary file or directory was made for an announced length over the cap: %v", err)
	}

	// Exactly the cap: stored.
	h, handler = rig.fresh(t, withPkgCache(1<<20))
	body = artifactBody(100)
	serveBody(rig, body, "application/zip")
	if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) {
		t.Fatalf("at the cap: status %d", res.Code)
	}
	if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 2 {
		t.Errorf("a body of exactly the cap was not stored: %v", names)
	}

	// Unannounced length that grows past the cap, chunk by chunk.
	for _, size := range []int{100, 101, 150, 5000} {
		h, handler = rig.fresh(t, withPkgCache(1<<20))
		body = artifactBody(size)
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(200)
			for off := 0; off < len(body); off += 40 {
				_, _ = w.Write(body[off:min(off+40, len(body))])
				w.(http.Flusher).Flush()
			}
		})
		res := pkgGet(t, handler, artifactTarget)
		if res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) || res.Aborted {
			t.Fatalf("size %d, no length: status %d, %d bytes, aborted %v", size, res.Code, res.Body.Len(), res.Aborted)
		}
		names := cacheNames(t, h.Config.PkgCacheDir)
		if size <= 100 && len(names) != 2 || size > 100 && len(names) != 0 {
			t.Errorf("size %d, no length: cache files %v", size, names)
		}
	}
}

// TestPkgArtifactTruncated shows Requirement 27.3: a body that ends before the announced length, and a body that fails in
// the middle, abort the guest connection and leave no .bin, .meta or .tmp file.
func TestPkgArtifactTruncated(t *testing.T) {
	rig := newPkgRig(t)
	body := artifactBody(10_000)
	for _, sent := range []int{0, 1, 5000, 9999} {
		h, handler := rig.fresh(t, withPkgCache(1<<20))
		cutBody(rig, body, len(body), sent)
		res := pkgGet(t, handler, artifactTarget)
		if !res.Aborted {
			t.Errorf("sent %d of %d: the guest connection was not aborted (status %d, %d bytes)", sent, len(body), res.Code, res.Body.Len())
		}
		if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
			t.Errorf("sent %d: the cache directory holds %v", sent, names)
		}
		if h.Events.Len() != 0 {
			t.Errorf("sent %d: events %+v; the status was written before the failure, so no event can precede it", sent, h.Events.Events())
		}
	}

	// The same with the cache off.
	_, handler := rig.fresh(t)
	cutBody(rig, body, len(body), 5000)
	if res := pkgGet(t, handler, artifactTarget); !res.Aborted {
		t.Error("cache off: the guest connection was not aborted")
	}

	// A guest on a real connection sees a failed transfer and not a short file.
	h, handler := rig.fresh(t, withPkgCache(1<<20))
	cutBody(rig, body, len(body), 5000)
	srv := serveOverHTTP(t, handler)
	resp, err := srv.HTTPClient().Get(srv.URL + artifactTarget)
	if err != nil {
		t.Fatal(err)
	}
	got, readErr := io.ReadAll(resp.Body)
	resp.Body.Close()
	if readErr == nil || len(got) >= len(body) {
		t.Errorf("the guest read %d bytes with error %v; want a transfer error", len(got), readErr)
	}
	if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
		t.Errorf("cache directory holds %v", names)
	}

	// A chunked body that is cut also aborts: no announced length, the connection ends in the middle of a chunk.
	h, handler = rig.fresh(t, withPkgCache(1<<20))
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, _ := w.(http.Hijacker).Hijack()
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n" + strings.Repeat("x", 50))
		_ = buf.Flush()
	})
	if res := pkgGet(t, handler, artifactTarget); !res.Aborted {
		t.Error("chunked and cut: the guest connection was not aborted")
	}
	if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
		t.Errorf("chunked and cut: cache directory holds %v", names)
	}
}

// TestPkgArtifactGuestDisconnect shows Requirement 27.7: a guest that leaves in the middle of the body leaves no file.
func TestPkgArtifactGuestDisconnect(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgCache(1<<22))
	const total = 2 << 20
	release := make(chan struct{})
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", itoa(total))
		w.WriteHeader(200)
		chunk := make([]byte, 64<<10)
		_, _ = w.Write(chunk)
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		for sent := len(chunk); sent < total; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	})
	srv := serveOverHTTP(t, handler)
	ctx, leave := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+artifactTarget, nil)
	resp, err := srv.HTTPClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1024)
	if _, err := io.ReadFull(resp.Body, buf); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the temporary file", func() bool { return countSuffix(cacheNames(t, h.Config.PkgCacheDir), ".tmp") == 1 })
	leave()
	resp.Body.Close()
	close(release)
	waitFor(t, "the cache directory to be empty", func() bool { return len(cacheNames(t, h.Config.PkgCacheDir)) == 0 })
	time.Sleep(100 * time.Millisecond)
	if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
		t.Errorf("after the guest left: %v", names)
	}
}

// TestPkgArtifactCacheFailureStillDelivers shows Requirement 27.6: when the cache cannot be written, the whole body still
// reaches the guest.
func TestPkgArtifactCacheFailureStillDelivers(t *testing.T) {
	isolateEnv(t)
	rig := newPkgRig(t)
	body := artifactBody(300_000)
	serveBody(rig, body, "application/zip")

	// The directory is a file.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, handler := rig.fresh(t, withPkgCacheDir(file, 1<<20))
	if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) {
		t.Errorf("directory is a file: status %d, %d bytes", res.Code, res.Body.Len())
	}
	if b, _ := os.ReadFile(file); string(b) != "x" {
		t.Errorf("the file was changed: %q", b)
	}

	// A temporary file of the key exists already: this download is not the writer, and streams without caching.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, cacheKey(artifactTarget)+".tmp"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, handler = rig.fresh(t, withPkgCacheDir(dir, 1<<20))
	if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) {
		t.Errorf("stale temporary file: status %d, %d bytes", res.Code, res.Body.Len())
	}
	if names := cacheNames(t, dir); len(names) != 1 {
		t.Errorf("stale temporary file: %v", names)
	}

	// A directory that cannot be written to.
	if os.Geteuid() != 0 {
		ro := filepath.Join(t.TempDir(), "ro")
		if err := os.Mkdir(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		_, handler = rig.fresh(t, withPkgCacheDir(ro, 1<<20))
		if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) {
			t.Errorf("read-only directory: status %d, %d bytes", res.Code, res.Body.Len())
		}
		_ = os.Chmod(ro, 0o700)
	}
}

// TestPkgArtifactInvalidEntryIsRefetched shows Requirement 28.4 as a request sees it: an entry whose body is shorter than
// its record is a miss, is removed, and is stored again from the registry.
func TestPkgArtifactInvalidEntryIsRefetched(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgCache(1<<20))
	body := artifactBody(4000)
	serveBody(rig, body, "application/zip")
	pkgGet(t, handler, artifactTarget)
	bin := filepath.Join(h.Config.PkgCacheDir, cacheKey(artifactTarget)+".bin")
	if err := os.WriteFile(bin, body[:100], 0o600); err != nil {
		t.Fatal(err)
	}
	rig.Mock.Reset()
	res := pkgGet(t, handler, artifactTarget)
	if res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) || rig.Mock.Count() != 1 {
		t.Fatalf("status %d, %d bytes, registry requests %d; want the full body from the registry", res.Code, res.Body.Len(), rig.Mock.Count())
	}
	if st, err := os.Stat(bin); err != nil || st.Size() != 4000 {
		t.Errorf("the entry was not stored again: %v %v", st, err)
	}
	rig.Mock.Reset()
	if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || rig.Mock.Count() != 0 {
		t.Errorf("the repaired entry was not a hit")
	}
}

// TestPkgArtifactEvictionStillDelivers shows that an artifact larger than the cache limit is delivered and not kept.
func TestPkgArtifactEvictionStillDelivers(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgCache(500))
	body := artifactBody(4000)
	serveBody(rig, body, "application/zip")
	if res := pkgGet(t, handler, artifactTarget); res.Code != 200 || !bytes.Equal(res.Body.Bytes(), body) {
		t.Fatalf("status %d", res.Code)
	}
	if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
		t.Errorf("an entry over the limit was kept: %v", names)
	}
}

// TestPkgArtifactBothHandlersOneDirectory shows that two downloads of one key at the same time both deliver the whole body and
// store one entry.
func TestPkgArtifactConcurrentSameKey(t *testing.T) {
	rig := newPkgRig(t)
	h, handler := rig.fresh(t, withPkgCache(1<<22))
	body := artifactBody(300_000)
	gate := make(chan struct{})
	rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", itoa(len(body)))
		w.WriteHeader(200)
		_, _ = w.Write(body[:1000])
		w.(http.Flusher).Flush()
		<-gate
		_, _ = w.Write(body[1000:])
	})
	results := make(chan []byte, 2)
	for i := 0; i < 2; i++ {
		go func() {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, pkgReq(t, "GET", artifactTarget))
			results <- rec.Body.Bytes()
		}()
	}
	waitFor(t, "both downloads at the registry", func() bool { return rig.Mock.Count() == 2 })
	close(gate)
	for i := 0; i < 2; i++ {
		if got := <-results; !bytes.Equal(got, body) {
			t.Errorf("download %d delivered %d bytes, want %d", i, len(got), len(body))
		}
	}
	waitFor(t, "the entry", func() bool { return len(cacheNames(t, h.Config.PkgCacheDir)) == 2 })
	if names := cacheNames(t, h.Config.PkgCacheDir); countSuffix(names, ".tmp") != 0 {
		t.Errorf("temporary file left: %v", names)
	}
}
