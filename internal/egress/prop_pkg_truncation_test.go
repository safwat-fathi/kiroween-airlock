package egress

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 48: Truncated or disconnected artifact transfers leave no cache artifact
//
// For any artifact body length from 1 to 1,048,576 bytes, when a Mock_Upstream announces the full length but sends only
// a strict prefix before closing, or when the guest disconnects at any offset within the body, the affected transfer
// ends in a guest-visible transfer error, and the Cache_Dir holds no .bin, .meta or .tmp file for that key afterward.
//
// Each iteration draws a length from 1 to 1,048,576 (the two ends are drawn on their own) and one of two ways to fail.
// Truncation: the registry announces the length and sends a strict prefix (0 to length-1 bytes, the ends included) and
// closes the connection; the Handler is served through a recorder, and the check is that the guest connection was
// aborted, so that no short body can pass for a whole one, and that the Cache_Dir is empty. Disconnect: the registry sends a prefix of 1 to
// length-1 bytes and then waits for its own request to be cancelled; the guest is a raw TCP connection that sends the
// request, waits until the registry has sent the prefix, and closes. The check is that the Cache_Dir becomes empty and
// stays empty, and that the registry request ended, which shows that the Handler stopped reading for the guest that left.
// A length of 1 cannot be cut by a guest, so a disconnect with that length is a truncation of 0 bytes. Counters fail the run
// unless both ways, a length of 1 and a length of 1,048,576 were each drawn.
//
// **Validates: Requirements 27.3, 27.7, 27.8**

func TestProp48ArtifactTruncation(t *testing.T) {
	rig := newPkgRig(t)
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		length := rapid.OneOf(rapid.IntRange(1, 1<<20), rapid.SampledFrom([]int{1, 2, 1 << 20})).Draw(rt, "length")
		way := rapid.SampledFrom([]string{"truncate", "disconnect"}).Draw(rt, "way")
		if length < 2 {
			way = "truncate"
		}
		seen[way]++
		if length == 1 {
			seen["length 1"]++
		}
		if length == 1<<20 {
			seen["length max"]++
		}
		body := artifactBody(length)
		h, handler := rig.fresh(t, withPkgCache(8<<20))

		if way == "truncate" {
			sent := rapid.OneOf(rapid.IntRange(0, length-1), rapid.SampledFrom([]int{0, length - 1})).Draw(rt, "sent")
			cutBody(rig, body, length, sent)
			res := pkgGet(t, handler, artifactTarget)
			if !res.Aborted {
				rt.Fatalf("length %d, sent %d: the guest connection was not aborted (status %d, %d bytes)", length, sent, res.Code, res.Body.Len())
			}
			if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
				rt.Fatalf("length %d, sent %d: cache directory holds %v", length, sent, names)
			}
			return
		}

		offset := rapid.IntRange(1, length-1).Draw(rt, "offset")
		sentOffset := make(chan struct{}, 1)
		ended := make(chan struct{}, 1)
		rig.Mock.SetHandler(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", itoa(length))
			w.WriteHeader(200)
			_, _ = w.Write(body[:offset])
			w.(http.Flusher).Flush()
			sentOffset <- struct{}{}
			<-r.Context().Done()
			ended <- struct{}{}
		})
		srv := serveOverHTTP(t, handler)
		conn, err := net.Dial("tcp", srv.Addr())
		if err != nil {
			rt.Fatal(err)
		}
		if _, err := fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: guest\r\n\r\n", artifactTarget); err != nil {
			rt.Fatal(err)
		}
		<-sentOffset
		// Read what arrives for a moment, as a guest does, and then leave.
		_ = conn.SetReadDeadline(deadlineSoon())
		_, _ = io.CopyN(io.Discard, conn, 1)
		_ = conn.Close()
		<-ended
		waitFor(t, "an empty cache directory", func() bool { return len(cacheNames(t, h.Config.PkgCacheDir)) == 0 })
		if names := cacheNames(t, h.Config.PkgCacheDir); len(names) != 0 {
			rt.Fatalf("length %d, left at %d: cache directory holds %v", length, offset, names)
		}
	})
	for _, k := range []string{"truncate", "disconnect", "length 1", "length max"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q case", k)
		}
	}
}
