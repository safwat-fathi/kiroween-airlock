package egress

import (
	"io"
	"net/http"
	"strconv"
)

// This file holds the artifact path of the Pkg_Proxy (Requirement 27): the body is streamed to the guest and, for a
// 200 answer to a GET, written to a temporary file in the same pass. A body that is cut off is never delivered as a
// whole one, and a cache failure never changes what the guest receives.

// serveArtifact relays an Artifact_Path response and stores it when it may (Requirement 27). A hit is answered before
// this function is reached. The upstream status and the headers that pkgRelayHeaders names reach the guest, with the
// announced Content-Length when there is one. Stored: a 200 to a GET, when the cache is on, the announced length is
// not over maxPkgCacheBytes, and this download is the one writer of its key.
func (p *pkgProxy) serveArtifact(w http.ResponseWriter, r *http.Request, req pkgRequest, resp *http.Response, head bool) {
	relayHeaders(w, resp)
	announced := resp.ContentLength
	if announced >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(announced, 10))
	}

	var store *pkgWriter
	if !head && resp.StatusCode == http.StatusOK && announced <= maxPkgCacheBytes {
		if wr, ok := p.store.begin(cacheKey(req.path)); ok {
			store = wr
		}
	}
	w.WriteHeader(resp.StatusCode)
	if head {
		return
	}

	// cut reports a body that did not arrive whole: the guest connection is aborted, so that it sees a failed transfer
	// and not a short file (Requirement 27.3). No event is emitted: the status is written already, and an event must
	// come before it (Requirement 2.9).
	cut := func() {
		if store != nil {
			store.abort()
		}
		panic(http.ErrAbortHandler)
	}

	buf := make([]byte, 32<<10)
	var total int64
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				// The guest left: nothing is stored (Requirement 27.7).
				if store != nil {
					store.abort()
				}
				return
			}
			total += int64(n)
			if store != nil {
				if total > maxPkgCacheBytes {
					store.abort()
					store = nil
				} else if _, err := store.Write(buf[:n]); err != nil {
					store.abort()
					store = nil
				}
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			if r.Context().Err() != nil {
				if store != nil {
					store.abort()
				}
				return
			}
			cut()
		}
	}
	// A body shorter than the announced length never reaches here: the transport reports it as a read error.
	if store != nil {
		// A failure here leaves nothing stored; the guest has the whole body.
		_ = store.commit(resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}
