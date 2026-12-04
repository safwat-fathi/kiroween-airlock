package egress

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"
)

// This file holds the CONNECT branch: admission (Requirement 8) and the tunnel (Requirement 9). The host rules
// are not here. admitHost in hostmatch.go decides them, so CONNECT and plain HTTP cannot drift apart.

const (
	// connectPort is the one port a CONNECT request may name and the one port the Handler dials (Requirement 8.3).
	// It is compared as text, byte for byte, so "0443" and "+443" are refused like any other port.
	connectPort = "443"

	// connectEstablished is the response that starts a Tunnel: the status line and an empty line (Requirement 9.3).
	// The Handler writes it to the hijacked connection itself, so no Content-Length or other header is added.
	connectEstablished = "HTTP/1.1 200 Connection Established\r\n\r\n"
)

// The fixed reasons that the CONNECT branch puts in Event.Detail. They hold no guest text. The refusals of the host
// classifier use the reasonHost* constants of hostmatch.go.
const (
	reasonConnectTarget        = "target is not host:port"
	reasonConnectPortNotNumber = "port is not a decimal number"
	reasonConnectPortNot443    = "port is not 443"
	reasonConnectDialFailed    = "upstream dial failed"
	reasonConnectDialNonPublic = "upstream address is not a public IP"
	reasonConnectNoHijacker    = "response writer cannot be hijacked"
	reasonConnectHijackFailed  = "hijack failed"
)

// newConnectBranch builds the handler for CONNECT requests (Requirements 8 and 9).
//
// The checks run in this order, and the first that refuses decides. Every refusal is a 403 with one Deny_Event
// (component connect, target the request target as the guest wrote it, a fixed reason), no dial and no hijack:
//
//  1. the target is not host:port, which includes a missing port (Requirement 8.2);
//  2. the host is empty (8.2);
//  3. the port is not a decimal number (8.2);
//  4. the port is not 443 (8.3);
//  5. admitHost refuses the host: IP_Literal, Banned_GitHub_Host, not a Connect_Host, or a Registry_Host while the
//     package proxy is on (8.4 to 8.7).
//
// An admitted request is dialled to the lowercase host on port 443 through the dial seam, with the request context,
// before the connection is hijacked (9.1). A failed dial gives 502 and an event on the connection the server still
// owns, and no Tunnel (9.2). A writer that cannot be hijacked, or a failed hijack, closes the upstream connection and
// gives 500 (9.4). Only then does the Handler write the 200 line, hand the upstream any bytes that the server had
// already read from the guest (9.5), and copy both directions (9.3, 9.6).
//
// Nothing in the Tunnel is read, logged or limited: TLS runs end to end between the guest and the upstream, and a
// Tunnel has no idle timeout. It ends when both directions end, or at once when either side fails. The session ends
// it by stopping the VM (Requirement 3, out of scope).
func newConnectBranch(h *handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		target := r.URL.Host
		deny := func(status int, detail string) {
			refuse(w, h.emit, status, Event{
				Component: componentConnect,
				Phase:     h.phase,
				Target:    target,
				Decision:  decisionDeny,
				Detail:    detail,
			})
		}

		host, port, err := net.SplitHostPort(target)
		switch {
		case err != nil:
			deny(http.StatusForbidden, reasonConnectTarget)
			return
		case host == "":
			deny(http.StatusForbidden, reasonHostEmpty)
			return
		case !isDecimalDigits(port):
			deny(http.StatusForbidden, reasonConnectPortNotNumber)
			return
		case port != connectPort:
			deny(http.StatusForbidden, reasonConnectPortNot443)
			return
		}

		// The classifier lowercases its own copy to compare. The dial uses the same lowercase form (Requirement 8.1),
		// so the name that was checked is the name that is dialled.
		host = asciiLower(host)
		if ok, reason := admitHost(host, h.hostSets()); !ok {
			deny(http.StatusForbidden, reason)
			return
		}

		upstream, err := dial(r.Context(), "tcp", net.JoinHostPort(host, connectPort))
		if err != nil {
			detail := reasonConnectDialFailed
			if errors.Is(err, ErrNonPublicIP) {
				detail = reasonConnectDialNonPublic
			}
			deny(http.StatusBadGateway, detail)
			return
		}

		hijacker, ok := w.(http.Hijacker)
		if !ok {
			upstream.Close()
			deny(http.StatusInternalServerError, reasonConnectNoHijacker)
			return
		}
		client, rw, err := hijacker.Hijack()
		if err != nil {
			upstream.Close()
			if errors.Is(err, http.ErrHijacked) {
				// Someone else owns the connection, so no status can be written. The event is still owed.
				emitDeny(h.emit, Event{
					Component: componentConnect,
					Phase:     h.phase,
					Target:    target,
					Detail:    reasonConnectHijackFailed,
				})
				return
			}
			deny(http.StatusInternalServerError, reasonConnectHijackFailed)
			return
		}

		var buffered *bufio.Reader
		if rw != nil {
			buffered = rw.Reader
		}
		serveTunnel(client, buffered, upstream)
	}
}

// serveTunnel runs one Tunnel on a connection that has just been hijacked, and returns when the Tunnel is over. It
// owns client and upstream and closes both before it returns, on every path.
//
// buffered is the reader that holds the bytes the HTTP server had already read from the guest when it was hijacked,
// for example the start of a TLS ClientHello that the guest sent without waiting for the 200 line. It may be nil.
// The bytes go to the upstream before the copy loops start, so none is lost or reordered (Requirement 9.5). Once it
// is drained every later byte comes from client itself.
func serveTunnel(client net.Conn, buffered *bufio.Reader, upstream net.Conn) {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			client.Close()
			upstream.Close()
		})
	}
	defer closeBoth()

	// A server that sets deadlines on its connections leaves them set on a hijacked one (net/http: "It is the
	// caller's responsibility to set or clear those deadlines"). A deadline would cut a long Tunnel.
	if err := client.SetDeadline(time.Time{}); err != nil {
		return
	}
	if _, err := io.WriteString(client, connectEstablished); err != nil {
		return
	}
	if buffered != nil {
		if n := buffered.Buffered(); n > 0 {
			pending, err := buffered.Peek(n)
			if err != nil {
				return
			}
			if _, err := upstream.Write(pending); err != nil {
				return
			}
			if _, err := buffered.Discard(n); err != nil {
				return
			}
		}
	}

	// Each direction ends in one of two ways. A clean end of stream half-closes the other connection and leaves the
	// opposite direction running, so a reply can still arrive (Requirement 9.6). A failure of either side closes
	// both connections, which unblocks the opposite direction at once and leaves no goroutine behind.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if !copyDirection(upstream, client) {
			closeBoth()
		}
	}()
	go func() {
		defer wg.Done()
		if !copyDirection(client, upstream) {
			closeBoth()
		}
	}()
	wg.Wait()
}

// copyDirection copies src to dst until src reaches end of stream, and then closes the write side of dst. It reports
// true for a clean end of stream and false when a read or a write failed. It never closes src.
func copyDirection(dst, src net.Conn) (clean bool) {
	if _, err := io.Copy(dst, src); err != nil {
		return false
	}
	closeWriteSide(dst)
	return true
}

// closeWriteSide tells the peer of c that no more bytes will come, and keeps c open for reading. A connection that
// cannot half-close (and one whose half-close fails) is closed whole, so the peer still sees the end of the stream.
func closeWriteSide(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		if err := cw.CloseWrite(); err == nil {
			return
		}
	}
	c.Close()
}
