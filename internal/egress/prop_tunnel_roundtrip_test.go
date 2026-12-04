package egress

import (
	"bufio"
	"bytes"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Feature: egress, Property 13: Tunnel half-close round trip
//
// For any byte sequence of 0 to 65,536 bytes that a client writes into an established CONNECT tunnel before it closes
// its write side, an echoing Mock_Upstream returns the same bytes, and the client reads them completely before the
// tunnel closes.
//
// The Handler and the server are built once. Each iteration opens a new connection, sends CONNECT, checks the 200
// line, writes the bytes in chunks of a drawn size while another goroutine reads, half-closes, and then reads to the
// end of the stream. The echo upstream answers only after it has seen the end of the client's stream, so a tunnel that
// closed both sides at the first end of stream would lose the reply. Every read and write has a deadline. Lengths
// include 0, 1, the buffer sizes around 4,096 and 32,768, and 65,536 itself, and the bytes are drawn from a seeded
// generator so a failure reproduces from the seed that rapid prints.
//
// Two things keep the property from passing for the wrong reason: a counter fails the run when no empty sequence and
// no sequence of the maximum length was drawn, and the control shows that a tunnel to an upstream that does not echo
// returns nothing, so the equality is not met by a Handler that echoes by itself.
//
// **Validates: Requirements 9.7**

const p13MaxLen = 65536

func TestProp13TunnelHalfCloseRoundTrip(t *testing.T) {
	h := newEgressTestConfig(t, testPermit(t))
	up := newRawUpstream(t, rawEcho)
	rec := useDial(t, map[string]string{"tunnel.test.example:443": up.Addr()})
	srv := serveOverHTTP(t, h.Handler())

	roundTrip := func(fail func(string, ...any), data []byte, chunk int) {
		conn := srv.RawConn(t)
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		if _, err := io.WriteString(conn, "CONNECT tunnel.test.example:443 HTTP/1.1\r\nHost: tunnel.test.example:443\r\n\r\n"); err != nil {
			fail("write CONNECT: %v", err)
			return
		}
		br := bufio.NewReader(conn)
		status, err := br.ReadString('\n')
		if err != nil || status != "HTTP/1.1 200 Connection Established\r\n" {
			fail("status line %q, %v", status, err)
			return
		}
		if blank, err := br.ReadString('\n'); err != nil || blank != "\r\n" {
			fail("line after the status %q, %v", blank, err)
			return
		}

		writeErr := make(chan error, 1)
		go func() {
			var err error
			for off := 0; off < len(data) && err == nil; off += chunk {
				end := min(off+chunk, len(data))
				_, err = conn.Write(data[off:end])
			}
			if err == nil {
				err = conn.(*net.TCPConn).CloseWrite()
			}
			writeErr <- err
		}()

		got, err := io.ReadAll(br)
		if err != nil {
			fail("read the echo (%d bytes sent): %v", len(data), err)
			return
		}
		if err := <-writeErr; err != nil {
			fail("write the payload: %v", err)
			return
		}
		if !bytes.Equal(got, data) {
			fail("echo differs: sent %d bytes, got %d", len(data), len(got))
		}
		_ = conn.Close()
	}

	lengths := []int{0, 1, 2, 4095, 4096, 4097, 32767, 32768, 32769, 65535, 65536}
	seenEmpty, seenMax := 0, 0
	run := func(fail func(string, ...any), n int, seed int64, chunk int) {
		if n == 0 {
			seenEmpty++
		}
		if n == p13MaxLen {
			seenMax++
		}
		data := make([]byte, n)
		rand.New(rand.NewSource(seed)).Read(data)
		roundTrip(fail, data, chunk)
	}

	// The fixed lengths run on every run.
	for _, n := range lengths {
		run(func(f string, a ...any) { t.Fatalf("length %d: "+f, append([]any{n}, a...)...) }, n, int64(n)+1, 1<<20)
	}

	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.OneOf(rapid.SampledFrom(lengths), rapid.IntRange(0, p13MaxLen)).Draw(rt, "length")
		seed := rapid.Int64().Draw(rt, "seed")
		chunk := rapid.OneOf(rapid.SampledFrom([]int{1, 7, 512, 4096, 65536}), rapid.IntRange(1, p13MaxLen)).Draw(rt, "chunk")
		run(func(f string, a ...any) { rt.Fatalf(f, a...) }, n, seed, chunk)
	})
	if seenEmpty == 0 || seenMax == 0 {
		vacuous(t, "vacuous run: empty sequences %d, maximum-length sequences %d", seenEmpty, seenMax)
	}
	if rec.Count() < len(lengths) || up.Conns() != rec.Count() {
		t.Fatalf("dials %d, upstream connections %d", rec.Count(), up.Conns())
	}
	if h.Events.Len() != 0 {
		t.Fatalf("events %+v, want none", h.Events.Events())
	}

	// The control: an upstream that reads the bytes and sends nothing back returns nothing, so the equality above is
	// not met by a Handler that echoes on its own.
	silent := newRawUpstream(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
	useDial(t, map[string]string{"tunnel.test.example:443": silent.Addr()})
	conn := srv.RawConn(t)
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(conn, "CONNECT tunnel.test.example:443 HTTP/1.1\r\nHost: x\r\n\r\n")
	br := bufio.NewReader(conn)
	if line, _ := br.ReadString('\n'); line != "HTTP/1.1 200 Connection Established\r\n" {
		t.Fatalf("control: status line %q", line)
	}
	_, _ = br.ReadString('\n')
	_, _ = conn.Write([]byte("payload"))
	_ = conn.(*net.TCPConn).CloseWrite()
	if got, err := io.ReadAll(br); err != nil || len(got) != 0 {
		t.Fatalf("control: the silent upstream returned %q, %v; want nothing", got, err)
	}
}
