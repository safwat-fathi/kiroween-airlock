package egress

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Tests for the address rules and for SafeDial (Requirements 5.1 to 5.6, 6.1 to 6.4 and 6.7).
//
// Nothing here reaches a real host. Every listener is on 127.0.0.1. The DNS responder below is the only name
// server the resolver ever talks to. A candidate that the Control hook accepts is stopped inside the hook, before
// the dialer calls connect, so no packet leaves the machine even for a public address such as 1.1.1.1.

// ---------------------------------------------------------------------------------------------------------------
// Address boundary tables (Requirements 6.1, 6.2, 6.7)
// ---------------------------------------------------------------------------------------------------------------

// dialTestRange is one row of the boundary table: a CIDR of Requirement 6.1 or 6.2 and the four addresses around it.
// The first and the last address of the range are always non-public. before and after are the addresses just
// outside the range; an empty string means the range touches the bottom or the top of the address space. beforeOK
// and afterOK are the expected isPublicIP results of those two addresses. They are false only where the neighbour
// lies in another listed range.
//
// The strings are written by hand from the requirement text, not derived from nonPublicPrefixes, so the table does
// not repeat a slip in dial.go. TestIsPublicIPBoundaryTableIsConsistent checks the table against itself.
type dialTestRange struct {
	cidr     string
	first    string
	last     string
	before   string
	after    string
	beforeOK bool
	afterOK  bool
}

var dialTestRanges = []dialTestRange{
	// IPv4 (Requirement 6.1).
	{"0.0.0.0/8", "0.0.0.0", "0.255.255.255", "", "1.0.0.0", false, true},
	{"10.0.0.0/8", "10.0.0.0", "10.255.255.255", "9.255.255.255", "11.0.0.0", true, true},
	{"100.64.0.0/10", "100.64.0.0", "100.127.255.255", "100.63.255.255", "100.128.0.0", true, true},
	{"127.0.0.0/8", "127.0.0.0", "127.255.255.255", "126.255.255.255", "128.0.0.0", true, true},
	{"169.254.0.0/16", "169.254.0.0", "169.254.255.255", "169.253.255.255", "169.255.0.0", true, true},
	{"172.16.0.0/12", "172.16.0.0", "172.31.255.255", "172.15.255.255", "172.32.0.0", true, true},
	{"192.0.0.0/24", "192.0.0.0", "192.0.0.255", "191.255.255.255", "192.0.1.0", true, true},
	{"192.0.2.0/24", "192.0.2.0", "192.0.2.255", "192.0.1.255", "192.0.3.0", true, true},
	{"192.168.0.0/16", "192.168.0.0", "192.168.255.255", "192.167.255.255", "192.169.0.0", true, true},
	{"198.18.0.0/15", "198.18.0.0", "198.19.255.255", "198.17.255.255", "198.20.0.0", true, true},
	{"198.51.100.0/24", "198.51.100.0", "198.51.100.255", "198.51.99.255", "198.51.101.0", true, true},
	{"203.0.113.0/24", "203.0.113.0", "203.0.113.255", "203.0.112.255", "203.0.114.0", true, true},
	{"224.0.0.0/4", "224.0.0.0", "239.255.255.255", "223.255.255.255", "240.0.0.0", true, false},
	{"240.0.0.0/4", "240.0.0.0", "255.255.255.255", "239.255.255.255", "", false, false},
	{"255.255.255.255/32", "255.255.255.255", "255.255.255.255", "255.255.255.254", "", false, false},

	// IPv6 (Requirement 6.2).
	{"::/128", "::", "::", "", "::1", false, false},
	{"::1/128", "::1", "::1", "::", "::2", false, true},
	{"fc00::/7", "fc00::", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe00::", true, true},
	{"fe80::/10", "fe80::", "febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fec0::", true, true},
	{"ff00::/8", "ff00::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "", true, false},
	{"::ffff:0:0/96", "::ffff:0:0", "::ffff:ffff:ffff", "::fffe:ffff:ffff", "::1:0:0:0", true, true},
	{"64:ff9b::/96", "64:ff9b::", "64:ff9b::ffff:ffff", "64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", "64:ff9b::1:0:0", true, true},
	{"2001::/32", "2001::", "2001:0:ffff:ffff:ffff:ffff:ffff:ffff", "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:1::", true, true},
	{"2002::/16", "2002::", "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "2003::", true, true},
	{"100::/64", "100::", "100::ffff:ffff:ffff:ffff", "ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "100:0:0:1::", true, true},
}

// dialTestAddr parses s as an address, or fails the test.
func dialTestAddr(t testing.TB, s string) netip.Addr {
	t.Helper()
	a, err := netip.ParseAddr(s)
	if err != nil {
		t.Fatalf("ParseAddr(%q): %v", s, err)
	}
	return a
}

// TestIsPublicIPBoundaryTable checks, for every CIDR of Requirements 6.1 and 6.2, the first and the last address of
// the range (never public) and the address before and the address after (public unless another listed range holds
// it). A range that is too narrow, too wide or shifted turns at least one row red.
func TestIsPublicIPBoundaryTable(t *testing.T) {
	check := func(cidr, label, s string, want bool) {
		t.Helper()
		if s == "" {
			return
		}
		if got := isPublicIP(dialTestAddr(t, s)); got != want {
			t.Errorf("%s %s %s: isPublicIP = %v, want %v", cidr, label, s, got, want)
		}
	}
	for _, r := range dialTestRanges {
		check(r.cidr, "first", r.first, false)
		check(r.cidr, "last", r.last, false)
		check(r.cidr, "before", r.before, r.beforeOK)
		check(r.cidr, "after", r.after, r.afterOK)
	}
}

// TestIsPublicIPBoundaryTableIsConsistent keeps the table honest, so that TestIsPublicIPBoundaryTable cannot pass
// because a row holds a typo. Each first and last address lies in its CIDR, each before and after address lies
// outside it and next to it, and the CIDRs are exactly the 25 ranges of Requirements 6.1 and 6.2 that dial.go lists.
func TestIsPublicIPBoundaryTableIsConsistent(t *testing.T) {
	seen := make(map[netip.Prefix]bool, len(dialTestRanges))
	for _, r := range dialTestRanges {
		p, err := netip.ParsePrefix(r.cidr)
		if err != nil {
			t.Errorf("ParsePrefix(%q): %v", r.cidr, err)
			continue
		}
		if seen[p] {
			t.Errorf("%s appears twice in the table", r.cidr)
		}
		seen[p] = true

		first, last := dialTestAddr(t, r.first), dialTestAddr(t, r.last)
		if !p.Contains(first) {
			t.Errorf("%s: first %s is outside the range", r.cidr, r.first)
		}
		if !p.Contains(last) {
			t.Errorf("%s: last %s is outside the range", r.cidr, r.last)
		}
		if p.Masked().Addr() != first {
			t.Errorf("%s: first %s is not the lowest address of the range", r.cidr, r.first)
		}

		// Prev and Next return the zero Addr at the ends of the address space.
		wantBefore, wantAfter := netip.Addr{}, netip.Addr{}
		if r.before != "" {
			wantBefore = dialTestAddr(t, r.before)
			if p.Contains(wantBefore) {
				t.Errorf("%s: before %s is inside the range", r.cidr, r.before)
			}
		}
		if r.after != "" {
			wantAfter = dialTestAddr(t, r.after)
			if p.Contains(wantAfter) {
				t.Errorf("%s: after %s is inside the range", r.cidr, r.after)
			}
		}
		if got := first.Prev(); got != wantBefore {
			t.Errorf("%s: the address before the range is %v, the table has %q", r.cidr, got, r.before)
		}
		if got := last.Next(); got != wantAfter {
			t.Errorf("%s: the address after the range is %v, the table has %q", r.cidr, got, r.after)
		}
	}

	if len(dialTestRanges) != 25 {
		t.Errorf("table has %d rows, want 25 (15 IPv4 and 10 IPv6 ranges)", len(dialTestRanges))
	}
	for _, p := range nonPublicPrefixes {
		if !seen[p] {
			t.Errorf("dial.go lists %v, which has no row in the table", p)
		}
	}
	if len(seen) != len(nonPublicPrefixes) {
		t.Errorf("table holds %d distinct ranges, dial.go lists %d", len(seen), len(nonPublicPrefixes))
	}
}

// TestIsPublicIPExamples covers the named examples of Requirement 6.4, the zero address, a nil net.IP and addresses
// with a zone (Requirements 6.2, 6.3).
func TestIsPublicIPExamples(t *testing.T) {
	fromSlice := func(ip net.IP) netip.Addr {
		a, ok := netip.AddrFromSlice(ip)
		if ok {
			t.Fatalf("netip.AddrFromSlice(%v) reported ok; the test expects the zero Addr", []byte(ip))
		}
		return a
	}

	tests := []struct {
		name string
		addr netip.Addr
		want bool
	}{
		// Requirement 6.4: public unicast addresses.
		{"1.1.1.1", dialTestAddr(t, "1.1.1.1"), true},
		{"8.8.8.8", dialTestAddr(t, "8.8.8.8"), true},
		{"2606:4700:4700::1111", dialTestAddr(t, "2606:4700:4700::1111"), true},

		// Requirement 6.3: the zero Addr, which is what a nil or malformed net.IP converts to.
		{"zero Addr", netip.Addr{}, false},
		{"nil net.IP", fromSlice(nil), false},
		{"empty net.IP", fromSlice(net.IP{}), false},
		{"net.IP of 5 bytes", fromSlice(net.IP{1, 1, 1, 1, 1}), false},

		// Requirement 6.2: a zone is ignored, so the address part decides. Without the zone strip, a non-public
		// address with a zone would fall out of every prefix and read as public.
		{"fe80::1%en0", dialTestAddr(t, "fe80::1%en0"), false},
		{"::1%lo", dialTestAddr(t, "::1%lo"), false},
		{"fc00::1%x", dialTestAddr(t, "fc00::1%x"), false},
		{"ff02::1%en0", dialTestAddr(t, "ff02::1%en0"), false},
		{"::ffff:127.0.0.1%x", dialTestAddr(t, "::ffff:127.0.0.1%x"), false},
		{"2606:4700:4700::1111%en0", dialTestAddr(t, "2606:4700:4700::1111%en0"), true},

		// Requirement 6.5: an IPv4-mapped address is never public, whether or not the IPv4 address it holds is. The
		// function must not unmap an address before it tests it.
		{"::ffff:8.8.8.8", dialTestAddr(t, "::ffff:8.8.8.8"), false},
		{"::ffff:1.1.1.1", dialTestAddr(t, "::ffff:1.1.1.1"), false},
		{"::ffff:8.8.8.8%en0", dialTestAddr(t, "::ffff:8.8.8.8%en0"), false},
	}
	for _, tc := range tests {
		if got := isPublicIP(tc.addr); got != tc.want {
			t.Errorf("isPublicIP(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The Control hook (Requirements 5.2, 5.3)
// ---------------------------------------------------------------------------------------------------------------

// TestDialControlHookTable calls the hook directly. It runs every row against safeDialControl and against
// SafeDial.Control, so the table also shows that SafeDial carries the hook. Each refused row has accepted
// neighbours that change one thing (the network or the address), so a refusal cannot come from the wrong cause.
func TestDialControlHookTable(t *testing.T) {
	const publicV4, publicV6 = "1.1.1.1:443", "[2606:4700:4700::1111]:443"

	tests := []struct {
		name    string
		network string
		address string
		refused bool
	}{
		// Accepted: the three networks the Handler dials, with a public address.
		{"tcp, public IPv4", "tcp", publicV4, false},
		{"tcp4, public IPv4", "tcp4", "8.8.8.8:443", false},
		{"tcp6, public IPv6", "tcp6", publicV6, false},
		{"tcp, public IPv6", "tcp", publicV6, false},
		{"tcp4, public IPv4, port 80", "tcp4", "1.1.1.1:80", false},

		// Refused: another network, with an address that is public (so only the network can be the cause).
		{"udp", "udp", publicV4, true},
		{"udp4", "udp4", publicV4, true},
		{"udp6", "udp6", publicV6, true},
		{"unix", "unix", publicV4, true},
		{"empty network", "", publicV4, true},
		{"ip", "ip", publicV4, true},
		{"tcp5", "tcp5", publicV4, true},
		{"upper-case TCP", "TCP", publicV4, true},

		// Refused: an address that is not an IP address and a port, with a valid network.
		{"empty address", "tcp", "", true},
		{"no port", "tcp", "1.1.1.1", true},
		{"empty port", "tcp", "1.1.1.1:", true},
		{"service name for a port", "tcp", "1.1.1.1:https", true},
		{"port out of range", "tcp", "1.1.1.1:99999", true},
		{"no host", "tcp", ":443", true},
		{"unbracketed IPv6", "tcp", "2606:4700:4700::1111:443", true},
		{"garbage", "tcp", "not-an-address:443", true},
		{"a name instead of an address", "tcp", "example.com:443", true},
		{"localhost as a name", "tcp", "localhost:443", true},

		// Refused: a valid address that is not public.
		{"loopback IPv4", "tcp", "127.0.0.1:443", true},
		{"loopback IPv6", "tcp6", "[::1]:443", true},
		{"private IPv4", "tcp4", "10.0.0.1:443", true},
		{"metadata address", "tcp4", "169.254.169.254:80", true},
		{"unspecified IPv4", "tcp", "0.0.0.0:443", true},
		{"link-local IPv6 with a zone", "tcp6", "[fe80::1%en0]:443", true},
		{"IPv4-mapped form of a public address", "tcp6", "[::ffff:8.8.8.8]:443", true},
	}

	hooks := []struct {
		name string
		fn   func(network, address string, c syscall.RawConn) error
	}{
		{"safeDialControl", safeDialControl},
		{"SafeDial.Control", SafeDial.Control},
	}
	for _, h := range hooks {
		if h.fn == nil {
			t.Fatalf("%s is nil", h.name)
		}
		for _, tc := range tests {
			err := h.fn(tc.network, tc.address, nil)
			switch {
			case tc.refused && err == nil:
				t.Errorf("%s: %s: (%q, %q) was accepted, want a refusal", h.name, tc.name, tc.network, tc.address)
			case tc.refused && !errors.Is(err, ErrNonPublicIP):
				t.Errorf("%s: %s: (%q, %q) returned %v, want an error that wraps ErrNonPublicIP", h.name, tc.name, tc.network, tc.address, err)
			case !tc.refused && err != nil:
				t.Errorf("%s: %s: (%q, %q) was refused with %v, want it accepted", h.name, tc.name, tc.network, tc.address, err)
			}
		}
	}
}

// TestDialSafeDialSettings covers Requirements 5.1 and 5.5: a 20 second timeout, a Control hook, and no Resolver,
// so the dialer resolves the name itself and every attempt reaches the hook.
func TestDialSafeDialSettings(t *testing.T) {
	if SafeDial.Timeout != 20*time.Second {
		t.Errorf("SafeDial.Timeout = %v, want 20s", SafeDial.Timeout)
	}
	if SafeDial.Resolver != nil {
		t.Errorf("SafeDial.Resolver = %v, want nil", SafeDial.Resolver)
	}
	if SafeDial.Control == nil {
		t.Error("SafeDial.Control is nil, want the address hook")
	}
}

// ---------------------------------------------------------------------------------------------------------------
// A dial to localhost (Requirement 5.6)
// ---------------------------------------------------------------------------------------------------------------

// dialTestListen starts a TCP listener on 127.0.0.1 and returns its port and a channel that receives every
// connection the listener accepts. The listener and the accepted connections are closed when the test ends.
func dialTestListen(t testing.TB) (port string, accepted <-chan net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	_, port, err = net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", ln.Addr(), err)
	}
	ch := make(chan net.Conn, 8)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case ch <- c:
			default:
				_ = c.Close()
			}
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("loopback listener did not stop")
		}
		for {
			select {
			case c := <-ch:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return port, ch
}

// dialTestExpectNoConn fails the test if the listener behind ch accepts a connection. A loopback connect completes
// in the kernel at once, so 200 ms is long enough for Accept to report one.
func dialTestExpectNoConn(t testing.TB, ch <-chan net.Conn) {
	t.Helper()
	select {
	case c := <-ch:
		_ = c.Close()
		t.Fatal("the loopback listener accepted a connection, want none")
	case <-time.After(200 * time.Millisecond):
	}
}

// dialTestExpectConn fails the test unless the listener behind ch accepts a connection within five seconds.
func dialTestExpectConn(t testing.TB, ch <-chan net.Conn) {
	t.Helper()
	select {
	case c := <-ch:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("the loopback listener accepted no connection within 5s, want one")
	}
}

// dialTestContext returns a context that ends after ten seconds, so a broken rule fails a test and does not hang it.
func dialTestContext(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// TestDialLocalhostRefused dials "localhost" through SafeDial itself (Requirement 5.6). The name resolves only to
// loopback addresses, so the dial fails with ErrNonPublicIP and the listener behind it sees no connection. The
// control dials the same name through a copy of SafeDial without the hook and reaches the listener.
func TestDialLocalhostRefused(t *testing.T) {
	t.Run("SafeDial refuses", func(t *testing.T) {
		port, accepted := dialTestListen(t)
		conn, err := SafeDial.DialContext(dialTestContext(t), "tcp", net.JoinHostPort("localhost", port))
		if err == nil {
			_ = conn.Close()
			t.Fatal("DialContext to localhost succeeded, want an error")
		}
		if !errors.Is(err, ErrNonPublicIP) {
			t.Fatalf("DialContext to localhost returned %v, want an error that wraps ErrNonPublicIP", err)
		}
		dialTestExpectNoConn(t, accepted)
	})

	t.Run("control: the same dial without the hook connects", func(t *testing.T) {
		port, accepted := dialTestListen(t)
		plain := *SafeDial
		plain.Control = nil
		conn, err := plain.DialContext(dialTestContext(t), "tcp", net.JoinHostPort("localhost", port))
		if err != nil {
			t.Fatalf("dial to localhost without the hook: %v", err)
		}
		defer func() { _ = conn.Close() }()
		dialTestExpectConn(t, accepted)
	})
}

// ---------------------------------------------------------------------------------------------------------------
// In-process DNS responder
// ---------------------------------------------------------------------------------------------------------------

// dnsQuery is one question that a dnsResponder received. Name is lower case with no trailing dot.
type dnsQuery struct {
	Name string
	Type uint16 // 1 is A, 28 is AAAA
}

const (
	dnsTypeA    = 1
	dnsTypeAAAA = 28
	dnsClassIN  = 1

	dnsFlagsResponse = 0x8180 // QR, RD and RA set, so Go's resolver treats the reply as a normal answer
	dnsRcodeNXDomain = 3
)

// dnsResponder is a name server on a loopback UDP socket. Task 2.2 builds it and task 2.5
// (prop_safedial_control_test.go) reuses it. It answers A and AAAA questions for the names it holds, answers any
// other question for such a name with an empty NOERROR reply, and answers every other name with NXDOMAIN. It
// ignores any packet that is not a single-question query.
//
// Use
//
//	r := newDNSResponder(t, map[string][]netip.Addr{
//		"multi.dial-test.example": {netip.MustParseAddr("1.1.1.1"), netip.MustParseAddr("127.0.0.1")},
//	})
//	d := net.Dialer{Resolver: r.Resolver, Control: ...}
//	conn, err := d.DialContext(ctx, "tcp", "multi.dial-test.example:443")
//
// Signature, for reuse:
//
//	func newDNSResponder(t testing.TB, answers map[string][]netip.Addr) *dnsResponder
//	func (r *dnsResponder) SetAnswers(name string, addrs ...netip.Addr) // replace the answer for name, concurrency-safe
//	func (r *dnsResponder) Queries() []dnsQuery                          // copy of every question received so far
//	r.Resolver *net.Resolver                                             // PreferGo, every lookup goes to this responder
//
// Rules for names: use at least one dot and a name that cannot exist (the ".example" suffix is reserved), for
// example "multi.dial-test.example". Keys and queries compare in lower case without a trailing dot. IPv4 addresses
// are answered to A questions and IPv6 addresses (a mapped form included) to AAAA questions, so a name with both
// kinds works as in real DNS. Answers may change between lookups, because the Go resolver keeps no cache.
//
// The responder never touches the network beyond one loopback UDP socket. The Resolver ignores the server address
// that the Go resolver asks it to dial and always dials that socket, so no lookup can reach another name server.
// The socket is closed, and the serving goroutine waited for, in t.Cleanup. Because it needs t.Cleanup, the
// constructor takes a testing.TB; inside a rapid property, build it once in the enclosing Test function and call
// SetAnswers from the property body.
type dnsResponder struct {
	Resolver *net.Resolver

	conn *net.UDPConn
	done chan struct{}

	mu      sync.Mutex
	answers map[string][]netip.Addr
	queries []dnsQuery
}

// dnsNormalize lower-cases a name and removes one trailing dot.
func dnsNormalize(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

func newDNSResponder(t testing.TB, answers map[string][]netip.Addr) *dnsResponder {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen for the DNS responder: %v", err)
	}
	r := &dnsResponder{
		conn:    conn,
		done:    make(chan struct{}),
		answers: make(map[string][]netip.Addr, len(answers)),
	}
	for name, addrs := range answers {
		r.answers[dnsNormalize(name)] = append([]netip.Addr(nil), addrs...)
	}
	server := conn.LocalAddr().String()
	r.Resolver = &net.Resolver{
		// PreferGo keeps the lookup in Go's own resolver, which is the only one that honours Dial. The system
		// resolver would ask the real name servers.
		PreferGo: true,
		Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp4", server)
		},
	}
	go r.serve()
	t.Cleanup(func() {
		_ = conn.Close()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
			t.Error("the DNS responder did not stop")
		}
	})
	return r
}

// SetAnswers replaces the answer for name. With no addresses the name stays known and answers with no records.
func (r *dnsResponder) SetAnswers(name string, addrs ...netip.Addr) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.answers[dnsNormalize(name)] = append([]netip.Addr(nil), addrs...)
}

// Queries returns a copy of every question received so far, in arrival order.
func (r *dnsResponder) Queries() []dnsQuery {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]dnsQuery(nil), r.queries...)
}

func (r *dnsResponder) serve() {
	defer close(r.done)
	buf := make([]byte, 2048)
	for {
		n, src, err := r.conn.ReadFromUDP(buf)
		if err != nil {
			return // the socket was closed
		}
		if resp := r.respond(buf[:n]); resp != nil {
			_, _ = r.conn.WriteToUDP(resp, src)
		}
	}
}

// dnsParseQuestion reads the one question of a query. qEnd is the offset of the first byte after the question.
func dnsParseQuestion(pkt []byte) (name string, qtype uint16, qEnd int, ok bool) {
	if len(pkt) < 12 || pkt[2]&0x80 != 0 || binary.BigEndian.Uint16(pkt[4:6]) != 1 {
		return "", 0, 0, false // too short, a response, or not exactly one question
	}
	var labels []string
	i := 12
	for {
		if i >= len(pkt) {
			return "", 0, 0, false
		}
		n := int(pkt[i])
		i++
		if n == 0 {
			break
		}
		if n&0xC0 != 0 || i+n > len(pkt) {
			return "", 0, 0, false // a compression pointer cannot appear in a question
		}
		labels = append(labels, string(pkt[i:i+n]))
		i += n
	}
	if i+4 > len(pkt) {
		return "", 0, 0, false
	}
	return dnsNormalize(strings.Join(labels, ".")), binary.BigEndian.Uint16(pkt[i : i+2]), i + 4, true
}

// respond builds the reply to one query packet, or returns nil to stay silent.
func (r *dnsResponder) respond(pkt []byte) []byte {
	name, qtype, qEnd, ok := dnsParseQuestion(pkt)
	if !ok {
		return nil
	}
	r.mu.Lock()
	r.queries = append(r.queries, dnsQuery{Name: name, Type: qtype})
	addrs, known := r.answers[name]
	r.mu.Unlock()

	flags := uint16(dnsFlagsResponse)
	if !known {
		flags |= dnsRcodeNXDomain
	}
	resp := make([]byte, 12, 512)
	copy(resp[0:2], pkt[0:2]) // the query ID
	binary.BigEndian.PutUint16(resp[2:4], flags)
	binary.BigEndian.PutUint16(resp[4:6], 1) // one question, echoed below
	resp = append(resp, pkt[12:qEnd]...)

	count := 0
	for _, a := range addrs {
		var rdata []byte
		switch {
		case qtype == dnsTypeA && a.Is4():
			b := a.As4()
			rdata = b[:]
		case qtype == dnsTypeAAAA && a.Is6():
			b := a.As16()
			rdata = b[:]
		default:
			continue
		}
		resp = append(resp, 0xC0, 0x0C) // the name, as a pointer to the question
		resp = binary.BigEndian.AppendUint16(resp, qtype)
		resp = binary.BigEndian.AppendUint16(resp, dnsClassIN)
		resp = binary.BigEndian.AppendUint32(resp, 60)
		resp = binary.BigEndian.AppendUint16(resp, uint16(len(rdata)))
		resp = append(resp, rdata...)
		count++
	}
	binary.BigEndian.PutUint16(resp[6:8], uint16(count))
	return resp
}

// TestDialDNSResponder tests the helper, so that task 2.5 can rely on it and so that a silent failure of the
// responder cannot make the SafeDial tests below pass for the wrong reason.
func TestDialDNSResponder(t *testing.T) {
	v4a, v4b := dialTestAddr(t, "1.1.1.1"), dialTestAddr(t, "127.0.0.1")
	v6 := dialTestAddr(t, "2606:4700:4700::1111")
	r := newDNSResponder(t, map[string][]netip.Addr{
		"Dual.Dial-Test.Example.": {v4a, v4b, v6}, // the key is normalised
		"empty.dial-test.example": nil,
	})
	ctx := dialTestContext(t)

	t.Run("answers every address of a name", func(t *testing.T) {
		got, err := r.Resolver.LookupNetIP(ctx, "ip", "dual.dial-test.example")
		if err != nil {
			t.Fatalf("LookupNetIP: %v", err)
		}
		var gotS, wantS []string
		for _, a := range got {
			gotS = append(gotS, a.Unmap().String())
		}
		for _, a := range []netip.Addr{v4a, v4b, v6} {
			wantS = append(wantS, a.String())
		}
		sort.Strings(gotS)
		sort.Strings(wantS)
		if strings.Join(gotS, ",") != strings.Join(wantS, ",") {
			t.Fatalf("LookupNetIP = %v, want %v", gotS, wantS)
		}
	})

	t.Run("answers a changed set on the next lookup", func(t *testing.T) {
		r.SetAnswers("dual.dial-test.example", v4b)
		got, err := r.Resolver.LookupNetIP(ctx, "ip", "dual.dial-test.example")
		if err != nil {
			t.Fatalf("LookupNetIP: %v", err)
		}
		if len(got) != 1 || got[0].Unmap() != v4b {
			t.Fatalf("LookupNetIP after SetAnswers = %v, want [%v]", got, v4b)
		}
	})

	t.Run("an unknown name is not found", func(t *testing.T) {
		_, err := r.Resolver.LookupNetIP(ctx, "ip", "unknown.dial-test.example")
		var dnsErr *net.DNSError
		if !errors.As(err, &dnsErr) || !dnsErr.IsNotFound {
			t.Fatalf("LookupNetIP of an unknown name returned %v, want a not-found *net.DNSError", err)
		}
	})

	t.Run("questions are recorded", func(t *testing.T) {
		seenA := false
		for _, q := range r.Queries() {
			if q.Name == "dual.dial-test.example" && q.Type == dnsTypeA {
				seenA = true
			}
		}
		if !seenA {
			t.Fatalf("Queries() = %v, want an A question for dual.dial-test.example", r.Queries())
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// SafeDial checks every candidate (Requirements 5.2, 5.4)
// ---------------------------------------------------------------------------------------------------------------

// dialAttempt is one run of the Control hook: the network and the remote address the dialer passed for one
// connection attempt, and the error that SafeDial.Control returned for it (nil means the hook accepted it).
type dialAttempt struct {
	Network string
	Address string
	Err     error
}

// errDialTestStop ends an attempt that the real hook accepted. It is returned from inside the Control hook, which
// runs before connect, so the dialer sends no packet.
var errDialTestStop = errors.New("dial test: attempt stopped before connect")

// newRecordingSafeDialer returns a copy of *SafeDial that uses resolver and records every Control run, and a
// function that returns a copy of the recorded attempts in order. Task 2.5 reuses it with the dnsResponder.
//
//	func newRecordingSafeDialer(resolver *net.Resolver) (d *net.Dialer, attempts func() []dialAttempt)
//
// The copy keeps SafeDial's Timeout. Its Control calls the current SafeDial.Control, records the outcome, returns
// the hook's error when it refused the attempt, and returns errDialTestStop when it accepted. The stop is what keeps
// a test with a public candidate such as 1.1.1.1 off the network. Because every attempt fails, DialContext always
// returns an error; the recorded attempts are the result.
func newRecordingSafeDialer(resolver *net.Resolver) (d *net.Dialer, attempts func() []dialAttempt) {
	hook := SafeDial.Control
	var mu sync.Mutex
	var recorded []dialAttempt

	cp := *SafeDial
	cp.Resolver = resolver
	cp.Control = func(network, address string, c syscall.RawConn) error {
		err := hook(network, address, c)
		mu.Lock()
		recorded = append(recorded, dialAttempt{Network: network, Address: address, Err: err})
		mu.Unlock()
		if err != nil {
			return err
		}
		return errDialTestStop
	}
	return &cp, func() []dialAttempt {
		mu.Lock()
		defer mu.Unlock()
		return append([]dialAttempt(nil), recorded...)
	}
}

// TestDialControlRunsPerCandidate resolves one name to a public and two non-public addresses through the in-process
// DNS responder. The hook must run exactly once for each candidate, with that candidate's own address, refuse the
// two non-public ones with ErrNonPublicIP and accept the public one. Whatever order the dialer tries them in, two
// refused candidates exist, so at least one refused candidate is followed by another attempt: a refusal does not
// stop the dialer from trying the next candidate.
func TestDialControlRunsPerCandidate(t *testing.T) {
	const port = "443"
	public := dialTestAddr(t, "1.1.1.1")
	loopback := dialTestAddr(t, "127.0.0.1")
	private := dialTestAddr(t, "10.0.0.5")

	r := newDNSResponder(t, map[string][]netip.Addr{
		"public-first.dial-test.example":   {public, loopback, private},
		"loopback-first.dial-test.example": {loopback, private, public},
	})

	wantAddrs := []string{"1.1.1.1:443", "10.0.0.5:443", "127.0.0.1:443"} // sorted
	for _, name := range []string{"public-first.dial-test.example", "loopback-first.dial-test.example"} {
		t.Run(name, func(t *testing.T) {
			d, attempts := newRecordingSafeDialer(r.Resolver)
			conn, err := d.DialContext(dialTestContext(t), "tcp", net.JoinHostPort(name, port))
			if err == nil {
				_ = conn.Close()
				t.Fatal("DialContext succeeded, want every attempt refused or stopped")
			}

			got := attempts()
			if len(got) != 3 {
				t.Fatalf("the hook ran %d times, want 3 (once per candidate): %+v", len(got), got)
			}
			var gotAddrs []string
			for _, a := range got {
				gotAddrs = append(gotAddrs, a.Address)
				if a.Network != "tcp4" {
					t.Errorf("attempt %s has network %q, want tcp4", a.Address, a.Network)
				}
				if a.Address == "1.1.1.1:443" {
					if a.Err != nil {
						t.Errorf("the public candidate was refused: %v", a.Err)
					}
					continue
				}
				if !errors.Is(a.Err, ErrNonPublicIP) {
					t.Errorf("candidate %s: hook returned %v, want an error that wraps ErrNonPublicIP", a.Address, a.Err)
				}
			}
			sort.Strings(gotAddrs)
			if strings.Join(gotAddrs, ",") != strings.Join(wantAddrs, ",") {
				t.Errorf("the hook saw %v, want %v", gotAddrs, wantAddrs)
			}

			// The answer really came from the responder, so the candidates above are not an artefact of another
			// resolver.
			asked := false
			for _, q := range r.Queries() {
				if q.Name == name && q.Type == dnsTypeA {
					asked = true
				}
			}
			if !asked {
				t.Errorf("the responder saw no A question for %s: %v", name, r.Queries())
			}
		})
	}

	t.Run("the hook sees the answer of each dial, so the name is not resolved ahead", func(t *testing.T) {
		const name = "changing.dial-test.example"
		r.SetAnswers(name, loopback)
		d, attempts := newRecordingSafeDialer(r.Resolver)
		if conn, err := d.DialContext(dialTestContext(t), "tcp", net.JoinHostPort(name, port)); err == nil {
			_ = conn.Close()
			t.Fatal("first dial succeeded, want a refusal")
		}
		first := attempts()
		if len(first) != 1 || first[0].Address != "127.0.0.1:443" || !errors.Is(first[0].Err, ErrNonPublicIP) {
			t.Fatalf("first dial: attempts = %+v, want one refused attempt at 127.0.0.1:443", first)
		}

		r.SetAnswers(name, public)
		if conn, err := d.DialContext(dialTestContext(t), "tcp", net.JoinHostPort(name, port)); err == nil {
			_ = conn.Close()
			t.Fatal("second dial succeeded, want it stopped before connect")
		}
		all := attempts()
		if len(all) != 2 || all[1].Address != "1.1.1.1:443" || all[1].Err != nil {
			t.Fatalf("second dial: attempts = %+v, want a second attempt at 1.1.1.1:443 that the hook accepted", all)
		}
	})
}
