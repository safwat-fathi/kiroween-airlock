package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// This file holds the one route from the Handler to the network. Every upstream connection (tunnel, plain HTTP,
// Factotum, MCP, package cache and each GitHub redirect hop) is opened through the dial seam below, whose
// production value is SafeDial. SafeDial checks the resolved address of every connection attempt (Requirements
// 5 to 7).

// ErrNonPublicIP is wrapped by every error that the Control hook of SafeDial returns when it refuses an attempt
// (Requirements 5.3, 5.6). Callers compare with errors.Is.
var ErrNonPublicIP = errors.New("egress: address is not a public IP")

// nonPublicPrefixes lists every range that an upstream dial may never reach (Requirements 6.1, 6.2). An address is
// public when it is valid and in none of these ranges. Each prefix sits on its own line so that a mutation can
// remove exactly one.
//
// The ::ffff:0:0/96 entry matches every IPv4-mapped IPv6 address whatever IPv4 address it embeds. isPublicIP does
// not unmap an address first (Requirement 6.5).
var nonPublicPrefixes = []netip.Prefix{
	// IPv4.
	netip.MustParsePrefix("0.0.0.0/8"),          // "this network", holds the unspecified address
	netip.MustParsePrefix("10.0.0.0/8"),         // private
	netip.MustParsePrefix("100.64.0.0/10"),      // carrier-grade NAT
	netip.MustParsePrefix("127.0.0.0/8"),        // loopback
	netip.MustParsePrefix("169.254.0.0/16"),     // link-local
	netip.MustParsePrefix("172.16.0.0/12"),      // private
	netip.MustParsePrefix("192.0.0.0/24"),       // IETF protocol assignments
	netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
	netip.MustParsePrefix("192.168.0.0/16"),     // private
	netip.MustParsePrefix("198.18.0.0/15"),      // benchmarking
	netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
	netip.MustParsePrefix("224.0.0.0/4"),        // multicast
	netip.MustParsePrefix("240.0.0.0/4"),        // reserved
	netip.MustParsePrefix("255.255.255.255/32"), // broadcast (inside 240.0.0.0/4, listed on its own)

	// IPv6.
	netip.MustParsePrefix("::/128"),        // unspecified
	netip.MustParsePrefix("::1/128"),       // loopback
	netip.MustParsePrefix("fc00::/7"),      // unique local
	netip.MustParsePrefix("fe80::/10"),     // link-local unicast
	netip.MustParsePrefix("ff00::/8"),      // multicast, holds ff01::/16 and ff02::/16
	netip.MustParsePrefix("::ffff:0:0/96"), // IPv4-mapped
	netip.MustParsePrefix("64:ff9b::/96"),  // NAT64
	netip.MustParsePrefix("2001::/32"),     // Teredo
	netip.MustParsePrefix("2002::/16"),     // 6to4
	netip.MustParsePrefix("100::/64"),      // discard
}

// isPublicIP reports whether addr is an address that an upstream dial may reach. The zero netip.Addr is not (a nil
// net.IP converts to it through netip.AddrFromSlice). A zone is ignored, because netip.Prefix.Contains never
// matches an address that carries one.
func isPublicIP(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.WithZone("")
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

// safeDialControl is the Control hook of SafeDial. The dialer runs it once for every connection attempt, with the
// network and the resolved remote address of that attempt, so a name that resolves to several addresses, or that
// changes its answer between attempts, is checked each time. An error from the hook stops that attempt only; the
// dialer then tries its next candidate.
//
// The error text is fixed. It holds neither the address nor the parse error, which come from a resolver answer.
func safeDialControl(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
		// The only networks the Handler dials.
	default:
		return fmt.Errorf("%w: unsupported network", ErrNonPublicIP)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: unparsable address", ErrNonPublicIP)
	}
	if !isPublicIP(ap.Addr()) {
		return fmt.Errorf("%w: refused address", ErrNonPublicIP)
	}
	return nil
}

// SafeDial is the dialer that every upstream connection goes through. It has no Resolver, so the dialer resolves
// the host name itself and the answer of every attempt reaches the Control hook (Requirements 5.1, 5.5).
var SafeDial = &net.Dialer{
	Timeout: safeDialTimeout,
	Control: safeDialControl,
}

// dial is the Dial_Seam. Production code opens every upstream connection through it, and its production value is
// SafeDial.DialContext (Requirement 7.1). Only _test.go files assign it.
var dial = SafeDial.DialContext

// upstreamRootCAs is the TLS trust seam: the roots that verify an upstream certificate. Nil means the system
// roots. Only _test.go files assign it, to trust the certificate of a test server without turning verification off
// (Requirement 7.5). newTransport reads it when it builds a transport, so a test sets it before calling New.
var upstreamRootCAs *x509.CertPool

const (
	// upstreamTLSHandshakeTimeout bounds the TLS handshake of one upstream connection.
	upstreamTLSHandshakeTimeout = 10 * time.Second

	// upstreamIdleConnTimeout closes an upstream connection that has sat idle this long.
	upstreamIdleConnTimeout = 90 * time.Second
)

// newTransport is the one constructor of upstream transports. Every http.Client and httputil.ReverseProxy in the
// package uses a transport that it returns.
//
//   - DialContext calls dial at the moment of each connection, so a test that replaces the seam after construction
//     is honoured, and so no connection avoids the SafeDial check (Requirement 7.1).
//   - Proxy is nil, so HTTP_PROXY, HTTPS_PROXY and NO_PROXY are ignored (Requirement 7.4).
//   - The TLS config verifies the certificate chain and the host name against upstreamRootCAs (nil: system roots)
//     and accepts TLS 1.2 or later. It never turns certificate verification off (Requirement 7.5). A custom
//     TLS config together with a custom DialContext also leaves HTTP/2 off, so every upstream speaks HTTP/1.1.
//   - DisableCompression stops the transport from adding an Accept-Encoding header and decoding the reply. The
//     requests carry only the headers that the Handler builds (Requirements 15.1, 21.2, 23.7), and an artifact is
//     relayed byte for byte.
func newTransport() *http.Transport {
	return &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return dial(ctx, network, address)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    upstreamRootCAs,
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout: upstreamTLSHandshakeTimeout,
		IdleConnTimeout:     upstreamIdleConnTimeout,
		DisableCompression:  true,
	}
}
