package egress

import (
	"net"
	"net/netip"
	"testing"

	"pgregory.net/rapid"
)

// p9ModelCIDRs is the reference model for Property 9. It is written out from the CIDR lists of Requirement 6
// criteria 1 and 2, and deliberately shares nothing with nonPublicPrefixes in dial.go, so that a slip in either
// copy shows up as a disagreement. An address is public exactly when it is valid and in none of these ranges.
var p9ModelCIDRs = []string{
	// Requirement 6.1, IPv4.
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"255.255.255.255/32",

	// Requirement 6.2, IPv6.
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"ff00::/8",
	"::ffff:0:0/96",
	"64:ff9b::/96",
	"2001::/32",
	"2002::/16",
	"100::/64",
}

var (
	p9ModelPrefixes = p9ParsePrefixes(p9ModelCIDRs)

	// p9ModelV4Prefixes and p9ModelV6Prefixes split p9ModelPrefixes by family. An IPv4-mapped prefix such as
	// ::ffff:0:0/96 is an IPv6 prefix.
	p9ModelV4Prefixes = p9FilterPrefixes(p9ModelPrefixes, func(p netip.Prefix) bool { return p.Addr().Is4() })
	p9ModelV6Prefixes = p9FilterPrefixes(p9ModelPrefixes, func(p netip.Prefix) bool { return !p.Addr().Is4() })

	// p9BoundaryPool holds, for every model range, the address before the range, its first address, its last
	// address and the address after it. p9BoundaryV4 and p9BoundaryV6 are the same pool split by family.
	p9BoundaryPool = p9BoundaryAddrs(p9ModelPrefixes)
	p9BoundaryV4   = p9FilterAddrs(p9BoundaryPool, func(a netip.Addr) bool { return a.Is4() })
	p9BoundaryV6   = p9FilterAddrs(p9BoundaryPool, func(a netip.Addr) bool { return !a.Is4() })
)

func p9ParsePrefixes(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		out = append(out, netip.MustParsePrefix(c))
	}
	return out
}

func p9FilterPrefixes(in []netip.Prefix, keep func(netip.Prefix) bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		if keep(p) {
			out = append(out, p)
		}
	}
	return out
}

func p9FilterAddrs(in []netip.Addr, keep func(netip.Addr) bool) []netip.Addr {
	var out []netip.Addr
	for _, a := range in {
		if keep(a) {
			out = append(out, a)
		}
	}
	return out
}

// p9ModelIsPublic is the reference model: a valid address, with any zone removed, that no model prefix contains.
// netip.Prefix.Contains never matches an address that carries a zone, so the zone is removed first (Requirement
// 6.2), and it never matches an IPv4-mapped address against an IPv4 prefix, so ::ffff:0:0/96 alone decides those
// (Requirement 6.5).
func p9ModelIsPublic(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	bare := addr.WithZone("")
	for _, p := range p9ModelPrefixes {
		if p.Contains(bare) {
			return false
		}
	}
	return true
}

// p9WithHostBits returns the address of p whose network bits are p's and whose remaining bits are taken from host.
// host holds at least 16 bytes, and only its bits past p.Bits() are used.
func p9WithHostBits(p netip.Prefix, host []byte) netip.Addr {
	first := p.Masked().Addr()
	var b []byte
	if first.Is4() {
		a := first.As4()
		b = a[:]
	} else {
		a := first.As16()
		b = a[:]
	}
	for i := p.Bits(); i < len(b)*8; i++ {
		mask := byte(0x80) >> (i % 8)
		b[i/8] = (b[i/8] &^ mask) | (host[i/8] & mask)
	}
	if len(b) == 4 {
		return netip.AddrFrom4([4]byte(b))
	}
	return netip.AddrFrom16([16]byte(b))
}

// p9LastAddr returns the last address of p.
func p9LastAddr(p netip.Prefix) netip.Addr {
	ones := make([]byte, 16)
	for i := range ones {
		ones[i] = 0xff
	}
	return p9WithHostBits(p, ones)
}

// p9BoundaryAddrs returns, for every prefix, the valid ones among the address before it, its first address, its
// last address and the address after it.
func p9BoundaryAddrs(prefixes []netip.Prefix) []netip.Addr {
	var out []netip.Addr
	for _, p := range prefixes {
		first := p.Masked().Addr()
		last := p9LastAddr(p)
		for _, a := range []netip.Addr{first.Prev(), first, last, last.Next()} {
			if a.IsValid() { // Prev of 0.0.0.0 and Next of 255.255.255.255 are the zero Addr
				out = append(out, a)
			}
		}
	}
	return out
}

func p9RandomV4(rt *rapid.T) netip.Addr {
	b := rapid.SliceOfN(rapid.Byte(), 4, 4).Draw(rt, "v4 bytes")
	return netip.AddrFrom4([4]byte(b))
}

func p9RandomV6(rt *rapid.T) netip.Addr {
	b := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(rt, "v6 bytes")
	return netip.AddrFrom16([16]byte(b))
}

// p9InsideAddr returns a random address inside p.
func p9InsideAddr(rt *rapid.T, p netip.Prefix) netip.Addr {
	host := rapid.SliceOfN(rapid.Byte(), 16, 16).Draw(rt, "host bits")
	return p9WithHostBits(p, host)
}

// p9AddrGen draws addresses from eight sources, so that every kind of input of Requirement 6 is reached in a run
// of 100 checks with near certainty: the boundary pool (three weights in ten, because the boundaries are where a
// wrong range shows), random addresses inside a model range, fully random IPv4 and IPv6 addresses, IPv4-mapped
// addresses, zoned IPv6 addresses, invalid slices converted through net.IP, and a nil net.IP.
var p9AddrGen = rapid.Custom(func(rt *rapid.T) netip.Addr {
	switch rapid.IntRange(0, 9).Draw(rt, "source") {
	case 0, 1, 2:
		return rapid.SampledFrom(p9BoundaryPool).Draw(rt, "boundary")
	case 3:
		return p9InsideAddr(rt, rapid.SampledFrom(p9ModelPrefixes).Draw(rt, "range"))
	case 4:
		return p9RandomV4(rt)
	case 5:
		return p9RandomV6(rt)
	case 6:
		// An IPv4-mapped form of a random, boundary or in-range IPv4 address.
		var v4 netip.Addr
		switch rapid.IntRange(0, 2).Draw(rt, "mapped from") {
		case 0:
			v4 = p9RandomV4(rt)
		case 1:
			v4 = rapid.SampledFrom(p9BoundaryV4).Draw(rt, "mapped boundary")
		default:
			v4 = p9InsideAddr(rt, rapid.SampledFrom(p9ModelV4Prefixes).Draw(rt, "mapped range"))
		}
		return netip.AddrFrom16(v4.As16())
	case 7:
		// A zoned IPv6 address, mostly inside a model range, so that dropping the zone matters.
		var base netip.Addr
		if rapid.Bool().Draw(rt, "zone in range") {
			base = p9InsideAddr(rt, rapid.SampledFrom(p9ModelV6Prefixes).Draw(rt, "zone range"))
		} else {
			base = rapid.SampledFrom(p9BoundaryV6).Draw(rt, "zone boundary")
		}
		return base.WithZone(rapid.SampledFrom([]string{"eth0", "lo0", "en0", "1"}).Draw(rt, "zone"))
	case 8:
		// A byte slice that is neither 4 nor 16 bytes long converts to the zero Addr.
		n := rapid.SampledFrom([]int{0, 1, 2, 3, 5, 8, 15, 17, 20, 32}).Draw(rt, "bad length")
		b := rapid.SliceOfN(rapid.Byte(), n, n).Draw(rt, "bad bytes")
		addr, ok := netip.AddrFromSlice(net.IP(b))
		if !ok {
			return netip.Addr{}
		}
		return addr
	default:
		// A nil net.IP (Requirement 6.3).
		addr, ok := netip.AddrFromSlice(net.IP(nil))
		if !ok {
			return netip.Addr{}
		}
		return addr
	}
})

// p9Coverage counts the kinds of case that the property reached.
type p9Coverage map[string]int

func (c p9Coverage) note(addr netip.Addr, public bool) {
	if public {
		c["public"]++
	} else {
		c["non-public"]++
	}
	switch {
	case !addr.IsValid():
		c["invalid"]++
		return
	case addr.Is4() && public:
		c["IPv4 public"]++
	case addr.Is4():
		c["IPv4 non-public"]++
	case public:
		c["IPv6 public"]++
	default:
		c["IPv6 non-public"]++
	}
	if addr.Zone() != "" && !public {
		c["zoned non-public"]++
	}
	if addr.Is4In6() {
		c["IPv4-mapped"]++
	}
}

// p9CoverageKinds are the kinds that every run of the property must reach, or the run proved nothing about them.
var p9CoverageKinds = []string{
	"public", "non-public",
	"IPv4 public", "IPv4 non-public", "IPv6 public", "IPv6 non-public",
	"invalid", "zoned non-public", "IPv4-mapped",
}

// Feature: egress, Property 9: isPublicIP matches an independent CIDR model
//
// For any IPv4 or IPv6 address, including the boundary and degenerate cases of Requirement 6, isPublicIP agrees
// with a netip.Prefix-list membership test that is written separately in this file.
//
// **Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.6**
func TestPropIsPublicIPMatchesModel(t *testing.T) {
	cov := p9Coverage{}
	rapid.Check(t, func(rt *rapid.T) {
		// Each check draws a batch, so that one default run of 100 checks tries every boundary address of every
		// range, and not only the dozen that 100 single draws would reach.
		for _, addr := range rapid.SliceOfN(p9AddrGen, 24, 48).Draw(rt, "addrs") {
			want := p9ModelIsPublic(addr)
			cov.note(addr, want)
			if got := isPublicIP(addr); got != want {
				rt.Fatalf("isPublicIP(%v) = %v, model says %v", addr, got, want)
			}
		}
	})
	for _, kind := range p9CoverageKinds {
		if cov[kind] == 0 {
			t.Errorf("the property never reached a %q case, so it proved nothing about it (coverage: %v)", kind, cov)
		}
	}
	t.Logf("coverage: %v", cov)
}

// TestIsPublicModelBoundaryPool shows that the boundary pool is what it claims to be: for every model range, the
// first and last address are inside it and the address before and after are outside it. Without this check a
// slip in p9LastAddr would quietly weaken the bias that Property 9 depends on.
func TestIsPublicModelBoundaryPool(t *testing.T) {
	if len(p9ModelPrefixes) != len(p9ModelCIDRs) {
		t.Fatalf("parsed %d prefixes from %d CIDR strings", len(p9ModelPrefixes), len(p9ModelCIDRs))
	}
	for _, p := range p9ModelPrefixes {
		first := p.Masked().Addr()
		last := p9LastAddr(p)
		if !p.Contains(first) || !p.Contains(last) {
			t.Errorf("%v: first %v or last %v is outside the range", p, first, last)
		}
		if before := first.Prev(); before.IsValid() && p.Contains(before) {
			t.Errorf("%v: address before the range, %v, is inside it", p, before)
		}
		if after := last.Next(); after.IsValid() && p.Contains(after) {
			t.Errorf("%v: address after the range, %v, is inside it", p, after)
		}
		if p9ModelIsPublic(first) || p9ModelIsPublic(last) {
			t.Errorf("%v: model calls the first or last address public", p)
		}
	}
	for _, a := range []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !p9ModelIsPublic(netip.MustParseAddr(a)) {
			t.Errorf("model calls %s non-public, Requirement 6.4 says public", a)
		}
	}
	if p9ModelIsPublic(netip.Addr{}) {
		t.Error("model calls the zero Addr public")
	}
}
