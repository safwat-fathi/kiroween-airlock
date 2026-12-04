package egress

import (
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 10: IPv4-mapped addresses are never public
//
// For any IPv4 address a, public or not, isPublicIP of the IPv4-mapped IPv6 form of a (::ffff:a.b.c.d) is false.
// Every ::ffff:0:0/96 address is refused whatever IPv4 address it embeds, so the check must not unmap first: a
// mapped form of a public address (::ffff:1.1.1.1) would otherwise reach the dialer as an ordinary public one.
//
// Each generated IPv4 address is turned into the mapped form through five independent routes (the 16-byte form of
// netip.Addr, hand-built bytes, a 16-byte net.IP, dotted text and hexadecimal text), each with and without a zone,
// and isPublicIP must refuse every one. When the address is public by construction, its plain IPv4 form must be
// accepted. That control shows that the refusal comes from the mapped form and not from an input that was never
// public.
//
// **Validates: Requirements 6.5**

// p10Class says what the generator knows about an input without asking isPublicIP.
type p10Class int

const (
	p10Unclassified p10Class = iota // any four bytes; no claim about the plain form
	p10Public                       // in none of the ranges of Requirement 6.1, by construction
	p10NonPublic                    // inside one of the ranges of Requirement 6.1, by construction
)

// p10Input is one generated IPv4 address and what is known about it.
type p10Input struct {
	v4    [4]byte
	class p10Class
}

// p10Anchors are well-known public addresses (Requirement 6.4).
var p10Anchors = [][4]byte{
	{1, 1, 1, 1}, {1, 0, 0, 1}, {8, 8, 8, 8}, {8, 8, 4, 4}, {9, 9, 9, 9}, {208, 67, 222, 222},
}

// p10PublicOctets are first octets whose whole /8 lies outside every range of Requirement 6.1. The octets 0, 10,
// 100, 127, 169, 172, 192, 198, 203 and 224 to 255 are left out because each holds a listed range.
var p10PublicOctets = p10Octets([][2]int{
	{1, 9}, {11, 99}, {101, 126}, {128, 168}, {173, 191}, {199, 202}, {204, 223},
})

func p10Octets(spans [][2]int) []byte {
	var out []byte
	for _, s := range spans {
		for o := s[0]; o <= s[1]; o++ {
			out = append(out, byte(o))
		}
	}
	return out
}

// p10NonPublicPrefixes is this test's own copy of the IPv4 ranges of Requirement 6.1, kept apart from the
// production table so that the oracle does not share the data under test.
var p10NonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// p10InPrefix returns an address inside p. Mode 0 sets every host bit to zero (the first address of the range),
// mode 1 sets every host bit to one (the last address) and any other mode takes the host bits from r.
func p10InPrefix(p netip.Prefix, mode int, r uint32) [4]byte {
	base4 := p.Masked().Addr().As4()
	base := binary.BigEndian.Uint32(base4[:])
	hostMask := ^uint32(0) >> uint(p.Bits())
	var host uint32
	switch mode {
	case 0:
		host = 0
	case 1:
		host = hostMask
	default:
		host = r & hostMask
	}
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], base|host)
	return out
}

func p10Bytes(r uint32) [4]byte {
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], r)
	return out
}

// p10IPv4 draws IPv4 addresses: well-known public ones, random public ones, addresses inside each listed range
// (biased toward the first and last address of the range), and any four bytes.
func p10IPv4() *rapid.Generator[p10Input] {
	return rapid.Custom(func(t *rapid.T) p10Input {
		switch rapid.IntRange(0, 6).Draw(t, "kind") {
		case 0:
			return p10Input{v4: rapid.SampledFrom(p10Anchors).Draw(t, "anchor"), class: p10Public}
		case 1, 2:
			first := rapid.SampledFrom(p10PublicOctets).Draw(t, "firstOctet")
			rest := p10Bytes(rapid.Uint32().Draw(t, "restOctets"))
			return p10Input{v4: [4]byte{first, rest[1], rest[2], rest[3]}, class: p10Public}
		case 3, 4, 5:
			prefix := rapid.SampledFrom(p10NonPublicPrefixes).Draw(t, "range")
			mode := rapid.IntRange(0, 2).Draw(t, "hostBits")
			r := rapid.Uint32().Draw(t, "randomHostBits")
			return p10Input{v4: p10InPrefix(prefix, mode, r), class: p10NonPublic}
		default:
			return p10Input{v4: p10Bytes(rapid.Uint32().Draw(t, "any")), class: p10Unclassified}
		}
	})
}

// p10MappedForms returns the IPv4-mapped IPv6 form of v built five ways. It fails the property when a route does
// not produce an address that is mapped, embeds v, and equals the other routes, so that a mistake in this helper
// cannot make the property pass without testing a mapped address.
func p10MappedForms(t *rapid.T, v [4]byte) []netip.Addr {
	plain := netip.AddrFrom4(v)

	var raw [16]byte
	raw[10], raw[11] = 0xff, 0xff
	copy(raw[12:], v[:])

	fromSlice, ok := netip.AddrFromSlice(net.IPv4(v[0], v[1], v[2], v[3]))
	if !ok {
		t.Fatalf("netip.AddrFromSlice(net.IPv4(%v)) failed", v)
	}
	dotted, err := netip.ParseAddr(fmt.Sprintf("::ffff:%d.%d.%d.%d", v[0], v[1], v[2], v[3]))
	if err != nil {
		t.Fatalf("parse dotted mapped form of %v: %v", v, err)
	}
	hex, err := netip.ParseAddr(fmt.Sprintf("::ffff:%x:%x", uint16(v[0])<<8|uint16(v[1]), uint16(v[2])<<8|uint16(v[3])))
	if err != nil {
		t.Fatalf("parse hexadecimal mapped form of %v: %v", v, err)
	}

	forms := []netip.Addr{
		netip.AddrFrom16(plain.As16()),
		netip.AddrFrom16(raw),
		fromSlice,
		dotted,
		hex,
	}
	for i, f := range forms {
		if !f.Is4In6() {
			t.Fatalf("mapped form %d of %v = %v, want an IPv4-mapped address", i, plain, f)
		}
		if f.Unmap() != plain {
			t.Fatalf("mapped form %d of %v = %v, which embeds %v", i, plain, f, f.Unmap())
		}
		if f != forms[0] {
			t.Fatalf("mapped form %d of %v = %v, differs from form 0 = %v", i, plain, f, forms[0])
		}
	}
	return forms
}

func TestProp10MappedAddressesNeverPublic(t *testing.T) {
	var publicInputs, nonPublicInputs, zonedChecks, mappedChecks int

	rapid.Check(t, func(t *rapid.T) {
		in := p10IPv4().Draw(t, "ipv4")
		zone := rapid.StringMatching(`[a-z][a-z0-9]{0,7}`).Draw(t, "zone")
		plain := netip.AddrFrom4(in.v4)

		for i, f := range p10MappedForms(t, in.v4) {
			if isPublicIP(f) {
				t.Fatalf("isPublicIP(%v) = true for mapped form %d of %v, want false", f, i, plain)
			}
			mappedChecks++

			z := f.WithZone(zone)
			if z.Zone() != zone || !z.Is4In6() {
				t.Fatalf("WithZone(%q) of %v = %v, want a mapped address that carries the zone", zone, f, z)
			}
			if isPublicIP(z) {
				t.Fatalf("isPublicIP(%v) = true for zoned mapped form %d of %v, want false", z, i, plain)
			}
			zonedChecks++
		}

		switch in.class {
		case p10Public:
			// Control: the same address in plain IPv4 form is accepted, so the refusals above come from the mapped
			// form and not from an input that was never public.
			if !isPublicIP(plain) {
				t.Fatalf("isPublicIP(%v) = false for a public IPv4 address, want true", plain)
			}
			publicInputs++
		case p10NonPublic:
			nonPublicInputs++
		case p10Unclassified:
			// No claim about the plain form; the mapped form is still refused.
		default:
			t.Fatalf("unknown input class %d", in.class)
		}
	})

	if publicInputs == 0 || nonPublicInputs == 0 || zonedChecks == 0 || mappedChecks == 0 {
		vacuous(t, "vacuous run: %d public inputs, %d non-public inputs, %d zoned checks, %d mapped checks; want all non-zero",
			publicInputs, nonPublicInputs, zonedChecks, mappedChecks)
	}
}
