package egress

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Property 11 drives the real dialer, with the in-process DNS responder of dial_test.go as its only name server.
// No packet leaves the machine: newRecordingSafeDialer stops every attempt that the hook accepts inside the hook,
// before the dialer calls connect.
//
// What the property does not cover, and where that is covered instead:
//
//   - Which ranges isPublicIP refuses. The expected verdicts below come from isPublicIP itself, so this property
//     checks the wiring (the hook runs once per attempt, sees the actual remote address and acts on the verdict).
//     Property 9 pins isPublicIP to an independent CIDR model.
//   - IPv4-mapped addresses. The Go dialer turns an IPv6 answer such as ::ffff:8.8.8.8 into the IPv4 address
//     8.8.8.8 and calls the hook with that address on tcp4, so a mapped form never reaches the hook through a
//     name. Property 10 and TestDialControlHookTable cover mapped input by calling the hook directly. Mapped
//     addresses are therefore left out of the candidates.

const p11Name = "seq.dial-test.example"

// p11WellKnownPublic holds addresses that are public under Requirement 6.4, so that most sequences hold at least
// one candidate that the hook must accept. TestP11CandidatePools checks them against the independent model.
var p11WellKnownPublic = []netip.Addr{
	netip.MustParseAddr("1.1.1.1"),
	netip.MustParseAddr("8.8.8.8"),
	netip.MustParseAddr("9.9.9.9"),
	netip.MustParseAddr("93.184.216.34"),
	netip.MustParseAddr("2606:4700:4700::1111"),
	netip.MustParseAddr("2001:4860:4860::8888"),
}

var (
	// p11BoundaryPool is the boundary pool of Property 9 without the IPv4-mapped addresses.
	p11BoundaryPool = p9FilterAddrs(p9BoundaryPool, func(a netip.Addr) bool { return !a.Is4In6() })

	// p11Ranges is the model range list of Property 9 without ::ffff:0:0/96.
	p11Ranges = p9FilterPrefixes(p9ModelPrefixes, func(p netip.Prefix) bool { return !p.Addr().Is4In6() })
)

// p11AddrGen draws one candidate address: a well-known public one, a boundary address (three in ten, because the
// boundaries are where a wrong decision shows), an address inside a model range, or a random IPv4 or IPv6 address.
// It never returns a zoned or an IPv4-mapped address.
var p11AddrGen = rapid.Custom(func(rt *rapid.T) netip.Addr {
	var a netip.Addr
	switch rapid.IntRange(0, 9).Draw(rt, "source") {
	case 0, 1:
		a = rapid.SampledFrom(p11WellKnownPublic).Draw(rt, "well-known public")
	case 2, 3, 4:
		a = rapid.SampledFrom(p11BoundaryPool).Draw(rt, "boundary")
	case 5, 6:
		a = p9InsideAddr(rt, rapid.SampledFrom(p11Ranges).Draw(rt, "range"))
	case 7:
		a = p9RandomV4(rt)
	default:
		a = p9RandomV6(rt)
	}
	if a.Is4In6() { // a random IPv6 address can land in ::ffff:0:0/96 only by a very small chance
		return p11WellKnownPublic[0]
	}
	return a
})

// p11CandidatesGen draws 1 to 8 distinct candidates in random order. The resolver answer is a set of addresses, and
// a dialer that sees the same address twice may skip the second, so duplicates are left out.
//
// A list that is exactly [::] is extended with 0.0.0.0. The Go resolver does that itself for a lone :: answer
// (golang/go issue 18806) and the dialer would then make a second attempt that is not in the list. Writing both
// addresses out keeps the list equal to the set of attempts.
var p11CandidatesGen = rapid.Custom(func(rt *rapid.T) []netip.Addr {
	cands := rapid.SliceOfNDistinct(p11AddrGen, 1, 8, func(a netip.Addr) netip.Addr { return a }).Draw(rt, "candidates")
	if len(cands) == 1 && cands[0] == netip.IPv6Unspecified() {
		cands = append(cands, netip.IPv4Unspecified())
	}
	return cands
})

// p11Coverage counts the kinds of sequence that the property reached.
type p11Coverage map[string]int

// note records the kinds of one sequence. got is the recorded run of the hook, in the order it ran.
func (c p11Coverage) note(cands []netip.Addr, got []dialAttempt) {
	c["sequence"]++
	var v4, v6, public, nonPublic int
	for _, a := range cands {
		pub := isPublicIP(a)
		switch {
		case a.Is4() && pub:
			c["IPv4 public"]++
			v4++
			public++
		case a.Is4():
			c["IPv4 non-public"]++
			v4++
			nonPublic++
		case pub:
			c["IPv6 public"]++
			v6++
			public++
		default:
			c["IPv6 non-public"]++
			v6++
			nonPublic++
		}
	}
	switch {
	case public > 0 && nonPublic > 0:
		c["mixed public and non-public"]++
	case public > 0:
		c["all public"]++
	default:
		c["all non-public"]++
	}
	if v4 > 0 && v6 > 0 {
		c["IPv4 and IPv6"]++
	}
	// A refused attempt that is not the last one means that the dialer went on to another candidate after it.
	for i, a := range got {
		if a.Err != nil && i < len(got)-1 {
			c["attempt after a refusal"]++
			break
		}
	}
}

// p11CoverageKinds are the kinds that every run must reach, or the run proved nothing about them.
var p11CoverageKinds = []string{
	"mixed public and non-public", "all public", "all non-public",
	"IPv4 public", "IPv4 non-public", "IPv6 public", "IPv6 non-public",
	"IPv4 and IPv6", "attempt after a refusal",
}

// Feature: egress, Property 11: SafeDial's Control hook enforces isPublicIP per attempt
//
// For any sequence of candidate addresses that a resolver returns for one name, the Control hook runs once for each
// candidate, with that candidate's own address and a tcp network. It accepts the candidates for which isPublicIP is
// true and refuses every other one with an error that wraps ErrNonPublicIP. A refused candidate does not stop the
// dialer from trying the next one, and a name that resolves only to non-public addresses fails with ErrNonPublicIP.
//
// **Validates: Requirements 5.2, 5.3, 5.4, 5.6**
func TestPropSafeDialControlEnforcesIsPublicIPPerAttempt(t *testing.T) {
	// The responder needs t.Cleanup, so it is built once here and each check replaces the answer for the name.
	r := newDNSResponder(t, map[string][]netip.Addr{p11Name: nil})
	cov := p11Coverage{}

	rapid.Check(t, func(rt *rapid.T) {
		cands := p11CandidatesGen.Draw(rt, "candidates")
		r.SetAnswers(p11Name, cands...)

		// want is the independent verdict of each candidate. It is computed from the resolver answer and not read
		// back from the hook.
		want := make(map[netip.Addr]bool, len(cands))
		anyPublic := false
		for _, c := range cands {
			want[c] = isPublicIP(c)
			anyPublic = anyPublic || want[c]
		}

		d, attempts := newRecordingSafeDialer(r.Resolver)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(p11Name, "443"))
		if err == nil {
			_ = conn.Close()
			rt.Fatalf("DialContext to %v succeeded; every attempt must be refused or stopped before connect", cands)
		}
		got := attempts()
		cov.note(cands, got)

		// The failure must come from an attempt. A lookup failure or a timeout would leave no attempts to check and
		// would let the rest of the property pass without testing the hook.
		if !errors.Is(err, ErrNonPublicIP) && !errors.Is(err, errDialTestStop) {
			rt.Fatalf("DialContext to %v failed with %v, which is neither a refusal nor a stopped attempt", cands, err)
		}

		// Requirement 5.2: once per candidate, with that candidate's own address.
		if len(got) != len(cands) {
			rt.Fatalf("the hook ran %d times for %d candidates %v: %+v", len(got), len(cands), cands, got)
		}
		seen := make(map[netip.Addr]int, len(got))
		for _, a := range got {
			ap, perr := netip.ParseAddrPort(a.Address)
			if perr != nil {
				rt.Fatalf("the hook saw %q, which is not an address and a port: %v", a.Address, perr)
			}
			switch a.Network {
			case "tcp", "tcp4", "tcp6":
			default:
				rt.Fatalf("the hook saw network %q for %s, want a tcp network", a.Network, a.Address)
			}
			if ap.Port() != 443 {
				rt.Fatalf("the hook saw port %d for %v, want 443", ap.Port(), ap.Addr())
			}
			public, isCandidate := want[ap.Addr()]
			if !isCandidate {
				rt.Fatalf("the hook ran for %v, which is not one of the candidates %v", ap.Addr(), cands)
			}
			seen[ap.Addr()]++

			// Requirements 5.3 and 5.4: accept exactly the public candidates, refuse the others with the sentinel.
			switch {
			case public && a.Err != nil:
				rt.Fatalf("public candidate %v was refused: %v", ap.Addr(), a.Err)
			case !public && a.Err == nil:
				rt.Fatalf("non-public candidate %v was accepted", ap.Addr())
			case !public && !errors.Is(a.Err, ErrNonPublicIP):
				rt.Fatalf("non-public candidate %v was refused with %v, want an error that wraps ErrNonPublicIP", ap.Addr(), a.Err)
			}
		}
		for _, c := range cands {
			if seen[c] != 1 {
				rt.Fatalf("the hook ran %d times for candidate %v, want once; candidates %v, attempts %+v", seen[c], c, cands, got)
			}
		}

		// Requirement 5.6 for any name that resolves only to non-public addresses: the dial fails with the sentinel.
		if !anyPublic && !errors.Is(err, ErrNonPublicIP) {
			rt.Fatalf("every candidate in %v is non-public, but DialContext returned %v, want an error that wraps ErrNonPublicIP", cands, err)
		}
	})

	for _, kind := range p11CoverageKinds {
		if cov[kind] == 0 {
			t.Errorf("the property never reached a %q case, so it proved nothing about it (coverage: %v)", kind, cov)
		}
	}
	t.Logf("coverage: %v", cov)
}

// TestP11CandidatePools shows that the pools behind the generator are what they claim to be. Without it, a slip in
// a pool would quietly remove the public candidates or put an IPv4-mapped address into the answers, which the Go
// dialer would unmap before the hook sees it.
func TestP11CandidatePools(t *testing.T) {
	for _, a := range p11WellKnownPublic {
		if !p9ModelIsPublic(a) {
			t.Errorf("well-known public address %v is not public under the independent model", a)
		}
		if a.Is4In6() {
			t.Errorf("well-known public address %v is IPv4-mapped", a)
		}
	}
	for _, a := range p11BoundaryPool {
		if a.Is4In6() {
			t.Errorf("boundary address %v is IPv4-mapped", a)
		}
	}
	for _, p := range p11Ranges {
		if p.Addr().Is4In6() {
			t.Errorf("range %v is IPv4-mapped", p)
		}
	}
	if len(p11BoundaryPool) == 0 || len(p11Ranges) != len(p9ModelPrefixes)-1 {
		t.Errorf("pools hold %d boundary addresses and %d ranges, want a non-empty pool and every model range but one",
			len(p11BoundaryPool), len(p11Ranges))
	}
	var public, nonPublic int
	for _, a := range p11BoundaryPool {
		if isPublicIP(a) {
			public++
		} else {
			nonPublic++
		}
	}
	if public == 0 || nonPublic == 0 {
		t.Errorf("the boundary pool holds %d public and %d non-public addresses, want both kinds", public, nonPublic)
	}
}
