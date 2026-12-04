package egress

import (
	"net/netip"
	"slices"
	"strings"
)

// This file holds the host admission classifier that CONNECT (Requirement 8) and plain-HTTP proxying (Requirement
// 10) share. It is a pure function over a host string and three inputs, so a test can hand it a synthetic list that
// holds an IP literal or github.com, which no parsed Permit can hold. It dials nothing, emits nothing and writes no
// status. The callers do that, using the fixed reason strings below.

// hostSets is what admitHost compares a host against. Every entry is a lowercase host name with no port, as the
// Permit getters return it.
type hostSets struct {
	// connect is the Connect_Host list of the Session's phase. An empty list admits no host.
	connect []string
	// registry is the Registry_Host of every Registry_Route.
	registry []string
	// pkgActive is PkgProxy_Active. Registry hosts are refused only while it is true (Requirements 8.7, 10.3).
	pkgActive bool
}

// The fixed reasons that admitHost returns. They hold no guest text, so a caller may place one in an Event.Detail.
const (
	reasonHostEmpty      = "host is empty"
	reasonHostIPLiteral  = "host is an IP address literal"
	reasonHostGitHub     = "host is under github.com"
	reasonHostNotAllowed = "host is not a connect host"
	reasonHostRegistry   = "host is a registry host while the package proxy is on"
)

const (
	gitHubHost       = "github.com"
	gitHubHostSuffix = ".github.com"
)

// admitHost reports whether the Handler may open a connection to host for a CONNECT or plain-HTTP request. It
// returns ok true and an empty reason when it may. It returns ok false and one of the fixed reasons above when it
// may not, and the refusal is the same in every case: the caller answers 403 and makes no dial.
//
// host is the host of the request without its port. admitHost lowercases the ASCII letters A to Z of it and
// changes nothing else, so that the comparisons below are made on the form of Requirement 8.1. It does not strip a
// trailing dot, fold any non-ASCII letter or normalise Unicode, so a name that differs from a list entry in any of
// those ways matches nothing.
//
// The checks run in this order, and the first that refuses decides (Requirements 8.4 to 8.7, 10.3):
//
//  1. an empty host (a defence in depth; the callers refuse an empty host first, Requirement 8.2);
//  2. an IP_Literal, even when the list holds it;
//  3. a Banned_GitHub_Host, even when the list holds it;
//  4. a host that no Connect_Host equals byte for byte;
//  5. a Registry_Host, while pkgActive is true, even when it is a Connect_Host.
func admitHost(host string, sets hostSets) (ok bool, reason string) {
	host = asciiLower(host)
	switch {
	case host == "":
		return false, reasonHostEmpty
	case isIPLiteralHost(host):
		return false, reasonHostIPLiteral
	case isBannedGitHubHost(host):
		return false, reasonHostGitHub
	case !slices.Contains(sets.connect, host):
		return false, reasonHostNotAllowed
	case sets.pkgActive && slices.Contains(sets.registry, host):
		return false, reasonHostRegistry
	default:
		return true, ""
	}
}

// hostSets builds the admission lists from what newHandler stored from the Permit getters. A Handler whose phase
// is not valid has connectErr set, and its Connect_Host list is empty, so it admits no host.
func (h *handler) hostSets() hostSets {
	sets := hostSets{pkgActive: h.pkgActive}
	if h.connectErr == nil {
		sets.connect = h.connectHosts
	}
	sets.registry = make([]string, 0, len(h.registries))
	for _, route := range h.registries {
		sets.registry = append(sets.registry, route.Host)
	}
	return sets
}

// asciiLower returns s with each of the letters A to Z turned into its lowercase form. It touches no other byte.
// Unlike strings.ToLower it applies no Unicode case mapping, so a letter such as the Kelvin sign (U+212A) stays
// as it is and never becomes a "k". Every byte of a multi-byte UTF-8 sequence is 0x80 or more, so the byte loop
// cannot alter one.
func asciiLower(s string) string {
	first := -1
	for i := 0; i < len(s); i++ {
		if c := s[i]; 'A' <= c && c <= 'Z' {
			first = i
			break
		}
	}
	if first < 0 {
		return s
	}
	b := []byte(s)
	for i := first; i < len(b); i++ {
		if c := b[i]; 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// isBannedGitHubHost reports whether host is a Banned_GitHub_Host: github.com or any name under it. host is
// expected in lowercase. A name with a trailing dot is not banned by this test, and no list holds one, so it is
// refused as a host that is not a Connect_Host.
func isBannedGitHubHost(host string) bool {
	return host == gitHubHost || strings.HasSuffix(host, gitHubHostSuffix)
}

// isIPLiteralHost reports whether host is an IP_Literal, which is an address in any form that a resolver or a
// dialer might read as an address (Glossary). It errs towards refusing. A host is an IP_Literal when:
//
//   - netip.ParseAddr accepts it;
//   - it contains ':' or '[' (IPv6, with or without brackets or a zone);
//   - it has one to four dot-separated parts that are each a decimal, octal or 0x hexadecimal number, which are
//     the forms inet_aton accepts (1.2.3.4, 127.1, 2130706433, 0177.0.0.1, 0x7f.0.0.1);
//   - its last label is all digits, because no top-level domain is numeric (host.123, 1.2.3.4.5).
//
// An octal part is a string of decimal digits, so the decimal test covers it, and a part such as "09" that is not
// valid octal is refused as well.
func isIPLiteralHost(host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return true
	}
	if strings.ContainsAny(host, ":[") {
		return true
	}
	parts := strings.Split(host, ".")
	if isDecimalDigits(parts[len(parts)-1]) {
		return true
	}
	if len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		if !isInetAtonPart(part) {
			return false
		}
	}
	return true
}

// isInetAtonPart reports whether part is a number in a base that inet_aton accepts: decimal or octal (digits
// only), or hexadecimal with a 0x or 0X prefix. The prefix alone ("0x") counts, because inet_aton reads it as zero.
func isInetAtonPart(part string) bool {
	if len(part) >= 2 && part[0] == '0' && (part[1] == 'x' || part[1] == 'X') {
		return strings.Trim(part[2:], "0123456789abcdefABCDEF") == ""
	}
	return isDecimalDigits(part)
}

// isDecimalDigits reports whether s is not empty and holds only the digits 0 to 9.
func isDecimalDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
