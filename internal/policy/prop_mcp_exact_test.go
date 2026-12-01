package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
	"pgregory.net/rapid"
)

// propmcpMaxName is the upper end of the name lengths Requirement 12.6 quantifies over.
const propmcpMaxName = 65536

// propmcpExtraTools are allowlist entries added to generated servers so that wildcard characters, a non-ASCII NFC
// name, a case variant of a pool tool, a control byte and a rune that case-folds to ASCII ('K', Kelvin sign) are
// real allowlist entries and not only lookup names.
var propmcpExtraTools = []string{"*", "**", "?", "café", "Search", "a\tb", "\u212a"}

// propmcpPads are bytes and runes a look-alike name may carry before or after the real name.
var propmcpPads = []string{" ", "\t", "\n", "\r", "\x00", "\u00a0", "\u200b", "\ufeff"}

// propmcpWildcards are lookup names that would match many entries if the rules treated them as patterns.
var propmcpWildcards = []string{"*", "**", "?", "*?", "[a-z]*", ".*", "%"}

// propmcpAugment sometimes adds propmcpExtraTools to servers of d whose allowlist is already non-empty, keeping
// entries distinct. Empty and missing allowlists stay as generated.
func propmcpAugment(t *rapid.T, d *gpDoc) {
	for i := range d.MCP {
		m := &d.MCP[i]
		if len(m.Tools) == 0 || !rapid.Bool().Draw(t, "extraTools?") {
			continue
		}
		extra := rapid.SliceOfNDistinct(rapid.SampledFrom(propmcpExtraTools), 1, 3, rapid.ID[string]).Draw(t, "extraTools")
		for _, e := range extra {
			if !slices.Contains(m.Tools, e) {
				m.Tools = append(m.Tools, e)
			}
		}
	}
}

// propmcpOracle is Requirement 12.3 written against the model: the tool is non-empty, a server whose name equals
// server byte for byte exists, and its allowlist holds an entry equal to tool byte for byte. Generated server names
// are distinct, so the first match is the only one.
func propmcpOracle(servers []gpMCP, server, tool string) bool {
	if tool == "" {
		return false
	}
	for _, s := range servers {
		if s.Name == server {
			return slices.Contains(s.Tools, tool)
		}
	}
	return false
}

// propmcpPadTo extends s with pad (repeated, then cut) to exactly n bytes; s longer than n is cut to n bytes.
func propmcpPadTo(s, pad string, n int) string {
	if len(s) >= n {
		return s[:n]
	}
	return s + strings.Repeat(pad, (n-len(s))/len(pad)+1)[:n-len(s)]
}

// propmcpFlipFirst replaces the first rune of s with its next simple case fold (for example 's' with 'S', or 'k'
// with 'K' and then the Kelvin sign), so the result differs from s only in letter case.
func propmcpFlipFirst(s string) string {
	r, size := utf8.DecodeRuneInString(s)
	if size == 0 || r == utf8.RuneError {
		return s
	}
	return string(unicode.SimpleFold(r)) + s[size:]
}

// propmcpVariant draws a look-alike of base: a case, normalization or padding variant, a proper prefix or suffix
// (possibly cut inside a rune), an extension, a wildcard, a one-byte change, an invalid-UTF-8 insertion, or a long
// name of up to propmcpMaxName bytes. The result may equal base (for example the lower-case form of a lower-case
// name); callers compare bytes rather than assume a difference.
func propmcpVariant(t *rapid.T, base, label string) string {
	switch rapid.IntRange(0, 9).Draw(t, label+"Kind") {
	case 0: // letter case
		switch rapid.IntRange(0, 3).Draw(t, label+"Case") {
		case 0:
			return strings.ToUpper(base)
		case 1:
			return strings.ToLower(base)
		case 2:
			return strings.ToTitle(base)
		default:
			return propmcpFlipFirst(base)
		}
	case 1: // Unicode normalization
		forms := []norm.Form{norm.NFC, norm.NFD, norm.NFKC, norm.NFKD}
		return forms[rapid.IntRange(0, len(forms)-1).Draw(t, label+"Form")].String(base)
	case 2: // padding
		pad := rapid.SampledFrom(propmcpPads).Draw(t, label+"Pad")
		switch rapid.IntRange(0, 2).Draw(t, label+"PadSide") {
		case 0:
			return pad + base
		case 1:
			return base + pad
		default:
			return pad + base + pad
		}
	case 3: // proper prefix, cut at any byte
		if base == "" {
			return ""
		}
		return base[:rapid.IntRange(0, len(base)-1).Draw(t, label+"PrefixLen")]
	case 4: // proper suffix, cut at any byte
		if base == "" {
			return ""
		}
		return base[rapid.IntRange(1, len(base)).Draw(t, label+"SuffixAt"):]
	case 5: // extension
		ext := rapid.SampledFrom([]string{"x", "s", "_", "-", "/", ".", "*", "\x00x", base}).Draw(t, label+"Ext")
		if rapid.Bool().Draw(t, label+"ExtFront") {
			return ext + base
		}
		return base + ext
	case 6: // wildcard
		switch rapid.IntRange(0, 2).Draw(t, label+"WildKind") {
		case 0:
			return rapid.SampledFrom(propmcpWildcards).Draw(t, label+"Wild")
		case 1:
			if base == "" {
				return "*"
			}
			return base[:rapid.IntRange(0, len(base)-1).Draw(t, label+"WildCut")] + "*"
		default:
			return strings.Repeat("?", utf8.RuneCountInString(base))
		}
	case 7: // one byte changed
		if base == "" {
			return "\x00"
		}
		b := []byte(base)
		i := rapid.IntRange(0, len(b)-1).Draw(t, label+"FlipAt")
		b[i] ^= rapid.SampledFrom([]byte{0x20, 0x01, 0x80}).Draw(t, label+"FlipMask")
		return string(b)
	case 8: // invalid UTF-8 inserted
		i := rapid.IntRange(0, len(base)).Draw(t, label+"InvalidAt")
		bad := rapid.SampledFrom([]string{"\xff", "\xc3", "\xe2\x82", "\xed\xa0\x80", "\xc0\xaf"}).Draw(t, label+"Invalid")
		return base[:i] + bad + base[i:]
	default: // long, up to propmcpMaxName bytes
		n := rapid.SampledFrom([]int{len(base) + 1, 4096, propmcpMaxName - 1, propmcpMaxName}).Draw(t, label+"LongLen")
		pad := rapid.SampledFrom([]string{"\x00", " ", "a", "\xff"}).Draw(t, label+"LongPad")
		if base != "" && rapid.Bool().Draw(t, label+"LongRepeat") {
			pad = base
		}
		return propmcpPadTo(base, pad, n)
	}
}

// propmcpArbitrary draws a name with no tie to the Permit: empty, arbitrary bytes (usually short, sometimes up to
// 4 KiB), a wildcard, or a long run of one byte up to propmcpMaxName.
func propmcpArbitrary(t *rapid.T, label string) string {
	switch rapid.IntRange(0, 5).Draw(t, label+"ArbKind") {
	case 0:
		return ""
	case 1, 2:
		return string(rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, label+"Bytes"))
	case 3:
		return string(rapid.SliceOfN(rapid.Byte(), 0, 4096).Draw(t, label+"LongBytes"))
	case 4:
		return rapid.SampledFrom(propmcpWildcards).Draw(t, label+"Wild")
	default:
		b := rapid.Byte().Draw(t, label+"RunByte")
		n := rapid.SampledFrom([]int{1, 256, propmcpMaxName}).Draw(t, label+"RunLen")
		return strings.Repeat(string([]byte{b}), n)
	}
}

// propmcpPair is one lookup and the name pair it was derived from.
type propmcpPair struct {
	server, tool         string
	baseServer, baseTool string
}

// propmcpAllTools lists every allowlist entry of every server in servers, plus the generator's tool pool and
// propmcpExtraTools, so lookups also use names allowlisted nowhere.
func propmcpAllTools(servers []gpMCP) []string {
	out := slices.Concat(gpToolPool, propmcpExtraTools)
	for _, s := range servers {
		out = append(out, s.Tools...)
	}
	return out
}

// propmcpDrawPair draws a server name (a real one, a look-alike of a real one, or an arbitrary one) and a tool name
// (an entry of that server, an entry of any server or pool, a look-alike of one, or an arbitrary one).
func propmcpDrawPair(t *rapid.T, servers []gpMCP) propmcpPair {
	var pr propmcpPair
	var real *gpMCP
	switch k := rapid.IntRange(0, 3).Draw(t, "serverKind"); {
	case len(servers) > 0 && k <= 1:
		real = &servers[rapid.IntRange(0, len(servers)-1).Draw(t, "serverIndex")]
		pr.server, pr.baseServer = real.Name, real.Name
	case len(servers) > 0 && k == 2:
		real = &servers[rapid.IntRange(0, len(servers)-1).Draw(t, "serverIndex")]
		pr.baseServer = real.Name
		pr.server = propmcpVariant(t, real.Name, "server")
	default:
		pr.server = propmcpArbitrary(t, "server")
		pr.baseServer = pr.server
	}

	all := propmcpAllTools(servers)
	switch k := rapid.IntRange(0, 4).Draw(t, "toolKind"); {
	case k == 0 && real != nil && len(real.Tools) > 0:
		pr.tool = rapid.SampledFrom(real.Tools).Draw(t, "ownTool")
		pr.baseTool = pr.tool
	case k == 1:
		pr.tool = rapid.SampledFrom(all).Draw(t, "anyTool")
		pr.baseTool = pr.tool
	case k == 2 || k == 3:
		base := rapid.SampledFrom(all).Draw(t, "variantBase")
		if real != nil && len(real.Tools) > 0 && rapid.Bool().Draw(t, "variantOfOwn") {
			base = rapid.SampledFrom(real.Tools).Draw(t, "variantBaseOwn")
		}
		pr.baseTool = base
		pr.tool = propmcpVariant(t, base, "tool")
	default:
		pr.tool = propmcpArbitrary(t, "tool")
		pr.baseTool = pr.tool
	}
	return pr
}

// propmcpShow quotes s for a failure message, cut to its first 120 bytes.
func propmcpShow(s string) string {
	if len(s) <= 120 {
		return fmt.Sprintf("%q", s)
	}
	return fmt.Sprintf("%q... (%d bytes)", s[:120], len(s))
}

// propmcpCall calls p.MCPToolAllowed and turns a panic into a returned value.
func propmcpCall(p Permit, server, tool string) (allowed bool, panicked any) {
	defer func() { panicked = recover() }()
	return p.MCPToolAllowed(server, tool), nil
}

// propmcpCounts records which kinds of case one run reached.
type propmcpCounts struct {
	allowed, nearMiss, otherServer, emptyAllowlist, invalidUTF8, long int
}

// Feature: policy-and-capfs, Property 21: For any Permit and any server and tool names of 0 to 65,536 bytes
// (including invalid UTF-8, NUL and control bytes), MCPToolAllowed returns without panicking, returns true only when
// the tool name is non-empty, the server name equals an MCP server name byte-for-byte, and that server's allowlist
// contains the tool name byte-for-byte (no case folding, normalization, trimming or wildcards; an empty or missing
// allowlist allows nothing), and returns the same result on repeated calls.
//
// **Validates: Requirements 12.3, 12.4, 12.5, 12.6**
func TestPropMCPToolExactMatch(t *testing.T) {
	var c propmcpCounts
	rapid.Check(t, func(rt *rapid.T) {
		d := genPermitDocAny().Draw(rt, "permit").Model.clone()
		propmcpAugment(rt, &d)
		g := gpBuild(d)
		p := gpMustParse(rt, g.Doc)
		servers := g.Model.MCP

		check := func(server, tool string) bool {
			want := propmcpOracle(servers, server, tool)
			got, pv := propmcpCall(p, server, tool)
			if pv != nil {
				rt.Fatalf("MCPToolAllowed(%s, %s) panicked: %v", propmcpShow(server), propmcpShow(tool), pv)
			}
			if got != want {
				rt.Fatalf("MCPToolAllowed(%s, %s) = %v, want %v\n--- document ---\n%s--- end ---",
					propmcpShow(server), propmcpShow(tool), got, want, g.Doc)
			}
			again, pv := propmcpCall(p, strings.Clone(server), strings.Clone(tool))
			if pv != nil || again != got {
				rt.Fatalf("MCPToolAllowed(%s, %s) gave %v, then %v (panic %v) on a repeated call",
					propmcpShow(server), propmcpShow(tool), got, again, pv)
			}
			if zero, pv := propmcpCall(Permit{}, server, tool); pv != nil || zero {
				rt.Fatalf("Permit{}.MCPToolAllowed(%s, %s) = %v (panic %v), want false",
					propmcpShow(server), propmcpShow(tool), zero, pv)
			}
			if !utf8.ValidString(server) || !utf8.ValidString(tool) {
				c.invalidUTF8++
			}
			if len(server) >= 4096 || len(tool) >= 4096 {
				c.long++
			}
			if got {
				c.allowed++
			}
			return got
		}

		// Every allowlist entry on its own server, every other server's entries, and the 12.5 names on servers with
		// an empty or missing allowlist.
		for i, s := range servers {
			for _, tool := range s.Tools {
				if !check(s.Name, tool) {
					rt.Fatalf("tool %q allowlisted on server %q is not allowed", tool, s.Name)
				}
			}
			for j, o := range servers {
				if j == i {
					continue
				}
				for _, tool := range o.Tools {
					if !slices.Contains(s.Tools, tool) {
						check(s.Name, tool)
						c.otherServer++
					}
				}
			}
			if len(s.Tools) == 0 {
				for _, tool := range append([]string{"", "*", "**", "?"}, propmcpAllTools(servers)...) {
					check(s.Name, tool)
					c.emptyAllowlist++
				}
			}
		}

		// Look-alike and arbitrary lookups.
		for range rapid.IntRange(1, 8).Draw(rt, "lookups") {
			pr := propmcpDrawPair(rt, servers)
			got := check(pr.server, pr.tool)
			derived := pr.server != pr.baseServer || pr.tool != pr.baseTool
			if derived && !got && propmcpOracle(servers, pr.baseServer, pr.baseTool) {
				c.nearMiss++
			}
		}
	})

	t.Logf("allowed %d, near-miss denied %d, other-server denied %d, empty-allowlist %d, invalid UTF-8 %d, long (>= 4 KiB) %d",
		c.allowed, c.nearMiss, c.otherServer, c.emptyAllowlist, c.invalidUTF8, c.long)
	for name, n := range map[string]int{
		"allowed lookup":                     c.allowed,
		"denied look-alike of allowed pair":  c.nearMiss,
		"tool allowlisted on another server": c.otherServer,
		"lookup on an empty allowlist":       c.emptyAllowlist,
		"lookup with invalid UTF-8":          c.invalidUTF8,
		"lookup of 4 KiB or more":            c.long,
	} {
		if n == 0 {
			t.Errorf("no generated case reached a %s", name)
		}
	}
}
