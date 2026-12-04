package egress

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"airlock/internal/policy"
	"pgregory.net/rapid"
)

// Feature: egress, Property 8: Dispatch falls through to Factotum by exclusion
//
// For any decoded request path that neither equals /mcp nor begins with /mcp/ nor begins with /pkg/ (including
// near-misses such as /mcpx, /pkgs/ and /MCP/x), the request reaches Factotum.
//
// The Handler is built once per configuration, and all five of its branch functions are replaced with recording
// functions, so the test sees which branch the dispatch rules chose and nothing else runs. Requests are not CONNECT
// and have an empty URL.Host, which leaves rules 4 to 6 of Requirement 4.6: /pkg/ while the Pkg_Proxy is active,
// /mcp, and Factotum. Every generated request is sent to every configuration, so each path meets an active and an
// inactive Pkg_Proxy (PkgProxy_Active is PkgProxy && Phase == policy.PkgInstall, Requirements 4.3 and 4.7). The
// branch that was called must equal the answer of an independent oracle, and it must be the only branch called.
//
// The oracle decides on the first path segment and not on string prefixes, so it does not share the prefix tests of
// ServeHTTP. The decision is on the decoded URL.Path, so a request target such as /%6dcp/x, which decodes to
// /mcp/x, is an MCP request, and /%256dcp/x, which decodes to /%6dcp/x, is not.
//
// Four things keep the property from passing for the wrong reason:
//
//   - Each iteration draws one request from each of six families (a /pkg/ path, a /mcp path, a near-miss, a random
//     path, and a percent-encoded request target for the first two and for the last two), and each family carries
//     an expectation written out in p8Expect. A generator that drifts out of its family fails the run, and so does an
//     oracle that disagrees with the family.
//   - Counters fail the run if a branch was never reached under an active and an inactive Pkg_Proxy, if a family
//     was never drawn, if no request target was percent-encoded, if percent-decoding never changed the branch, or if
//     a /pkg/ path never fell through to Factotum.
//   - A fixed table of the named paths of Requirement 4.8 (/mcpx, /pkgs/, /MCP/x, /pkg and more) runs first, on
//     every run, against hard-coded branches. It also checks the oracle itself.
//   - Methods other than CONNECT include "connect" and "Connect". HTTP method names are case-sensitive, so those
//     are ordinary methods and the path decides.
//
// **Validates: Requirements 4.8**

// The branches of the Handler, as the recording functions name them.
const (
	p8Connect  = "connect"
	p8Plain    = "plain"
	p8Pkg      = "pkg"
	p8MCP      = "mcp"
	p8Factotum = "factotum"
)

// The families a generated path is drawn from. p8Expect says what each one must do.
const (
	p8BasePkg      = "pkg"       // /pkg/ followed by anything
	p8BaseMCP      = "mcp"       // /mcp, or /mcp/ followed by anything
	p8BaseNearMiss = "near-miss" // looks like one of the two and is neither
	p8BaseRandom   = "random"    // any string; the oracle decides
)

// p8TB is the part of testing.TB that *testing.T and *rapid.T share, so one check serves the fixed table and the
// property.
type p8TB interface {
	Helper()
	Fatalf(format string, args ...any)
}

// p8Recorder holds the branches that were called on one Handler. A request runs on the calling goroutine, so no lock
// is needed.
type p8Recorder struct{ calls []string }

func (r *p8Recorder) branch(name string) http.HandlerFunc {
	return func(http.ResponseWriter, *http.Request) { r.calls = append(r.calls, name) }
}

// p8Dispatcher is one Handler whose branches are recording functions.
type p8Dispatcher struct {
	name string
	// pkgActive is what Requirement 4.7 says PkgProxy_Active is for this configuration. The test computes it from the
	// configuration, and does not read it from the Handler.
	pkgActive bool
	h         *handler
	rec       *p8Recorder
}

// route sends req to the Handler and returns the branches that were called, in order.
func (d *p8Dispatcher) route(req *http.Request) []string {
	d.rec.calls = nil
	d.h.ServeHTTP(httptest.NewRecorder(), req)
	return d.rec.calls
}

// p8Dispatchers builds the Handlers once. Only the first has an active Pkg_Proxy. The other five are the ways to
// leave it off: the flag off, and the flag on with a phase other than pkg:install (Requirement 4.7), including the
// invalid phase.
func p8Dispatchers(t *testing.T) []*p8Dispatcher {
	t.Helper()
	permit := testPermit(t)
	configs := []struct {
		name     string
		pkgProxy bool
		phase    policy.Phase
	}{
		{"PkgProxy on, pkg:install", true, policy.PkgInstall},
		{"PkgProxy off, pkg:install", false, policy.PkgInstall},
		{"PkgProxy on, agent:code", true, policy.AgentCode},
		{"PkgProxy off, agent:code", false, policy.AgentCode},
		{"PkgProxy on, invalid phase", true, policy.PhaseInvalid},
		{"PkgProxy off, invalid phase", false, policy.PhaseInvalid},
	}
	out := make([]*p8Dispatcher, 0, len(configs))
	for _, c := range configs {
		h := newEgressTestConfig(t, permit, withPhase(c.phase), withPkgProxy(c.pkgProxy)).Concrete()
		rec := &p8Recorder{}
		h.connect = rec.branch(p8Connect)
		h.plain = rec.branch(p8Plain)
		h.pkg = rec.branch(p8Pkg)
		h.mcp = rec.branch(p8MCP)
		h.factotum = rec.branch(p8Factotum)
		out = append(out, &p8Dispatcher{
			name:      c.name,
			pkgActive: c.pkgProxy && c.phase == policy.PkgInstall,
			h:         h,
			rec:       rec,
		})
	}
	return out
}

// p8Oracle names the branch for a non-CONNECT request with an empty URL.Host and the given decoded path. It reads
// the first segment of the path: "mcp" with or without anything after it goes to MCP, "pkg" with a slash after it
// goes to the Pkg_Proxy while that is active, and everything else, including a path with no leading slash, goes to
// Factotum.
func p8Oracle(path string, pkgActive bool) string {
	if !strings.HasPrefix(path, "/") {
		return p8Factotum
	}
	first, _, hasSlash := strings.Cut(path[1:], "/")
	switch {
	case first == "mcp":
		return p8MCP
	case first == "pkg" && hasSlash && pkgActive:
		return p8Pkg
	default:
		return p8Factotum
	}
}

// p8Expect is what the family of a generated path requires, written down apart from the oracle. It returns "" for a
// family that makes no claim.
func p8Expect(base string, pkgActive bool) string {
	switch base {
	case p8BasePkg:
		if pkgActive {
			return p8Pkg
		}
		return p8Factotum
	case p8BaseMCP:
		return p8MCP
	case p8BaseNearMiss:
		return p8Factotum
	default:
		return ""
	}
}

// p8Input is one generated request.
type p8Input struct {
	method  string
	decoded string // the value of URL.Path that the Handler dispatches on
	wire    string // the origin-form request target that decoded came from; "" when the URL is built from decoded
	base    string // the family decoded was drawn from
}

// request builds the request. A percent-encoded target goes through url.ParseRequestURI, which is what net/http's
// server does, and the result must decode to exactly decoded, so that the generator cannot drift unnoticed.
func (in p8Input) request(t p8TB) *http.Request {
	t.Helper()
	u := &url.URL{Path: in.decoded}
	if in.wire != "" {
		parsed, err := url.ParseRequestURI(in.wire)
		if err != nil {
			t.Fatalf("generator bug: request target %q does not parse: %v", in.wire, err)
		}
		if parsed.Path != in.decoded || parsed.Host != "" || parsed.Scheme != "" || parsed.Opaque != "" || parsed.RawQuery != "" {
			t.Fatalf("generator bug: request target %q parsed to %+v, want path %q and nothing else", in.wire, *parsed, in.decoded)
		}
		u = parsed
	}
	return &http.Request{Method: in.method, URL: u, Header: http.Header{}}
}

// p8NearMissLiterals are paths that look like the MCP or Pkg_Proxy path and are neither. Each must reach Factotum
// whatever the state of the Pkg_Proxy. They include the three of Requirement 4.8, the /pkg path without its
// trailing slash, a double slash, a decoded percent sign, a Unicode letter that folds to ASCII (U+212A KELVIN SIGN
// folds to k, so strings.EqualFold would treat the first one as /pkg/), and paths with no leading slash.
var p8NearMissLiterals = []string{
	"/mcpx", "/mcpx/", "/mcp-x", "/mcp.", "/mcp~", "/mcps/x",
	"/pkgs/", "/pkg", "/pkgs", "/pkgx/y", "/pkg.",
	"/MCP", "/MCP/x", "/Mcp/x", "/mCp/x", "/PKG/x", "/Pkg/x", "/pKg/",
	"//mcp", "//mcp/x", "//pkg/x", "/./mcp", "/./pkg/x", "/x/mcp", "/x/mcp/y", "/x/pkg/y", "/ /mcp",
	"mcp", "mcp/x", "pkg", "pkg/x", "", "/", "*",
	"/%6dcp/x", "/%6Dcp/x", "/%70kg/x", "/mcp%2fx", "/pkg%2fx", "/%2fmcp", "/%2fpkg/x",
	"/mcp\x00", "/mcp\x00/x", "/pkg\x00/x", "/mcp\n/x", "/mcp ", "/pkg /x",
	"/p\u212Ag/x", "/m\u200bcp/x", "/\uff4d\uff43\uff50/x",
}

// p8Junk is text that follows a /mcp or /pkg stem and is not a slash.
var p8Junk = []string{"x", "s", "-", "_", ".", "~", "%", "%2f", "\\", "\x00", " ", "+", "@", ":", ";", "?", "#", "\u00e9"}

// p8CaseVariants are the stems in a letter case that is not the stem.
var p8CaseVariants = []string{"/MCP", "/Mcp", "/mCP", "/mcP", "/PKG", "/Pkg", "/pKG", "/p\u212Ag"}

// p8Leads come before "mcp" or "pkg", so that the first segment is not the stem.
var p8Leads = []string{"//", "/./", "/x/", "/ ", "/%2f", "/a/b/"}

// p8Methods are methods that are not CONNECT. "connect" and "Connect" are not CONNECT either: method names are case
// sensitive (RFC 9110, section 9.1).
var p8Methods = []string{"GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "TRACE", "", "connect", "Connect"}

// p8Unreserved reports whether c may stand in a path as itself: an unreserved character of RFC 3986, or the slash.
func p8Unreserved(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	default:
		return strings.IndexByte("-._~/", c) >= 0
	}
}

// p8Encode returns decoded as an origin-form request target. Every byte that is not unreserved is percent-encoded,
// in lower or upper case hexadecimal, and so is a quarter of the others, the slash included (%2f decodes to a
// slash). The leading slash stays as it is, so that the target is origin-form. With forceFirstLetter the byte after
// the leading slash is always encoded, so that the first segment of the target is not the stem that decoding
// restores.
func p8Encode(t *rapid.T, decoded string, forceFirstLetter bool) string {
	var b strings.Builder
	for i := 0; i < len(decoded); i++ {
		c := decoded[i]
		encode := !p8Unreserved(c)
		if !encode && i > 0 && rapid.IntRange(0, 3).Draw(t, "encodeByte") == 0 {
			encode = true
		}
		if forceFirstLetter && i == 1 {
			encode = true
		}
		switch {
		case !encode:
			b.WriteByte(c)
		case rapid.Bool().Draw(t, "upperHex"):
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			fmt.Fprintf(&b, "%%%02x", c)
		}
	}
	return b.String()
}

// p8Source is a family of decoded paths.
type p8Source struct {
	base string
	gen  *rapid.Generator[string]
}

// p8Families returns one generator for each of six families of request: a /pkg/ path, a /mcp path, a near-miss and
// a random path, each as a URL built directly, then a percent-encoded request target for a /pkg/ or /mcp path (with
// the first letter always encoded, so that decoding changes the branch), and one for a near-miss or random path.
// The property draws from every family in every iteration, so that coverage does not depend on luck, whatever the
// number of checks.
func p8Families() []*rapid.Generator[p8Input] {
	seg := rapid.StringMatching(`[a-z0-9._~-]{0,8}`)
	tail := rapid.Custom(func(t *rapid.T) string {
		return strings.Join(rapid.SliceOfN(seg, 0, 3).Draw(t, "segments"), "/")
	})

	pkgPaths := rapid.Custom(func(t *rapid.T) string {
		return "/pkg/" + tail.Draw(t, "tail")
	})
	mcpPaths := rapid.Custom(func(t *rapid.T) string {
		if rapid.Bool().Draw(t, "bare") {
			return "/mcp"
		}
		return "/mcp/" + tail.Draw(t, "tail")
	})
	nearMisses := rapid.Custom(func(t *rapid.T) string {
		optionalTail := func() string {
			if rapid.Bool().Draw(t, "hasTail") {
				return "/" + tail.Draw(t, "tail")
			}
			return ""
		}
		stem := rapid.SampledFrom([]string{"mcp", "pkg"}).Draw(t, "stem")
		switch rapid.IntRange(0, 3).Draw(t, "nearMissKind") {
		case 0:
			return rapid.SampledFrom(p8NearMissLiterals).Draw(t, "literal")
		case 1:
			return "/" + stem + rapid.SampledFrom(p8Junk).Draw(t, "junk") + optionalTail()
		case 2:
			return rapid.SampledFrom(p8CaseVariants).Draw(t, "caseVariant") + optionalTail()
		default:
			return rapid.SampledFrom(p8Leads).Draw(t, "lead") + stem + optionalTail()
		}
	})
	randoms := rapid.Custom(func(t *rapid.T) string {
		switch rapid.IntRange(0, 2).Draw(t, "randomKind") {
		case 0:
			words := rapid.OneOf(seg, rapid.SampledFrom([]string{"mcp", "pkg", "MCP", "mcpx", "pkgs", "%6dcp", ""}))
			return "/" + strings.Join(rapid.SliceOfN(words, 0, 4).Draw(t, "words"), "/")
		case 1:
			return rapid.String().Draw(t, "text")
		default:
			return string(rapid.SliceOfN(rapid.Byte(), 0, 12).Draw(t, "bytes"))
		}
	})

	method := rapid.OneOf(
		rapid.SampledFrom(p8Methods),
		rapid.StringMatching(`[A-Za-z]{1,10}`).Filter(func(m string) bool { return m != http.MethodConnect }),
	)

	pkgOnly := []p8Source{{p8BasePkg, pkgPaths}}
	mcpOnly := []p8Source{{p8BaseMCP, mcpPaths}}
	nearOnly := []p8Source{{p8BaseNearMiss, nearMisses}}
	randomOnly := []p8Source{{p8BaseRandom, randoms}}
	exact := []p8Source{{p8BasePkg, pkgPaths}, {p8BaseMCP, mcpPaths}}
	other := []p8Source{{p8BaseNearMiss, nearMisses}, {p8BaseRandom, randoms}}

	family := func(sources []p8Source, encoded, forceFirstLetter bool) *rapid.Generator[p8Input] {
		return rapid.Custom(func(t *rapid.T) p8Input {
			src := rapid.SampledFrom(sources).Draw(t, "family")
			in := p8Input{
				method:  method.Draw(t, "method"),
				decoded: src.gen.Draw(t, "path"),
				base:    src.base,
			}
			// A target is origin-form only when it starts with a slash, so other paths stay direct URLs.
			if encoded && strings.HasPrefix(in.decoded, "/") {
				in.wire = p8Encode(t, in.decoded, forceFirstLetter)
			}
			return in
		})
	}
	return []*rapid.Generator[p8Input]{
		family(pkgOnly, false, false),
		family(mcpOnly, false, false),
		family(nearOnly, false, false),
		family(randomOnly, false, false),
		family(exact, true, true),
		family(other, true, false),
	}
}

// p8Coverage counts what the property reached, so that a run that never exercised a case fails.
type p8Coverage struct {
	inputs      map[string]int // generated requests per family
	wire        int            // requests sent through a percent-encoded target
	rerouted    int            // encoded requests that decoding sent to another branch than the target read as a literal path
	reached     map[string]int // "<branch>/active" or "<branch>/inactive", by the state of the Pkg_Proxy
	pkgFallback int            // /pkg/ paths that reached Factotum because the Pkg_Proxy is inactive
}

func newP8Coverage() *p8Coverage {
	return &p8Coverage{inputs: map[string]int{}, reached: map[string]int{}}
}

func (c *p8Coverage) noteInput(in p8Input) {
	c.inputs[in.base]++
	if in.wire != "" {
		c.wire++
		if p8Oracle(in.wire, true) != p8Oracle(in.decoded, true) {
			c.rerouted++
		}
	}
}

func (c *p8Coverage) noteRoute(in p8Input, d *p8Dispatcher, branch string) {
	state := "inactive"
	if d.pkgActive {
		state = "active"
	}
	c.reached[branch+"/"+state]++
	if strings.HasPrefix(in.decoded, "/pkg/") && !d.pkgActive && branch == p8Factotum {
		c.pkgFallback++
	}
}

// require fails t for every case that no generated request reached.
func (c *p8Coverage) require(t *testing.T) {
	t.Helper()
	for _, base := range []string{p8BasePkg, p8BaseMCP, p8BaseNearMiss, p8BaseRandom} {
		if c.inputs[base] == 0 {
			vacuous(t, "vacuous run: no %q path was generated", base)
		}
	}
	for _, key := range []string{"pkg/active", "mcp/active", "factotum/active", "mcp/inactive", "factotum/inactive"} {
		if c.reached[key] == 0 {
			vacuous(t, "vacuous run: no request reached %s", key)
		}
	}
	if c.wire == 0 {
		vacuous(t, "vacuous run: no request target was percent-encoded")
	}
	if c.rerouted == 0 {
		vacuous(t, "vacuous run: percent-decoding never changed the branch of a request")
	}
	if c.pkgFallback == 0 {
		vacuous(t, "vacuous run: no /pkg/ path reached Factotum through an inactive Pkg_Proxy")
	}
}

// p8Named are the paths of Requirement 4.8 and the boundary cases around them, with the branch that each must reach
// while the Pkg_Proxy is active and while it is not. Both columns are written out by hand.
var p8Named = []struct {
	decoded, wire        string
	whenActive, inactive string
}{
	{decoded: "/mcpx", whenActive: p8Factotum, inactive: p8Factotum},
	{decoded: "/pkgs/", whenActive: p8Factotum, inactive: p8Factotum},
	{decoded: "/MCP/x", whenActive: p8Factotum, inactive: p8Factotum},
	{decoded: "/pkg", whenActive: p8Factotum, inactive: p8Factotum},
	{decoded: "//mcp", whenActive: p8Factotum, inactive: p8Factotum},
	{decoded: "", whenActive: p8Factotum, inactive: p8Factotum},
	{decoded: "/pkg/", whenActive: p8Pkg, inactive: p8Factotum},
	{decoded: "/pkg/npm/x", whenActive: p8Pkg, inactive: p8Factotum},
	{decoded: "/mcp", whenActive: p8MCP, inactive: p8MCP},
	{decoded: "/mcp/", whenActive: p8MCP, inactive: p8MCP},
	{decoded: "/mcp/a/b", whenActive: p8MCP, inactive: p8MCP},
	{decoded: "/mcp/x", wire: "/%6dcp/x", whenActive: p8MCP, inactive: p8MCP},
	{decoded: "/mcp/x", wire: "/mcp%2fx", whenActive: p8MCP, inactive: p8MCP},
	{decoded: "/pkg/x", wire: "/%70kg/x", whenActive: p8Pkg, inactive: p8Factotum},
	{decoded: "/%6dcp/x", wire: "/%256dcp/x", whenActive: p8Factotum, inactive: p8Factotum},
}

func TestProp8DispatchFallsThroughToFactotum(t *testing.T) {
	ds := p8Dispatchers(t)

	// The fixed table. It runs on every run, so the paths of Requirement 4.8 are always covered, and it checks the
	// oracle against hand-written answers.
	actives := 0
	for _, row := range p8Named {
		in := p8Input{method: http.MethodGet, decoded: row.decoded, wire: row.wire}
		req := in.request(t)
		for _, d := range ds {
			want := row.inactive
			if d.pkgActive {
				want = row.whenActive
				actives++
			}
			if got := p8Oracle(row.decoded, d.pkgActive); got != want {
				t.Errorf("oracle: path %q, %s: %q, want %q", row.decoded, d.name, got, want)
			}
			if got := d.route(req); len(got) != 1 || got[0] != want {
				t.Errorf("named path %q (target %q), %s: branches called = %q, want exactly [%q]", row.decoded, row.wire, d.name, got, want)
			}
		}
	}
	if actives == 0 {
		t.Fatalf("vacuous table: no dispatcher has an active Pkg_Proxy")
	}

	families := p8Families()
	cov := newP8Coverage()
	rapid.Check(t, func(rt *rapid.T) {
		for i, gen := range families {
			in := gen.Draw(rt, fmt.Sprintf("request%d", i))
			req := in.request(rt)
			cov.noteInput(in)
			for _, d := range ds {
				want := p8Oracle(in.decoded, d.pkgActive)
				if expect := p8Expect(in.base, d.pkgActive); expect != "" && expect != want {
					rt.Fatalf("generator or oracle bug: a %q path %q, %s: oracle says %q, the family requires %q",
						in.base, in.decoded, d.name, want, expect)
				}
				got := d.route(req)
				if len(got) != 1 || got[0] != want {
					rt.Fatalf("%s: method %q, decoded path %q (request target %q): branches called = %q, want exactly [%q]",
						d.name, in.method, in.decoded, in.wire, got, want)
				}
				cov.noteRoute(in, d, want)
			}
		}
	})
	cov.require(t)
}
