package policy

import (
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
)

// ptSecret is a distinctive fake value. It is not shaped like any real key, so the secret scan stays silent. Tests
// put it where a careless parser would echo it and check that no error in the chain contains it.
const ptSecret = "zq7-fake-secret-do-not-echo-41c9"

// ptQuote returns s as a TOML basic string. It escapes '"', '\' and control characters; s must be valid UTF-8.
func ptQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, "\\u%04X", r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// ptList returns ss as a TOML array of basic strings.
func ptList(ss ...string) string {
	q := make([]string, len(ss))
	for i, s := range ss {
		q[i] = ptQuote(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}

// ptReg is one registry entry with one route; extra lines go into the entry, before the route.
func ptReg(name, prefix, upstream string, extra ...string) string {
	s := fmt.Sprintf("[[egress.registries]]\nname = %s\n", ptQuote(name))
	for _, e := range extra {
		s += e + "\n"
	}
	return s + fmt.Sprintf("[[egress.registries.routes]]\nprefix = %s\nupstream = %s\n", ptQuote(prefix), ptQuote(upstream))
}

// ptProv is one valid-by-default provider entry; extra lines are appended to the entry.
func ptProv(name, prefix, upstream string, extra ...string) string {
	s := fmt.Sprintf("[[egress.providers]]\nname = %s\nprefix = %s\nupstream = %s\n",
		ptQuote(name), ptQuote(prefix), ptQuote(upstream))
	hasHeader, hasCred := false, false
	for _, e := range extra {
		hasHeader = hasHeader || strings.HasPrefix(e, "auth_header")
		hasCred = hasCred || strings.HasPrefix(e, "credential") || e == "#nocred"
	}
	if !hasHeader {
		s += "auth_header = \"x-api-key\"\n"
	}
	if !hasCred {
		s += "credential = \"keychain:airlock-test\"\n"
	}
	for _, e := range extra {
		if e != "#nocred" {
			s += e + "\n"
		}
	}
	return s
}

// ptMCP is one MCP server entry; extra lines are appended to the entry.
func ptMCP(name, url string, extra ...string) string {
	s := fmt.Sprintf("[[mcp]]\nname = %s\nurl = %s\n", ptQuote(name), ptQuote(url))
	for _, e := range extra {
		s += e + "\n"
	}
	return s
}

// ptPhase is one phase table.
func ptPhase(name string, lines ...string) string {
	return "[phases." + ptQuote(name) + "]\n" + strings.Join(lines, "\n") + "\n"
}

// ptErrChain returns err and every error reachable from it through Unwrap() error and Unwrap() []error.
func ptErrChain(err error) []error {
	var out []error
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		out = append(out, e)
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, c := range u.Unwrap() {
				walk(c)
			}
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		}
	}
	walk(err)
	return out
}

// ptShowDoc returns doc for a failure message, or only its length when it is large.
func ptShowDoc(doc string) string {
	if len(doc) > 2048 {
		return fmt.Sprintf("<%d-byte document>", len(doc))
	}
	return doc
}

// ptReject parses doc and fails t unless Parse returns the zero Permit and an error that wraps ErrInvalidPermit and
// every sentinel in is, contains every string in want, and has no error in its chain containing a string in absent
// (Requirement 3.17).
func ptReject(t *testing.T, doc string, want, absent []string, is ...error) error {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err == nil {
		t.Fatalf("Parse succeeded, want an error\ndoc:\n%s", ptShowDoc(doc))
	}
	if !errors.Is(err, ErrInvalidPermit) {
		t.Errorf("errors.Is(err, ErrInvalidPermit) = false for %q", err)
	}
	for _, s := range is {
		if !errors.Is(err, s) {
			t.Errorf("errors.Is(err, %v) = false for %q", s, err)
		}
	}
	if !p.Equal(Permit{}) || !reflect.DeepEqual(p, Permit{}) {
		t.Errorf("Parse returned a non-zero Permit with error %q", err)
	}
	for _, w := range want {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("error %q does not contain %q", err, w)
		}
	}
	for _, a := range absent {
		for _, e := range ptErrChain(err) {
			if strings.Contains(e.Error(), a) {
				t.Errorf("error in chain %q contains %q, which must not be echoed", e, a)
			}
		}
	}
	return err
}

// ptAccept parses doc and fails t unless Parse returns a nil error.
func ptAccept(t *testing.T, doc string) Permit {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse error = %v, want nil\ndoc:\n%s", err, ptShowDoc(doc))
	}
	return p
}

// ptPatterns compiles each source or fails t.
func ptPatterns(t *testing.T, srcs ...string) []pattern {
	t.Helper()
	out := make([]pattern, 0, len(srcs))
	for _, s := range srcs {
		p, err := compilePattern(s)
		if err != nil {
			t.Fatalf("compilePattern(%q) = %v", s, err)
		}
		out = append(out, p)
	}
	return out
}

// ptFullDoc uses every part of the wire schema.
const ptFullDoc = `# reference document for the parser tests
package_outputs = ["node_modules", "vendor", "node_modules"]

[egress]
connect_hosts = ["proxy.example.com"]
agents = ["claude", "opencode"]

[[egress.registries]]
name = "npm"
credential = "env:AIRLOCK_NPM_TOKEN"

  [[egress.registries.routes]]
  prefix = "/pkg/npm/"
  upstream = "https://registry.npmjs.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/npm-mirror/"
  upstream = "https://mirror.example.com:8443/npm/"

[[egress.registries]]
name = "packagist"

  [[egress.registries.routes]]
  prefix = "/pkg/packagist/"
  upstream = "https://repo.packagist.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/github-archive/"
  upstream = "https://codeload.github.com/"

  [[egress.registries.routes]]
  prefix = "/pkg/github-api/"
  upstream = "https://api.github.com/repos/"

[[egress.providers]]
name = "anthropic"
prefix = "/provider/anthropic/"
upstream = "https://api.anthropic.com/"
auth_header = "x-api-key"
credential = "keychain:airlock-anthropic"

[[egress.providers]]
name = "openrouter"
prefix = "/provider/openrouter/"
upstream = "https://openrouter.ai/api/"
auth_header = "authorization"
auth_scheme = "Bearer"
credential = "env:AIRLOCK_OPENROUTER"

[[mcp]]
name = "docs"
url = "https://mcp.example.com/sse?v=1"
tools = ["search", "fetch"]
credential = "env:AIRLOCK_DOCS_MCP"

[[mcp]]
name = "empty"
url = "https://tools.example.com/"
tools = []

[phases."pkg:install"]
writable = ["node_modules/**", "vendor/**"]
deny = ["src/**"]
canaries = [".env", "**/.env", "**/.env.*"]
canary_action = "kill"
connect_hosts = ["git.example.com"]

  [phases."pkg:install".limits]
  write_budget_bytes = 0
  session_seconds = 600

[phases."agent:code"]
writable = ["**"]
canaries = [".env"]
canary_action = "alert"
`

// ptFullPermit is the Permit ptFullDoc describes.
func ptFullPermit(t *testing.T) Permit {
	t.Helper()
	kill, alert := CanaryKill, CanaryAlert
	var pkgLimits partialLimits
	pkgLimits.set(limitWriteBudgetBytes, 0)
	pkgLimits.set(limitSessionSeconds, 600)
	npmCred := "env:AIRLOCK_NPM_TOKEN"
	return Permit{
		pkgOut:  []string{"node_modules", "vendor"},
		connect: []string{"proxy.example.com"},
		agents:  []string{"claude", "opencode"},
		registries: []registry{
			{name: "npm", credential: npmCred, routes: []RegistryRoute{
				{Registry: "npm", Prefix: "/pkg/npm/", Upstream: "https://registry.npmjs.org/", Host: "registry.npmjs.org", Credential: npmCred},
				{Registry: "npm", Prefix: "/pkg/npm-mirror/", Upstream: "https://mirror.example.com:8443/npm/", Host: "mirror.example.com", Credential: npmCred},
			}},
			{name: "packagist", routes: []RegistryRoute{
				{Registry: "packagist", Prefix: "/pkg/packagist/", Upstream: "https://repo.packagist.org/", Host: "repo.packagist.org"},
				{Registry: "packagist", Prefix: "/pkg/github-archive/", Upstream: "https://codeload.github.com/", Host: "codeload.github.com"},
				{Registry: "packagist", Prefix: "/pkg/github-api/", Upstream: "https://api.github.com/repos/", Host: "api.github.com"},
			}},
		},
		providers: []ProviderRoute{
			{Provider: "anthropic", Prefix: "/provider/anthropic/", Upstream: "https://api.anthropic.com/", Host: "api.anthropic.com",
				AuthHeader: "x-api-key", Credential: "keychain:airlock-anthropic"},
			{Provider: "openrouter", Prefix: "/provider/openrouter/", Upstream: "https://openrouter.ai/api/", Host: "openrouter.ai",
				AuthHeader: "authorization", AuthScheme: "Bearer", Credential: "env:AIRLOCK_OPENROUTER"},
		},
		mcp: []MCPServer{
			{Name: "docs", URL: "https://mcp.example.com/sse?v=1", Tools: []string{"search", "fetch"}, Credential: "env:AIRLOCK_DOCS_MCP"},
			{Name: "empty", URL: "https://tools.example.com/", Tools: []string{}},
		},
		phases: map[Phase]phaseRules{
			PkgInstall: {
				writable:     ptPatterns(t, "node_modules/**", "vendor/**"),
				deny:         ptPatterns(t, "src/**"),
				canaries:     ptPatterns(t, ".env", "**/.env", "**/.env.*"),
				canaryAction: &kill,
				connect:      []string{"git.example.com"},
				limits:       pkgLimits,
			},
			AgentCode: {
				writable:     ptPatterns(t, "**"),
				canaries:     ptPatterns(t, ".env"),
				canaryAction: &alert,
			},
		},
	}
}

// TestParseAccepts checks that a document using every part of the schema gives exactly the Permit it describes,
// that route hosts are stored without the port, and that an empty or comment-only document gives the Zero_Permit.
//
// Validates: Requirements 3.1, 3.17
func TestParseAccepts(t *testing.T) {
	got := ptAccept(t, ptFullDoc)
	want := ptFullPermit(t)
	if !got.Equal(want) {
		t.Fatalf("Parse(ptFullDoc) =\n%#v\nwant\n%#v", got, want)
	}
	if h := got.registries[0].routes[1].Host; h != "mirror.example.com" {
		t.Errorf("route Host = %q, want the host without its port", h)
	}
	if l, err := got.LimitsFor(PkgInstall); err != nil || l != (Limits{WriteBudgetBytes: 0, SessionSeconds: 600}) {
		t.Errorf("LimitsFor(PkgInstall) = %+v, %v; want {0 600}", l, err)
	}
	if l, err := got.LimitsFor(AgentCode); err != nil || l != wantDefaultAgentCode {
		t.Errorf("LimitsFor(AgentCode) = %+v, %v; want the defaults %+v", l, err, wantDefaultAgentCode)
	}
	for _, doc := range []string{"", "\n", "# only a comment\n", "  \n\t\n"} {
		if p := ptAccept(t, doc); !p.Equal(Permit{}) {
			t.Errorf("Parse(%q) = %#v, want the Zero_Permit", doc, p)
		}
	}
	// A phase table with no keys is recorded, so it differs from no table but sets nothing.
	empty := ptAccept(t, ptPhase("pkg:install"))
	if _, ok := empty.phases[PkgInstall]; !ok || empty.Equal(Permit{}) {
		t.Errorf("empty phase table not recorded: %#v", empty)
	}
}

// TestParseAcceptsEdges checks inputs at the edge of each rule that must be accepted.
//
// Validates: Requirements 3.1, 3.9, 3.10, 3.11, 3.13, 3.18, 3.19, 3.20
func TestParseAcceptsEdges(t *testing.T) {
	name63 := "a" + strings.Repeat("b", 62)
	rows := []struct {
		name string
		doc  string
	}{
		{"agent name 63 bytes", "[egress]\nagents = " + ptList(name63) + "\n"},
		{"agent names digits and hyphen", "[egress]\nagents = [\"0x\", \"a-\", \"9\"]\n"},
		{"registry name 63 bytes", ptReg(name63, "/pkg/x/", "https://registry.example.com/")},
		{"registry prefix allowed bytes", ptReg("npm", "/pkg/a.b_c-d/0.9/", "https://registry.example.com/")},
		{"registry upstream without path", ptReg("npm", "/pkg/npm/", "https://registry.example.com")},
		{"registry upstream port 1", ptReg("npm", "/pkg/npm/", "https://registry.example.com:1/")},
		{"registry upstream port 65535", ptReg("npm", "/pkg/npm/", "https://registry.example.com:65535/")},
		{"provider prefix like pkg", ptProv("p", "/pkgx/", "https://api.example.com/")},
		{"provider prefix like mcp", ptProv("p", "/mcpx/a/", "https://api.example.com/")},
		{"provider prefix pkg segment later", ptProv("p", "/x/pkg/", "https://api.example.com/")},
		{"provider empty auth scheme", ptProv("p", "/p/", "https://api.example.com/", "auth_scheme = \"\"")},
		{"provider auth scheme 32 bytes", ptProv("p", "/p/", "https://api.example.com/", "auth_scheme = "+ptQuote("B"+strings.Repeat("e-9", 10)+"x"))},
		{"provider auth header 64 bytes", ptProv("p", "/p/", "https://api.example.com/", "auth_header = "+ptQuote("x"+strings.Repeat("-a", 31)+"b"))},
		{"two providers, distinct prefixes", ptProv("a", "/a/", "https://a.example.com/") + ptProv("b", "/b/", "https://b.example.com/")},
		{"mcp url with query and fragment", ptMCP("docs", "https://mcp.example.com/sse?x=1#frag")},
		{"mcp url with port", ptMCP("docs", "https://mcp.example.com:8443/")},
		{"mcp no tools key", ptMCP("docs", "https://mcp.example.com/")},
		{"mcp distinct tools", ptMCP("docs", "https://mcp.example.com/", "tools = [\"a\", \"A\", \"a b\"]")},
		{"package output with dot", "package_outputs = [\".venv\", \"a.b\"]\n"},
		{"keychain credential 1 char", ptReg("npm", "/pkg/npm/", "https://r.example.com/", "credential = \"keychain:airlock-a\"")},
		{"keychain credential 64 chars", ptMCP("m", "https://m.example.com/", "credential = "+ptQuote("keychain:airlock-"+strings.Repeat("a-9", 21)+"z"))},
		{"env credential 64 chars", ptMCP("m", "https://m.example.com/", "credential = "+ptQuote("env:AIRLOCK_"+strings.Repeat("A_9", 21)+"Z"))},
		{"punycode host", "[egress]\nconnect_hosts = [\"xn--bcher-kva.example\"]\n"},
		{"single-label host", "[egress]\nconnect_hosts = [\"localhost\"]\n"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) { ptAccept(t, tc.doc) })
	}

	t.Run("package outputs deduped in order", func(t *testing.T) {
		p := ptAccept(t, "package_outputs = [\"vendor\", \"node_modules\", \"vendor\"]\n")
		if want := []string{"vendor", "node_modules"}; !reflect.DeepEqual(p.pkgOut, want) {
			t.Errorf("pkgOut = %q, want %q", p.pkgOut, want)
		}
	})
	t.Run("registry without credential", func(t *testing.T) {
		p := ptAccept(t, ptReg("npm", "/pkg/npm/", "https://r.example.com/"))
		if c := p.registries[0].routes[0].Credential; c != "" {
			t.Errorf("route Credential = %q, want \"\"", c)
		}
	})
}

// ptRow is one rejection: the document, the text the error must contain, text no error in the chain may contain,
// and sentinels the error must wrap besides ErrInvalidPermit.
type ptRow struct {
	name   string
	doc    string
	want   []string
	absent []string
	is     []error
}

func ptRun(t *testing.T, rows []ptRow) {
	t.Helper()
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) { ptReject(t, tc.doc, tc.want, tc.absent, tc.is...) })
	}
}

// TestParseUnknownKeys covers an unknown key at every nesting level.
//
// Validates: Requirements 3.3, 3.17
func TestParseUnknownKeys(t *testing.T) {
	route := "[[egress.registries.routes]]\nprefix = \"/pkg/npm/\"\nupstream = \"https://registry.npmjs.org/\"\n"
	ptRun(t, []ptRow{
		{name: "top level", doc: "bogus_key = 1\n", want: []string{`"bogus_key"`}},
		{name: "unknown table", doc: "[bogus_table]\nx = 1\n", want: []string{"bogus_table"}},
		{name: "egress", doc: "[egress]\nbogus_key = 1\n", want: []string{`"egress.bogus_key"`}},
		{name: "egress inline", doc: "egress = { bogus_key = 1 }\n", want: []string{`"egress.bogus_key"`}},
		{name: "registry entry", doc: "[[egress.registries]]\nname = \"npm\"\nbogus_key = 1\n" + route,
			want: []string{`"egress.registries.bogus_key"`}},
		{name: "registry route", doc: "[[egress.registries]]\nname = \"npm\"\n" + route + "bogus_key = 1\n",
			want: []string{`"egress.registries.routes.bogus_key"`}},
		{name: "provider entry", doc: ptProv("p", "/p/", "https://api.example.com/", "bogus_key = 1"),
			want: []string{`"egress.providers.bogus_key"`}},
		{name: "mcp entry", doc: ptMCP("docs", "https://mcp.example.com/", "bogus_key = 1"),
			want: []string{`"mcp.bogus_key"`}},
		{name: "phase table", doc: ptPhase("pkg:install", "writable_ = []"),
			want: []string{`"phases.pkg:install.writable_"`}},
		{name: "agent phase table", doc: ptPhase("agent:code", "bogus_key = true"),
			want: []string{`"phases.agent:code.bogus_key"`}},
		{name: "limits vm_memory_mib", doc: "[phases.\"pkg:install\".limits]\nvm_memory_mib = 1024\n",
			want: []string{`"phases.pkg:install.limits.vm_memory_mib"`}},
		{name: "limits cpus", doc: "[phases.\"agent:code\".limits]\ncpus = 2\n",
			want: []string{`"phases.agent:code.limits.cpus"`}},
		{name: "limits mem_mib beside a known key", doc: "[phases.\"agent:code\".limits]\nsession_seconds = 60\nmem_mib = 2\n",
			want: []string{`"phases.agent:code.limits.mem_mib"`}},
		{name: "limits unknown key with a string value", doc: "[phases.\"agent:code\".limits]\nzz = \"x\"\n",
			want: []string{`"phases.agent:code.limits.zz"`}},
		{name: "near-miss spelling", doc: "packages_outputs = []\n", want: []string{`"packages_outputs"`}},
		// TOML keys are case-sensitive, so a case variant of a schema key is a key the schema does not define.
		{name: "case variant", doc: "[egress]\nAgents = []\n", want: []string{`"egress.Agents"`}},
		{name: "case variant table", doc: "[[MCP]]\nname = \"docs\"\nurl = \"https://m.example.com/\"\n", want: []string{"MCP"}},
		{name: "case variant phase key", doc: ptPhase("pkg:install", "WRITABLE = [\"**\"]"),
			want: []string{`"phases.pkg:install.WRITABLE"`}},
		{name: "case variant canary_action", doc: ptPhase("agent:code", "Canary_Action = \"kill\""),
			want: []string{`"phases.agent:code.Canary_Action"`}},
		// A case variant must not silently override the real key: a reader sees writable = ["src/**"] only.
		{name: "case variant shadowing writable", doc: ptPhase("pkg:install", "writable = [\"src/**\"]", "Writable = [\"**\"]"),
			want: []string{`"phases.pkg:install.Writable"`}},
		{name: "inline phase table", doc: "phases = { \"pkg:install\" = { bogus_key = 1 } }\n",
			want: []string{`"phases.pkg:install.bogus_key"`}},
		{name: "inline route in array", doc: "[[egress.registries]]\nname = \"npm\"\n" +
			"routes = [{ prefix = \"/pkg/npm/\", upstream = \"https://r.example.com/\", bogus_key = 1 }]\n",
			want: []string{`"egress.registries.routes.bogus_key"`}},
	})
}

// TestParseSizeBoundary checks that exactly 1,048,576 bytes is accepted and one byte more is rejected whatever the
// document holds.
//
// Validates: Requirements 3.4, 3.17
func TestParseSizeBoundary(t *testing.T) {
	const limit = 1 << 20
	pad := func(base string, total int) string {
		n := total - len(base) - len("# \n")
		return base + "# " + strings.Repeat("x", n) + "\n"
	}
	exact := pad(ptFullDoc, limit)
	if len(exact) != limit {
		t.Fatalf("test document is %d bytes, want %d", len(exact), limit)
	}
	if p := ptAccept(t, exact); !p.Equal(ptFullPermit(t)) {
		t.Errorf("padded document parsed to a different Permit")
	}
	over := pad(ptFullDoc, limit+1)
	ptReject(t, over, []string{"1048577"}, nil)
	ptReject(t, strings.Repeat(" ", limit+1), []string{"1048577"}, nil)
	// The size check comes first: an oversized document is rejected for its size even if it is also invalid.
	ptReject(t, over[:limit]+"\xff", []string{"1048577"}, nil)
	ptReject(t, strings.Repeat("a", 5<<20), []string{"5242880"}, nil)
}

// TestParseMalformed covers invalid UTF-8, invalid TOML and keys or tables defined twice.
//
// Validates: Requirements 3.5, 3.17
func TestParseMalformed(t *testing.T) {
	dup := "more than once"
	ptRun(t, []ptRow{
		{name: "invalid byte", doc: "package_outputs = [\"\xff\"]\n", want: []string{"UTF-8"}},
		{name: "overlong encoding", doc: "[egress]\nagents = [\"\xc0\xaf\"]\n", want: []string{"UTF-8"}},
		{name: "surrogate half", doc: "# \xed\xa0\x80\n", want: []string{"UTF-8"}},
		{name: "truncated sequence", doc: "bogus = \"\xe2\x82\"\n", want: []string{"UTF-8"}},
		{name: "unclosed table header", doc: "[egress\n"},
		{name: "missing key", doc: "= 1\n"},
		{name: "missing value", doc: "package_outputs =\n"},
		{name: "unclosed array", doc: "package_outputs = [\n"},
		{name: "unterminated string", doc: "[egress]\nagents = [\"a]\n"},
		{name: "NUL in string", doc: "package_outputs = [\"a\x00\"]\n"},
		{name: "bare value", doc: "[egress]\nagents = claude\n"},
		{name: "duplicate key", doc: "[egress]\nagents = [\"a\"]\nagents = [\"b\"]\n", want: []string{dup}},
		{name: "duplicate top-level key", doc: "package_outputs = []\npackage_outputs = []\n", want: []string{dup}},
		{name: "duplicate table", doc: "[egress]\n[egress]\n", want: []string{dup}},
		{name: "duplicate phase table", doc: ptPhase("pkg:install") + ptPhase("pkg:install"), want: []string{dup}},
		{name: "duplicate phase table, other quoting", doc: ptPhase("pkg:install") + "[phases.'pkg:install']\n", want: []string{dup}},
		{name: "duplicate key in array table entry", doc: "[[mcp]]\nname = \"a\"\nname = \"a\"\n", want: []string{dup}},
		{name: "inline table then header", doc: "egress = {}\n[egress]\n", want: []string{dup}},
	})
}

// TestParsePhaseNames checks that phase names are compared byte for byte and the error names the phase.
//
// Validates: Requirements 3.6, 3.17
func TestParsePhaseNames(t *testing.T) {
	var rows []ptRow
	for _, n := range []string{"PKG:INSTALL", "pkg:install ", " pkg:install", "Agent:code", "agent:Code", "pkg", "agent-code",
		"pkg_install", "pkg:install\u200b", "", "run:app"} {
		rows = append(rows, ptRow{name: fmt.Sprintf("%q", n), doc: ptPhase(n), want: []string{`"` + n + `"`},
			is: []error{ErrUnknownPhase}})
	}
	rows = append(rows, ptRow{name: "bad phase beside a good one", doc: ptPhase("agent:code") + ptPhase("Pkg:install"),
		want: []string{`"Pkg:install"`}, is: []error{ErrUnknownPhase}})
	ptRun(t, rows)
}

// TestParseCanaryAction checks that only the exact strings kill and alert are accepted.
//
// Validates: Requirements 3.7, 3.17
func TestParseCanaryAction(t *testing.T) {
	for _, ph := range []string{"pkg:install", "agent:code"} {
		field := "phases." + ph + ".canary_action"
		for _, v := range []string{"kill", "alert"} {
			p := ptAccept(t, ptPhase(ph, "canary_action = "+ptQuote(v)))
			want := map[string]CanaryAction{"kill": CanaryKill, "alert": CanaryAlert}[v]
			phase, _ := ParsePhase(ph)
			if a := p.phases[phase].canaryAction; a == nil || *a != want {
				t.Errorf("%s = %q: stored %v, want %v", field, v, a, want)
			}
		}
		var rows []ptRow
		for _, v := range []string{"", "Kill", "KILL", "Alert", " kill", "alert ", "warn", "deny"} {
			rows = append(rows, ptRow{name: ph + " " + fmt.Sprintf("%q", v), doc: ptPhase(ph, "canary_action = "+ptQuote(v)),
				want: []string{field}})
		}
		for _, v := range []string{"1", "true", "[\"kill\"]", "{ v = \"kill\" }"} {
			rows = append(rows, ptRow{name: ph + " non-string " + v, doc: ptPhase(ph, "canary_action = "+v),
				want: []string{field}})
		}
		ptRun(t, rows)
	}
}

// TestParsePatterns checks that every bad Pattern, in every pattern list, is rejected with an error that names the
// list and the pattern and keeps the Path_Error cause.
//
// Validates: Requirements 3.8, 3.17
func TestParsePatterns(t *testing.T) {
	bad := []struct {
		src     string
		badPath bool // the Canonicalizer rejects it, so ErrBadPath must still match
	}{
		{"", false},
		{"a**", false},
		{"**b", false},
		{"src/a**b/c", false},
		{"a?", false},
		{"a[b]", false},
		{"[", false},
		{"]", false},
		{"{a,b}", false},
		{"}", false},
		{"Src/**", false}, // not canonical (D-11)
		{"/abs", true},
		{"a/", true},
		{"a//b", true},
		{"./a", true},
		{"a/../b", true},
		{"..", true},
		{"a/\u200bb", true},
		{"a\u0007", true},
	}
	for _, list := range []string{"writable", "deny", "canaries"} {
		for _, ph := range []string{"pkg:install", "agent:code"} {
			field := "phases." + ph + "." + list
			var rows []ptRow
			for _, b := range bad {
				row := ptRow{
					name: fmt.Sprintf("%s %q", field, b.src),
					doc:  ptPhase(ph, list+" = "+ptList("ok/**", b.src)),
					want: []string{field, `"` + b.src + `"`},
				}
				if b.badPath {
					row.is = []error{ErrBadPath}
				}
				rows = append(rows, row)
			}
			ptRun(t, rows)
		}
	}
}

// TestParsePackageOutputs covers the package-output name rules.
//
// Validates: Requirements 3.9, 3.17
func TestParsePackageOutputs(t *testing.T) {
	var rows []ptRow
	for _, n := range []string{"", "a/b", "/a", "a/", "*", "**", "node_*", ".git", ".airlock", "NODE_MODULES", ".GIT",
		".", "..", "a\u200bb", "a\u0001"} {
		row := ptRow{name: fmt.Sprintf("%q", n), doc: "package_outputs = " + ptList("vendor", n) + "\n",
			want: []string{"package_outputs"}}
		if n == "." || n == ".." || n == "a\u200bb" || n == "a\u0001" {
			row.is = []error{ErrBadPath}
		}
		rows = append(rows, row)
	}
	rows = append(rows, ptRow{name: "not an array", doc: "package_outputs = \"node_modules\"\n",
		want: []string{`"package_outputs"`}})
	ptRun(t, rows)
}

// TestParseMCP covers MCP server names, URLs and tool allowlists.
//
// Validates: Requirements 3.10, 3.17
func TestParseMCP(t *testing.T) {
	name64 := "a" + strings.Repeat("b", 63)
	ok := "https://mcp.example.com/"
	ptRun(t, []ptRow{
		{name: "name uppercase", doc: ptMCP("Docs", ok), want: []string{"mcp.name", `"Docs"`}},
		{name: "name leading hyphen", doc: ptMCP("-docs", ok), want: []string{"mcp.name"}},
		{name: "name underscore", doc: ptMCP("my_docs", ok), want: []string{"mcp.name"}},
		{name: "name empty", doc: ptMCP("", ok), want: []string{"mcp.name"}},
		{name: "name missing", doc: "[[mcp]]\nurl = \"https://mcp.example.com/\"\n", want: []string{"mcp.name"}},
		{name: "name 64 bytes", doc: ptMCP(name64, ok), want: []string{"mcp.name"}},
		{name: "duplicate name", doc: ptMCP("docs", ok) + ptMCP("docs", "https://other.example.com/"),
			want: []string{"mcp.name", "more than once"}},
		{name: "url http", doc: ptMCP("docs", "http://mcp.example.com/"), want: []string{"mcp.url"}},
		{name: "url no scheme", doc: ptMCP("docs", "mcp.example.com"), want: []string{"mcp.url"}},
		{name: "url scheme-relative", doc: ptMCP("docs", "//mcp.example.com/"), want: []string{"mcp.url"}},
		{name: "url uppercase scheme", doc: ptMCP("docs", "HTTPS://mcp.example.com/"), want: []string{"mcp.url"}},
		{name: "url wss", doc: ptMCP("docs", "wss://mcp.example.com/"), want: []string{"mcp.url"}},
		{name: "url no host", doc: ptMCP("docs", "https:///sse"), want: []string{"mcp.url"}},
		{name: "url only scheme", doc: ptMCP("docs", "https://"), want: []string{"mcp.url"}},
		{name: "url empty", doc: ptMCP("docs", ""), want: []string{"mcp.url"}},
		{name: "url missing", doc: "[[mcp]]\nname = \"docs\"\n", want: []string{"mcp.url"}},
		{name: "url user info", doc: ptMCP("docs", "https://u@mcp.example.com/"), want: []string{"mcp.url"}},
		{name: "url percent-encoded host", doc: ptMCP("docs", "https://mcp%2eexample.com/"), want: []string{"mcp.url"}},
		{name: "url space", doc: ptMCP("docs", "https://mcp.example.com/a b"), want: []string{"mcp.url"}},
		{name: "url bad port", doc: ptMCP("docs", "https://mcp.example.com:0/"), want: []string{"mcp.url", "port"}},
		{name: "empty tool name", doc: ptMCP("docs", ok, "tools = [\"search\", \"\"]"), want: []string{"mcp.tools"}},
		{name: "duplicate tool name", doc: ptMCP("docs", ok, "tools = [\"search\", \"fetch\", \"search\"]"),
			want: []string{"mcp.tools", `"search"`}},
		{name: "tools not an array", doc: ptMCP("docs", ok, "tools = \"search\""), want: []string{`"mcp.tools"`}},
	})
}

// ptHostPos is one place a host appears. doc builds a minimal document putting host there.
type ptHostPos struct {
	field    string
	registry bool // a Registry_Route upstream, where the GitHub_Archive_Hosts are allowed
	doc      func(host string) string
}

func ptHostPositions() []ptHostPos {
	return []ptHostPos{
		{field: "egress.connect_hosts", doc: func(h string) string {
			return "[egress]\nconnect_hosts = " + ptList("ok.example.com", h) + "\n"
		}},
		{field: "phases.pkg:install.connect_hosts", doc: func(h string) string {
			return ptPhase("pkg:install", "connect_hosts = "+ptList(h))
		}},
		{field: "phases.agent:code.connect_hosts", doc: func(h string) string {
			return ptPhase("agent:code", "connect_hosts = "+ptList(h))
		}},
		{field: "egress.registries.routes.upstream", registry: true, doc: func(h string) string {
			return ptReg("npm", "/pkg/npm/", "https://"+h+"/")
		}},
		{field: "egress.providers.upstream", doc: func(h string) string {
			return ptProv("p", "/p/", "https://"+h+"/v1/")
		}},
		{field: "mcp.url", doc: func(h string) string {
			return ptMCP("docs", "https://"+h+"/sse")
		}},
	}
}

// TestParseHostPositions applies each host to every host position: the syntax rules apply everywhere, and the
// GitHub rule depends on the position.
//
// Validates: Requirements 3.11, 3.12, 3.17
func TestParseHostPositions(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	host253 := label63 + "." + label63 + "." + label63 + "." + strings.Repeat("b", 61)
	type verdict int
	const (
		okAll verdict = iota
		okRegistryOnly
		rejectAll
	)
	rows := []struct {
		host string
		v    verdict
	}{
		{"registry.example.com", okAll},
		{host253, okAll},
		{"notgithub.com", okAll},
		{"github.com.example.com", okAll},
		{"githubusercontent.com", okAll},
		{"a1-b2.example", okAll},
		{"api.github.com", okRegistryOnly},
		{"codeload.github.com", okRegistryOnly},
		{"github.com", rejectAll},
		{"gist.github.com", rejectAll},
		{"x.api.github.com", rejectAll},
		{"codeload.github.com.", rejectAll},
		{"GitHub.com", rejectAll},
		{"github.com.", rejectAll},
		{"API.github.com", rejectAll},
		{host253 + "c", rejectAll},
		{"Example.com", rejectAll},
		{"example.com.", rejectAll},
		{"1.2.3.4", rejectAll},
		{"127.1", rejectAll},
		{"2130706433", rejectAll},
		{"0x7f000001", rejectAll},
		{"0x7f.0.0.1", rejectAll},
		{"017700000001", rejectAll},
		{"example.123", rejectAll},
		{"[::1]", rejectAll},
		{"[fe80::1%25en0]", rejectAll},
		{"-a.example.com", rejectAll},
		{"a-.example.com", rejectAll},
		{"a_b.example.com", rejectAll},
		{"a..example.com", rejectAll},
		{".example.com", rejectAll},
		{strings.Repeat("a", 64) + ".example.com", rejectAll},
		{"exa\u00e9mple.com", rejectAll},
	}
	for _, pos := range ptHostPositions() {
		for _, r := range rows {
			name := pos.field + " " + r.host
			if len(name) > 80 {
				name = fmt.Sprintf("%s %d-byte host", pos.field, len(r.host))
			}
			doc := pos.doc(r.host)
			accept := r.v == okAll || (r.v == okRegistryOnly && pos.registry)
			t.Run(name, func(t *testing.T) {
				if accept {
					ptAccept(t, doc)
					return
				}
				want := []string{pos.field}
				// A URL with a percent sign or a non-ASCII byte is refused before its host is extracted, so no host
				// is echoed; everywhere else the error names the host.
				isURL := pos.field == "mcp.url" || strings.HasSuffix(pos.field, ".upstream")
				nonASCII := strings.IndexFunc(r.host, func(c rune) bool { return c >= 0x80 }) >= 0
				if !strings.Contains(r.host, "%") && !(isURL && nonASCII) {
					want = append(want, `"`+r.host+`"`)
				}
				ptReject(t, doc, want, nil)
			})
		}
	}
	// IPv6 forms that only make sense outside a URL, and an empty host.
	for _, h := range []string{"::1", "fe80::1", "", "a b.example.com"} {
		for _, f := range []string{"egress.connect_hosts", "phases.pkg:install.connect_hosts"} {
			pos := ptHostPositions()[0]
			if f != pos.field {
				pos = ptHostPositions()[1]
			}
			t.Run(fmt.Sprintf("%s %q", f, h), func(t *testing.T) {
				ptReject(t, pos.doc(h), []string{f, `"` + h + `"`}, nil)
			})
		}
	}
}

// TestParseRegistries covers registry names, routes, route prefixes and upstream URLs.
//
// Validates: Requirements 3.18, 3.17
func TestParseRegistries(t *testing.T) {
	up := "https://registry.example.com/"
	prefixField := "egress.registries.routes.prefix"
	upField := "egress.registries.routes.upstream"
	rows := []ptRow{
		{name: "name uppercase", doc: ptReg("NPM", "/pkg/npm/", up), want: []string{"egress.registries.name", `"NPM"`}},
		{name: "name empty", doc: ptReg("", "/pkg/npm/", up), want: []string{"egress.registries.name"}},
		{name: "name 64 bytes", doc: ptReg("a"+strings.Repeat("b", 63), "/pkg/npm/", up), want: []string{"egress.registries.name"}},
		{name: "name with dot", doc: ptReg("npm.js", "/pkg/npm/", up), want: []string{"egress.registries.name"}},
		{name: "duplicate name", doc: ptReg("npm", "/pkg/a/", up) + ptReg("npm", "/pkg/b/", up),
			want: []string{"egress.registries.name", "more than once"}},
		{name: "no routes", doc: "[[egress.registries]]\nname = \"npm\"\n", want: []string{"egress.registries.routes", `"npm"`}},
		{name: "empty routes array", doc: "[[egress.registries]]\nname = \"npm\"\nroutes = []\n", want: []string{"egress.registries.routes"}},
		{name: "duplicate prefix in one registry", doc: ptReg("npm", "/pkg/npm/", up) +
			"[[egress.registries.routes]]\nprefix = \"/pkg/npm/\"\nupstream = \"https://mirror.example.com/\"\n",
			want: []string{prefixField, `"/pkg/npm/"`, "already used"}},
		{name: "duplicate prefix across registries", doc: ptReg("a", "/pkg/x/", up) + ptReg("b", "/pkg/x/", up),
			want: []string{prefixField, `"/pkg/x/"`, "already used"}},
		{name: "duplicate prefix across a registry and a provider", doc: ptReg("npm", "/pkg/npm/", up) +
			ptProv("p", "/pkg/npm/", "https://api.example.com/"), want: []string{"egress.providers.prefix", `"/pkg/npm/"`}},
		{name: "upstream missing", doc: "[[egress.registries]]\nname = \"npm\"\n[[egress.registries.routes]]\nprefix = \"/pkg/npm/\"\n",
			want: []string{upField}},
	}
	for _, p := range []string{"/npm/", "/pkg/", "/pkg", "pkg/npm/", "/pkg/npm", "/pkgnpm/", "/PKG/npm/", "/pkg//npm/",
		"/pkg/./", "/pkg/../", "/pkg/npm/../x/", "/pkg/NPM/", "/pkg/n pm/", "/pkg/n%41/", "/pkg/n~/", "/pkg/n\\/", "/mcp/x/", "",
		"/pkg/npm//", "//pkg/npm/"} {
		rows = append(rows, ptRow{name: fmt.Sprintf("prefix %q", p), doc: ptReg("npm", p, up),
			want: []string{prefixField, `"` + p + `"`}})
	}
	for _, u := range []string{"http://registry.example.com/", "ftp://registry.example.com/", "registry.example.com",
		"HTTPS://registry.example.com/", "//registry.example.com/", "", "https://", "https:///npm/",
		"https://registry.example.com/?q=1", "https://registry.example.com/npm?", "https://registry.example.com/#top",
		"https://registry.example.com#", "https://u@registry.example.com/", "https://u:p@registry.example.com/",
		"https://:p@registry.example.com/", "https://reg%69stry.example.com/", "https://registry.example.com/a b",
		"https://registry.example.com/\u00e9", "https://registry.example.com:0/", "https://registry.example.com:65536/",
		"https://registry.example.com:/", "https://registry.example.com:08080/", "https://registry.example.com:abc/",
		"https://registry.example.com:-1/", "https://registry.example.com:443:443/"} {
		rows = append(rows, ptRow{name: fmt.Sprintf("upstream %q", u), doc: ptReg("npm", "/pkg/npm/", u), want: []string{upField}})
	}
	ptRun(t, rows)

	t.Run("port stripped from Host", func(t *testing.T) {
		p := ptAccept(t, ptReg("npm", "/pkg/npm/", "https://registry.example.com:8443/npm/"))
		r := p.registries[0].routes[0]
		if r.Host != "registry.example.com" || r.Upstream != "https://registry.example.com:8443/npm/" {
			t.Errorf("route = %+v, want Host without port and Upstream as written", r)
		}
	})
}

// TestParseProviders covers provider names, prefixes, upstream URLs, auth header and scheme, and credentials.
//
// Validates: Requirements 3.19, 3.17
func TestParseProviders(t *testing.T) {
	up := "https://api.example.com/"
	prefixField := "egress.providers.prefix"
	rows := []ptRow{
		{name: "name uppercase", doc: ptProv("Anthropic", "/a/", up), want: []string{"egress.providers.name", `"Anthropic"`}},
		{name: "name empty", doc: ptProv("", "/a/", up), want: []string{"egress.providers.name"}},
		{name: "name 64 bytes", doc: ptProv("a"+strings.Repeat("b", 63), "/a/", up), want: []string{"egress.providers.name"}},
		{name: "duplicate name", doc: ptProv("a", "/a/", up) + ptProv("a", "/b/", up),
			want: []string{"egress.providers.name", "more than once"}},
		{name: "duplicate prefix", doc: ptProv("a", "/x/", up) + ptProv("b", "/x/", up),
			want: []string{prefixField, `"/x/"`, "already used"}},
		{name: "missing prefix", doc: "[[egress.providers]]\nname = \"a\"\nupstream = \"https://api.example.com/\"\n" +
			"auth_header = \"x-api-key\"\ncredential = \"keychain:airlock-a\"\n", want: []string{prefixField}},
		{name: "auth header uppercase", doc: ptProv("a", "/a/", up, "auth_header = \"X-Api-Key\""),
			want: []string{"egress.providers.auth_header", `"X-Api-Key"`}},
		{name: "auth header empty", doc: ptProv("a", "/a/", up, "auth_header = \"\""), want: []string{"egress.providers.auth_header"}},
		{name: "auth header leading digit", doc: ptProv("a", "/a/", up, "auth_header = \"1x\""), want: []string{"egress.providers.auth_header"}},
		{name: "auth header colon", doc: ptProv("a", "/a/", up, "auth_header = \"x-api-key:\""), want: []string{"egress.providers.auth_header"}},
		{name: "auth header 65 bytes", doc: ptProv("a", "/a/", up, "auth_header = "+ptQuote("x"+strings.Repeat("a", 64))),
			want: []string{"egress.providers.auth_header"}},
		{name: "auth header missing", doc: "[[egress.providers]]\nname = \"a\"\nprefix = \"/a/\"\nupstream = \"https://api.example.com/\"\n" +
			"credential = \"keychain:airlock-a\"\n", want: []string{"egress.providers.auth_header"}},
		{name: "auth scheme with space", doc: ptProv("a", "/a/", up, "auth_scheme = \"Bearer x\""), want: []string{"egress.providers.auth_scheme"}},
		{name: "auth scheme leading digit", doc: ptProv("a", "/a/", up, "auth_scheme = \"1Bearer\""), want: []string{"egress.providers.auth_scheme"}},
		{name: "auth scheme 33 bytes", doc: ptProv("a", "/a/", up, "auth_scheme = "+ptQuote("B"+strings.Repeat("e", 32))),
			want: []string{"egress.providers.auth_scheme"}},
		{name: "credential missing", doc: ptProv("a", "/a/", up, "#nocred"), want: []string{"egress.providers.credential", "entry 1"}},
		{name: "credential missing in second entry", doc: ptProv("a", "/a/", up) + ptProv("b", "/b/", up, "#nocred"),
			want: []string{"egress.providers.credential", "entry 2"}},
	}
	for _, p := range []string{"/", "", "a/", "/a", "a", "/pkg/a/", "/pkg/", "/mcp/a/", "/mcp/", "/a//b/", "//a/", "/./",
		"/../", "/a/../", "/A/", "/a b/", "/a%2f/", "/a\\b/"} {
		rows = append(rows, ptRow{name: fmt.Sprintf("prefix %q", p), doc: ptProv("a", p, up),
			want: []string{prefixField, `"` + p + `"`}})
	}
	for _, u := range []string{"http://api.example.com/", "api.example.com", "", "https://", "https:///v1/",
		"https://api.example.com/v1?beta=1", "https://api.example.com/#x", "https://k@api.example.com/",
		"https://api%2eexample.com/", "https://api.example.com:99999/"} {
		rows = append(rows, ptRow{name: fmt.Sprintf("upstream %q", u), doc: ptProv("a", "/a/", u),
			want: []string{"egress.providers.upstream"}})
	}
	ptRun(t, rows)
}

// TestParseAgents covers Agent_Name rules.
//
// Validates: Requirements 3.20, 3.17
func TestParseAgents(t *testing.T) {
	var rows []ptRow
	for _, n := range []string{"", "Claude", "-claude", "claude_code", "claude code", "claude.", "a" + strings.Repeat("b", 63),
		"cl\u00e4ude"} {
		rows = append(rows, ptRow{name: fmt.Sprintf("%q", n), doc: "[egress]\nagents = " + ptList("opencode", n) + "\n",
			want: []string{"egress.agents"}})
	}
	rows = append(rows,
		ptRow{name: "duplicate", doc: "[egress]\nagents = [\"claude\", \"opencode\", \"claude\"]\n",
			want: []string{"egress.agents", `"claude"`, "more than once"}},
		ptRow{name: "not strings", doc: "[egress]\nagents = [1]\n", want: []string{`"egress.agents"`}},
	)
	ptRun(t, rows)
}

// ptCredPos is one credential field. doc builds a document with n entries of that kind. The last entry gets line
// as its credential line; earlier entries get a valid credential.
type ptCredPos struct {
	field string
	doc   func(n int, line string) string
}

func ptCredPositions() []ptCredPos {
	build := func(entry func(i int, credLine string) string) func(int, string) string {
		return func(n int, line string) string {
			var b strings.Builder
			for i := 1; i <= n; i++ {
				cred := "credential = \"keychain:airlock-ok\""
				if i == n {
					cred = line
				}
				b.WriteString(entry(i, cred))
			}
			return b.String()
		}
	}
	return []ptCredPos{
		{field: "egress.registries.credential", doc: build(func(i int, cred string) string {
			return fmt.Sprintf("[[egress.registries]]\nname = \"zq7entry%d\"\n%s\n[[egress.registries.routes]]\n"+
				"prefix = \"/pkg/r%d/\"\nupstream = \"https://r.example.com/\"\n", i, cred, i)
		})},
		{field: "egress.providers.credential", doc: build(func(i int, cred string) string {
			return fmt.Sprintf("[[egress.providers]]\nname = \"zq7entry%d\"\nprefix = \"/p%d/\"\n"+
				"upstream = \"https://p.example.com/\"\nauth_header = \"x-api-key\"\n%s\n", i, i, cred)
		})},
		{field: "mcp.credential", doc: build(func(i int, cred string) string {
			return fmt.Sprintf("[[mcp]]\nname = \"zq7entry%d\"\nurl = \"https://m.example.com/\"\n%s\n", i, cred)
		})},
	}
}

// TestParseCredentials checks that a value that is not a Credential_Reference is rejected in every credential field,
// that the error names the field and the entry position, and that no error in the chain holds the value or the
// entry's name.
//
// Validates: Requirements 3.13, 3.17
func TestParseCredentials(t *testing.T) {
	bad := []string{
		ptSecret,
		"sk-zq7-short-fake",
		"",
		"keychain:",
		"env:",
		"keychain:anthropic",
		"env:ANTHROPIC_KEY",
		"keychain:airlock-",
		"env:AIRLOCK_",
		"keychain:airlock-UPPER",
		"keychain:airlock_x",
		"env:AIRLOCK_lower",
		"env:AIRLOCK-X",
		"KEYCHAIN:airlock-x",
		"Env:AIRLOCK_X",
		"keychain:airlock-x ",
		" env:AIRLOCK_X",
		"keychain:airlock-" + strings.Repeat("a", 65),
		"env:AIRLOCK_" + strings.Repeat("A", 65),
		"keychain:airlock-a\nenv:AIRLOCK_B",
		"keychain:airlock-a/b",
	}
	for _, pos := range ptCredPositions() {
		var rows []ptRow
		for _, v := range bad {
			for _, n := range []int{1, 2} {
				row := ptRow{
					name:   fmt.Sprintf("%s entry %d %q", pos.field, n, v),
					doc:    pos.doc(n, "credential = "+ptQuote(v)),
					want:   []string{pos.field, fmt.Sprintf("entry %d", n)},
					absent: []string{fmt.Sprintf("zq7entry%d", n)},
				}
				if v != "" {
					row.absent = append(row.absent, v)
				}
				rows = append(rows, row)
			}
		}
		for _, v := range []string{"1", "true", ptList(ptSecret), "{ ref = " + ptQuote(ptSecret) + " }"} {
			rows = append(rows, ptRow{
				name:   pos.field + " non-string " + v,
				doc:    pos.doc(1, "credential = "+v),
				want:   []string{`"` + pos.field + `"`},
				absent: []string{ptSecret},
			})
		}
		ptRun(t, rows)
		for _, v := range []string{"keychain:airlock-x", "env:AIRLOCK_X"} {
			t.Run(pos.field+" accepts "+v, func(t *testing.T) { ptAccept(t, pos.doc(2, "credential = "+ptQuote(v))) })
		}
	}
}

// TestParseLimits checks each end of each limit range, one past each end, non-integer values, and that a present 0
// differs from a missing key.
//
// Validates: Requirements 3.14, 3.17, 13.1, 13.2
func TestParseLimits(t *testing.T) {
	limitsDoc := func(ph, key, val string) string {
		return "[phases." + ptQuote(ph) + ".limits]\n" + key + " = " + val + "\n"
	}
	accepts := []struct {
		key  string
		val  int64
		lit  string
		pick func(Limits) int64
	}{
		{"write_budget_bytes", 0, "0", func(l Limits) int64 { return l.WriteBudgetBytes }},
		{"write_budget_bytes", 17179869184, "17179869184", func(l Limits) int64 { return l.WriteBudgetBytes }},
		{"write_budget_bytes", 17179869184, "17_179_869_184", func(l Limits) int64 { return l.WriteBudgetBytes }},
		{"write_budget_bytes", 1024, "0x400", func(l Limits) int64 { return l.WriteBudgetBytes }},
		{"session_seconds", 1, "1", func(l Limits) int64 { return l.SessionSeconds }},
		{"session_seconds", 86400, "86400", func(l Limits) int64 { return l.SessionSeconds }},
		{"session_seconds", 86400, "+86400", func(l Limits) int64 { return l.SessionSeconds }},
	}
	for _, ph := range []Phase{PkgInstall, AgentCode} {
		name := map[Phase]string{PkgInstall: "pkg:install", AgentCode: "agent:code"}[ph]
		for _, a := range accepts {
			t.Run(fmt.Sprintf("%s %s = %s", name, a.key, a.lit), func(t *testing.T) {
				p := ptAccept(t, limitsDoc(name, a.key, a.lit))
				l, err := p.LimitsFor(ph)
				if err != nil || a.pick(l) != a.val {
					t.Errorf("LimitsFor = %+v, %v; want %s = %d", l, err, a.key, a.val)
				}
			})
		}
		var rows []ptRow
		for _, r := range []struct{ key, val string }{
			{"write_budget_bytes", "-1"},
			{"write_budget_bytes", "17179869185"},
			{"write_budget_bytes", "-9223372036854775808"},
			{"write_budget_bytes", "9223372036854775807"},
			{"write_budget_bytes", "9223372036854775808"},
			{"write_budget_bytes", "1.0"},
			{"write_budget_bytes", "1e3"},
			{"write_budget_bytes", "inf"},
			{"write_budget_bytes", "\"2147483648\""},
			{"session_seconds", "0"},
			{"session_seconds", "86401"},
			{"session_seconds", "-1"},
			{"session_seconds", "1.5"},
			{"session_seconds", "nan"},
			{"session_seconds", "\"1800\""},
			{"session_seconds", "true"},
			{"session_seconds", "[1800]"},
			{"session_seconds", "{ v = 1800 }"},
			{"session_seconds", "1979-05-27"},
			{"session_seconds", "07:32:00"},
		} {
			rows = append(rows, ptRow{name: fmt.Sprintf("%s %s = %s", name, r.key, r.val), doc: limitsDoc(name, r.key, r.val),
				want: []string{r.key}})
		}
		rows = append(rows, ptRow{name: name + " limits not a table", doc: ptPhase(name, "limits = 5"),
			want: []string{`"phases.` + name + `.limits"`}})
		ptRun(t, rows)
	}

	t.Run("present 0 differs from missing", func(t *testing.T) {
		zero := ptAccept(t, limitsDoc("pkg:install", "write_budget_bytes", "0"))
		missing := ptAccept(t, ptPhase("pkg:install")+"[phases.\"pkg:install\".limits]\n")
		if zero.Equal(missing) {
			t.Errorf("a present 0 budget is Equal to a missing budget")
		}
		lz, _ := zero.LimitsFor(PkgInstall)
		lm, _ := missing.LimitsFor(PkgInstall)
		if lz.WriteBudgetBytes != 0 || lm.WriteBudgetBytes != wantDefaultPkgInstall.WriteBudgetBytes {
			t.Errorf("budgets = %d (set 0), %d (missing); want 0 and %d", lz.WriteBudgetBytes, lm.WriteBudgetBytes,
				wantDefaultPkgInstall.WriteBudgetBytes)
		}
	})
}

// TestParseWrongTypes checks that a value of the wrong TOML type is rejected with its Key_Path.
//
// Validates: Requirements 3.15, 3.17
func TestParseWrongTypes(t *testing.T) {
	ptRun(t, []ptRow{
		{name: "package_outputs string", doc: "package_outputs = \"node_modules\"\n", want: []string{`"package_outputs"`}},
		{name: "package_outputs table", doc: "[package_outputs]\n", want: []string{"package_outputs"}},
		{name: "egress string", doc: "egress = \"x\"\n", want: []string{`"egress"`}},
		{name: "connect_hosts string", doc: "[egress]\nconnect_hosts = \"a.example.com\"\n", want: []string{`"egress.connect_hosts"`}},
		{name: "connect_hosts of integers", doc: "[egress]\nconnect_hosts = [1]\n", want: []string{`"egress.connect_hosts"`}},
		{name: "registries table", doc: "[egress.registries]\nname = \"npm\"\n", want: []string{"egress.registries"}},
		{name: "registry name integer", doc: "[[egress.registries]]\nname = 1\n", want: []string{`"egress.registries.name"`}},
		{name: "routes string", doc: "[[egress.registries]]\nname = \"npm\"\nroutes = \"/pkg/npm/\"\n",
			want: []string{`"egress.registries.routes"`}},
		{name: "route prefix array", doc: "[[egress.registries]]\nname = \"npm\"\n[[egress.registries.routes]]\nprefix = [\"/pkg/\"]\n",
			want: []string{`"egress.registries.routes.prefix"`}},
		{name: "provider auth_scheme boolean", doc: ptProv("a", "/a/", "https://a.example.com/", "auth_scheme = true"),
			want: []string{`"egress.providers.auth_scheme"`}},
		{name: "mcp table", doc: "[mcp]\nname = \"docs\"\n", want: []string{"mcp"}},
		{name: "mcp integer", doc: "mcp = 1\n", want: []string{`"mcp"`}},
		{name: "mcp name table", doc: "[[mcp]]\nname = { a = 1 }\n", want: []string{`"mcp.name"`}},
		{name: "mcp tools string", doc: ptMCP("docs", "https://m.example.com/", "tools = \"search\""), want: []string{`"mcp.tools"`}},
		{name: "phases array", doc: "phases = []\n", want: []string{`"phases"`}},
		{name: "phases array of tables", doc: "[[phases]]\n", want: []string{"phases"}},
		{name: "phase string", doc: "[phases]\n\"pkg:install\" = \"all\"\n", want: []string{"phases.pkg:install"}},
		{name: "writable string", doc: ptPhase("pkg:install", "writable = \"src/**\""), want: []string{`"phases.pkg:install.writable"`}},
		{name: "deny table", doc: ptPhase("agent:code", "deny = { a = 1 }"), want: []string{`"phases.agent:code.deny"`}},
		{name: "canaries of integers", doc: ptPhase("pkg:install", "canaries = [1, 2]"), want: []string{`"phases.pkg:install.canaries"`}},
		{name: "phase connect_hosts integer", doc: ptPhase("agent:code", "connect_hosts = 1"),
			want: []string{`"phases.agent:code.connect_hosts"`}},
	})
}

// TestParseDeterministic checks that the same bytes give Equal Permits or identical error text, including when two
// phase names are bad and map order could otherwise choose which one is reported.
//
// Validates: Requirements 3.2
func TestParseDeterministic(t *testing.T) {
	first := ptAccept(t, ptFullDoc)
	for i := 0; i < 5; i++ {
		if again := ptAccept(t, ptFullDoc); !again.Equal(first) {
			t.Fatalf("parse %d of the same document gave a different Permit", i+2)
		}
	}
	var many strings.Builder
	for i := 0; i < 12; i++ {
		fmt.Fprintf(&many, "unknown_%02d = 1\n", i)
	}
	bad := []string{
		ptPhase("zz") + ptPhase("Agent:code") + ptPhase("PKG:INSTALL"),
		"[phases.\"pkg:install\".limits]\nzz = 1\naa = 2\nsession_seconds = 0\n",
		many.String(),
		"[egress]\nagents = [\"a\", \"B\"]\nconnect_hosts = [\"github.com\"]\n",
		"[egress\n",
	}
	for _, doc := range bad {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Fatalf("Parse(%q) succeeded, want an error", doc)
		}
		for i := 0; i < 20; i++ {
			_, again := Parse([]byte(doc))
			if again == nil || again.Error() != err.Error() {
				t.Fatalf("Parse(%q) error changed between calls: %q then %v", doc, err, again)
			}
		}
	}
	if _, err := Parse([]byte(bad[0])); err == nil || !strings.Contains(err.Error(), `"Agent:code"`) {
		t.Errorf("error = %v, want the byte-order-first bad phase \"Agent:code\"", err)
	}
}

// TestParseSecretsNotEchoed puts ptSecret where a careless parser would echo it: as the value of an unknown key, on
// a line that is not valid TOML, in a value of the wrong type, in a credential field, and in the parts of a URL
// other than the host. No error in the chain may contain it.
//
// Validates: Requirements 3.13, 3.17
func TestParseSecretsNotEchoed(t *testing.T) {
	s := ptSecret
	q := ptQuote(s)
	mcpOK := "[[mcp]]\nname = \"docs\"\nurl = \"https://mcp.example.com/\"\n"
	big := "bogus = " + q + "\n" + strings.Repeat("#", 1<<20) + "\n"
	ptRun(t, []ptRow{
		{name: "unknown top-level key", doc: "zq7_unknown = " + q + "\n", want: []string{`"zq7_unknown"`}, absent: []string{s}},
		{name: "unknown key in mcp entry", doc: mcpOK + "extra_token = " + q + "\n", want: []string{`"mcp.extra_token"`}, absent: []string{s}},
		{name: "unknown key in provider entry", doc: ptProv("p", "/p/", "https://a.example.com/", "api_key = "+q),
			want: []string{`"egress.providers.api_key"`}, absent: []string{s}},
		{name: "unknown limits key", doc: "[phases.\"agent:code\".limits]\ntoken = " + q + "\n", absent: []string{s}},
		{name: "unterminated string", doc: "[[egress.providers]]\ncredential = \"" + s + "\n", absent: []string{s}},
		{name: "bare value", doc: mcpOK + "credential = " + s + "\n", absent: []string{s}},
		{name: "missing comma", doc: "[egress]\nagents = [" + q + " \"x\"]\n", absent: []string{s}},
		{name: "trailing garbage", doc: "[egress]\nagents = [\"a\"] " + s + "\n", absent: []string{s}},
		{name: "invalid escape", doc: mcpOK + "credential = \"" + s + "\\q\"\n", absent: []string{s}},
		{name: "invalid UTF-8 on the line", doc: mcpOK + "credential = \"" + s + "\xff\"\n", absent: []string{s}},
		{name: "duplicate key", doc: mcpOK + "credential = " + q + "\ncredential = " + q + "\n", absent: []string{s}},
		{name: "array credential", doc: mcpOK + "credential = [" + q + "]\n", want: []string{`"mcp.credential"`}, absent: []string{s}},
		{name: "table credential", doc: mcpOK + "credential = { v = " + q + " }\n", want: []string{`"mcp.credential"`}, absent: []string{s}},
		{name: "string where array expected", doc: "package_outputs = " + q + "\n", absent: []string{s}},
		{name: "string limit", doc: "[phases.\"pkg:install\".limits]\nsession_seconds = " + q + "\n", absent: []string{s}},
		{name: "registry credential", doc: ptReg("npm", "/pkg/npm/", "https://r.example.com/", "credential = "+q),
			want: []string{"egress.registries.credential"}, absent: []string{s}},
		{name: "provider credential", doc: ptProv("p", "/p/", "https://a.example.com/", "credential = "+q),
			want: []string{"egress.providers.credential"}, absent: []string{s}},
		{name: "mcp credential", doc: mcpOK + "credential = " + q + "\n", want: []string{"mcp.credential"}, absent: []string{s}},
		{name: "oversized document", doc: big, want: []string{"bytes"}, absent: []string{s}},
		{name: "registry upstream query", doc: ptReg("npm", "/pkg/npm/", "https://registry.example.com/zq7-url-path?t="+s),
			want: []string{"egress.registries.routes.upstream"}, absent: []string{s, "zq7-url-path"}},
		{name: "registry upstream user info", doc: ptReg("npm", "/pkg/npm/", "https://zq7-url-user:"+s+"@registry.example.com/"),
			want: []string{"egress.registries.routes.upstream"}, absent: []string{s, "zq7-url-user"}},
		{name: "registry upstream http", doc: ptReg("npm", "/pkg/npm/", "http://registry.example.com/"+s),
			want: []string{"egress.registries.routes.upstream"}, absent: []string{s}},
		{name: "provider upstream fragment", doc: ptProv("p", "/p/", "https://api.example.com/v1#"+s),
			want: []string{"egress.providers.upstream"}, absent: []string{s}},
		{name: "provider upstream user info", doc: ptProv("p", "/p/", "https://"+s+"@api.example.com/"),
			want: []string{"egress.providers.upstream"}, absent: []string{s}},
		{name: "mcp url user info", doc: ptMCP("docs", "https://u:"+s+"@mcp.example.com/"),
			want: []string{"mcp.url"}, absent: []string{s}},
		{name: "mcp url bad host, secret path", doc: ptMCP("docs", "https://GitHub.com/"+s+"?k="+s),
			want: []string{"mcp.url", `"GitHub.com"`}, absent: []string{s}},
		{name: "mcp url bad port, secret query", doc: ptMCP("docs", "https://mcp.example.com:0/?k="+s),
			want: []string{"mcp.url"}, absent: []string{s}},
		{name: "mcp url control byte", doc: ptMCP("docs", "https://mcp.example.com/"+s+"\u0001"),
			want: []string{"mcp.url"}, absent: []string{s}},
	})
}

// TestParseIgnoresEnvironment checks that whether the referenced AIRLOCK_* variables exist does not change the
// result, for a valid document and for an invalid one.
//
// Validates: Requirements 3.16
func TestParseIgnoresEnvironment(t *testing.T) {
	isolateEnv(t)
	refs := []string{"AIRLOCK_NPM_TOKEN", "AIRLOCK_OPENROUTER", "AIRLOCK_DOCS_MCP", "AIRLOCK_X"}
	badDoc := ptMCP("m", "https://m.example.com/", "credential = \"env:AIRLOCK_X\"") + ptPhase("pkg", "")
	parseBoth := func() (Permit, string) {
		p := ptAccept(t, ptFullDoc)
		_, err := Parse([]byte(badDoc))
		if err == nil {
			t.Fatalf("Parse(badDoc) succeeded")
		}
		return p, err.Error()
	}
	for _, n := range refs {
		t.Setenv(n, "")
		if err := os.Unsetenv(n); err != nil {
			t.Fatal(err)
		}
	}
	unsetP, unsetErr := parseBoth()
	for _, n := range refs {
		t.Setenv(n, "zq7-fake-env-value")
	}
	setP, setErr := parseBoth()
	if !unsetP.Equal(setP) || !setP.Equal(ptFullPermit(t)) {
		t.Errorf("Permit depends on the environment")
	}
	if unsetErr != setErr {
		t.Errorf("error text depends on the environment: %q vs %q", unsetErr, setErr)
	}
}
