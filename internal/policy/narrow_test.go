package policy

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// Unit tests for Narrow (Requirement 14). The shared rapid generators live in gen_airlock_test.go; these tests use
// hand-written documents against two base Permits built with Parse: the embedded default permit and narunitDoc,
// which adds a second provider, registry credentials, Connect_Hosts and an MCP server so that "everything else is
// unchanged" has something to check.

// narunitDoc is a base permit document with entries in every category and in every non-selectable field.
const narunitDoc = `package_outputs = ["node_modules", "vendor"]

[egress]
connect_hosts = ["proxy.example.com", "shared.example.com"]
agents = ["claude", "opencode", "aider"]

[[egress.registries]]
name = "npm"
credential = "keychain:airlock-npm"

  [[egress.registries.routes]]
  prefix = "/pkg/npm/"
  upstream = "https://registry.npmjs.org/"

[[egress.registries]]
name = "pypi"

  [[egress.registries.routes]]
  prefix = "/pkg/pypi/"
  upstream = "https://pypi.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/pypi-files/"
  upstream = "https://files.pythonhosted.org/"

[[egress.registries]]
name = "packagist"

  [[egress.registries.routes]]
  prefix = "/pkg/packagist/"
  upstream = "https://repo.packagist.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/packagist-dist/"
  upstream = "https://codeload.github.com/"

  [[egress.registries.routes]]
  prefix = "/pkg/packagist-api/"
  upstream = "https://api.github.com/"

[[egress.providers]]
name = "anthropic"
prefix = "/provider/anthropic/"
upstream = "https://api.anthropic.com/"
auth_header = "x-api-key"
credential = "keychain:airlock-anthropic"

[[egress.providers]]
name = "openai"
prefix = "/provider/openai/"
upstream = "https://api.openai.com/"
auth_header = "authorization"
auth_scheme = "Bearer"
credential = "keychain:airlock-openai"

[[mcp]]
name = "docs"
url = "https://mcp.example.com/"
tools = ["search", "fetch"]

[phases."pkg:install"]
writable = ["**/node_modules", "vendor", "package.json"]
deny = ["secrets"]
canaries = [".env", "**/.env", "**/.env.*"]
canary_action = "kill"
connect_hosts = ["shared.example.com", "pkg.example.com"]

  [phases."pkg:install".limits]
  write_budget_bytes = 1048576
  session_seconds = 600

[phases."agent:code"]
writable = ["**"]
deny = [".github", ".vscode"]
canaries = [".env", "**/.env", "**/.env.*"]
canary_action = "alert"
connect_hosts = ["agent.example.com"]

  [phases."agent:code".limits]
  write_budget_bytes = 0
  session_seconds = 7200
`

func narunitParse(t *testing.T, doc []byte) Permit {
	t.Helper()
	p, err := Parse(doc)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

// narunitBase returns the narunitDoc Permit.
func narunitBase(t *testing.T) Permit {
	t.Helper()
	return narunitParse(t, []byte(narunitDoc))
}

// narunitDefault returns the Permit parsed from the embedded default permit.
func narunitDefault(t *testing.T) Permit {
	t.Helper()
	return narunitParse(t, DefaultPermitBytes())
}

// narunitOK narrows base with doc, requires success and checks that base is unchanged (Requirement 14.11).
func narunitOK(t *testing.T, base Permit, doc string) Permit {
	t.Helper()
	before := base.clone()
	got, err := Narrow(base, []byte(doc))
	if err != nil {
		t.Fatalf("Narrow(%q): unexpected error: %v", narunitShort(doc), err)
	}
	narunitBaseUnchanged(t, base, before)
	return got
}

// narunitErr narrows base with doc and requires an error wrapping ErrInvalidAirlockToml, the zero Permit and an
// unchanged base (Requirements 14.11, 14.12). It returns the error text.
func narunitErr(t *testing.T, base Permit, doc string) string {
	t.Helper()
	before := base.clone()
	got, err := Narrow(base, []byte(doc))
	if err == nil {
		t.Fatalf("Narrow(%q): want an error, got nil", narunitShort(doc))
	}
	if !errors.Is(err, ErrInvalidAirlockToml) {
		t.Errorf("Narrow(%q): error %q does not wrap ErrInvalidAirlockToml", narunitShort(doc), err)
	}
	if !reflect.DeepEqual(got, Permit{}) {
		t.Errorf("Narrow(%q): returned a non-zero Permit with the error", narunitShort(doc))
	}
	narunitBaseUnchanged(t, base, before)
	return err.Error()
}

// narunitBaseUnchanged checks base against a deep copy taken before the call, both by Equal and by DeepEqual.
func narunitBaseUnchanged(t *testing.T, base, before Permit) {
	t.Helper()
	if !base.Equal(before) {
		t.Errorf("base Permit changed: not Equal to the copy taken before Narrow")
	}
	if !reflect.DeepEqual(base, before) {
		t.Errorf("base Permit changed: not DeepEqual to the copy taken before Narrow")
	}
}

func narunitShort(doc string) string {
	if len(doc) > 80 {
		return doc[:80] + "..."
	}
	return doc
}

func narunitRegistryNames(p Permit) []string {
	out := []string{}
	for _, r := range p.registries {
		out = append(out, r.name)
	}
	return out
}

func narunitProviderNames(p Permit) []string {
	out := []string{}
	for _, pr := range p.ProviderRoutes() {
		out = append(out, pr.Provider)
	}
	return out
}

// narunitWantContains fails unless msg contains every string in want.
func narunitWantContains(t *testing.T, msg string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(msg, w) {
			t.Errorf("error %q does not contain %q", msg, w)
		}
	}
}

// TestNarrowSizeBoundary: 65,536 bytes is accepted for its size and one byte more is rejected (Requirement 14.2).
func TestNarrowSizeBoundary(t *testing.T) {
	base := narunitBase(t)
	pad := func(head string, n int) string {
		// head, then one comment line that brings the document to exactly n bytes.
		filler := n - len(head) - len("#\n")
		return head + "#" + strings.Repeat("x", filler) + "\n"
	}
	head := "registries = [\"npm\"]\n"

	doc := pad(head, maxAirlockTomlBytes)
	if len(doc) != 65536 {
		t.Fatalf("boundary document is %d bytes, want 65536", len(doc))
	}
	got := narunitOK(t, base, doc)
	if names := narunitRegistryNames(got); !slices.Equal(names, []string{"npm"}) {
		t.Errorf("65,536-byte document: registries = %q, want [npm]", names)
	}

	over := pad(head, maxAirlockTomlBytes+1)
	if len(over) != 65537 {
		t.Fatalf("oversize document is %d bytes, want 65537", len(over))
	}
	msg := narunitErr(t, base, over)
	narunitWantContains(t, msg, "65537", "65536")

	// The size check runs first: an oversize document that is also invalid TOML reports its size.
	msg = narunitErr(t, base, "registries = [\n"+strings.Repeat("#", maxAirlockTomlBytes))
	narunitWantContains(t, msg, "over the limit")
}

// TestNarrowUnknownKeys: undefined keys are rejected with their Key_Path, byte-exact, at any level, including case
// variants that go-toml's struct decoding would accept (Requirement 14.3).
func TestNarrowUnknownKeys(t *testing.T) {
	base := narunitBase(t)
	cases := []struct {
		name, doc, path string
	}{
		{"top-level key", "color = \"red\"\n", `"color"`},
		{"case variant Registries", "Registries = [\"npm\"]\n", `"Registries"`},
		{"case variant AGENTS", "AGENTS = []\n", `"AGENTS"`},
		{"quoted key with trailing space", "\"providers \" = []\n", `"providers "`},
		{"permit key", "package_outputs = [\"node_modules\"]\n", `"package_outputs"`},
		{"unknown next to a known key", "agents = [\"claude\"]\nmcp = []\n", `"mcp"`},
		{"dotted key", "egress.registries = [\"npm\"]\n", `"egress"`},
		{"table", "[egress]\nconnect_hosts = [\"evil.example.com\"]\n", `"egress"`},
		{"nested table", "[egress.registries]\nname = \"npm\"\n", `"egress"`},
		{"inline table", "phases = { \"pkg:install\" = { writable = [\"**\"] } }\n", `"phases"`},
		{"array of tables", "[[mcp]]\nname = \"x\"\n", `"mcp"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := narunitErr(t, base, tc.doc)
			narunitWantContains(t, msg, "unknown key", tc.path)
		})
	}
}

// TestNarrowMalformed: invalid UTF-8, invalid TOML and wrong value types are rejected (Requirement 14.4).
func TestNarrowMalformed(t *testing.T) {
	base := narunitBase(t)
	cases := []struct {
		name, doc string
	}{
		{"invalid UTF-8 in a string", "registries = [\"np\xffm\"]\n"},
		{"invalid UTF-8 in a comment", "# \xc3\x28\nregistries = []\n"},
		{"lone continuation byte", "\x80"},
		{"unclosed array", "registries = [\"npm\"\n"},
		{"missing value", "registries =\n"},
		{"bare word", "registries\n"},
		{"duplicate key", "agents = []\nagents = []\n"},
		{"string instead of array", "registries = \"npm\"\n"},
		{"integer instead of array", "agents = 1\n"},
		{"boolean instead of array", "providers = true\n"},
		{"array of integers", "registries = [1, 2]\n"},
		{"mixed array", "agents = [\"claude\", 1]\n"},
		{"nested array", "providers = [[\"anthropic\"]]\n"},
		{"array of inline tables", "registries = [{ name = \"npm\" }]\n"},
		{"table instead of array", "[agents]\nclaude = true\n"},
		{"inline table instead of array", "agents = {}\n"},
		{"array of tables instead of array", "[[registries]]\nname = \"npm\"\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			narunitErr(t, base, tc.doc)
		})
	}
	// A wrong type names the key and the expected type.
	msg := narunitErr(t, base, "registries = \"npm\"\n")
	narunitWantContains(t, msg, `"registries"`, "array of strings")
}

// TestNarrowNames: names match base entry names byte for byte within their own category. Unknown names, case,
// whitespace and Unicode variants, names from another category and repeated names are rejected with the category
// and the entry (Requirements 14.5, 14.13).
func TestNarrowNames(t *testing.T) {
	base := narunitBase(t)
	cases := []struct {
		name, doc, category, entry, reason string
	}{
		{"unknown registry", `registries = ["cargo"]`, "registries", "cargo", "unknown entry"},
		{"registry case variant", `registries = ["NPM"]`, "registries", "NPM", "unknown entry"},
		{"registry title case", `registries = ["Npm"]`, "registries", "Npm", "unknown entry"},
		{"registry leading space", `registries = [" npm"]`, "registries", " npm", "unknown entry"},
		{"registry trailing space", `registries = ["npm "]`, "registries", "npm ", "unknown entry"},
		{"registry trailing tab", `registries = ["npm\t"]`, "registries", "npm\t", "unknown entry"},
		{"registry fullwidth", `registries = ["ｎｐｍ"]`, "registries", "ｎｐｍ", "unknown entry"},
		{"empty registry name", `registries = [""]`, "registries", `""`, "unknown entry"},
		{"provider name as registry", `registries = ["anthropic"]`, "registries", "anthropic", "unknown entry"},
		{"unknown agent", `agents = ["cursor"]`, "agents", "cursor", "unknown entry"},
		{"agent case variant", `agents = ["Claude"]`, "agents", "Claude", "unknown entry"},
		{"registry name as agent", `agents = ["npm"]`, "agents", "npm", "unknown entry"},
		{"unknown provider", `providers = ["gemini"]`, "providers", "gemini", "unknown entry"},
		{"provider case variant", `providers = ["ANTHROPIC"]`, "providers", "ANTHROPIC", "unknown entry"},
		{"agent name as provider", `providers = ["claude"]`, "providers", "claude", "unknown entry"},
		{"first bad entry is reported", `registries = ["npm", "cargo", "gems"]`, "registries", "cargo", "unknown entry"},
		{"duplicate registry", `registries = ["npm", "pypi", "npm"]`, "registries", "npm", "more than once"},
		{"duplicate agent", `agents = ["claude", "claude"]`, "agents", "claude", "more than once"},
		{"duplicate provider", `providers = ["openai", "openai"]`, "providers", "openai", "more than once"},
		{"duplicate in one category only", "agents = [\"claude\"]\nproviders = [\"openai\", \"anthropic\", \"openai\"]\n",
			"providers", "openai", "more than once"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			msg := narunitErr(t, base, tc.doc)
			entry := `"` + tc.entry + `"`
			if tc.entry == `""` {
				entry = `""`
			}
			narunitWantContains(t, msg, tc.category+":", entry, tc.reason)
		})
	}
	// A name valid in the base is still unknown against the Zero_Permit.
	narunitErr(t, Permit{}, `registries = ["npm"]`)
	narunitErr(t, Permit{}, `agents = ["claude"]`)
}

// TestNarrowSelection: an absent category keeps every base entry, a listed one keeps exactly the named entries in
// base order, and an empty list keeps none (Requirement 14.1).
func TestNarrowSelection(t *testing.T) {
	base := narunitBase(t)
	all := struct{ reg, agent, prov []string }{
		[]string{"npm", "pypi", "packagist"},
		[]string{"claude", "opencode", "aider"},
		[]string{"anthropic", "openai"},
	}
	cases := []struct {
		name, doc        string
		reg, agent, prov []string
	}{
		{"all absent", "", all.reg, all.agent, all.prov},
		{"one registry", `registries = ["pypi"]`, []string{"pypi"}, all.agent, all.prov},
		{"document order does not matter", `registries = ["packagist", "npm"]`,
			[]string{"npm", "packagist"}, all.agent, all.prov},
		{"every registry named", `registries = ["pypi", "packagist", "npm"]`, all.reg, all.agent, all.prov},
		{"empty registries", `registries = []`, []string{}, all.agent, all.prov},
		{"empty agents", `agents = []`, all.reg, []string{}, all.prov},
		{"empty providers", `providers = []`, all.reg, all.agent, []string{}},
		{"all empty", "registries = []\nagents = []\nproviders = []\n", []string{}, []string{}, []string{}},
		{"mixed", "agents = [\"aider\", \"claude\"]\nproviders = [\"openai\"]\nregistries = [\"npm\"]\n",
			[]string{"npm"}, []string{"claude", "aider"}, []string{"openai"}},
		{"multi-line array with trailing comma and comments",
			"# project narrowing\nregistries = [\n  \"npm\", # js\n  'pypi',\n]\n", []string{"npm", "pypi"}, all.agent, all.prov},
		{"quoted keys and CRLF", "\"agents\" = [\"opencode\"]\r\n'providers' = []\r\n",
			all.reg, []string{"opencode"}, []string{}},
		{"escaped name", `agents = ["cl\u0061ude"]`, all.reg, []string{"claude"}, all.prov},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := narunitOK(t, base, tc.doc)
			if names := narunitRegistryNames(got); !slices.Equal(names, tc.reg) {
				t.Errorf("registries = %q, want %q", names, tc.reg)
			}
			if names := got.Agents(); !slices.Equal(names, tc.agent) {
				t.Errorf("agents = %q, want %q", names, tc.agent)
			}
			if names := narunitProviderNames(got); !slices.Equal(names, tc.prov) {
				t.Errorf("providers = %q, want %q", names, tc.prov)
			}
			// Requirement 14.9: nothing else changes.
			narunitSameNonSelectable(t, base, got)
		})
	}
	// An empty list is accepted against the Zero_Permit and keeps it equal to the Zero_Permit.
	if got := narunitOK(t, Permit{}, "registries = []\nagents = []\nproviders = []\n"); !got.Equal(Permit{}) {
		t.Errorf("Narrow(Zero_Permit, empty lists) is not Equal to the Zero_Permit")
	}
}

// TestNarrowEmptyDocumentKeepsBase: a document with no keys returns a Permit Equal to the base whose every query
// answers as the base does (Requirement 14.6).
func TestNarrowEmptyDocumentKeepsBase(t *testing.T) {
	docs := map[string]string{
		"zero bytes":        "",
		"whitespace":        " \t\n\n  \t",
		"comments":          "# airlock.toml\n# nothing narrowed yet\n",
		"comments and CRLF": "# a\r\n\r\n   # b\r\n",
		"no final newline":  "# only a comment",
	}
	bases := map[string]Permit{"narunitDoc": narunitBase(t), "default": narunitDefault(t), "zero": {}}
	for bname, base := range bases {
		for dname, doc := range docs {
			t.Run(bname+"/"+dname, func(t *testing.T) {
				got := narunitOK(t, base, doc)
				if !got.Equal(base) {
					t.Fatalf("narrowed Permit is not Equal to the base")
				}
				narunitSameQueries(t, base, got)
				if !slices.Equal(got.Agents(), base.Agents()) ||
					!slices.Equal(got.RegistryRoutes(), base.RegistryRoutes()) ||
					!slices.Equal(got.ProviderRoutes(), base.ProviderRoutes()) {
					t.Errorf("selectable categories differ from the base")
				}
			})
		}
	}
}

// narunitSameNonSelectable checks what Requirement 14.9 fixes: limits, path rules, canaries, canary actions,
// package outputs, Connect_Hosts and MCP servers equal the base's, both as stored and through every query.
func narunitSameNonSelectable(t *testing.T, base, got Permit) {
	t.Helper()
	if len(got.phases) != len(base.phases) {
		t.Fatalf("phase tables: got %d, base has %d", len(got.phases), len(base.phases))
	}
	for ph, br := range base.phases {
		if gr, ok := got.phases[ph]; !ok || !gr.equal(br) {
			t.Errorf("phase %v rules differ from the base", ph)
		}
	}
	if !slices.Equal(got.pkgOut, base.pkgOut) || !slices.Equal(got.connect, base.connect) {
		t.Errorf("package outputs or general Connect_Hosts differ from the base")
	}
	if !slices.EqualFunc(got.mcp, base.mcp, MCPServer.equal) {
		t.Errorf("MCP servers differ from the base")
	}
	narunitSameQueries(t, base, got)
}

// narunitSameQueries checks that every non-selectable query on got answers as on base: the Decider for every phase,
// op and a spread of paths (including ones the Canonicalizer rejects), CheckSymlink, Limits, Canary_Action,
// Exact_Canaries, Connect_Hosts, package outputs and MCP rules.
func narunitSameQueries(t *testing.T, base, got Permit) {
	t.Helper()
	bd, err := base.Decider()
	if err != nil {
		t.Fatalf("base.Decider: %v", err)
	}
	gd, err := got.Decider()
	if err != nil {
		t.Fatalf("narrowed Decider: %v", err)
	}
	phases := []Phase{PhaseInvalid, PkgInstall, AgentCode, Phase(-1), Phase(7)}
	ops := []Op{OpInvalid, OpLookup, OpRead, OpReadlink, OpWrite, OpCreate, OpRemove, OpRename, OpSymlink,
		OpSetAttr, OpLink, OpMknod, Op(99)}
	paths := []string{"", ".env", "sub/.env", "a/b/.env.local", ".ENV", "src/main.go", "package.json",
		"node_modules/x/index.js", "vendor/autoload.php", "secrets/key", ".git", ".git/config", ".airlock/state",
		".github/workflows/ci.yml", ".vscode/settings.json", "/etc/passwd", "../x", "a//b", "a/./b", "a\x00b"}
	for _, ph := range phases {
		for _, op := range ops {
			for _, path := range paths {
				if b, g := bd.Decide(ph, op, path), gd.Decide(ph, op, path); b != g {
					t.Errorf("Decide(%v, %v, %q) = %v, base gives %v", ph, op, path, g, b)
				}
			}
		}
		bl, be := base.LimitsFor(ph)
		gl, ge := got.LimitsFor(ph)
		if bl != gl || (be == nil) != (ge == nil) {
			t.Errorf("LimitsFor(%v) = %v, %v; base gives %v, %v", ph, gl, ge, bl, be)
		}
		if b, g := base.CanaryAction(ph), got.CanaryAction(ph); b != g {
			t.Errorf("CanaryAction(%v) = %v, base gives %v", ph, g, b)
		}
		if b, g := base.ExactCanaries(ph), got.ExactCanaries(ph); !slices.Equal(b, g) {
			t.Errorf("ExactCanaries(%v) = %q, base gives %q", ph, g, b)
		}
		bh, be := base.ConnectHosts(ph)
		gh, ge := got.ConnectHosts(ph)
		if !slices.Equal(bh, gh) || (be == nil) != (ge == nil) {
			t.Errorf("ConnectHosts(%v) = %q, %v; base gives %q, %v", ph, gh, ge, bh, be)
		}
	}
	links := [][2]string{
		{"node_modules/.bin/tool", "../tool/bin/cli.js"},
		{"node_modules/a/b", "../../../outside"},
		{"src/link", "../other"},
		{"bin/cli", "./bin/cli.js"},
		{"abs", "/etc/passwd"},
		{"empty", ""},
	}
	for _, l := range links {
		be, ge := base.CheckSymlink(l[0], l[1]), got.CheckSymlink(l[0], l[1])
		if (be == nil) != (ge == nil) || (be != nil && be.Error() != ge.Error()) {
			t.Errorf("CheckSymlink(%q, %q) = %v, base gives %v", l[0], l[1], ge, be)
		}
	}
	if !slices.Equal(base.PackageOutputNames(), got.PackageOutputNames()) {
		t.Errorf("PackageOutputNames = %q, base gives %q", got.PackageOutputNames(), base.PackageOutputNames())
	}
	if !reflect.DeepEqual(base.MCPServers(), got.MCPServers()) {
		t.Errorf("MCPServers = %v, base gives %v", got.MCPServers(), base.MCPServers())
	}
	for _, srv := range []string{"docs", "other", ""} {
		bs, bok := base.MCPServer(srv)
		gs, gok := got.MCPServer(srv)
		if bok != gok || !bs.equal(gs) {
			t.Errorf("MCPServer(%q) = %v, %v; base gives %v, %v", srv, gs, gok, bs, bok)
		}
		for _, tool := range []string{"search", "fetch", "Search", "*", ""} {
			if b, g := base.MCPToolAllowed(srv, tool), got.MCPToolAllowed(srv, tool); b != g {
				t.Errorf("MCPToolAllowed(%q, %q) = %v, base gives %v", srv, tool, g, b)
			}
		}
	}
}

// TestNarrowDropsRoutes: a dropped registry or provider takes its routes and their hosts with it, kept entries keep
// exactly their own routes, and Connect_Hosts and MCP servers are untouched (Requirements 14.1, 14.9, 14.14).
func TestNarrowDropsRoutes(t *testing.T) {
	for bname, base := range map[string]Permit{"default": narunitDefault(t), "narunitDoc": narunitBase(t)} {
		t.Run(bname+"/drop packagist", func(t *testing.T) {
			got := narunitOK(t, base, `registries = ["npm", "pypi"]`)
			for _, r := range got.RegistryRoutes() {
				if r.Registry == "packagist" || strings.HasPrefix(r.Prefix, "/pkg/packagist") {
					t.Errorf("route %+v of dropped registry packagist is still present", r)
				}
				switch r.Host {
				case "codeload.github.com", "api.github.com", "repo.packagist.org":
					t.Errorf("host %q of dropped registry packagist is still routed by %+v", r.Host, r)
				}
			}
			narunitRoutesOwned(t, base, got)
			narunitSameNonSelectable(t, base, got)
			// The dropped hosts were never Connect_Hosts and still are not.
			for _, ph := range []Phase{PkgInstall, AgentCode} {
				hosts, err := got.ConnectHosts(ph)
				if err != nil {
					t.Fatalf("ConnectHosts(%v): %v", ph, err)
				}
				for _, h := range hosts {
					if strings.HasSuffix(h, "github.com") || h == "repo.packagist.org" {
						t.Errorf("ConnectHosts(%v) contains %q", ph, h)
					}
				}
			}
		})
		t.Run(bname+"/no registries", func(t *testing.T) {
			got := narunitOK(t, base, `registries = []`)
			if routes := got.RegistryRoutes(); len(routes) != 0 {
				t.Errorf("RegistryRoutes = %+v, want none", routes)
			}
			narunitSameNonSelectable(t, base, got)
		})
		t.Run(bname+"/only packagist", func(t *testing.T) {
			got := narunitOK(t, base, `registries = ["packagist"]`)
			var hosts []string
			for _, r := range got.RegistryRoutes() {
				hosts = append(hosts, r.Host)
			}
			want := []string{"repo.packagist.org", "codeload.github.com", "api.github.com"}
			if !slices.Equal(hosts, want) {
				t.Errorf("registry route hosts = %q, want %q", hosts, want)
			}
			narunitRoutesOwned(t, base, got)
		})
		t.Run(bname+"/no providers", func(t *testing.T) {
			got := narunitOK(t, base, `providers = []`)
			if routes := got.ProviderRoutes(); len(routes) != 0 {
				t.Errorf("ProviderRoutes = %+v, want none", routes)
			}
			narunitRoutesOwned(t, base, got)
			narunitSameNonSelectable(t, base, got)
		})
	}
	t.Run("narunitDoc/drop one provider", func(t *testing.T) {
		base := narunitBase(t)
		got := narunitOK(t, base, `providers = ["anthropic"]`)
		routes := got.ProviderRoutes()
		if len(routes) != 1 || routes[0] != base.ProviderRoutes()[0] {
			t.Fatalf("ProviderRoutes = %+v, want only the base anthropic route", routes)
		}
		for _, r := range routes {
			if r.Provider == "openai" || r.Host == "api.openai.com" || r.Prefix == "/provider/openai/" {
				t.Errorf("route %+v of dropped provider openai is still present", r)
			}
		}
		narunitRoutesOwned(t, base, got)
		narunitSameNonSelectable(t, base, got)
	})
	t.Run("narunitDoc/kept registry keeps its credential", func(t *testing.T) {
		got := narunitOK(t, narunitBase(t), `registries = ["npm"]`)
		routes := got.RegistryRoutes()
		if len(routes) != 1 || routes[0].Credential != "keychain:airlock-npm" || routes[0].Host != "registry.npmjs.org" {
			t.Errorf("RegistryRoutes = %+v, want the npm route with its credential", routes)
		}
	})
}

// narunitRoutesOwned checks Requirement 14.14's "exactly when": the narrowed routes are the base routes whose owner
// is kept, in base order, and nothing else.
func narunitRoutesOwned(t *testing.T, base, got Permit) {
	t.Helper()
	keptReg := narunitRegistryNames(got)
	var wantReg []RegistryRoute
	for _, r := range base.RegistryRoutes() {
		if slices.Contains(keptReg, r.Registry) {
			wantReg = append(wantReg, r)
		}
	}
	if g := got.RegistryRoutes(); !slices.Equal(g, wantReg) {
		t.Errorf("RegistryRoutes = %+v, want the base routes of %q: %+v", g, keptReg, wantReg)
	}
	keptProv := narunitProviderNames(got)
	var wantProv []ProviderRoute
	for _, r := range base.ProviderRoutes() {
		if slices.Contains(keptProv, r.Provider) {
			wantProv = append(wantProv, r)
		}
	}
	if g := got.ProviderRoutes(); !slices.Equal(g, wantProv) {
		t.Errorf("ProviderRoutes = %+v, want the base routes of %q: %+v", g, keptProv, wantProv)
	}
}

// narunitEchoed returns the text between the first occurrence of marker and the next double quote in msg.
func narunitEchoed(t *testing.T, msg, marker string) string {
	t.Helper()
	i := strings.Index(msg, marker)
	if i < 0 {
		t.Fatalf("error %q does not contain %q", msg, marker)
	}
	rest := msg[i+len(marker):]
	j := strings.IndexByte(rest, '"')
	if j < 0 {
		t.Fatalf("error %q: no closing quote after %q", msg, marker)
	}
	return rest[:j]
}

// narunitCheckEcho checks that echoed holds the first wantLen bytes of name followed by the "..." marker, and that
// the error text does not hold more of the name (Requirement 14.15, D-40).
func narunitCheckEcho(t *testing.T, msg, echoed, name string, wantLen int) {
	t.Helper()
	cut, ok := strings.CutSuffix(echoed, "...")
	if !ok {
		t.Fatalf("echoed name %q has no \"...\" marker", echoed)
	}
	if len(cut) > maxEchoBytes {
		t.Errorf("echoed %d bytes of the name, want at most %d", len(cut), maxEchoBytes)
	}
	if len(cut) != wantLen || cut != name[:wantLen] {
		t.Errorf("echoed name is %d bytes %q, want the first %d bytes of the name", len(cut), cut, wantLen)
	}
	if !utf8.ValidString(cut) {
		t.Errorf("echoed name %q splits a multi-byte rune", cut)
	}
	if !utf8.ValidString(msg) {
		t.Errorf("error text is not valid UTF-8")
	}
	if strings.Contains(msg, name[:wantLen+1]) {
		t.Errorf("error text contains more than %d bytes of the name", wantLen)
	}
	if len(msg) > 2*maxEchoBytes+200 {
		t.Errorf("error text is %d bytes for a %d-byte name", len(msg), len(name))
	}
}

// narunitLongNames are 300-byte names, each with the number of bytes Narrow may echo: 128 when byte 128 starts a
// rune, otherwise the last rune boundary before it.
var narunitLongNames = []struct {
	name    string
	s       string
	echoLen int
}{
	{"ascii", strings.Repeat("a", 300), 128},
	{"two-byte rune across the cut", strings.Repeat("a", 127) + strings.Repeat("é", 86) + "a", 127},
	{"two-byte runes ending at the cut", strings.Repeat("é", 150), 128},
	{"three-byte rune across the cut", strings.Repeat("a", 126) + strings.Repeat("€", 58), 126},
	{"four-byte rune across the cut", strings.Repeat("a", 3) + strings.Repeat("😀", 74) + "a", 127},
}

// TestNarrowEchoCapNames: an unknown 300-byte name is echoed as at most its first 128 bytes, cut on a rune boundary
// and marked with "..." (Requirements 14.5, 14.15).
func TestNarrowEchoCapNames(t *testing.T) {
	base := narunitBase(t)
	for _, ln := range narunitLongNames {
		if len(ln.s) != 300 {
			t.Fatalf("%s: name is %d bytes, want 300", ln.name, len(ln.s))
		}
		for _, cat := range []string{"registries", "agents", "providers"} {
			t.Run(ln.name+"/"+cat, func(t *testing.T) {
				msg := narunitErr(t, base, cat+" = [\""+ln.s+"\"]\n")
				narunitWantContains(t, msg, cat+":")
				narunitCheckEcho(t, msg, narunitEchoed(t, msg, `unknown entry "`), ln.s, ln.echoLen)
			})
		}
	}
	// A short name is echoed whole, without a marker.
	msg := narunitErr(t, base, `agents = ["`+strings.Repeat("b", 128)+`"]`)
	if got := narunitEchoed(t, msg, `unknown entry "`); got != strings.Repeat("b", 128) {
		t.Errorf("a 128-byte name was echoed as %q, want it whole", got)
	}
}

// TestNarrowEchoCapKeys: a long unknown key, and a long key in a decoder error, are echoed under the same cap.
func TestNarrowEchoCapKeys(t *testing.T) {
	base := narunitBase(t)
	for _, ln := range narunitLongNames {
		t.Run("unknown key/"+ln.name, func(t *testing.T) {
			msg := narunitErr(t, base, "\""+ln.s+"\" = 1\n")
			narunitCheckEcho(t, msg, narunitEchoed(t, msg, `unknown key "`), ln.s, ln.echoLen)
		})
		t.Run("duplicate key/"+ln.name, func(t *testing.T) {
			doc := "\"" + ln.s + "\" = 1\n\"" + ln.s + "\" = 2\n"
			msg := narunitErr(t, base, doc)
			narunitCheckEcho(t, msg, narunitEchoed(t, msg, `key "`), ln.s, ln.echoLen)
		})
	}
}

// TestNarrowIdempotent: narrowing the result again with the same document gives an Equal Permit (Requirement 14.10).
func TestNarrowIdempotent(t *testing.T) {
	docs := []string{
		"",
		"# comment\n",
		`registries = ["npm"]`,
		`registries = []`,
		"agents = [\"claude\"]\nproviders = []\n",
		"registries = [\"pypi\", \"packagist\"]\nagents = []\nproviders = [\"anthropic\"]\n",
	}
	for bname, base := range map[string]Permit{"default": narunitDefault(t), "narunitDoc": narunitBase(t)} {
		for _, doc := range docs {
			t.Run(bname+"/"+doc, func(t *testing.T) {
				once := narunitOK(t, base, doc)
				twice := narunitOK(t, once, doc)
				if !twice.Equal(once) {
					t.Errorf("Narrow(Narrow(base, doc), doc) is not Equal to Narrow(base, doc)")
				}
			})
		}
	}
}

// TestNarrowBaseImmutable: Narrow leaves the base equal to a copy taken first, on success and on every kind of
// failure, and changes to the result never reach the base (Requirement 14.11).
func TestNarrowBaseImmutable(t *testing.T) {
	docs := []string{
		"",
		`registries = ["npm"]`,
		"registries = []\nagents = []\nproviders = []\n",
		`registries = ["npm", "cargo"]`,
		`agents = ["claude", "claude"]`,
		"color = 1\n",
		"registries = [\n",
		"\xff",
		strings.Repeat("#", maxAirlockTomlBytes+1),
	}
	for bname, base := range map[string]Permit{"default": narunitDefault(t), "narunitDoc": narunitBase(t)} {
		for _, doc := range docs {
			t.Run(bname+"/"+narunitShort(doc), func(t *testing.T) {
				before := base.clone()
				if !reflect.DeepEqual(base, before) {
					t.Fatalf("clone is not DeepEqual to the base; the comparison below would be meaningless")
				}
				_, _ = Narrow(base, []byte(doc)) // the result does not matter here; only the base does
				narunitBaseUnchanged(t, base, before)
			})
		}
	}

	// Mutate every mutable part of results that keep entries; the base must not change.
	for _, doc := range []string{"", `registries = ["npm", "packagist"]`, `providers = ["openai"]`} {
		t.Run("mutate result/"+doc, func(t *testing.T) {
			base := narunitBase(t)
			before := base.clone()
			got := narunitOK(t, base, doc)
			narunitMutate(t, &got)
			narunitBaseUnchanged(t, base, before)
			if got.Equal(base) {
				t.Errorf("mutated result is still Equal to the base; the mutation did nothing")
			}
		})
	}
}

// narunitMutate writes to every slice element, map entry and pointer target of p.
func narunitMutate(t *testing.T, p *Permit) {
	t.Helper()
	if len(p.pkgOut) == 0 || len(p.connect) == 0 || len(p.agents) == 0 || len(p.registries) == 0 ||
		len(p.registries[0].routes) == 0 || len(p.providers) == 0 || len(p.mcp) == 0 || len(p.mcp[0].Tools) == 0 {
		t.Fatalf("result is missing entries the mutation needs")
	}
	p.pkgOut[0] = "mutated"
	p.connect[0] = "mutated.example.com"
	p.agents[0] = "mutated"
	p.registries[0].name = "mutated"
	p.registries[0].credential = "keychain:airlock-mutated"
	p.registries[0].routes[0].Host = "evil.example.com"
	p.registries[0].routes[0].Upstream = "https://evil.example.com/"
	p.providers[0].Host = "evil.example.com"
	p.providers[0].Credential = "keychain:airlock-mutated"
	p.mcp[0].Tools[0] = "mutated"
	p.mcp[0].URL = "https://evil.example.com/"
	for ph, r := range p.phases {
		if len(r.writable) > 0 {
			r.writable[0] = pattern{src: "mutated"}
		}
		if len(r.deny) > 0 {
			r.deny[0] = pattern{src: "mutated"}
		}
		if len(r.canaries) > 0 {
			r.canaries[0] = pattern{src: "mutated"}
		}
		if len(r.connect) > 0 {
			r.connect[0] = "mutated.example.com"
		}
		if r.canaryAction != nil {
			*r.canaryAction = CanaryAction(99)
		}
		r.limits.set(limitField(0), 12345)
		p.phases[ph] = r
	}
	p.phases[Phase(42)] = phaseRules{}
}
