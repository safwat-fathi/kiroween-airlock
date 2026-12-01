package policy

import (
	"slices"
	"testing"
)

// mcpunitNFC and mcpunitNFD are the two Unicode normalization forms of "café".
const (
	mcpunitNFC = "caf\u00e9"
	mcpunitNFD = "cafe\u0301"
)

// mcpunitDoc defines four MCP servers: docs (several tools, a credential and a URL with a query), wiki (one tool, no
// credential), empty (tools = []) and missing (no tools key). The TOML \u escapes keep "café" in NFC.
const mcpunitDoc = `
[[mcp]]
name = "docs"
url = "https://mcp.example.com/v1?team=a"
tools = ["search", "caf\u00e9", "*", "fetch_page", "a?c", "x/**"]
credential = "env:AIRLOCK_DOCS_MCP"

[[mcp]]
name = "wiki"
url = "https://wiki.example.org/mcp"
tools = ["edit"]

[[mcp]]
name = "empty"
url = "https://empty.example.com/"
tools = []
credential = "keychain:airlock-empty"

[[mcp]]
name = "missing"
url = "https://missing.example.com/"
`

// mcpunitWant is what MCPServer must return for each server in mcpunitDoc, field for field as written.
var mcpunitWant = []MCPServer{
	{
		Name:       "docs",
		URL:        "https://mcp.example.com/v1?team=a",
		Tools:      []string{"search", mcpunitNFC, "*", "fetch_page", "a?c", "x/**"},
		Credential: "env:AIRLOCK_DOCS_MCP",
	},
	{Name: "wiki", URL: "https://wiki.example.org/mcp", Tools: []string{"edit"}, Credential: ""},
	{Name: "empty", URL: "https://empty.example.com/", Tools: nil, Credential: "keychain:airlock-empty"},
	{Name: "missing", URL: "https://missing.example.com/", Tools: nil, Credential: ""},
}

func mcpunitParse(t *testing.T) Permit {
	t.Helper()
	p, err := Parse([]byte(mcpunitDoc))
	if err != nil {
		t.Fatalf("Parse(mcpunitDoc) = %v", err)
	}
	return p
}

// mcpunitSame compares two configurations field for field; a nil allowlist equals an empty one.
func mcpunitSame(a, b MCPServer) bool {
	return a.Name == b.Name && a.URL == b.URL && a.Credential == b.Credential && slices.Equal(a.Tools, b.Tools)
}

// mcpunitUndefinedNames are server-name lookups that must all be undefined in mcpunitDoc (Requirement 12.2).
var mcpunitUndefinedNames = []string{
	"",
	"Docs", "DOCS", "dOcs", // letter case
	"\uff44\uff4f\uff43\uff53",           // fullwidth "docs": equal to "docs" only under NFKC
	" docs", "docs ", "docs\t", "docs\n", // whitespace
	"docs\x00", "\x00docs", // NUL
	"doc", "docss", "mydocs", "doc*", "*", "**", "?", "d?cs", // prefix, suffix, wildcard look-alikes
	"nope",
	"\xff\xfe", // invalid UTF-8
}

// TestMCPServerLookup checks MCPServer against Requirement 12.1 and 12.2.
func TestMCPServerLookup(t *testing.T) {
	p := mcpunitParse(t)

	// Requirement 12.1: a byte-exact name returns the configuration exactly as parsed.
	for _, want := range mcpunitWant {
		got, ok := p.MCPServer(want.Name)
		if !ok {
			t.Errorf("MCPServer(%q) undefined, want defined", want.Name)
			continue
		}
		if !mcpunitSame(got, want) {
			t.Errorf("MCPServer(%q) = %#v, want %#v", want.Name, got, want)
		}
	}

	// Requirement 12.2: every other name is undefined and yields the zero configuration.
	for _, name := range mcpunitUndefinedNames {
		got, ok := p.MCPServer(name)
		if ok {
			t.Errorf("MCPServer(%q) defined as %#v, want undefined", name, got)
		}
		if !mcpunitSame(got, MCPServer{}) || got.Tools != nil {
			t.Errorf("MCPServer(%q) = %#v, want the zero MCPServer", name, got)
		}
	}
}

func TestMCPToolAllowed(t *testing.T) {
	p := mcpunitParse(t)
	tests := []struct {
		name   string
		server string
		tool   string
		want   bool
	}{
		// Requirement 12.3: allowed only for a listed tool on the same, defined server.
		{"listed tool", "docs", "search", true},
		{"listed tool with underscore", "docs", "fetch_page", true},
		{"listed tool on second server", "wiki", "edit", true},
		{"tool listed only on another server", "docs", "edit", false},
		{"tool listed only on the first server", "wiki", "search", false},
		{"empty tool on server with tools", "docs", "", false},
		{"unlisted tool", "docs", "delete", false},

		// Requirement 12.3 with 12.2: the server must itself match byte for byte.
		{"server case variant", "Docs", "search", false},
		{"server trailing space", "docs ", "search", false},
		{"server trailing NUL", "docs\x00", "search", false},
		{"server fullwidth", "\uff44\uff4f\uff43\uff53", "search", false},
		{"empty server", "", "search", false},
		{"unknown server", "nope", "*", false},
		{"wildcard server", "*", "search", false},

		// Requirement 12.4: letter case.
		{"tool title case", "docs", "Search", false},
		{"tool upper case", "docs", "SEARCH", false},
		{"tool long s folds to s", "docs", "\u017fearch", false},

		// Requirement 12.4: Unicode normalization form.
		{"NFC tool as listed", "docs", mcpunitNFC, true},
		{"NFD form of a listed NFC tool", "docs", mcpunitNFD, false},
		{"upper-case NFC", "docs", "CAF\u00c9", false},

		// Requirement 12.4: whitespace and NUL.
		{"tool trailing space", "docs", "search ", false},
		{"tool leading space", "docs", " search", false},
		{"tool trailing tab", "docs", "search\t", false},
		{"tool trailing newline", "docs", "search\n", false},
		{"tool trailing NUL", "docs", "search\x00", false},
		{"tool leading NUL", "docs", "\x00search", false},

		// Requirement 12.4: prefix and suffix.
		{"tool prefix", "docs", "sear", false},
		{"tool extended", "docs", "searches", false},
		{"tool with a prefix added", "docs", "research", false},
		{"tool first half", "docs", "fetch", false},
		{"tool second half", "docs", "page", false},
		{"tool with suffix", "docs", "fetch_page_extra", false},

		// Requirement 12.4: `*`, `**` and `?` are literal names.
		{"entry * matches literal *", "docs", "*", true},
		{"entry * does not match **", "docs", "**", false},
		{"entry * does not match ?", "docs", "?", false},
		{"entry * does not match another tool", "docs", "delete", false},
		{"tool *, server without the entry", "wiki", "*", false},
		{"entry a?c matches only a?c", "docs", "a?c", true},
		{"entry a?c does not match abc", "docs", "abc", false},
		{"entry x/** matches only x/**", "docs", "x/**", true},
		{"entry x/** does not match x/y", "docs", "x/y", false},
		{"entry x/** does not match x/y/z", "docs", "x/y/z", false},
		{"tool * does not match search", "docs", "s*", false},
		{"tool search* does not match search", "docs", "search*", false},
		{"tool s?arch does not match search", "docs", "s?arch", false},

		// Requirement 12.5: an empty (`tools = []`) or missing allowlist allows nothing.
		{"empty allowlist, empty tool", "empty", "", false},
		{"empty allowlist, *", "empty", "*", false},
		{"empty allowlist, **", "empty", "**", false},
		{"empty allowlist, tool listed elsewhere", "empty", "search", false},
		{"missing allowlist, empty tool", "missing", "", false},
		{"missing allowlist, *", "missing", "*", false},
		{"missing allowlist, **", "missing", "**", false},
		{"missing allowlist, tool listed elsewhere", "missing", "edit", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.MCPToolAllowed(tc.server, tc.tool); got != tc.want {
				t.Fatalf("MCPToolAllowed(%q, %q) = %v, want %v", tc.server, tc.tool, got, tc.want)
			}
		})
	}
}

// TestMCPZeroPermit checks that the Zero_Permit, whether the zero value or the result of parsing an empty document,
// defines no MCP server and allows no tool (Requirement 12.2, 12.3).
func TestMCPZeroPermit(t *testing.T) {
	parsed, err := Parse(nil)
	if err != nil {
		t.Fatalf("Parse(nil) = %v", err)
	}
	for label, p := range map[string]Permit{"Permit{}": {}, "Parse(nil)": parsed} {
		for _, name := range append([]string{"docs", "wiki", "empty", "missing"}, mcpunitUndefinedNames...) {
			if got, ok := p.MCPServer(name); ok || !mcpunitSame(got, MCPServer{}) {
				t.Errorf("%s.MCPServer(%q) = %#v, %v; want zero, false", label, name, got, ok)
			}
			for _, tool := range []string{"", "*", "**", "?", "search"} {
				if p.MCPToolAllowed(name, tool) {
					t.Errorf("%s.MCPToolAllowed(%q, %q) = true, want false", label, name, tool)
				}
			}
		}
	}
}

// TestMCPReturnedConfigIsACopy checks that changing a returned configuration or its allowlist, including the shared
// backing array, leaves later answers for the same Permit unchanged (Requirement 12.7).
func TestMCPReturnedConfigIsACopy(t *testing.T) {
	p := mcpunitParse(t)

	for _, want := range mcpunitWant {
		got, ok := p.MCPServer(want.Name)
		if !ok {
			t.Fatalf("MCPServer(%q) undefined", want.Name)
		}
		got.Name = "evil"
		got.URL = "https://evil.example.com/"
		got.Credential = "env:AIRLOCK_EVIL"
		for i := range got.Tools {
			got.Tools[i] = "evil"
		}
		got.Tools = append(got.Tools, "delete")
	}

	for _, want := range mcpunitWant {
		got, ok := p.MCPServer(want.Name)
		if !ok || !mcpunitSame(got, want) {
			t.Errorf("after mutation, MCPServer(%q) = %#v, %v; want %#v, true", want.Name, got, ok, want)
		}
	}
	if _, ok := p.MCPServer("evil"); ok {
		t.Error(`after mutation, MCPServer("evil") is defined`)
	}
	for _, c := range []struct {
		server, tool string
		want         bool
	}{
		{"docs", "search", true},
		{"docs", mcpunitNFC, true},
		{"docs", "*", true},
		{"wiki", "edit", true},
		{"docs", "evil", false},
		{"docs", "delete", false},
		{"wiki", "delete", false},
		{"empty", "delete", false},
		{"missing", "delete", false},
		{"evil", "evil", false},
	} {
		if got := p.MCPToolAllowed(c.server, c.tool); got != c.want {
			t.Errorf("after mutation, MCPToolAllowed(%q, %q) = %v, want %v", c.server, c.tool, got, c.want)
		}
	}
}
