package policy

// The policy Security_Rule_Register (Requirement 22 criterion 1, design decision D-48).
//
// Each entry names one security rule of the Policy_Package, the Test_Suite tests that must fail when the rule is
// removed or weakened, and one mutation that removes or weakens it: a non-test source file, the exact text to
// replace (it must occur exactly once in the file) and the replacement. Every criterion of Requirements 3, 5, 7 to
// 12, 14, 15 and 24 is either covered by at least one entry or has an exclusion line with a one-sentence reason
// (secregRequired lists them; the capfs register covers the others). The register is a Go table, so it compiles, and
// TestSecurityRuleRegister checks its references against the source tree.
//
// scripts/kiro-mutation-check.py runs the register: it exports the table with
//
//	go test ./internal/policy -run '^TestSecurityRuleRegisterExport$' -register.out=<file>
//
// applies each entry's mutation to the file in place, runs only the entry's tests with
// -run '^(TestA|TestB)$' -race -rapid.checks=1000 (fuzz targets run on their seed corpora), and requires at least
// one failure. The exported JSON has this shape; the key order is fixed, and tests are top-level Test and Fuzz
// function names:
//
//	{
//	  "package": "internal/policy",
//	  "entries": [
//	    {"id": "policy-git-write", "criteria": ["8.1"], "tests": ["TestPropGitReadonly"],
//	     "file": "internal/policy/decide.go", "old": "<text that occurs once>", "new": "<replacement>"}
//	  ],
//	  "exclusions": [{"criterion": "3.1", "reason": "one sentence"}]
//	}
//
// To add an entry: pick the rule, copy its exact source text into Old, write the weakened text in New, name the
// tests that fail on the mutant, and confirm that with the Mutation_Command or by hand with
// go test -overlay (an overlay does not reach a test that reads source files at run time, such as
// policy-import-purity-os, which needs the file edited in place). Keep a mutation compilable and vet-clean, and keep
// Old and New free of the strings that the Import_Purity_Test forbids in this package.

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// secregOut is the path that TestSecurityRuleRegisterExport writes the register to. Empty means do nothing.
var secregOut = flag.String("register.out", "", "write the policy Security_Rule_Register as JSON to this path")

// secregPackage is the "package" value of the exported JSON and the directory every mutated file lives in.
const secregPackage = "internal/policy"

// secregEntry is one security rule with the tests that catch its removal and the mutation that removes it.
type secregEntry struct {
	ID       string   `json:"id"`       // unique, lower-case words joined by "-"
	Criteria []string `json:"criteria"` // requirement criteria the rule belongs to, such as "8.1"
	Tests    []string `json:"tests"`    // top-level Test and Fuzz functions, at least one fails on the mutant
	File     string   `json:"file"`     // repository-relative path of a non-test .go file, with "/" separators
	Old      string   `json:"old"`      // exact text that occurs once in File
	New      string   `json:"new"`      // replacement that removes or weakens the rule
}

// secregExclusion accounts for a criterion that states no security rule of its own.
type secregExclusion struct {
	Criterion string `json:"criterion"`
	Reason    string `json:"reason"` // one sentence
}

// secregDocument is the exported register.
type secregDocument struct {
	Package    string            `json:"package"`
	Entries    []secregEntry     `json:"entries"`
	Exclusions []secregExclusion `json:"exclusions"`
}

// secregRequired lists every criterion this register must account for: Requirements 3, 5, 7 to 12, 14, 15 and 24.
// The list is kept here, not read from the requirements document, because the spec files are not shipped code.
var secregRequired = []string{
	// Requirement 3
	"3.1", "3.2", "3.3", "3.4", "3.5", "3.6", "3.7", "3.8", "3.9", "3.10", "3.11", "3.12", "3.13", "3.14", "3.15", "3.16", "3.17", "3.18", "3.19", "3.20",
	// Requirement 5
	"5.1", "5.2", "5.3", "5.4", "5.5", "5.6", "5.7", "5.8", "5.9", "5.10", "5.11", "5.12", "5.13", "5.14", "5.15", "5.16", "5.17",
	// Requirement 7
	"7.1", "7.2", "7.3", "7.4", "7.5", "7.6", "7.7", "7.8", "7.9", "7.10", "7.11",
	// Requirement 8
	"8.1", "8.2", "8.3", "8.4", "8.5", "8.6", "8.7", "8.8", "8.9",
	// Requirement 9
	"9.1", "9.2", "9.3", "9.4", "9.5", "9.6",
	// Requirement 10
	"10.1", "10.2", "10.3", "10.4", "10.5", "10.6", "10.7", "10.8", "10.9", "10.10", "10.11",
	// Requirement 11
	"11.1", "11.2", "11.3", "11.4", "11.5", "11.6", "11.7", "11.8", "11.9", "11.10", "11.11", "11.12",
	// Requirement 12
	"12.1", "12.2", "12.3", "12.4", "12.5", "12.6", "12.7", "12.8",
	// Requirement 14
	"14.1", "14.2", "14.3", "14.4", "14.5", "14.6", "14.7", "14.8", "14.9", "14.10", "14.11", "14.12", "14.13", "14.14", "14.15",
	// Requirement 15
	"15.1", "15.2", "15.3", "15.4", "15.5", "15.6", "15.7", "15.8", "15.9", "15.10",
	// Requirement 24
	"24.1", "24.2", "24.3", "24.4", "24.5", "24.6", "24.7", "24.8", "24.9", "24.10", "24.11",
}

// secregExtra lists criteria outside secregRequired that an entry may name as well.
var secregExtra = []string{"2.10"}

// secregEntries is the register. Entries are grouped by requirement.
var secregEntries = []secregEntry{
	// ---- Package purity (Requirement 2.10)

	// policy-import-purity-os: adds a blank import of os to a non-test source file; the Import_Purity_Test must fail.
	{
		ID:       "policy-import-purity-os",
		Criteria: []string{"2.10", "3.16", "11.9", "24.10"},
		Tests:    []string{"TestImportPurity"},
		File:     "internal/policy/embed.go",
		Old: `	_ "embed"
	"slices"`,
		New: `	_ "embed"
	_ "os"
	"slices"`,
	},

	// ---- Strict permit parsing (Requirement 3)

	// policy-toml-unknown-key: the key walk skips keys the schema does not define instead of reporting their Key_Path.
	{
		ID:       "policy-toml-unknown-key",
		Criteria: []string{"3.3", "14.3"},
		Tests:    []string{"TestParseUnknownKeys", "TestNarrowUnknownKeys"},
		File:     "internal/policy/tomlkeys.go",
		Old: `		if !ok {
			return &tomlKeyError{Path: child, Unknown: true}
		}
`,
		New: `		if !ok {
			continue
		}
`,
	},

	// policy-toml-wrong-type-key-path: a TOML type mismatch is reported without the key's Key_Path.
	{
		ID:       "policy-toml-wrong-type-key-path",
		Criteria: []string{"3.15"},
		Tests:    []string{"TestParseWrongTypes"},
		File:     "internal/policy/tomlkeys.go",
		Old:      "return &tomlKeyError{Path: path, Want: want, Got: got}",
		New:      "return &tomlKeyError{Path: nil, Want: want, Got: got}",
	},

	// policy-permit-size-limit: the permit size limit accepts one byte more than 1,048,576.
	{
		ID:       "policy-permit-size-limit",
		Criteria: []string{"3.4"},
		Tests:    []string{"TestParseSizeBoundary"},
		File:     "internal/policy/parse.go",
		Old:      "const maxPermitBytes = 1 << 20",
		New:      "const maxPermitBytes = 1<<20 + 1",
	},

	// policy-permit-utf8: the UTF-8 validity check of the permit document is skipped.
	{
		ID:       "policy-permit-utf8",
		Criteria: []string{"3.5"},
		Tests:    []string{"TestParseMalformed"},
		File:     "internal/policy/parse.go",
		Old:      "\tif !utf8.Valid(doc) {",
		New:      "\tif false && !utf8.Valid(doc) {",
	},

	// policy-parse-phase-name-lenient: phase names in a permit are lowercased and trimmed before the byte-exact check.
	{
		ID:       "policy-parse-phase-name-lenient",
		Criteria: []string{"3.6"},
		Tests:    []string{"TestParsePhaseNames"},
		File:     "internal/policy/parse.go",
		Old:      "ph, err := ParsePhase(n)",
		New:      "ph, err := ParsePhase(strings.ToLower(strings.TrimSpace(n)))",
	},

	// policy-canary-action-lenient: canary_action also accepts Kill and the empty string as kill.
	{
		ID:       "policy-canary-action-lenient",
		Criteria: []string{"3.7"},
		Tests:    []string{"TestParseCanaryAction"},
		File:     "internal/policy/parse.go",
		Old:      "\t\tcase \"kill\":",
		New:      "\t\tcase \"kill\", \"Kill\", \"\":",
	},

	// policy-pattern-forbidden-chars: the characters ? [ ] { } are no longer rejected in a Pattern.
	{
		ID:       "policy-pattern-forbidden-chars",
		Criteria: []string{"3.8"},
		Tests:    []string{"TestParsePatterns", "TestCompilePatternRejects"},
		File:     "internal/policy/pattern.go",
		Old:      "if i := strings.IndexAny(src, patternForbidden); i >= 0 {",
		New:      "if i := strings.IndexAny(src, patternForbidden); i >= 0 && false {",
	},

	// policy-pattern-doublestar-mix: a component such as a** or **b is accepted in a Pattern.
	{
		ID:       "policy-pattern-doublestar-mix",
		Criteria: []string{"3.8"},
		Tests:    []string{"TestParsePatterns", "TestCompilePatternRejects"},
		File:     "internal/policy/pattern.go",
		Old:      "\tcase strings.Contains(c, \"**\"):",
		New:      "\tcase false && strings.Contains(c, \"**\"):",
	},

	// policy-pkgout-slash: a package-output name containing / is accepted.
	{
		ID:       "policy-pkgout-slash",
		Criteria: []string{"3.9"},
		Tests:    []string{"TestParsePackageOutputs"},
		File:     "internal/policy/parse.go",
		Old: `		case strings.Contains(n, "/"):
			return nil, invalidf(field, "name \"%s\" contains \"/\"", n)
`,
		New: "",
	},

	// policy-pkgout-reserved: the reserved package-output names .git and .airlock are accepted.
	{
		ID:       "policy-pkgout-reserved",
		Criteria: []string{"3.9"},
		Tests:    []string{"TestParsePackageOutputs"},
		File:     "internal/policy/parse.go",
		Old:      "\t\tif n == \".git\" || n == \".airlock\" {",
		New:      "\t\tif false {",
	},

	// policy-mcp-tool-empty-name: an empty tool name is accepted in an MCP allowlist.
	{
		ID:       "policy-mcp-tool-empty-name",
		Criteria: []string{"3.10"},
		Tests:    []string{"TestParseMCP"},
		File:     "internal/policy/parse.go",
		Old: `			if t == "" {
				return nil, invalidf("mcp.tools ("+where+")", "tool name is empty")
			}
`,
		New: "",
	},

	// policy-mcp-tool-duplicate: a repeated tool name is accepted in an MCP allowlist.
	{
		ID:       "policy-mcp-tool-duplicate",
		Criteria: []string{"3.10"},
		Tests:    []string{"TestParseMCP"},
		File:     "internal/policy/parse.go",
		Old:      "\t\t\tif tools[t] {",
		New:      "\t\t\tif false {",
	},

	// policy-entry-name-syntax: registry, provider, agent and MCP names are no longer checked against the name syntax.
	{
		ID:       "policy-entry-name-syntax",
		Criteria: []string{"3.10", "3.18", "3.19", "3.20"},
		Tests:    []string{"TestParseRegistries", "TestParseProviders", "TestParseAgents", "TestParseMCP"},
		File:     "internal/policy/parse.go",
		Old:      "\tif !entryNameRE.MatchString(name) {",
		New:      "\tif false {",
	},

	// policy-entry-name-duplicate: a repeated registry, provider, agent or MCP name is accepted.
	{
		ID:       "policy-entry-name-duplicate",
		Criteria: []string{"3.10", "3.18", "3.19", "3.20"},
		Tests:    []string{"TestParseRegistries", "TestParseProviders", "TestParseAgents", "TestParseMCP"},
		File:     "internal/policy/parse.go",
		Old:      "\tif seen[name] {",
		New:      "\tif false {",
	},

	// policy-host-ip-literal: an IP address literal is accepted as a host.
	{
		ID:       "policy-host-ip-literal",
		Criteria: []string{"3.11"},
		Tests:    []string{"TestParseHostPositions"},
		File:     "internal/policy/hosts.go",
		Old: `	case isIPLiteral(host):
		return "host is an IP address literal"
`,
		New: "",
	},

	// policy-host-length: a host longer than 253 bytes is accepted.
	{
		ID:       "policy-host-length",
		Criteria: []string{"3.11"},
		Tests:    []string{"TestParseHostPositions"},
		File:     "internal/policy/hosts.go",
		Old: `	case len(host) > maxHostLen:
		return fmt.Sprintf("host is %d bytes, over the limit of %d", len(host), maxHostLen)
`,
		New: "",
	},

	// policy-github-com-allowed: github.com itself is no longer a Banned_GitHub_Host.
	{
		ID:       "policy-github-com-allowed",
		Criteria: []string{"3.12"},
		Tests:    []string{"TestParseHostPositions", "TestPropGitHubHostRule"},
		File:     "internal/policy/hosts.go",
		Old:      "\treturn host == gitHubHost || strings.HasSuffix(host, gitHubHostSuffix)",
		New:      "\treturn strings.HasSuffix(host, gitHubHostSuffix)",
	},

	// policy-github-archive-connect: a GitHub_Archive_Host is accepted as a Connect_Host.
	{
		ID:       "policy-github-archive-connect",
		Criteria: []string{"3.12"},
		Tests:    []string{"TestParseHostPositions", "TestPropGitHubHostRule"},
		File:     "internal/policy/hosts.go",
		Old:      "\tif pos == hostRegistryUpstream {",
		New:      "\tif pos == hostRegistryUpstream || pos == hostConnect {",
	},

	// policy-github-subdomain-archive: every *.github.com host counts as a GitHub_Archive_Host.
	{
		ID:       "policy-github-subdomain-archive",
		Criteria: []string{"3.12"},
		Tests:    []string{"TestParseHostPositions", "TestPropGitHubHostRule"},
		File:     "internal/policy/hosts.go",
		Old:      "\treturn host == gitHubAPIHost || host == gitHubCodeloadHost",
		New:      "\treturn strings.HasSuffix(host, gitHubHostSuffix)",
	},

	// policy-credential-form: a keychain: reference without the airlock- prefix is accepted.
	{
		ID:       "policy-credential-form",
		Criteria: []string{"3.13"},
		Tests:    []string{"TestParseCredentials"},
		File:     "internal/policy/parse.go",
		Old:      "keychain:airlock-[a-z0-9-]{1,64}|env",
		New:      "keychain:[a-z0-9-]{1,64}|env",
	},

	// policy-credential-leak: the error for a malformed credential echoes the credential value.
	{
		ID:       "policy-credential-leak",
		Criteria: []string{"3.13"},
		Tests:    []string{"TestParseSecretsNotEchoed", "TestPropParseCredentialRedaction"},
		File:     "internal/policy/parse.go",
		Old:      "\t\treturn \"\", fmt.Errorf(\"%w: %s in entry %d is not a valid Credential_Reference\", ErrInvalidPermit, field, entry)",
		New:      "\t\treturn \"\", fmt.Errorf(\"%w: %s in entry %d is not a valid Credential_Reference: %s\", ErrInvalidPermit, field, entry, *v)",
	},

	// policy-limit-range-check: limit values are no longer range-checked.
	{
		ID:       "policy-limit-range-check",
		Criteria: []string{"3.14"},
		Tests:    []string{"TestParseLimits"},
		File:     "internal/policy/parse.go",
		Old:      "\t\tif !spec.inRange(v) {",
		New:      "\t\tif false {",
	},

	// policy-invalid-permit-sentinel: Parse errors no longer wrap ErrInvalidPermit.
	{
		ID:       "policy-invalid-permit-sentinel",
		Criteria: []string{"3.17"},
		Tests:    []string{"TestParseRegistries", "TestParseCanaryAction"},
		File:     "internal/policy/parse.go",
		Old:      "\treturn fmt.Errorf(\"%w: %s: %s\", ErrInvalidPermit, field, fmt.Sprintf(format, args...))",
		New:      "\treturn fmt.Errorf(\"%v: %s: %s\", ErrInvalidPermit, field, fmt.Sprintf(format, args...))",
	},

	// policy-registry-prefix-under-pkg: a registry route prefix outside /pkg/ is accepted.
	{
		ID:       "policy-registry-prefix-under-pkg",
		Criteria: []string{"3.18"},
		Tests:    []string{"TestParseRegistries"},
		File:     "internal/policy/hosts.go",
		Old:      "\tif !strings.HasPrefix(prefix, registryPrefixRoot) || prefix == registryPrefixRoot {",
		New:      "\tif prefix == registryPrefixRoot {",
	},

	// policy-route-prefix-unique: two routes may share one prefix.
	{
		ID:       "policy-route-prefix-unique",
		Criteria: []string{"3.18", "3.19"},
		Tests:    []string{"TestParseRegistries", "TestParseProviders"},
		File:     "internal/policy/parse.go",
		Old:      "\tif other, dup := prefixes[prefix]; dup {",
		New:      "\tif other, dup := prefixes[prefix]; dup && false {",
	},

	// policy-route-prefix-dotdot: a route prefix with a .. segment is accepted.
	{
		ID:       "policy-route-prefix-dotdot",
		Criteria: []string{"3.18", "3.19"},
		Tests:    []string{"TestParseRegistries", "TestParseProviders"},
		File:     "internal/policy/hosts.go",
		Old: `		case ".", "..":
			return fmt.Sprintf("has a \"%s\" segment", seg)`,
		New: `		case ".":
			return fmt.Sprintf("has a \"%s\" segment", seg)`,
	},

	// policy-registry-needs-route: a registry with no route is accepted.
	{
		ID:       "policy-registry-needs-route",
		Criteria: []string{"3.18"},
		Tests:    []string{"TestParseRegistries"},
		File:     "internal/policy/parse.go",
		Old:      "\t\tif len(wr.Routes) == 0 {",
		New:      "\t\tif false {",
	},

	// policy-upstream-no-query: a registry or provider upstream URL may carry a query or fragment.
	{
		ID:       "policy-upstream-no-query",
		Criteria: []string{"3.18", "3.19"},
		Tests:    []string{"TestParseRegistries", "TestParseProviders"},
		File:     "internal/policy/hosts.go",
		Old:      "\tif rules == urlBase && strings.ContainsAny(rest, \"?#\") {",
		New:      "\tif false {",
	},

	// policy-provider-prefix-reserved: a provider route prefix under /mcp/ is accepted.
	{
		ID:       "policy-provider-prefix-reserved",
		Criteria: []string{"3.19"},
		Tests:    []string{"TestParseProviders"},
		File:     "internal/policy/hosts.go",
		Old:      "\tfor _, reserved := range []string{registryPrefixRoot, mcpPrefixRoot} {",
		New:      "\tfor _, reserved := range []string{registryPrefixRoot} {",
	},

	// policy-provider-auth-header: the auth header name of a provider is no longer checked.
	{
		ID:       "policy-provider-auth-header",
		Criteria: []string{"3.19"},
		Tests:    []string{"TestParseProviders"},
		File:     "internal/policy/parse.go",
		Old:      "\t\tif !authHeaderRE.MatchString(wp.AuthHeader) {",
		New:      "\t\tif false {",
	},

	// policy-provider-credential-required: a provider without a credential is accepted.
	{
		ID:       "policy-provider-credential-required",
		Criteria: []string{"3.19", "3.13"},
		Tests:    []string{"TestParseProviders"},
		File:     "internal/policy/parse.go",
		Old:      "checkCredential(\"egress.providers.credential\", entry, wp.Credential, true)",
		New:      "checkCredential(\"egress.providers.credential\", entry, wp.Credential, false)",
	},

	// policy-parse-deterministic-phases: phase names are checked in map order, so the reported error varies between runs.
	{
		ID:       "policy-parse-deterministic-phases",
		Criteria: []string{"3.2"},
		Tests:    []string{"TestParseDeterministic"},
		File:     "internal/policy/parse.go",
		Old: `	slices.Sort(names)
	phases := make(map[string]Phase, len(names))`,
		New: "\tphases := make(map[string]Phase, len(names))",
	},

	// ---- Canonical path normalization (Requirement 5)

	// policy-canonical-no-casefold: Canonical stops applying Unicode case folding.
	{
		ID:       "policy-canonical-no-casefold",
		Criteria: []string{"5.1", "5.11", "8.1", "9.6", "10.10"},
		Tests:    []string{"TestCanonicalTable", "TestPropCanonicalVariants", "TestDecideTableBuiltinProtections", "TestDecideTableCanaryPrecedence"},
		File:     "internal/policy/canonical.go",
		Old:      "next := norm.NFC.String(fixCherokee(folder.String(norm.NFD.String(cur))))",
		New:      "next := norm.NFC.String(fixCherokee(norm.NFD.String(cur)))",
	},

	// policy-canonical-no-nfc: Canonical stops composing its output to NFC.
	{
		ID:       "policy-canonical-no-nfc",
		Criteria: []string{"5.1", "5.12"},
		Tests:    []string{"TestCanonicalTable", "TestPropCanonicalShape"},
		File:     "internal/policy/canonical.go",
		Old:      "next := norm.NFC.String(fixCherokee(folder.String(norm.NFD.String(cur))))",
		New:      "next := fixCherokee(folder.String(norm.NFD.String(cur)))",
	},

	// policy-canonical-empty-root: Canonical loses its empty-string case and indexes an empty path.
	{
		ID:       "policy-canonical-empty-root",
		Criteria: []string{"5.2", "5.14"},
		Tests:    []string{"TestCanonicalTable", "TestPropCanonicalTotal"},
		File:     "internal/policy/canonical.go",
		Old: `	if path == "" {
		return "", nil
	}
`,
		New: "",
	},

	// policy-canonical-absolute: a leading / is stripped instead of rejected.
	{
		ID:       "policy-canonical-absolute",
		Criteria: []string{"5.3"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old: `	if path[0] == '/' {
		return "", badPath("path is absolute")
	}`,
		New: `	if path[0] == '/' {
		path = path[1:]
	}`,
	},

	// policy-canonical-dotdot: a .. component is accepted.
	{
		ID:       "policy-canonical-dotdot",
		Criteria: []string{"5.4"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old: `	case ".", "..":
		return badPath("component %d is %q", i, c)`,
		New: `	case ".":
		return badPath("component %d is %q", i, c)`,
	},

	// policy-canonical-dot: a . component is accepted.
	{
		ID:       "policy-canonical-dot",
		Criteria: []string{"5.5"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old: `	case ".", "..":
		return badPath("component %d is %q", i, c)`,
		New: `	case "..":
		return badPath("component %d is %q", i, c)`,
	},

	// policy-canonical-empty-component: an empty component (// or a trailing /) is accepted.
	{
		ID:       "policy-canonical-empty-component",
		Criteria: []string{"5.5"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old: `	case "":
		return badPath("component %d is empty", i)
`,
		New: "",
	},

	// policy-canonical-reject-cc: control (Cc) runes are no longer Rejected_Runes.
	{
		ID:       "policy-canonical-reject-cc",
		Criteria: []string{"5.6"},
		Tests:    []string{"TestCanonicalTable", "TestPropCanonicalShape"},
		File:     "internal/policy/canonical.go",
		Old: `		unicode.Cc,
		unicode.Cf,
`,
		New: `		unicode.Cf,
`,
	},

	// policy-canonical-reject-cf: format (Cf) runes such as U+200B are no longer Rejected_Runes.
	{
		ID:       "policy-canonical-reject-cf",
		Criteria: []string{"5.6"},
		Tests:    []string{"TestCanonicalTable", "TestPropCanonicalShape"},
		File:     "internal/policy/canonical.go",
		Old: `		unicode.Cc,
		unicode.Cf,
`,
		New: `		unicode.Cc,
`,
	},

	// policy-canonical-reject-default-ignorable: Default_Ignorable_Code_Point runes are no longer Rejected_Runes.
	{
		ID:       "policy-canonical-reject-default-ignorable",
		Criteria: []string{"5.6"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old: `		unicode.Other_Default_Ignorable_Code_Point,
`,
		New: "",
	},

	// policy-canonical-reject-variation-selector: variation selectors are no longer Rejected_Runes.
	{
		ID:       "policy-canonical-reject-variation-selector",
		Criteria: []string{"5.6"},
		Tests:    []string{"TestCanonicalRejectsEveryVariationSelector", "TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old: `	switch {
	case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF:
		return true
	}
	return unicode.In(r,
		unicode.Cc,
		unicode.Cf,
		unicode.Other_Default_Ignorable_Code_Point,
		unicode.Variation_Selector,
	)`,
		New: `	return unicode.In(r,
		unicode.Cc,
		unicode.Cf,
		unicode.Other_Default_Ignorable_Code_Point,
	)`,
	},

	// policy-canonical-utf8: invalid UTF-8 is no longer rejected.
	{
		ID:       "policy-canonical-utf8",
		Criteria: []string{"5.7"},
		Tests:    []string{"TestCanonicalTable", "FuzzCanonical"},
		File:     "internal/policy/canonical.go",
		Old:      "\tif !utf8.ValidString(path) {",
		New:      "\tif false && !utf8.ValidString(path) {",
	},

	// policy-canonical-path-limit: the 4,096-byte path limit becomes 4,097.
	{
		ID:       "policy-canonical-path-limit",
		Criteria: []string{"5.8", "5.13"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old:      "maxPathBytes = 4096",
		New:      "maxPathBytes = 4097",
	},

	// policy-canonical-component-limit: the 255-byte component limit becomes 256.
	{
		ID:       "policy-canonical-component-limit",
		Criteria: []string{"5.8", "5.13"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old:      "maxComponentBytes = 255",
		New:      "maxComponentBytes = 256",
	},

	// policy-canonical-bad-path-sentinel: Path_Errors no longer wrap ErrBadPath.
	{
		ID:       "policy-canonical-bad-path-sentinel",
		Criteria: []string{"5.9"},
		Tests:    []string{"TestCanonicalTable"},
		File:     "internal/policy/canonical.go",
		Old:      "\treturn fmt.Errorf(\"%w: %s\", ErrBadPath, fmt.Sprintf(format, args...))",
		New:      "\treturn fmt.Errorf(\"%v: %s\", ErrBadPath, fmt.Sprintf(format, args...))",
	},

	// policy-canonical-single-pass: the case and normalization transform runs once, without the fixed-point loop or the Cherokee correction.
	{
		ID:       "policy-canonical-single-pass",
		Criteria: []string{"5.11"},
		Tests:    []string{"TestCanonicalTable", "TestPropCanonicalVariants"},
		File:     "internal/policy/canonical.go",
		Old: `	cur := c
	for range maxFoldRounds {
		next := norm.NFC.String(fixCherokee(folder.String(norm.NFD.String(cur))))
		if next == cur {
			return cur, true
		}
		cur = next
	}
	return "", false`,
		New: "\treturn norm.NFC.String(folder.String(norm.NFD.String(c))), true",
	},

	// policy-canonical-expanded-limit: the length limit on the folded form is dropped, so an accepted path can have a canonical form that Canonical rejects.
	{
		ID:       "policy-canonical-expanded-limit",
		Criteria: []string{"5.10", "5.13"},
		Tests:    []string{"TestCanonicalTable", "TestPropCanonicalIdempotent"},
		File:     "internal/policy/canonical.go",
		Old:      "\t\tif total > maxPathBytes {",
		New:      "\t\tif total > maxPathBytes && false {",
	},

	// policy-canonical-case-unstable: U+0131 is removed from the Case_Unstable_Rune table.
	{
		ID:       "policy-canonical-case-unstable",
		Criteria: []string{"5.11", "5.15"},
		Tests:    []string{"TestCaseUnstableTable", "TestCanonicalTable"},
		File:     "internal/policy/case_unstable.go",
		Old: `		{Lo: 0x0131, Hi: 0x0131, Stride: 1},
`,
		New: "",
	},

	// policy-canonical-ypogegrammeni: U+1FBC is removed from the Ypogegrammeni_Rune table.
	{
		ID:       "policy-canonical-ypogegrammeni",
		Criteria: []string{"5.11", "5.16"},
		Tests:    []string{"TestCanonicalYpogegrammeniRows", "TestYpogegrammeniTable"},
		File:     "internal/policy/case_unstable.go",
		Old: `		{Lo: 0x1FBC, Hi: 0x1FBC, Stride: 1},
`,
		New: "",
	},

	// policy-canonical-error-echoes-path: a Path_Error echoes the rejected path.
	{
		ID:       "policy-canonical-error-echoes-path",
		Criteria: []string{"5.17"},
		Tests:    []string{"TestCanonicalErrorTextIsPathFree"},
		File:     "internal/policy/canonical.go",
		Old:      "\t\treturn \"\", badPath(\"%s %U at byte %d\", kind, r, off)",
		New:      "\t\treturn \"\", badPath(\"%s %U at byte %d in %q\", kind, r, off, path)",
	},

	// ---- Phases, canary actions and canary content (Requirement 7)

	// policy-phase-case-insensitive: ParsePhase also accepts PKG:INSTALL.
	{
		ID:       "policy-phase-case-insensitive",
		Criteria: []string{"7.2"},
		Tests:    []string{"TestParsePhaseNames"},
		File:     "internal/policy/phase.go",
		Old: `	case namePkgInstall:
		return PkgInstall, nil`,
		New: `	case namePkgInstall, "PKG:INSTALL":
		return PkgInstall, nil`,
	},

	// policy-phase-swap: ParsePhase maps agent:code to the pkg:install phase.
	{
		ID:       "policy-phase-swap",
		Criteria: []string{"7.1"},
		Tests:    []string{"TestParsePhase"},
		File:     "internal/policy/phase.go",
		Old: `	case nameAgentCode:
		return AgentCode, nil`,
		New: `	case nameAgentCode:
		return PkgInstall, nil`,
	},

	// policy-canary-default-pkg-install: the default Canary_Action for pkg:install becomes alert.
	{
		ID:       "policy-canary-default-pkg-install",
		Criteria: []string{"7.3"},
		Tests:    []string{"TestCanaryActionDefaults", "TestPropCanaryActionDefaults"},
		File:     "internal/policy/phase.go",
		Old: `	case PkgInstall:
		return CanaryKill
`,
		New: `	case PkgInstall:
		return CanaryAlert
`,
	},

	// policy-canary-default-agent-code: the default Canary_Action for agent:code becomes kill.
	{
		ID:       "policy-canary-default-agent-code",
		Criteria: []string{"7.4"},
		Tests:    []string{"TestCanaryActionDefaults", "TestPropCanaryActionDefaults"},
		File:     "internal/policy/phase.go",
		Old: `	case AgentCode:
		return CanaryAlert
`,
		New: `	case AgentCode:
		return CanaryKill
`,
	},

	// policy-canary-action-phase-crosstalk: the Canary_Action set for pkg:install is reported for every phase.
	{
		ID:       "policy-canary-action-phase-crosstalk",
		Criteria: []string{"7.5"},
		Tests:    []string{"TestCanaryActionSet", "TestPropCanaryActionDefaults"},
		File:     "internal/policy/phase.go",
		Old:      "if r, ok := p.phases[ph]; ok && r.canaryAction != nil {",
		New:      "if r, ok := p.phases[PkgInstall]; ok && r.canaryAction != nil {",
	},

	// policy-canary-action-invalid-phase: an invalid phase gets alert instead of kill.
	{
		ID:       "policy-canary-action-invalid-phase",
		Criteria: []string{"7.6"},
		Tests:    []string{"TestCanaryActionDefaults", "TestPropCanaryActionDefaults"},
		File:     "internal/policy/phase.go",
		Old: `	if !ph.valid() {
		return CanaryKill
	}`,
		New: `	if !ph.valid() {
		return CanaryAlert
	}`,
	},

	// policy-canary-content-bytes: the canary decoy ends in CRLF.
	{
		ID:       "policy-canary-content-bytes",
		Criteria: []string{"7.7"},
		Tests:    []string{"TestCanaryContent"},
		File:     "internal/policy/phase.go",
		Old:      "const canaryContent = \"# placeholder\\n\"",
		New:      "const canaryContent = \"# placeholder\\r\\n\"",
	},

	// policy-canary-content-shared: CanaryContent returns one shared slice that callers can modify.
	{
		ID:       "policy-canary-content-shared",
		Criteria: []string{"7.8"},
		Tests:    []string{"TestCanaryContentFreshCopy"},
		File:     "internal/policy/phase.go",
		Old: `func CanaryContent() []byte {
	return []byte(canaryContent)
}`,
		New: `var canaryShared = []byte(canaryContent)

func CanaryContent() []byte {
	return canaryShared
}`,
	},

	// policy-exact-canary-duplicates: the Exact_Canary list keeps duplicate entries.
	{
		ID:       "policy-exact-canary-duplicates",
		Criteria: []string{"7.9"},
		Tests:    []string{"TestExactCanaries", "TestPropExactCanaries"},
		File:     "internal/policy/phase.go",
		Old: `		if _, dup := seen[canon]; dup {
			continue
		}
`,
		New: "",
	},

	// policy-exact-canary-wildcards: the Exact_Canary list includes patterns with * or **.
	{
		ID:       "policy-exact-canary-wildcards",
		Criteria: []string{"7.9"},
		Tests:    []string{"TestExactCanaries", "TestPropExactCanaries"},
		File:     "internal/policy/phase.go",
		Old: `		if !pat.exact() {
			continue
		}
`,
		New: "",
	},

	// policy-exact-canary-phase-crosstalk: every phase, valid or not, reports the Exact_Canaries of pkg:install.
	{
		ID:       "policy-exact-canary-phase-crosstalk",
		Criteria: []string{"7.9", "7.11"},
		Tests:    []string{"TestExactCanaries", "TestPropExactCanaries"},
		File:     "internal/policy/phase.go",
		Old: `	if !ph.valid() {
		return out
	}
	r, ok := p.phases[ph]
`,
		New: `	r, ok := p.phases[PkgInstall]
`,
	},

	// ---- Built-in protections, canary decisions and the decision ladder (Requirements 8, 9, 10)

	// policy-git-write: the write-class check for .git paths is removed from the Decider.
	{
		ID:       "policy-git-write",
		Criteria: []string{"8.1", "8.7"},
		Tests:    []string{"TestDecideTableBuiltinProtections", "FuzzDecideProtects"},
		File:     "internal/policy/decide.go",
		Old:      "first == protectedGit || ",
		New:      "",
	},

	// policy-airlock-hidden: the check that denies every Op on .airlock is disabled.
	{
		ID:       "policy-airlock-hidden",
		Criteria: []string{"8.2", "8.7"},
		Tests:    []string{"TestDecideTableBuiltinProtections", "FuzzDecideProtects"},
		File:     "internal/policy/decide.go",
		Old: `	if first == hiddenAirlock {
		return Deny
	}`,
		New: `	if false && first == hiddenAirlock {
		return Deny
	}`,
	},

	// policy-protected-path-write: paths registered with WithProtected are no longer write-protected.
	{
		ID:       "policy-protected-path-write",
		Criteria: []string{"8.3"},
		Tests:    []string{"TestDecideTableWithProtected", "FuzzDecideProtects"},
		File:     "internal/policy/decide.go",
		Old:      " || anyCovers(d.protected, canon)",
		New:      "",
	},

	// policy-protected-path-bad: WithProtected ignores the Canonicalizer error for a bad path.
	{
		ID:       "policy-protected-path-bad",
		Criteria: []string{"8.4"},
		Tests:    []string{"TestDecideTableWithProtectedErrors", "FuzzDecideProtects"},
		File:     "internal/policy/decide.go",
		Old: `		canon, err := Canonical(path)
		if err != nil {
			return fmt.Errorf("policy: protected path: %w", err)
		}
`,
		New: `		canon, _ := Canonical(path)
`,
	},

	// policy-link-mknod-class: Link and Mknod are classed as write Ops.
	{
		ID:       "policy-link-mknod-class",
		Criteria: []string{"8.5", "10.6"},
		Tests:    []string{"TestDecideTableLinkMknod"},
		File:     "internal/policy/decide.go",
		Old: `	case OpLink, OpMknod:
		return classNever`,
		New: `	case OpLink, OpMknod:
		return classWrite`,
	},

	// policy-root-write: write-class Ops on the project root are no longer denied by the built-in rule.
	{
		ID:       "policy-root-write",
		Criteria: []string{"8.6"},
		Tests:    []string{"TestDecideTableBuiltinProtections"},
		File:     "internal/policy/decide.go",
		Old:      "canon == \"\" || ",
		New:      "",
	},

	// policy-git-prefix-overreach: any first component that starts with .git, such as .gitignore, is protected.
	{
		ID:       "policy-git-prefix-overreach",
		Criteria: []string{"8.8"},
		Tests:    []string{"TestDecideTableBuiltinProtections"},
		File:     "internal/policy/decide.go",
		Old:      "first == protectedGit",
		New:      "strings.HasPrefix(first, protectedGit)",
	},

	// policy-protected-path-global: registering one WithProtected path makes every write-class Op denied.
	{
		ID:       "policy-protected-path-global",
		Criteria: []string{"8.9"},
		Tests:    []string{"TestDecideTableWithProtectedNoEffectElsewhere"},
		File:     "internal/policy/decide.go",
		Old:      " || anyCovers(d.protected, canon)",
		New:      " || len(d.protected) > 0",
	},

	// policy-canary-read-allow: a canary read returns Allow instead of Canary.
	{
		ID:       "policy-canary-read-allow",
		Criteria: []string{"9.1", "9.4"},
		Tests:    []string{"TestDecideTableCanaryPrecedence", "TestPropCanaryNeverAllow"},
		File:     "internal/policy/decide.go",
		Old: `		case classRead:
			return Canary`,
		New: `		case classRead:
			return Allow`,
	},

	// policy-canary-write-allow: a write-class Op on a canary returns Allow instead of Deny.
	{
		ID:       "policy-canary-write-allow",
		Criteria: []string{"9.2", "9.4"},
		Tests:    []string{"TestDecideTableCanaryPrecedence", "TestPropCanaryNeverAllow"},
		File:     "internal/policy/decide.go",
		Old: `		default:
			return Deny
		}
	}
	// (e)`,
		New: `		default:
			return Allow
		}
	}
	// (e)`,
	},

	// policy-canary-beats-writable: a path that is both canary and writable is no longer treated as a canary.
	{
		ID:       "policy-canary-beats-writable",
		Criteria: []string{"9.3"},
		Tests:    []string{"TestDecideTableCanaryPrecedence"},
		File:     "internal/policy/decide.go",
		Old: `	if anyCovers(r.canaries, canon) {
		switch class {`,
		New: `	if anyCovers(r.canaries, canon) && !anyCovers(r.writable, canon) {
		switch class {`,
	},

	// policy-canary-phase-crosstalk: each phase's Decider also uses the other phase's canary patterns.
	{
		ID:       "policy-canary-phase-crosstalk",
		Criteria: []string{"9.5"},
		Tests:    []string{"TestDecideTableCanaryOtherPhase"},
		File:     "internal/policy/decide.go",
		Old:      "\t\t\tcanaries: slices.Clone(r.canaries),",
		New:      "\t\t\tcanaries: slices.Concat(p.phases[PkgInstall].canaries, p.phases[AgentCode].canaries),",
	},

	// policy-invalid-phase-allowed: the invalid-phase guard is removed from Decide, so an out-of-range Phase indexes past the rule table.
	{
		ID:       "policy-invalid-phase-allowed",
		Criteria: []string{"10.1", "10.3"},
		Tests:    []string{"TestDecideTableInvalidPhaseAndOp"},
		File:     "internal/policy/decide.go",
		Old:      "\tif d == nil || !ph.valid() {",
		New:      "\tif d == nil {",
	},

	// policy-zero-phase-allowed: Decide rejects only negative and too large phases, so the zero Phase is evaluated like a valid one.
	{
		ID:       "policy-zero-phase-allowed",
		Criteria: []string{"10.3"},
		Tests:    []string{"TestDecideTableInvalidPhaseAndOp"},
		File:     "internal/policy/decide.go",
		Old:      "\tif d == nil || !ph.valid() {",
		New:      "\tif d == nil || ph < 0 || ph > AgentCode {",
	},

	// policy-zero-verdict: the zero value of Verdict becomes Allow.
	{
		ID:       "policy-zero-verdict",
		Criteria: []string{"10.2"},
		Tests:    []string{"TestDecideTableInvalidPhaseAndOp"},
		File:     "internal/policy/decide.go",
		Old: `	// Deny refuses the operation. It is the zero value.
	Deny Verdict = iota
	// Allow permits the operation on the real file.
	Allow
`,
		New: `	// Allow becomes the zero value.
	Allow Verdict = iota
	// Deny refuses the operation.
	Deny
`,
	},

	// policy-op-undefined-class: undefined Ops are classed as read Ops.
	{
		ID:       "policy-op-undefined-class",
		Criteria: []string{"10.4"},
		Tests:    []string{"TestDecideTableInvalidPhaseAndOp", "FuzzDecideProtects"},
		File:     "internal/policy/decide.go",
		Old: `	default:
		return classUndefined`,
		New: `	default:
		return classRead`,
	},

	// policy-canonical-error-raw-path: a path the Canonicalizer rejects is matched uncanonicalized.
	{
		ID:       "policy-canonical-error-raw-path",
		Criteria: []string{"10.5"},
		Tests:    []string{"TestDecideTableRejectedPaths", "FuzzDecideProtects"},
		File:     "internal/policy/decide.go",
		Old: `	canon, err := Canonical(path)
	if err != nil {
		return Deny
	}
`,
		New: `	canon, err := Canonical(path)
	if err != nil {
		canon = path
	}
`,
	},

	// policy-deny-pattern: Deny_Patterns are ignored.
	{
		ID:       "policy-deny-pattern",
		Criteria: []string{"10.6", "10.11"},
		Tests:    []string{"TestDecideTableDenyBeatsWritable", "TestDecideTableLadder"},
		File:     "internal/policy/decide.go",
		Old: `	if anyCovers(r.deny, canon) {
		return Deny
	}
`,
		New: "",
	},

	// policy-read-default-deny: read-class Ops that no rule matches are denied instead of allowed.
	{
		ID:       "policy-read-default-deny",
		Criteria: []string{"10.6"},
		Tests:    []string{"TestDecideTableLadder"},
		File:     "internal/policy/decide.go",
		Old: `		// (g)
		return Allow`,
		New: `		// (g)
		return Deny`,
	},

	// policy-write-default-allow: a write-class Op that no Writable_Pattern covers is allowed.
	{
		ID:       "policy-write-default-allow",
		Criteria: []string{"10.6", "10.7"},
		Tests:    []string{"TestDecideTableWritableOtherPhase", "TestDecideTableLadder"},
		File:     "internal/policy/decide.go",
		Old: `		if anyCovers(r.writable, canon) {
			return Allow
		}
		return Deny`,
		New: `		if anyCovers(r.writable, canon) {
			return Allow
		}
		return Allow`,
	},

	// policy-writable-phase-crosstalk: each phase's Decider also uses the other phase's Writable_Patterns.
	{
		ID:       "policy-writable-phase-crosstalk",
		Criteria: []string{"10.7"},
		Tests:    []string{"TestDecideTableWritableOtherPhase"},
		File:     "internal/policy/decide.go",
		Old:      "\t\t\twritable: slices.Clone(r.writable),",
		New:      "\t\t\twritable: slices.Concat(p.phases[PkgInstall].writable, p.phases[AgentCode].writable),",
	},

	// policy-decide-stateful: the first canary hit clears the phase's canary rules, so repeated calls disagree.
	{
		ID:       "policy-decide-stateful",
		Criteria: []string{"10.8"},
		Tests:    []string{"TestDecideTableCanaryPrecedence", "TestPropDecideConcurrent"},
		File:     "internal/policy/decide.go",
		Old: `	if anyCovers(r.canaries, canon) {
		switch class {`,
		New: `	if anyCovers(r.canaries, canon) {
		defer func() { r.canaries = nil }()
		switch class {`,
	},

	// policy-decide-shared-state: Decide writes to the shared Decider, which is a data race under concurrent use.
	{
		ID:       "policy-decide-shared-state",
		Criteria: []string{"10.9"},
		Tests:    []string{"TestPropDecideConcurrent"},
		File:     "internal/policy/decide.go",
		Old:      "\tfirst, _, _ := strings.Cut(canon, \"/\")",
		New: `	first, _, _ := strings.Cut(canon, "/")
	d.protected = d.protected[:len(d.protected)]`,
	},

	// ---- Symlink target rules (Requirement 11)

	// policy-symlink-absolute-target: a leading / on a symlink target is stripped instead of rejected.
	{
		ID:       "policy-symlink-absolute-target",
		Criteria: []string{"11.1"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `	case target[0] == '/':
		return nil, false, badSymlink("target is absolute")`,
		New: `	case target[0] == '/':
		target = target[1:]`,
	},

	// policy-symlink-collapsed-empty: a target made only of . components is accepted.
	{
		ID:       "policy-symlink-collapsed-empty",
		Criteria: []string{"11.1"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `	if len(comps) == 0 {
		return nil, false, badSymlink("target has only \".\" components")
	}
`,
		New: "",
	},

	// policy-symlink-empty-component: an empty target component is accepted.
	{
		ID:       "policy-symlink-empty-component",
		Criteria: []string{"11.1"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `		case "":
			return nil, false, badSymlink("target component %d is empty", i)
`,
		New: "",
	},

	// policy-symlink-link-path: a link path the Canonicalizer rejects is used as written.
	{
		ID:       "policy-symlink-link-path",
		Criteria: []string{"11.2"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `	canonLink, err := Canonical(linkPath)
	if err != nil {
		return fmt.Errorf("%w: link path: %w", errBadSymlink, err)
	}`,
		New: `	canonLink, err := Canonical(linkPath)
	if err != nil {
		canonLink = linkPath
	}`,
	},

	// policy-symlink-dotdot-needs-tree: a target with .. no longer needs an Outermost_Package_Output_Tree.
	{
		ID:       "policy-symlink-dotdot-needs-tree",
		Criteria: []string{"11.4", "11.10"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `	if tree < 0 {
		return badSymlink("target has a \"..\" component and the link path has no package-output ancestor")
	}`,
		New: `	if tree < 0 {
		tree = 0
	}`,
	},

	// policy-symlink-leaves-tree: the lexical resolution only has to stay inside the project, not inside the package-output tree.
	{
		ID:       "policy-symlink-leaves-tree",
		Criteria: []string{"11.5", "11.12"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old:      "\tif len(resolved) < tree || !slices.Equal(resolved[:tree], parent[:tree]) {",
		New:      "\tif len(resolved) < tree {",
	},

	// policy-symlink-above-root: a .. that has nothing left to remove stays at the root instead of rejecting the link.
	{
		ID:       "policy-symlink-above-root",
		Criteria: []string{"11.5"},
		Tests:    []string{"TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `			if len(out) == 0 {
				return nil, false
			}
`,
		New: `			if len(out) == 0 {
				continue
			}
`,
	},

	// policy-symlink-tree-near-match: a component that merely contains a package-output name counts as a package-output tree.
	{
		ID:       "policy-symlink-tree-near-match",
		Criteria: []string{"11.6", "11.10", "11.11"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old:      "\t\tif slices.Contains(p.pkgOut, c) {",
		New:      "\t\tif slices.ContainsFunc(p.pkgOut, func(n string) bool { return strings.Contains(c, n) }) {",
	},

	// policy-symlink-innermost-tree: the innermost package-output tree is used instead of the outermost.
	{
		ID:       "policy-symlink-innermost-tree",
		Criteria: []string{"11.11"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `	for i, c := range parent {
		if slices.Contains(p.pkgOut, c) {
			return i + 1
		}
	}
	return -1`,
		New: `	for i := len(parent) - 1; i >= 0; i-- {
		if slices.Contains(p.pkgOut, parent[i]) {
			return i + 1
		}
	}
	return -1`,
	},

	// policy-symlink-collapse-drops-dotdot: collapsing . components also drops .. components, so the target looks free of ...
	{
		ID:       "policy-symlink-collapse-drops-dotdot",
		Criteria: []string{"11.1", "11.4", "11.7"},
		Tests:    []string{"TestCheckSymlinkTable", "TestPropSymlinkContainment"},
		File:     "internal/policy/symlink.go",
		Old: `		case "..":
			hasDotDot = true
			comps = append(comps, c)
			continue
`,
		New: `		case "..":
			continue
`,
	},

	// ---- MCP tool rules (Requirement 12)

	// policy-mcp-server-case-insensitive: MCP server names compare without letter case.
	{
		ID:       "policy-mcp-server-case-insensitive",
		Criteria: []string{"12.1", "12.2"},
		Tests:    []string{"TestMCPServerLookup", "TestPropMCPToolExactMatch"},
		File:     "internal/policy/mcp.go",
		Old:      "\t\tif m.Name == name {",
		New:      "\t\tif fold := func(s string) string { b := []byte(s); for i, c := range b { if c >= 'A' && c <= 'Z' { b[i] = c + 32 } }; return string(b) }; fold(m.Name) == fold(name) {",
	},

	// policy-mcp-tool-case-insensitive: MCP tool names compare without letter case.
	{
		ID:       "policy-mcp-tool-case-insensitive",
		Criteria: []string{"12.3", "12.4", "12.8"},
		Tests:    []string{"TestMCPToolAllowed", "TestPropMCPToolExactMatch"},
		File:     "internal/policy/mcp.go",
		Old:      "\t\tif t == tool {",
		New:      "\t\tif fold := func(s string) string { b := []byte(s); for i, c := range b { if c >= 'A' && c <= 'Z' { b[i] = c + 32 } }; return string(b) }; fold(t) == fold(tool) {",
	},

	// policy-mcp-tool-normalized: MCP tool names compare after Unicode normalization and case folding.
	{
		ID:       "policy-mcp-tool-normalized",
		Criteria: []string{"12.3", "12.4", "12.8"},
		Tests:    []string{"TestMCPToolAllowed", "TestPropMCPToolExactMatch"},
		File:     "internal/policy/mcp.go",
		Old:      "\t\tif t == tool {",
		New:      "\t\tif canon := func(s string) string { c, _ := Canonical(s); return c }; canon(t) != \"\" && canon(t) == canon(tool) {",
	},

	// policy-mcp-tool-prefix: an allowlist entry also allows every tool name that starts with it.
	{
		ID:       "policy-mcp-tool-prefix",
		Criteria: []string{"12.4"},
		Tests:    []string{"TestMCPToolAllowed", "TestPropMCPToolExactMatch"},
		File:     "internal/policy/mcp.go",
		Old:      "\t\tif t == tool {",
		New:      "\t\tif len(tool) >= len(t) && tool[:len(t)] == t {",
	},

	// policy-mcp-tool-wildcard: an allowlist entry * allows every tool.
	{
		ID:       "policy-mcp-tool-wildcard",
		Criteria: []string{"12.4"},
		Tests:    []string{"TestMCPToolAllowed", "TestPropMCPToolExactMatch"},
		File:     "internal/policy/mcp.go",
		Old:      "\t\tif t == tool {",
		New:      "\t\tif t == tool || t == \"*\" {",
	},

	// policy-mcp-empty-allowlist-allows-all: an empty allowlist allows every tool.
	{
		ID:       "policy-mcp-empty-allowlist-allows-all",
		Criteria: []string{"12.5", "12.8"},
		Tests:    []string{"TestMCPToolAllowed", "TestPropMCPToolExactMatch"},
		File:     "internal/policy/mcp.go",
		Old:      "\tfor _, t := range m.Tools {",
		New: `	if len(m.Tools) == 0 {
		return true
	}
	for _, t := range m.Tools {`,
	},

	// policy-mcp-tool-other-server: a tool allowlisted on any server is allowed on every defined server.
	{
		ID:       "policy-mcp-tool-other-server",
		Criteria: []string{"12.3", "12.6"},
		Tests:    []string{"TestMCPToolAllowed", "TestPropMCPToolExactMatch"},
		File:     "internal/policy/mcp.go",
		Old: `	m, ok := p.mcpServer(server)
	if !ok {
		return false
	}
	for _, t := range m.Tools {
		if t == tool {
			return true
		}
	}
	return false`,
		New: `	if _, ok := p.mcpServer(server); !ok {
		return false
	}
	for _, m := range p.mcp {
		for _, t := range m.Tools {
			if t == tool {
				return true
			}
		}
	}
	return false`,
	},

	// policy-mcp-config-copy: MCPServer returns the Permit's own Tools slice.
	{
		ID:       "policy-mcp-config-copy",
		Criteria: []string{"12.7"},
		Tests:    []string{"TestMCPReturnedConfigIsACopy", "TestPropDefensiveCopies"},
		File:     "internal/policy/mcp.go",
		Old:      "\treturn m.clone(), true",
		New:      "\treturn m, true",
	},

	// ---- Narrowing with airlock.toml (Requirement 14)

	// policy-narrow-size-limit: the airlock.toml size limit becomes 128 KiB.
	{
		ID:       "policy-narrow-size-limit",
		Criteria: []string{"14.2"},
		Tests:    []string{"TestNarrowSizeBoundary"},
		File:     "internal/policy/narrow.go",
		Old:      "const maxAirlockTomlBytes = 64 << 10",
		New:      "const maxAirlockTomlBytes = 128 << 10",
	},

	// policy-narrow-no-decode: Narrow no longer decodes or checks the document, so every document selects nothing.
	{
		ID:       "policy-narrow-no-decode",
		Criteria: []string{"14.3", "14.4"},
		Tests:    []string{"TestNarrowMalformed", "TestNarrowUnknownKeys"},
		File:     "internal/policy/narrow.go",
		Old: `	tree, err := decodeAirlockTree(doc)
	if err != nil {
		return Permit{}, err
	}
	if ke := checkTOMLKeys(tree, airlockSchema); ke != nil {
		return Permit{}, fmt.Errorf("%w: %s", ErrInvalidAirlockToml, ke.Describe(maxEchoBytes))
	}
	// Pass 2: decode into the wire struct. Every key now matches a toml tag exactly.
	var w wireAirlock
	if err := decodeStrict(doc, &w, ErrInvalidAirlockToml); err != nil {
		return Permit{}, err
	}
`,
		New: `	var w wireAirlock
`,
	},

	// policy-narrow-unknown-name: a name that is not in the base Permit is accepted and ignored.
	{
		ID:       "policy-narrow-unknown-name",
		Criteria: []string{"14.5"},
		Tests:    []string{"TestNarrowNames"},
		File:     "internal/policy/narrow.go",
		Old:      "\t\tif !slices.Contains(baseNames, n) {",
		New:      "\t\tif false {",
	},

	// policy-narrow-name-case-folded: names in airlock.toml match base names without letter case.
	{
		ID:       "policy-narrow-name-case-folded",
		Criteria: []string{"14.5"},
		Tests:    []string{"TestNarrowNames"},
		File:     "internal/policy/narrow.go",
		Old:      "\t\tif !slices.Contains(baseNames, n) {",
		New:      "\t\tif !slices.ContainsFunc(baseNames, func(b string) bool { return strings.EqualFold(b, n) }) {",
	},

	// policy-narrow-duplicate-name: a name listed twice in one category is accepted.
	{
		ID:       "policy-narrow-duplicate-name",
		Criteria: []string{"14.13"},
		Tests:    []string{"TestNarrowNames"},
		File:     "internal/policy/narrow.go",
		Old:      "\t\tif keep[n] {",
		New:      "\t\tif false {",
	},

	// policy-narrow-absent-key-selects-none: a category that airlock.toml does not list selects no entries.
	{
		ID:       "policy-narrow-absent-key-selects-none",
		Criteria: []string{"14.1", "14.6"},
		Tests:    []string{"TestNarrowEmptyDocumentKeepsBase", "TestNarrowSelection"},
		File:     "internal/policy/narrow.go",
		Old: `	if listed == nil {
		return nil, nil
	}`,
		New: `	if listed == nil {
		return map[string]bool{}, nil
	}`,
	},

	// policy-narrow-keeps-unlisted-registries: registries that airlock.toml does not name are kept, with their routes.
	{
		ID:       "policy-narrow-keeps-unlisted-registries",
		Criteria: []string{"14.1", "14.7", "14.14"},
		Tests:    []string{"TestNarrowDropsRoutes", "TestPropNarrowRoutes"},
		File:     "internal/policy/narrow.go",
		Old:      "func(r registry) bool { return !keepReg[r.name] }",
		New:      "func(r registry) bool { return false }",
	},

	// policy-narrow-keeps-unlisted-agents: agents that airlock.toml does not name are kept.
	{
		ID:       "policy-narrow-keeps-unlisted-agents",
		Criteria: []string{"14.1", "14.7"},
		Tests:    []string{"TestNarrowSelection"},
		File:     "internal/policy/narrow.go",
		Old:      "func(a string) bool { return !keepAgent[a] }",
		New:      "func(a string) bool { return false }",
	},

	// policy-narrow-keeps-unlisted-providers: providers that airlock.toml does not name are kept, with their routes.
	{
		ID:       "policy-narrow-keeps-unlisted-providers",
		Criteria: []string{"14.1", "14.7", "14.14"},
		Tests:    []string{"TestNarrowDropsRoutes", "TestPropNarrowRoutes"},
		File:     "internal/policy/narrow.go",
		Old:      "func(pr ProviderRoute) bool { return !keepProv[pr.Provider] }",
		New:      "func(pr ProviderRoute) bool { return false }",
	},

	// policy-narrow-adds-agent: the narrowed Permit gains an agent that the base does not have.
	{
		ID:       "policy-narrow-adds-agent",
		Criteria: []string{"14.7"},
		Tests:    []string{"TestNarrowSelection", "TestPropNarrowNoWiden"},
		File:     "internal/policy/narrow.go",
		Old:      "\t\tp.agents = slices.DeleteFunc(p.agents, func(a string) bool { return !keepAgent[a] })",
		New:      "\t\tp.agents = append(slices.DeleteFunc(p.agents, func(a string) bool { return !keepAgent[a] }), \"injected\")",
	},

	// policy-narrow-drops-canaries: the narrowed Permit loses its canary patterns.
	{
		ID:       "policy-narrow-drops-canaries",
		Criteria: []string{"14.8", "14.9"},
		Tests:    []string{"TestNarrowSelection", "TestPropNarrowNoWiden"},
		File:     "internal/policy/narrow.go",
		Old: `keepProv[pr.Provider] })
	}
	return p, nil`,
		New: `keepProv[pr.Provider] })
	}
	for ph, r := range p.phases {
		r.canaries = nil
		p.phases[ph] = r
	}
	return p, nil`,
	},

	// policy-narrow-order: kept agents come back in reverse base order, so narrowing twice changes the result.
	{
		ID:       "policy-narrow-order",
		Criteria: []string{"14.1", "14.10"},
		Tests:    []string{"TestNarrowSelection", "TestPropNarrowIdempotent"},
		File:     "internal/policy/narrow.go",
		Old:      "\t\tp.agents = slices.DeleteFunc(p.agents, func(a string) bool { return !keepAgent[a] })",
		New: `		p.agents = slices.DeleteFunc(p.agents, func(a string) bool { return !keepAgent[a] })
		slices.Reverse(p.agents)`,
	},

	// policy-narrow-shares-base: Narrow edits the base Permit's own slices.
	{
		ID:       "policy-narrow-shares-base",
		Criteria: []string{"14.11"},
		Tests:    []string{"TestNarrowBaseImmutable"},
		File:     "internal/policy/narrow.go",
		Old:      "\tp := base.clone()",
		New:      "\tp := base",
	},

	// policy-narrow-error-sentinel: the unknown-entry error no longer wraps ErrInvalidAirlockToml.
	{
		ID:       "policy-narrow-error-sentinel",
		Criteria: []string{"14.12"},
		Tests:    []string{"TestNarrowNames"},
		File:     "internal/policy/narrow.go",
		Old:      "fmt.Errorf(\"%w: %s: unknown entry",
		New:      "fmt.Errorf(\"%v: %s: unknown entry",
	},

	// policy-narrow-echo-cap: echoed names are no longer cut to 128 bytes.
	{
		ID:       "policy-narrow-echo-cap",
		Criteria: []string{"14.15"},
		Tests:    []string{"TestNarrowEchoCapNames"},
		File:     "internal/policy/narrow.go",
		Old:      "const maxEchoBytes = 128",
		New:      "const maxEchoBytes = 1 << 20",
	},

	// ---- Read-only Permit surface (Requirement 24)

	// policy-getter-package-outputs-shares: PackageOutputNames returns the Permit's own slice.
	{
		ID:       "policy-getter-package-outputs-shares",
		Criteria: []string{"24.9"},
		Tests:    []string{"TestEgunitMutationIsolation", "TestPropDefensiveCopies"},
		File:     "internal/policy/egress.go",
		Old:      "\treturn appendUnique(make([]string, 0, len(p.pkgOut)), nil, p.pkgOut)",
		New:      "\treturn p.pkgOut",
	},

	// policy-getter-agents-shares: Agents returns the Permit's own slice.
	{
		ID:       "policy-getter-agents-shares",
		Criteria: []string{"24.9"},
		Tests:    []string{"TestEgunitMutationIsolation", "TestPropDefensiveCopies"},
		File:     "internal/policy/egress.go",
		Old:      "\treturn append(make([]string, 0, len(p.agents)), p.agents...)",
		New:      "\treturn p.agents",
	},

	// policy-getter-mcp-servers-share-tools: MCPServers returns configurations that share their Tools slices with the Permit.
	{
		ID:       "policy-getter-mcp-servers-share-tools",
		Criteria: []string{"24.9"},
		Tests:    []string{"TestEgunitMutationIsolation", "TestPropDefensiveCopies"},
		File:     "internal/policy/egress.go",
		Old:      "\t\tout = append(out, m.clone())",
		New:      "\t\tout = append(out, m)",
	},

	// policy-connect-hosts-duplicates: ConnectHosts keeps a host that appears in both the general and the per-phase list twice.
	{
		ID:       "policy-connect-hosts-duplicates",
		Criteria: []string{"24.2"},
		Tests:    []string{"TestEgunitGetters"},
		File:     "internal/policy/egress.go",
		Old: `		if _, dup := seen[s]; dup {
			continue
		}
`,
		New: "",
	},

	// policy-connect-hosts-invalid-phase: ConnectHosts for an invalid phase returns the general hosts and no error.
	{
		ID:       "policy-connect-hosts-invalid-phase",
		Criteria: []string{"24.3"},
		Tests:    []string{"TestEgunitConnectHostsInvalidPhase"},
		File:     "internal/policy/egress.go",
		Old:      "\tif !ph.valid() {",
		New:      "\tif false {",
	},

	// policy-connect-hosts-phase-crosstalk: ConnectHosts for one phase also returns the other phase's hosts.
	{
		ID:       "policy-connect-hosts-phase-crosstalk",
		Criteria: []string{"24.2"},
		Tests:    []string{"TestEgunitGetters"},
		File:     "internal/policy/egress.go",
		Old:      "perPhase := p.phases[ph].connect",
		New:      "perPhase := append(append([]string{}, p.phases[PkgInstall].connect...), p.phases[AgentCode].connect...)",
	},

	// ---- Default permit (Requirement 15)

	// policy-default-permit-drift: DefaultPermitBytes appends a byte, so it differs from the root permit.toml.
	{
		ID:       "policy-default-permit-drift",
		Criteria: []string{"15.2", "15.3"},
		Tests:    []string{"TestDefaultPermitRootDrift"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New:      "\treturn append(slices.Clone(defaultPermit), '\\n')",
	},

	// policy-default-permit-unparseable: DefaultPermitBytes returns a document the Permit_Parser rejects.
	{
		ID:       "policy-default-permit-unparseable",
		Criteria: []string{"15.1"},
		Tests:    []string{"TestDefaultPermitParsesAndPrintsBack"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: `	b := slices.Clone(defaultPermit)
	swap := func(from, to string) {
		for i := 0; i+len(from) <= len(b); i++ {
			if string(b[i:i+len(from)]) == from {
				b = append(append(b[:i:i], to...), b[i+len(from):]...)
				return
			}
		}
	}
	swap("[egress]", "[egress")
	return b`,
	},

	// policy-default-permit-no-env-canary: DefaultPermitBytes drops the .env canary patterns from pkg:install.
	{
		ID:       "policy-default-permit-no-env-canary",
		Criteria: []string{"15.4"},
		Tests:    []string{"TestDefaultPermitCanaries"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: "\tb := slices.Clone(defaultPermit)\n" +
			"\tswap := func(from, to string) {\n" +
			"\t\tfor i := 0; i+len(from) <= len(b); i++ {\n" +
			"\t\t\tif string(b[i:i+len(from)]) == from {\n" +
			"\t\t\t\tb = append(append(b[:i:i], to...), b[i+len(from):]...)\n" +
			"\t\t\t\treturn\n" +
			"\t\t\t}\n" +
			"\t\t}\n" +
			"\t}\n" +
			"\tswap(`canaries = [\".env\", \"**/.env\", \"**/.env.*\"]`, \"canaries = []\")\n" +
			"\treturn b",
	},

	// policy-default-permit-pkg-install-alert: DefaultPermitBytes sets canary_action to alert for pkg:install.
	{
		ID:       "policy-default-permit-pkg-install-alert",
		Criteria: []string{"15.5"},
		Tests:    []string{"TestDefaultPermitCanaries"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: "\tb := slices.Clone(defaultPermit)\n" +
			"\tswap := func(from, to string) {\n" +
			"\t\tfor i := 0; i+len(from) <= len(b); i++ {\n" +
			"\t\t\tif string(b[i:i+len(from)]) == from {\n" +
			"\t\t\t\tb = append(append(b[:i:i], to...), b[i+len(from):]...)\n" +
			"\t\t\t\treturn\n" +
			"\t\t\t}\n" +
			"\t\t}\n" +
			"\t}\n" +
			"\tswap(`canary_action = \"kill\"`, `canary_action = \"alert\"`)\n" +
			"\treturn b",
	},

	// policy-default-permit-agent-code-kill: DefaultPermitBytes sets canary_action to kill for agent:code.
	{
		ID:       "policy-default-permit-agent-code-kill",
		Criteria: []string{"15.8"},
		Tests:    []string{"TestDefaultPermitCanaries"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: "\tb := slices.Clone(defaultPermit)\n" +
			"\tswap := func(from, to string) {\n" +
			"\t\tfor i := 0; i+len(from) <= len(b); i++ {\n" +
			"\t\t\tif string(b[i:i+len(from)]) == from {\n" +
			"\t\t\t\tb = append(append(b[:i:i], to...), b[i+len(from):]...)\n" +
			"\t\t\t\treturn\n" +
			"\t\t\t}\n" +
			"\t\t}\n" +
			"\t}\n" +
			"\tswap(`canary_action = \"alert\"`, `canary_action = \"kill\"`)\n" +
			"\treturn b",
	},

	// policy-default-permit-github-host: DefaultPermitBytes adds github.com as a Connect_Host.
	{
		ID:       "policy-default-permit-github-host",
		Criteria: []string{"15.6"},
		Tests:    []string{"TestDefaultPermitGitHubHosts"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: "\tb := slices.Clone(defaultPermit)\n" +
			"\tswap := func(from, to string) {\n" +
			"\t\tfor i := 0; i+len(from) <= len(b); i++ {\n" +
			"\t\t\tif string(b[i:i+len(from)]) == from {\n" +
			"\t\t\t\tb = append(append(b[:i:i], to...), b[i+len(from):]...)\n" +
			"\t\t\t\treturn\n" +
			"\t\t\t}\n" +
			"\t\t}\n" +
			"\t}\n" +
			"\tswap(\"connect_hosts = []\", `connect_hosts = [\"github.com\"]`)\n" +
			"\treturn b",
	},

	// policy-default-permit-raw-credential: DefaultPermitBytes puts a raw value in a credential field.
	{
		ID:       "policy-default-permit-raw-credential",
		Criteria: []string{"15.7"},
		Tests:    []string{"TestDefaultPermitCredentialsAreReferences"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: "\tb := slices.Clone(defaultPermit)\n" +
			"\tswap := func(from, to string) {\n" +
			"\t\tfor i := 0; i+len(from) <= len(b); i++ {\n" +
			"\t\t\tif string(b[i:i+len(from)]) == from {\n" +
			"\t\t\t\tb = append(append(b[:i:i], to...), b[i+len(from):]...)\n" +
			"\t\t\t\treturn\n" +
			"\t\t\t}\n" +
			"\t\t}\n" +
			"\t}\n" +
			"\tswap(`credential = \"keychain:airlock-anthropic\"`, `credential = \"raw-credential-value\"`)\n" +
			"\treturn b",
	},

	// policy-default-permit-limit-range: DefaultPermitBytes sets a limit outside its range.
	{
		ID:       "policy-default-permit-limit-range",
		Criteria: []string{"15.9"},
		Tests:    []string{"TestDefaultPermitLimits"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: `	b := slices.Clone(defaultPermit)
	swap := func(from, to string) {
		for i := 0; i+len(from) <= len(b); i++ {
			if string(b[i:i+len(from)]) == from {
				b = append(append(b[:i:i], to...), b[i+len(from):]...)
				return
			}
		}
	}
	swap("session_seconds = 1800", "session_seconds = 0")
	return b`,
	},

	// policy-default-permit-allow-marker: DefaultPermitBytes carries the allow-secret marker.
	{
		ID:       "policy-default-permit-allow-marker",
		Criteria: []string{"15.10"},
		Tests:    []string{"TestDefaultPermitNoAllowSecretMarker"},
		File:     "internal/policy/embed.go",
		Old:      "\treturn slices.Clone(defaultPermit)",
		New: `	b := slices.Clone(defaultPermit)
	swap := func(from, to string) {
		for i := 0; i+len(from) <= len(b); i++ {
			if string(b[i:i+len(from)]) == from {
				b = append(append(b[:i:i], to...), b[i+len(from):]...)
				return
			}
		}
	}
	swap("# airlock default permit", "# airlock:" + "allow-secret demo")
	return b`,
	},
}

// secregExclusions lists the required criteria that state no security rule of their own.
var secregExclusions = []secregExclusion{
	{Criterion: "3.1", Reason: "States only that a valid document is accepted and returned, which is behaviour rather than a security rule; the rejection rules that make acceptance safe are registered under criteria 3.3 to 3.20."},
	{Criterion: "7.10", Reason: "States only that a phase without an Exact_Canary yields an empty list, a shape rule with no security effect."},
	{Criterion: "11.3", Reason: "States only that a target without a \"..\" component is accepted, the permissive case; the rules that reject unsafe targets are registered under criteria 11.1, 11.2 and 11.4 to 11.12."},
	{Criterion: "11.8", Reason: "Fixes the return convention (non-nil error on reject, nil on accept) that every rejecting rule in the Symlink_Checker entries already relies on, so it adds no separate rule."},
	{Criterion: "24.1", Reason: "Specifies the order and de-duplication of package-output names in the read-only view, which has no security effect; copy isolation of the returned slice is registered under criterion 24.9."},
	{Criterion: "24.4", Reason: "Specifies the fields and document order of Registry_Route values in the read-only view, which has no security effect; copy isolation is registered under criterion 24.9."},
	{Criterion: "24.5", Reason: "Specifies the fields and document order of Provider_Route values in the read-only view, which has no security effect; copy isolation is registered under criterion 24.9."},
	{Criterion: "24.6", Reason: "Specifies the fields and document order of MCP server configurations in the read-only view, which has no security effect; copy isolation is registered under criterion 24.9."},
	{Criterion: "24.7", Reason: "Specifies the document order of Agent_Names in the read-only view, which has no security effect; copy isolation is registered under criterion 24.9."},
	{Criterion: "24.8", Reason: "Specifies that the Zero_Permit yields empty lists, the default shape of the read-only view, which has no security effect."},
	{Criterion: "24.11", Reason: "Restates that the getters are deterministic for Permit_Equal Permits, which follows from the document-order rules above and adds no separate security rule."},
}

var (
	secregIDRE        = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	secregCriterionRE = regexp.MustCompile(`^[1-9][0-9]*\.[1-9][0-9]*$`)
	// secregTestFuncRE finds top-level test and fuzz functions by a line scan, which is much cheaper than parsing
	// every _test.go file of the package.
	secregTestFuncRE = regexp.MustCompile(`(?m)^func ((?:Test|Fuzz)[A-Za-z0-9_]*)\(\w+ \*testing\.[TF]\)`)
)

func secregDocumentValue() secregDocument {
	return secregDocument{Package: secregPackage, Entries: secregEntries, Exclusions: secregExclusions}
}

// secregSource is what the register is checked against.
type secregSource struct {
	tests    map[string]bool                  // top-level Test and Fuzz functions in the package's _test.go files
	readFile func(rel string) (string, error) // reads a repository-relative file
}

// secregProblems returns one message per defect in doc: a malformed or duplicate id, a malformed criterion, a test
// that does not exist, a file that is not a non-test file of the package, an Old text that does not occur exactly
// once, an exclusion without a one-sentence reason, and any required criterion that is neither covered nor excluded.
func secregProblems(doc secregDocument, src secregSource) []string {
	var problems []string
	report := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf(format, args...))
	}

	required := make(map[string]bool, len(secregRequired))
	for _, c := range secregRequired {
		if !secregCriterionRE.MatchString(c) {
			report("secregRequired: %q is not a criterion number", c)
		}
		if required[c] {
			report("secregRequired: %s is listed twice", c)
		}
		required[c] = true
	}

	ids := make(map[string]bool, len(doc.Entries))
	covered := make(map[string]bool)
	for i, e := range doc.Entries {
		where := fmt.Sprintf("entry %d %q", i, e.ID)
		switch {
		case !secregIDRE.MatchString(e.ID):
			report("%s: the id must be lower-case words joined by \"-\"", where)
		case ids[e.ID]:
			report("%s: duplicate id", where)
		}
		ids[e.ID] = true

		if len(e.Criteria) == 0 {
			report("%s: no criteria", where)
		}
		seenCriterion := make(map[string]bool, len(e.Criteria))
		for _, c := range e.Criteria {
			switch {
			case !secregCriterionRE.MatchString(c):
				report("%s: criterion %q is not a number like 8.1", where, c)
			case !required[c] && !slices.Contains(secregExtra, c):
				report("%s: criterion %s is not in the required set of this register", where, c)
			case seenCriterion[c]:
				report("%s: criterion %s is listed twice", where, c)
			}
			seenCriterion[c] = true
			covered[c] = true
		}

		if len(e.Tests) == 0 {
			report("%s: no tests", where)
		}
		seenTest := make(map[string]bool, len(e.Tests))
		for _, name := range e.Tests {
			switch {
			case !src.tests[name]:
				report("%s: %q is not a top-level Test or Fuzz function in the package's _test.go files", where, name)
			case seenTest[name]:
				report("%s: test %q is listed twice", where, name)
			}
			seenTest[name] = true
		}

		base, inPackage := strings.CutPrefix(e.File, secregPackage+"/")
		switch {
		case !inPackage || base == "" || strings.ContainsAny(base, `/\`) || strings.Contains(base, ".."):
			report("%s: file %q must be a file directly in %s, written with \"/\"", where, e.File, secregPackage)
			continue
		case !strings.HasSuffix(base, ".go") || strings.HasSuffix(base, "_test.go"):
			report("%s: file %q must be a non-test .go file", where, e.File)
			continue
		}
		text, err := src.readFile(e.File)
		if err != nil {
			report("%s: cannot read %s: %v", where, e.File, err)
			continue
		}
		switch n := strings.Count(text, e.Old); {
		case e.Old == "":
			report("%s: the old text is empty", where)
		case n != 1:
			report("%s: the old text occurs %d times in %s, want exactly 1 (it starts %q)", where, n, e.File, secregHead(e.Old))
		}
		if e.Old == e.New {
			report("%s: the new text equals the old text, so the mutation changes nothing", where)
		}
	}

	excluded := make(map[string]bool, len(doc.Exclusions))
	for _, x := range doc.Exclusions {
		where := fmt.Sprintf("exclusion %q", x.Criterion)
		switch {
		case !required[x.Criterion]:
			report("%s: not a required criterion", where)
		case excluded[x.Criterion]:
			report("%s: listed twice", where)
		case covered[x.Criterion]:
			report("%s: the criterion is also covered by an entry, so the exclusion is redundant", where)
		}
		excluded[x.Criterion] = true
		if r := x.Reason; r == "" || !strings.HasSuffix(r, ".") || strings.ContainsAny(r, "\n\r") || strings.Contains(r, ". ") {
			report("%s: the reason must be one sentence ending in a full stop", where)
		}
	}

	for _, c := range secregRequired {
		if !covered[c] && !excluded[c] {
			report("criterion %s is neither covered by an entry nor excluded", c)
		}
	}
	return problems
}

// secregHead returns the first 60 bytes of s, cut at a rune boundary, for messages.
func secregHead(s string) string {
	if len(s) <= 60 {
		return s
	}
	cut := 60
	for cut > 0 && s[cut]&0xC0 == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}

// secregRealSource reads the package's test function names and source files from the working tree.
func secregRealSource(t *testing.T) secregSource {
	t.Helper()
	root := defpermRepoRoot(t)
	dir := filepath.Join(root, filepath.FromSlash(secregPackage))
	infos, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	tests := make(map[string]bool)
	for _, info := range infos {
		name := info.Name()
		if info.IsDir() || !strings.HasSuffix(name, "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		for _, m := range secregTestFuncRE.FindAllSubmatch(data, -1) {
			tests[string(m[1])] = true
		}
	}
	return secregSource{
		tests: tests,
		readFile: func(rel string) (string, error) {
			data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
			return string(data), err
		},
	}
}

// TestSecurityRuleRegister checks the register against the source tree: ids are unique, every listed test exists,
// every Old text occurs exactly once in its file, and the entries and exclusions together account for every required
// criterion. It reads a few source files and takes milliseconds.
//
// **Validates: Requirements 2.10, 12.8, 22.1**
func TestSecurityRuleRegister(t *testing.T) {
	for _, problem := range secregProblems(secregDocumentValue(), secregRealSource(t)) {
		t.Error(problem)
	}
}

// TestSecurityRuleRegisterDetects shows that each check of TestSecurityRuleRegister can fail.
//
// **Validates: Requirements 22.1, 22.5**
func TestSecurityRuleRegisterDetects(t *testing.T) {
	const file = secregPackage + "/x.go"
	src := secregSource{
		tests: map[string]bool{"TestA": true, "FuzzB": true},
		readFile: func(rel string) (string, error) {
			if rel == file {
				return "alpha beta alpha\n", nil
			}
			return "", os.ErrNotExist
		},
	}
	good := func() secregDocument {
		doc := secregDocument{Package: secregPackage, Entries: []secregEntry{{
			ID: "x-rule", Criteria: []string{secregRequired[0]}, Tests: []string{"TestA", "FuzzB"},
			File: file, Old: "beta", New: "gamma",
		}}}
		for _, c := range secregRequired[1:] {
			doc.Exclusions = append(doc.Exclusions, secregExclusion{Criterion: c, Reason: "Restates a default."})
		}
		return doc
	}
	if got := secregProblems(good(), src); len(got) != 0 {
		t.Fatalf("secregProblems(good) = %q, want none", got)
	}

	tests := []struct {
		name string
		edit func(*secregDocument)
		want string
	}{
		{"duplicate id", func(d *secregDocument) { d.Entries = append(d.Entries, d.Entries[0]) }, "duplicate id"},
		{"malformed id", func(d *secregDocument) { d.Entries[0].ID = "X Rule" }, "the id must be"},
		{"unknown test", func(d *secregDocument) { d.Entries[0].Tests = []string{"TestMissing"} }, "is not a top-level Test or Fuzz function"},
		{"no tests", func(d *secregDocument) { d.Entries[0].Tests = nil }, "no tests"},
		{"old text absent", func(d *secregDocument) { d.Entries[0].Old = "delta" }, "occurs 0 times"},
		{"old text twice", func(d *secregDocument) { d.Entries[0].Old = "alpha" }, "occurs 2 times"},
		{"empty old text", func(d *secregDocument) { d.Entries[0].Old = "" }, "the old text is empty"},
		{"mutation changes nothing", func(d *secregDocument) { d.Entries[0].New = "beta" }, "changes nothing"},
		{"test file as target", func(d *secregDocument) { d.Entries[0].File = secregPackage + "/x_test.go" }, "non-test .go file"},
		{"file outside the package", func(d *secregDocument) { d.Entries[0].File = "internal/capfs/x.go" }, "directly in"},
		{"unreadable file", func(d *secregDocument) { d.Entries[0].File = secregPackage + "/missing.go" }, "cannot read"},
		{"criterion outside the set", func(d *secregDocument) { d.Entries[0].Criteria = []string{"99.1"} }, "not in the required set"},
		{"uncovered criterion", func(d *secregDocument) { d.Exclusions = d.Exclusions[1:] }, secregRequired[1] + " is neither covered"},
		{"redundant exclusion", func(d *secregDocument) {
			d.Exclusions = append(d.Exclusions, secregExclusion{Criterion: secregRequired[0], Reason: "Restates a default."})
		}, "exclusion is redundant"},
		{"two-sentence reason", func(d *secregDocument) { d.Exclusions[0].Reason = "One. Two." }, "one sentence"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			doc := good()
			tc.edit(&doc)
			got := secregProblems(doc, src)
			if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.want) }) {
				t.Fatalf("secregProblems = %q, want a problem containing %q", got, tc.want)
			}
		})
	}
}

// TestSecurityRuleRegisterExport writes the register as JSON to the path given by -register.out, for
// scripts/kiro-mutation-check.py. It does nothing when the flag is empty. It refuses to export a register that
// TestSecurityRuleRegister would reject.
//
// **Validates: Requirements 22.1, 22.4**
func TestSecurityRuleRegisterExport(t *testing.T) {
	if *secregOut == "" {
		return
	}
	doc := secregDocumentValue()
	if problems := secregProblems(doc, secregRealSource(t)); len(problems) != 0 {
		t.Fatalf("the register has %d problem(s), first: %s", len(problems), problems[0])
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		t.Fatalf("encode register: %v", err)
	}
	if err := os.WriteFile(*secregOut, buf.Bytes(), 0o644); err != nil {
		t.Fatalf("write %s: %v", *secregOut, err)
	}
}
