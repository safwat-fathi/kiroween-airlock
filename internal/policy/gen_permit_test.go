package policy

// Shared rapid generators for permit.toml documents (Requirements 4.6, 21.1).
//
// A generator draws a gpDoc, a model of one document in the wire schema of Parse's doc comment, and renders it to
// TOML. Every rendered document is meant to be accepted by Parse: patterns are in Canonical_Form, names, hosts,
// route prefixes and Credential_References follow the schema, and limits lie within limitTable's ranges. A Parse
// rejection of a generated document is a generator or parser bug; gpMustParse reports it with the document.
//
//   - genPermitDoc covers both phases, both canary actions and the unset action, exact and wildcard canaries,
//     package-output names, general and per-phase Connect_Hosts, registries with one or more routes (some with
//     GitHub_Archive_Host upstreams), providers with and without an auth scheme, Agent_Names, MCP servers with empty
//     and non-empty tool allowlists and optional credentials, both Credential_Reference forms, and limits that are
//     missing, present, or at the ends of their ranges.
//   - genPermitDocProtected does the same and adds the Writable_Patterns .git, .git/**, ** or .airlock, to attack
//     the built-in protections (Requirement 21.1).
//   - genPermitDocAny draws from both; genPermit parses it into a Permit.
//
// Each gpGenerated carries a gpFeatureSet computed from the model, so a property can count what it reached and fail
// on zero (Requirements 21.10, 22.7):
//
//	var seen gpFeatureCounts
//	rapid.Check(t, func(t *rapid.T) {
//		g := genPermitDocAny().Draw(t, "permit")
//		p := gpMustParse(t, g.Doc)
//		...
//		seen.add(g.Features)
//	})
//	seen.requireReached(t, gpFeatGitHubArchiveUpstream)
//
// Mutators turn a model into a document the parser must reject, or put a chosen value in a chosen position:
// gpSpliceUnknownKey and gpSpliceWrongType (any table, any nesting level, with the expected Key_Path),
// gpWithBadCredential (any credential field) and gpWithHost (any host position).

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// gpFeature is one thing a generated document can contain.
type gpFeature int

const (
	gpFeatPkgInstall            gpFeature = iota // a [phases."pkg:install"] table
	gpFeatAgentCode                              // a [phases."agent:code"] table
	gpFeatCanaryKill                             // canary_action = "kill"
	gpFeatCanaryAlert                            // canary_action = "alert"
	gpFeatCanaryUnset                            // a phase table without canary_action
	gpFeatExactCanary                            // a canary pattern without '*'
	gpFeatWildcardCanary                         // a canary pattern with '*'
	gpFeatWritable                               // a Writable_Pattern
	gpFeatDeny                                   // a Deny_Pattern
	gpFeatNonASCIIPattern                        // a pattern with a non-ASCII byte
	gpFeatPackageOutputs                         // a package-output name
	gpFeatGeneralConnect                         // an [egress] Connect_Host
	gpFeatPhaseConnect                           // a per-phase Connect_Host
	gpFeatAgents                                 // an Agent_Name
	gpFeatRegistry                               // a registry
	gpFeatMultiRouteRegistry                     // a registry with more than one route
	gpFeatRegistryCredential                     // a registry with a credential
	gpFeatGitHubArchiveUpstream                  // a registry route upstream on api.github.com or codeload.github.com
	gpFeatProvider                               // a provider
	gpFeatProviderAuthScheme                     // a provider with a non-empty auth_scheme
	gpFeatProviderNoAuthScheme                   // a provider with auth_scheme omitted or ""
	gpFeatMCPTools                               // an MCP server with a non-empty tool allowlist
	gpFeatMCPEmptyTools                          // an MCP server with an empty or omitted tool allowlist
	gpFeatMCPCredential                          // an MCP server with a credential
	gpFeatMCPQuery                               // an MCP URL with a query or fragment
	gpFeatURLPort                                // an upstream or MCP URL with a port
	gpFeatKeychainCredential                     // a keychain:airlock-... Credential_Reference
	gpFeatEnvCredential                          // an env:AIRLOCK_... Credential_Reference
	gpFeatLimitPresent                           // a phase sets a limit
	gpFeatLimitMissing                           // a phase table leaves a limit unset
	gpFeatLimitAtMin                             // a limit at the minimum of its range
	gpFeatLimitAtMax                             // a limit at the maximum of its range
	gpFeatWritableGit                            // Writable_Pattern ".git"
	gpFeatWritableGitAll                         // Writable_Pattern ".git/**"
	gpFeatWritableAll                            // Writable_Pattern "**"
	gpFeatWritableAirlock                        // Writable_Pattern ".airlock"

	numGPFeatures
)

var gpFeatureNames = [numGPFeatures]string{
	gpFeatPkgInstall:            "pkg:install phase",
	gpFeatAgentCode:             "agent:code phase",
	gpFeatCanaryKill:            "canary_action kill",
	gpFeatCanaryAlert:           "canary_action alert",
	gpFeatCanaryUnset:           "canary_action unset",
	gpFeatExactCanary:           "exact canary",
	gpFeatWildcardCanary:        "wildcard canary",
	gpFeatWritable:              "writable pattern",
	gpFeatDeny:                  "deny pattern",
	gpFeatNonASCIIPattern:       "non-ASCII pattern",
	gpFeatPackageOutputs:        "package-output name",
	gpFeatGeneralConnect:        "general Connect_Host",
	gpFeatPhaseConnect:          "per-phase Connect_Host",
	gpFeatAgents:                "Agent_Name",
	gpFeatRegistry:              "registry",
	gpFeatMultiRouteRegistry:    "registry with several routes",
	gpFeatRegistryCredential:    "registry credential",
	gpFeatGitHubArchiveUpstream: "GitHub_Archive_Host registry upstream",
	gpFeatProvider:              "provider",
	gpFeatProviderAuthScheme:    "provider with auth scheme",
	gpFeatProviderNoAuthScheme:  "provider without auth scheme",
	gpFeatMCPTools:              "MCP server with tools",
	gpFeatMCPEmptyTools:         "MCP server with empty tools",
	gpFeatMCPCredential:         "MCP credential",
	gpFeatMCPQuery:              "MCP URL with query or fragment",
	gpFeatURLPort:               "URL with port",
	gpFeatKeychainCredential:    "keychain credential",
	gpFeatEnvCredential:         "env credential",
	gpFeatLimitPresent:          "limit present",
	gpFeatLimitMissing:          "limit missing",
	gpFeatLimitAtMin:            "limit at minimum",
	gpFeatLimitAtMax:            "limit at maximum",
	gpFeatWritableGit:           "writable .git",
	gpFeatWritableGitAll:        "writable .git/**",
	gpFeatWritableAll:           "writable **",
	gpFeatWritableAirlock:       "writable .airlock",
}

func (f gpFeature) String() string {
	if f < 0 || f >= numGPFeatures {
		return "invalid-feature"
	}
	return gpFeatureNames[f]
}

// gpProtectFeatures are reached only by genPermitDocProtected (or by chance through a wildcard).
var gpProtectFeatures = []gpFeature{gpFeatWritableGit, gpFeatWritableGitAll, gpFeatWritableAll, gpFeatWritableAirlock}

// gpBaseFeatures are every feature genPermitDoc must reach in one run.
func gpBaseFeatures() []gpFeature {
	var out []gpFeature
	for f := range numGPFeatures {
		if !slices.Contains(gpProtectFeatures, f) {
			out = append(out, f)
		}
	}
	return out
}

// gpFeatureSet records which features one document contains.
type gpFeatureSet [numGPFeatures]bool

func (s *gpFeatureSet) set(f gpFeature) { s[f] = true }

func (s gpFeatureSet) has(f gpFeature) bool { return s[f] }

// gpFeatureCounts counts documents per feature across one rapid.Check run.
type gpFeatureCounts [numGPFeatures]int

func (c *gpFeatureCounts) add(s gpFeatureSet) {
	for f, ok := range s {
		if ok {
			c[f]++
		}
	}
}

// requireReached fails t for each listed feature (every feature if none are listed) that no document contained.
func (c *gpFeatureCounts) requireReached(t testing.TB, feats ...gpFeature) {
	t.Helper()
	if len(feats) == 0 {
		for f := range numGPFeatures {
			feats = append(feats, f)
		}
	}
	for _, f := range feats {
		if c[f] == 0 {
			t.Errorf("no generated permit document contained a %v", f)
		}
	}
}

// Model of one permit document. A nil slice or pointer omits the key; a non-nil empty slice writes "key = []".

// gpURL is an https URL in parts, so a mutator can replace the host and keep the rest.
type gpURL struct {
	Host string
	Port string // "" for none
	Path string // "" or starting with "/"
	Tail string // "" or a query and/or fragment (MCP URLs only)
}

func (u gpURL) String() string {
	s := "https://" + u.Host
	if u.Port != "" {
		s += ":" + u.Port
	}
	return s + u.Path + u.Tail
}

type gpRoute struct {
	Prefix   string
	Upstream gpURL
}

type gpRegistry struct {
	Name       string
	Credential *string
	Routes     []gpRoute
}

type gpProvider struct {
	Name       string
	Prefix     string
	Upstream   gpURL
	AuthHeader string
	AuthScheme *string
	Credential *string // required by the schema; nil only after a deliberate mutation
}

type gpMCP struct {
	Name       string
	URL        gpURL
	Tools      []string
	Credential *string
}

// gpLimits holds one optional value per limitTable row.
type gpLimits [numLimitFields]*int64

type gpPhase struct {
	Name         string
	Writable     []string
	Deny         []string
	Canaries     []string
	CanaryAction *string
	ConnectHosts []string
	Limits       *gpLimits // nil: no limits table; non-nil with all nil: an empty limits table
}

type gpDoc struct {
	PackageOutputs []string
	EgressHeader   bool // write [egress] even when it has no keys
	ConnectHosts   []string
	Agents         []string
	Registries     []gpRegistry
	Providers      []gpProvider
	MCP            []gpMCP
	Phases         []gpPhase // at most one per phase name, in document order
	LiteralStrings bool      // write strings as TOML literal strings where possible
	IntStyle       int       // 0 decimal, 1 with underscores, 2 hexadecimal
}

// gpGenerated is one generated document: the bytes, the model they were rendered from, and its features.
type gpGenerated struct {
	Doc      []byte
	Model    gpDoc
	Features gpFeatureSet
}

func gpBuild(d gpDoc) gpGenerated {
	return gpGenerated{Doc: d.render(), Model: d, Features: d.features()}
}

func gpClonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func gpPtr[T any](v T) *T { return &v }

func (d gpDoc) clone() gpDoc {
	c := d
	c.PackageOutputs = slices.Clone(d.PackageOutputs)
	c.ConnectHosts = slices.Clone(d.ConnectHosts)
	c.Agents = slices.Clone(d.Agents)
	c.Registries = cloneEach(d.Registries, func(r gpRegistry) gpRegistry {
		r.Credential = gpClonePtr(r.Credential)
		r.Routes = slices.Clone(r.Routes)
		return r
	})
	c.Providers = cloneEach(d.Providers, func(p gpProvider) gpProvider {
		p.AuthScheme = gpClonePtr(p.AuthScheme)
		p.Credential = gpClonePtr(p.Credential)
		return p
	})
	c.MCP = cloneEach(d.MCP, func(m gpMCP) gpMCP {
		m.Tools = slices.Clone(m.Tools)
		m.Credential = gpClonePtr(m.Credential)
		return m
	})
	c.Phases = cloneEach(d.Phases, func(p gpPhase) gpPhase {
		p.Writable = slices.Clone(p.Writable)
		p.Deny = slices.Clone(p.Deny)
		p.Canaries = slices.Clone(p.Canaries)
		p.CanaryAction = gpClonePtr(p.CanaryAction)
		p.ConnectHosts = slices.Clone(p.ConnectHosts)
		if p.Limits != nil {
			l := *p.Limits
			for f := range l {
				l[f] = gpClonePtr(l[f])
			}
			p.Limits = &l
		}
		return p
	})
	return c
}

// features computes the gpFeatureSet of d from the model alone.
func (d gpDoc) features() gpFeatureSet {
	var s gpFeatureSet
	cred := func(c *string) bool {
		switch {
		case c == nil:
			return false
		case strings.HasPrefix(*c, "keychain:"):
			s.set(gpFeatKeychainCredential)
		case strings.HasPrefix(*c, "env:"):
			s.set(gpFeatEnvCredential)
		}
		return true
	}
	if len(d.PackageOutputs) > 0 {
		s.set(gpFeatPackageOutputs)
	}
	if len(d.ConnectHosts) > 0 {
		s.set(gpFeatGeneralConnect)
	}
	if len(d.Agents) > 0 {
		s.set(gpFeatAgents)
	}
	for _, r := range d.Registries {
		s.set(gpFeatRegistry)
		if len(r.Routes) > 1 {
			s.set(gpFeatMultiRouteRegistry)
		}
		if cred(r.Credential) {
			s.set(gpFeatRegistryCredential)
		}
		for _, rt := range r.Routes {
			if rt.Upstream.Host == gitHubAPIHost || rt.Upstream.Host == gitHubCodeloadHost {
				s.set(gpFeatGitHubArchiveUpstream)
			}
			if rt.Upstream.Port != "" {
				s.set(gpFeatURLPort)
			}
		}
	}
	for _, p := range d.Providers {
		s.set(gpFeatProvider)
		if p.AuthScheme != nil && *p.AuthScheme != "" {
			s.set(gpFeatProviderAuthScheme)
		} else {
			s.set(gpFeatProviderNoAuthScheme)
		}
		cred(p.Credential)
		if p.Upstream.Port != "" {
			s.set(gpFeatURLPort)
		}
	}
	for _, m := range d.MCP {
		if len(m.Tools) > 0 {
			s.set(gpFeatMCPTools)
		} else {
			s.set(gpFeatMCPEmptyTools)
		}
		if cred(m.Credential) {
			s.set(gpFeatMCPCredential)
		}
		if m.URL.Tail != "" {
			s.set(gpFeatMCPQuery)
		}
		if m.URL.Port != "" {
			s.set(gpFeatURLPort)
		}
	}
	for _, ph := range d.Phases {
		switch ph.Name {
		case namePkgInstall:
			s.set(gpFeatPkgInstall)
		case nameAgentCode:
			s.set(gpFeatAgentCode)
		}
		switch {
		case ph.CanaryAction == nil:
			s.set(gpFeatCanaryUnset)
		case *ph.CanaryAction == "kill":
			s.set(gpFeatCanaryKill)
		case *ph.CanaryAction == "alert":
			s.set(gpFeatCanaryAlert)
		}
		for _, w := range ph.Writable {
			s.set(gpFeatWritable)
			switch w {
			case ".git":
				s.set(gpFeatWritableGit)
			case ".git/**":
				s.set(gpFeatWritableGitAll)
			case "**":
				s.set(gpFeatWritableAll)
			case ".airlock":
				s.set(gpFeatWritableAirlock)
			}
		}
		if len(ph.Deny) > 0 {
			s.set(gpFeatDeny)
		}
		for _, c := range ph.Canaries {
			if strings.Contains(c, "*") {
				s.set(gpFeatWildcardCanary)
			} else {
				s.set(gpFeatExactCanary)
			}
		}
		for _, list := range [][]string{ph.Writable, ph.Deny, ph.Canaries} {
			for _, p := range list {
				if hasNonASCII(p) {
					s.set(gpFeatNonASCIIPattern)
				}
			}
		}
		if len(ph.ConnectHosts) > 0 {
			s.set(gpFeatPhaseConnect)
		}
		for f := range numLimitFields {
			if ph.Limits == nil || ph.Limits[f] == nil {
				s.set(gpFeatLimitMissing)
				continue
			}
			s.set(gpFeatLimitPresent)
			switch v := *ph.Limits[f]; v {
			case limitTable[f].min:
				s.set(gpFeatLimitAtMin)
			case limitTable[f].max:
				s.set(gpFeatLimitAtMax)
			}
		}
	}
	return s
}

// Rendering. A document renders to a list of tables first, so the splice mutators can work at any nesting level.

// gpValKind is the TOML type of a value the model writes.
type gpValKind int

const (
	gpValString  gpValKind = iota + 1 // a string
	gpValStrings                      // an array of strings
	gpValInt                          // an integer
)

// gpTableKind names each kind of table a document can hold.
type gpTableKind int

const (
	gpTableRoot gpTableKind = iota
	gpTableEgress
	gpTableRegistry
	gpTableRoute
	gpTableProvider
	gpTableMCP
	gpTablePhase
	gpTableLimits

	numGPTableKinds
)

var gpTableKindNames = [numGPTableKinds]string{"root", "egress", "registry", "route", "provider", "mcp", "phase", "limits"}

func (k gpTableKind) String() string {
	if k < 0 || k >= numGPTableKinds {
		return "invalid-table"
	}
	return gpTableKindNames[k]
}

type gpKV struct {
	Key  string
	Raw  string // TOML value text
	Kind gpValKind
}

type gpTable struct {
	Kind   gpTableKind
	Header string   // "" for the root table
	Path   []string // key parts of the table, as Parse reports them in a Key_Path
	KVs    []gpKV
}

// str renders s as a TOML literal string when LiteralStrings is set and s allows it, else as a basic string.
func (d gpDoc) str(s string) string {
	if d.LiteralStrings && !strings.ContainsFunc(s, func(r rune) bool { return r == '\'' || r < 0x20 || r == 0x7f }) {
		return "'" + s + "'"
	}
	return gpBasicString(s)
}

// gpBasicString renders s as a TOML basic string, escaping '"', '\' and control characters.
func gpBasicString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func (d gpDoc) strs(list []string) string {
	parts := make([]string, len(list))
	for i, s := range list {
		parts[i] = d.str(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func (d gpDoc) int(v int64) string {
	switch {
	case d.IntStyle == 1 && v >= 0:
		digits := strconv.FormatInt(v, 10)
		var b strings.Builder
		for i, c := range digits {
			if i > 0 && (len(digits)-i)%3 == 0 {
				b.WriteByte('_')
			}
			b.WriteRune(c)
		}
		return b.String()
	case d.IntStyle == 2 && v >= 0:
		return "0x" + strconv.FormatInt(v, 16)
	default:
		return strconv.FormatInt(v, 10)
	}
}

// gpKey renders a key bare when TOML allows it, else quoted.
func gpKey(k string) string {
	if k != "" && !strings.ContainsFunc(k, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-')
	}) {
		return k
	}
	return gpBasicString(k)
}

func (d gpDoc) tables() []gpTable {
	var ts []gpTable
	addStr := func(kvs []gpKV, k, v string) []gpKV { return append(kvs, gpKV{k, d.str(v), gpValString}) }
	addOptStr := func(kvs []gpKV, k string, v *string) []gpKV {
		if v == nil {
			return kvs
		}
		return addStr(kvs, k, *v)
	}
	addStrs := func(kvs []gpKV, k string, v []string) []gpKV {
		if v == nil {
			return kvs
		}
		return append(kvs, gpKV{k, d.strs(v), gpValStrings})
	}

	ts = append(ts, gpTable{Kind: gpTableRoot, KVs: addStrs(nil, "package_outputs", d.PackageOutputs)})

	egress := addStrs(addStrs(nil, "connect_hosts", d.ConnectHosts), "agents", d.Agents)
	if len(egress) > 0 || d.EgressHeader {
		ts = append(ts, gpTable{Kind: gpTableEgress, Header: "[egress]", Path: []string{"egress"}, KVs: egress})
	}
	for _, r := range d.Registries {
		kvs := addOptStr(addStr(nil, "name", r.Name), "credential", r.Credential)
		ts = append(ts, gpTable{Kind: gpTableRegistry, Header: "[[egress.registries]]", Path: []string{"egress", "registries"}, KVs: kvs})
		for _, rt := range r.Routes {
			kvs := addStr(addStr(nil, "prefix", rt.Prefix), "upstream", rt.Upstream.String())
			ts = append(ts, gpTable{Kind: gpTableRoute, Header: "[[egress.registries.routes]]", Path: []string{"egress", "registries", "routes"}, KVs: kvs})
		}
	}
	for _, p := range d.Providers {
		kvs := addStr(nil, "name", p.Name)
		kvs = addStr(kvs, "prefix", p.Prefix)
		kvs = addStr(kvs, "upstream", p.Upstream.String())
		kvs = addStr(kvs, "auth_header", p.AuthHeader)
		kvs = addOptStr(kvs, "auth_scheme", p.AuthScheme)
		kvs = addOptStr(kvs, "credential", p.Credential)
		ts = append(ts, gpTable{Kind: gpTableProvider, Header: "[[egress.providers]]", Path: []string{"egress", "providers"}, KVs: kvs})
	}
	for _, m := range d.MCP {
		kvs := addStr(addStr(nil, "name", m.Name), "url", m.URL.String())
		kvs = addOptStr(addStrs(kvs, "tools", m.Tools), "credential", m.Credential)
		ts = append(ts, gpTable{Kind: gpTableMCP, Header: "[[mcp]]", Path: []string{"mcp"}, KVs: kvs})
	}
	for _, ph := range d.Phases {
		kvs := addStrs(nil, "writable", ph.Writable)
		kvs = addStrs(kvs, "deny", ph.Deny)
		kvs = addStrs(kvs, "canaries", ph.Canaries)
		kvs = addOptStr(kvs, "canary_action", ph.CanaryAction)
		kvs = addStrs(kvs, "connect_hosts", ph.ConnectHosts)
		name := gpBasicString(ph.Name)
		ts = append(ts, gpTable{Kind: gpTablePhase, Header: "[phases." + name + "]", Path: []string{"phases", ph.Name}, KVs: kvs})
		if ph.Limits == nil {
			continue
		}
		var lkvs []gpKV
		for f, v := range ph.Limits {
			if v != nil {
				lkvs = append(lkvs, gpKV{limitTable[f].key, d.int(*v), gpValInt})
			}
		}
		ts = append(ts, gpTable{Kind: gpTableLimits, Header: "[phases." + name + ".limits]", Path: []string{"phases", ph.Name, "limits"}, KVs: lkvs})
	}
	return ts
}

func gpRender(ts []gpTable) []byte {
	var b strings.Builder
	for _, tb := range ts {
		if tb.Header != "" {
			if b.Len() > 0 {
				b.WriteByte('\n')
			}
			b.WriteString(tb.Header)
			b.WriteByte('\n')
		}
		for _, kv := range tb.KVs {
			b.WriteString(gpKey(kv.Key))
			b.WriteString(" = ")
			b.WriteString(kv.Raw)
			b.WriteByte('\n')
		}
	}
	return []byte(b.String())
}

func (d gpDoc) render() []byte { return gpRender(d.tables()) }

// gpFatalfer is the part of *testing.T and *rapid.T that gpMustParse needs.
type gpFatalfer interface {
	Fatalf(format string, args ...any)
}

// gpMustParse parses a generated document and fails t with the error and the whole document if Parse rejects it.
func gpMustParse(t gpFatalfer, doc []byte) Permit {
	p, err := Parse(doc)
	if err != nil {
		t.Fatalf("Parse rejected a generated permit document; this is a generator or parser bug: %v\n--- document (%d bytes) ---\n%s--- end ---",
			err, len(doc), doc)
	}
	return p
}

// Generators.

// genPermitDoc generates documents Parse accepts, covering every feature except the gpProtectFeatures.
func genPermitDoc() *rapid.Generator[gpGenerated] {
	return rapid.Custom(func(t *rapid.T) gpGenerated { return gpBuild(gpDrawDoc(t, false)) })
}

// genPermitDocProtected generates documents like genPermitDoc in which at least one phase has one or more of the
// Writable_Patterns .git, .git/**, ** and .airlock.
func genPermitDocProtected() *rapid.Generator[gpGenerated] {
	return rapid.Custom(func(t *rapid.T) gpGenerated { return gpBuild(gpDrawDoc(t, true)) })
}

// genPermitDocAny draws from genPermitDoc and genPermitDocProtected.
func genPermitDocAny() *rapid.Generator[gpGenerated] {
	return rapid.OneOf(genPermitDoc(), genPermitDocProtected())
}

// genPermit generates Permits parsed from genPermitDocAny. A Parse rejection fails the test with the document.
func genPermit() *rapid.Generator[Permit] {
	return rapid.Custom(func(t *rapid.T) Permit {
		return gpMustParse(t, genPermitDocAny().Draw(t, "permitDoc").Doc)
	})
}

var gpPhaseNames = []string{namePkgInstall, nameAgentCode}

func gpDrawDoc(t *rapid.T, protected bool) gpDoc {
	var d gpDoc
	d.LiteralStrings = rapid.Bool().Draw(t, "literalStrings")
	d.IntStyle = rapid.IntRange(0, 2).Draw(t, "intStyle")
	if rapid.Bool().Draw(t, "packageOutputs?") {
		d.PackageOutputs = gpDrawPackageOutputs(t)
	}
	d.EgressHeader = rapid.Bool().Draw(t, "egressHeader")
	if rapid.Bool().Draw(t, "connectHosts?") {
		d.ConnectHosts = gpDrawHostList(t)
	}
	if rapid.Bool().Draw(t, "agents?") {
		d.Agents = gpNonNil(gpDrawNames(t, "agents", 0, 3))
	}
	d.Registries = gpDrawRegistries(t)
	d.Providers = gpDrawProviders(t)
	d.MCP = gpDrawMCPServers(t)
	names := slices.Clone(gpPhaseNames)
	if rapid.Bool().Draw(t, "swapPhases") {
		slices.Reverse(names)
	}
	for _, n := range names {
		if rapid.Bool().Draw(t, "phase?") {
			d.Phases = append(d.Phases, gpDrawPhase(t, n))
		}
	}
	if protected {
		gpAddProtected(t, &d)
	}
	return d
}

func gpNonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Names.

var gpNamePool = []string{"npm", "pypi", "packagist", "anthropic", "openai", "claude", "opencode", "docs", "a", "0", "x-1", "mirror-2", "a-", "9-"}

// gpDrawName draws a name matching ^[a-z0-9][a-z0-9-]{0,62}$, sometimes the full 63 bytes.
func gpDrawName(t *rapid.T) string {
	switch k := rapid.IntRange(0, 9).Draw(t, "nameKind"); {
	case k < 6:
		return rapid.SampledFrom(gpNamePool).Draw(t, "name")
	case k < 9:
		return rapid.StringMatching(`[a-z0-9][a-z0-9-]{0,15}`).Draw(t, "name")
	default:
		return rapid.StringMatching(`[a-z0-9][a-z0-9-]{62}`).Draw(t, "name")
	}
}

// gpDrawNames draws minN to maxN distinct names.
func gpDrawNames(t *rapid.T, label string, minN, maxN int) []string {
	return rapid.SliceOfNDistinct(rapid.Custom(gpDrawName), minN, maxN, rapid.ID[string]).Draw(t, label)
}

// gpFreshName returns a name matching the entry-name grammar that is not in used.
func gpFreshName(used []string) string {
	for i := 0; ; i++ {
		n := "gp-added"
		if i > 0 {
			n += "-" + strconv.Itoa(i)
		}
		if !slices.Contains(used, n) {
			return n
		}
	}
}

// Hosts and URLs.

var (
	gpLabelPool = []string{"registry", "api", "mcp", "proxy", "cdn", "a", "x1", "files", "0x7f", "1a", "xn--bcher-kva", "github"}
	gpTLDs      = []string{"com", "org", "io", "dev", "test", "example", "net", "co"}
	gpPorts     = []string{"443", "8443", "1", "65535"}
	gpURLPaths  = []string{"/", "", "/v1/", "/simple/", "/repo/packages/", "/a.b_c-d/~x/"}
	gpMCPTails  = []string{"?team=core", "#tools", "?a=1&b=2#frag"}
)

func gpDrawLabel(t *rapid.T) string {
	switch k := rapid.IntRange(0, 9).Draw(t, "labelKind"); {
	case k < 6:
		return rapid.SampledFrom(gpLabelPool).Draw(t, "label")
	case k < 9:
		return rapid.StringMatching(`[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?`).Draw(t, "label")
	default:
		return rapid.StringMatching(`[a-z0-9][a-z0-9-]{61}[a-z0-9]`).Draw(t, "label")
	}
}

// gpDrawHost draws a lowercase LDH host that is not an IP literal and not github.com or under it. One in ten is
// exactly 253 bytes, the longest accepted.
func gpDrawHost(t *rapid.T) string {
	var host string
	if rapid.IntRange(0, 9).Draw(t, "hostKind") == 9 {
		l63 := rapid.StringMatching(`[a-z0-9][a-z0-9-]{61}[a-z0-9]`)
		host = l63.Draw(t, "l1") + "." + l63.Draw(t, "l2") + "." + l63.Draw(t, "l3") + "." +
			rapid.StringMatching(`[a-z0-9][a-z0-9-]{55}[a-z0-9]`).Draw(t, "l4") + ".com"
	} else {
		n := rapid.IntRange(1, 3).Draw(t, "labels")
		labels := make([]string, 0, n+1)
		for range n {
			labels = append(labels, gpDrawLabel(t))
		}
		host = strings.Join(append(labels, rapid.SampledFrom(gpTLDs).Draw(t, "tld")), ".")
	}
	// The top-level label is never numeric, so the host is not an IP literal. Move github.com and its subdomains to
	// github.org; the length is unchanged.
	if host == "github.com" || strings.HasSuffix(host, ".github.com") {
		host = strings.TrimSuffix(host, "com") + "org"
	}
	return host
}

func gpDrawHostList(t *rapid.T) []string {
	n := rapid.IntRange(0, 3).Draw(t, "hosts")
	out := make([]string, 0, n)
	for range n {
		out = append(out, gpDrawHost(t))
	}
	return out
}

func gpDrawURL(t *rapid.T, host string, mcp bool) gpURL {
	u := gpURL{Host: host, Path: rapid.SampledFrom(gpURLPaths).Draw(t, "urlPath")}
	if rapid.Bool().Draw(t, "port?") {
		u.Port = rapid.SampledFrom(gpPorts).Draw(t, "port")
	}
	if mcp && rapid.Bool().Draw(t, "tail?") {
		u.Tail = rapid.SampledFrom(gpMCPTails).Draw(t, "tail")
	}
	return u
}

// Credentials.

var (
	gpKeychainRunes = []rune("abcdefghijklmnopqrstuvwxyz0123456789-")
	gpEnvRunes      = []rune("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")
	gpCredLens      = []int{1, 2, 8, 16, 63, 64}
)

// gpDrawCredential draws a Credential_Reference of either form, with tails of 1 to 64 bytes.
func gpDrawCredential(t *rapid.T) string {
	n := rapid.SampledFrom(gpCredLens).Draw(t, "credLen")
	if rapid.Bool().Draw(t, "keychain?") {
		return "keychain:airlock-" + rapid.StringOfN(rapid.RuneFrom(gpKeychainRunes), n, n, -1).Draw(t, "credTail")
	}
	return "env:AIRLOCK_" + rapid.StringOfN(rapid.RuneFrom(gpEnvRunes), n, n, -1).Draw(t, "credTail")
}

func gpDrawOptCredential(t *rapid.T) *string {
	if rapid.Bool().Draw(t, "credential?") {
		return gpPtr(gpDrawCredential(t))
	}
	return nil
}

// gpBadCredentialForms each turn a distinctive marker into a value that is not a Credential_Reference.
var gpBadCredentialForms = []func(marker string) string{
	func(m string) string { return "keychain:airlock-" + m + "_" },                     // '_' outside [a-z0-9-]
	func(m string) string { return "keychain:" + m },                                   // missing airlock-
	func(m string) string { return "env:AIRLOCK_" + m },                                // lowercase tail
	func(m string) string { return "env:" + strings.ToUpper(m) },                       // missing AIRLOCK_
	func(m string) string { return "keychain:airlock-" + m + strings.Repeat("x", 64) }, // tail over 64 bytes
	func(m string) string { return m },                                                 // bare value
	func(m string) string { return "KEYCHAIN:airlock-" + m },                           // wrong case
	func(m string) string { return " keychain:airlock-" + m },                          // leading space
	func(m string) string { return "keychain:airlock-" + m + "\n" },                    // control character
	func(m string) string { return "env:AIRLOCK_" + strings.ToUpper(m) + "é" },         // non-ASCII
}

// gpDrawBadCredential draws a value that is not a Credential_Reference. Every value contains a random 12 to 16 byte
// marker, so a test can tell whether the value leaked into an error.
func gpDrawBadCredential(t *rapid.T) string {
	marker := rapid.StringOfN(rapid.RuneFrom([]rune("abcdefghijklmnopqrstuvwxyz0123456789")), 12, 16, -1).Draw(t, "marker")
	return gpBadCredentialForms[rapid.IntRange(0, len(gpBadCredentialForms)-1).Draw(t, "badForm")](marker)
}

// Patterns and names on paths.

var (
	gpPackageOutputPool = []string{"node_modules", "vendor", ".venv", "site-packages", "bower_components", "__pypackages__"}
	gpWritablePool      = []string{"node_modules/**", "vendor/**", "dist/**", "**/*.pyc", "src/*.js", "build", "**/node_modules/**"}
	gpDenyPool          = []string{"src/**", "*.lock", "package.json", "**/.npmrc", ".github/**", ".gitignore"}
	gpExactCanaryPool   = []string{".env", "config/.env.local", ".npmrc", "secrets.json"}
	gpWildCanaryPool    = []string{"**/.env", "**/.env.*", ".env.*", "*.pem", "secrets/**", "**/id_rsa*", "config/*/credentials"}
	gpProtectedPatterns = []string{".git", ".git/**", "**", ".airlock"}
	gpProtectedExtras   = []string{"**/.git", ".git/hooks/*", ".airlock/**", "**/*", "*"}
)

// gpDrawPackageOutputs draws one to three package-output names, sometimes with a duplicate (the parser drops it).
func gpDrawPackageOutputs(t *rapid.T) []string {
	n := rapid.IntRange(0, 3).Draw(t, "packageOutputs")
	out := make([]string, 0, n+1)
	for range n {
		out = append(out, gpDrawPackageOutput(t))
	}
	if n > 0 && rapid.Bool().Draw(t, "duplicate?") {
		out = append(out, out[0])
	}
	return out
}

// gpDrawPackageOutput draws a single canonical component that is not "*"-bearing, .git or .airlock.
func gpDrawPackageOutput(t *rapid.T) string {
	var raw string
	switch rapid.IntRange(0, 2).Draw(t, "pkgOutKind") {
	case 0:
		return rapid.SampledFrom(gpPackageOutputPool).Draw(t, "pkgOut")
	case 1:
		raw = drawComponent(t)
	default:
		raw = rapid.SampledFrom(lookalikeNames).Draw(t, "pkgOut")
	}
	c, err := Canonical(raw)
	if err != nil || strings.ContainsAny(c, "/*") || c == ".git" || c == ".airlock" {
		return gpPackageOutputPool[0]
	}
	return c
}

// gpCanonicalPath draws a path of one of shapes and returns its Canonical_Form, or "" if Canonical rejects it.
func gpCanonicalPath(t *rapid.T, shapes []pathShape) string {
	raw := genPathOfShape(rapid.SampledFrom(shapes).Draw(t, "shape")).Draw(t, "path")
	c, err := Canonical(raw)
	if err != nil {
		return ""
	}
	return c
}

// gpWildcard returns canon with some components replaced by "**" or "*" or given inserted '*'s, keeping within the
// pattern bounds. It always adds at least one '*'. If the result is not in Canonical_Form it returns canon.
func gpWildcard(t *rapid.T, canon string) string {
	comps := strings.Split(canon, "/")
	doublestars, wild := 0, false
	for i, c := range comps {
		switch rapid.IntRange(0, 4).Draw(t, "wildKind") {
		case 1:
			if doublestars < maxPatternDoublestars {
				comps[i] = "**"
				doublestars++
				wild = true
			}
		case 2:
			comps[i] = "*"
			wild = true
		case 3:
			// Insert 1 to 3 stars at distinct rune boundaries, so no two are adjacent.
			offs := runeBoundaries(c)
			picks := rapid.SliceOfNDistinct(rapid.SampledFrom(offs), 1, min(3, len(offs)), rapid.ID[int]).Draw(t, "starOffsets")
			slices.Sort(picks)
			var b strings.Builder
			prev := 0
			for _, o := range picks {
				b.WriteString(c[prev:o])
				b.WriteByte('*')
				prev = o
			}
			b.WriteString(c[prev:])
			comps[i] = b.String()
			wild = true
		}
	}
	if !wild {
		comps[0] = "**"
	}
	out := strings.Join(comps, "/")
	if got, err := Canonical(out); err != nil || got != out {
		return canon
	}
	return out
}

// gpDrawPattern draws a Pattern in Canonical_Form: from pool, a canonical path of one of shapes, or such a path
// with wildcards.
func gpDrawPattern(t *rapid.T, pool []string, shapes []pathShape) string {
	k := rapid.IntRange(0, 2).Draw(t, "patternKind")
	if k == 0 {
		return rapid.SampledFrom(pool).Draw(t, "pattern")
	}
	c := gpCanonicalPath(t, shapes)
	if c == "" {
		return rapid.SampledFrom(pool).Draw(t, "pattern")
	}
	if k == 2 {
		return gpWildcard(t, c)
	}
	return c
}

func gpDrawPatternList(t *rapid.T, pool []string, shapes []pathShape) []string {
	if !rapid.Bool().Draw(t, "patterns?") {
		return nil
	}
	n := rapid.IntRange(0, 4).Draw(t, "patterns")
	out := make([]string, 0, n)
	for range n {
		out = append(out, gpDrawPattern(t, pool, shapes))
	}
	return out
}

// gpDrawCanaries draws exact canaries (canonical canary-shaped paths) and wildcard canaries.
func gpDrawCanaries(t *rapid.T) []string {
	if !rapid.Bool().Draw(t, "canaries?") {
		return nil
	}
	n := rapid.IntRange(0, 4).Draw(t, "canaries")
	out := make([]string, 0, n)
	for range n {
		exact := rapid.Bool().Draw(t, "exact?")
		fromPool := rapid.Bool().Draw(t, "canaryFromPool")
		c := ""
		if !fromPool {
			c = gpCanonicalPath(t, []pathShape{shapeCanary})
		}
		switch {
		case exact && c == "":
			c = rapid.SampledFrom(gpExactCanaryPool).Draw(t, "canary")
		case !exact && c == "":
			c = rapid.SampledFrom(gpWildCanaryPool).Draw(t, "canary")
		case !exact:
			c = gpWildcard(t, c)
		}
		out = append(out, c)
	}
	return out
}

// gpDrawLimit draws a value within limitTable's range for f, often at or next to an end or a default.
func gpDrawLimit(t *rapid.T, f limitField) int64 {
	s := &limitTable[f]
	switch rapid.IntRange(0, 6).Draw(t, "limitKind") {
	case 0:
		return s.min
	case 1:
		return s.max
	case 2:
		return s.min + 1
	case 3:
		return s.max - 1
	case 4:
		return s.defPkgInstall
	case 5:
		return s.defAgentCode
	default:
		return rapid.Int64Range(s.min, s.max).Draw(t, "limit")
	}
}

var gpCanaryActions = []string{"kill", "alert"}

func gpDrawPhase(t *rapid.T, name string) gpPhase {
	p := gpPhase{Name: name}
	p.Writable = gpDrawPatternList(t, gpWritablePool, []pathShape{shapePlain, shapeLookalike, shapeNearLimit})
	p.Deny = gpDrawPatternList(t, gpDenyPool, []pathShape{shapePlain, shapeLookalike, shapeCanary})
	p.Canaries = gpDrawCanaries(t)
	if rapid.Bool().Draw(t, "canaryAction?") {
		p.CanaryAction = gpPtr(rapid.SampledFrom(gpCanaryActions).Draw(t, "canaryAction"))
	}
	if rapid.Bool().Draw(t, "phaseConnect?") {
		p.ConnectHosts = gpDrawHostList(t)
	}
	if rapid.Bool().Draw(t, "limits?") {
		var l gpLimits
		for f := range numLimitFields {
			if !(rapid.Bool().Draw(t, "limitAbsent?") && rapid.Bool().Draw(t, "limitAbsent??")) {
				l[f] = gpPtr(gpDrawLimit(t, f))
			}
		}
		p.Limits = &l
	}
	return p
}

// gpAddProtected inserts one or more of gpProtectedPatterns (and sometimes a gpProtectedExtras entry) into the
// Writable_Patterns of one phase, adding a phase if d has none.
func gpAddProtected(t *rapid.T, d *gpDoc) {
	if len(d.Phases) == 0 {
		d.Phases = append(d.Phases, gpDrawPhase(t, rapid.SampledFrom(gpPhaseNames).Draw(t, "protectedPhase")))
	}
	ph := &d.Phases[rapid.IntRange(0, len(d.Phases)-1).Draw(t, "protectedPhaseIndex")]
	pats := rapid.SliceOfNDistinct(rapid.SampledFrom(gpProtectedPatterns), 1, len(gpProtectedPatterns), rapid.ID[string]).Draw(t, "protected")
	if rapid.Bool().Draw(t, "protectedExtra?") {
		pats = append(pats, rapid.SampledFrom(gpProtectedExtras).Draw(t, "protectedExtra"))
	}
	ph.Writable = gpNonNil(ph.Writable)
	for _, p := range pats {
		i := rapid.IntRange(0, len(ph.Writable)).Draw(t, "protectedAt")
		ph.Writable = slices.Insert(ph.Writable, i, p)
	}
}

// Entries.

var (
	gpRouteSegs      = []string{"dist", "archive", "r1", "files", "v2", "a.b", "x_y"}
	gpProviderRoots  = []string{"provider", "model", "llm", "v1", "pkgs", "mcps"}
	gpAuthHeaders    = []string{"x-api-key", "authorization", "api-key", "a", "a" + strings.Repeat("b", 63)}
	gpAuthSchemes    = []string{"Bearer", "Token", "Basic", "X" + strings.Repeat("y", 31)}
	gpGitHubArchives = []string{gitHubAPIHost, gitHubCodeloadHost}
	gpToolPool       = []string{"search", "fetch", "read_file", "list-dirs", "Tool.Name", "überprüfen", "a b", "x/y", "it's"}
)

func gpDrawRegistries(t *rapid.T) []gpRegistry {
	names := gpDrawNames(t, "registries", 0, 3)
	out := make([]gpRegistry, 0, len(names))
	for _, name := range names {
		r := gpRegistry{Name: name, Credential: gpDrawOptCredential(t)}
		n := rapid.IntRange(1, 3).Draw(t, "routes")
		segs := rapid.SliceOfNDistinct(rapid.SampledFrom(gpRouteSegs), n-1, n-1, rapid.ID[string]).Draw(t, "routeSegs")
		for j := range n {
			prefix := "/pkg/" + name + "/"
			if j > 0 {
				prefix += segs[j-1] + "/"
			}
			host := ""
			if rapid.Bool().Draw(t, "github?") && rapid.Bool().Draw(t, "github??") {
				host = rapid.SampledFrom(gpGitHubArchives).Draw(t, "githubHost")
			} else {
				host = gpDrawHost(t)
			}
			r.Routes = append(r.Routes, gpRoute{Prefix: prefix, Upstream: gpDrawURL(t, host, false)})
		}
		out = append(out, r)
	}
	return out
}

func gpDrawProviders(t *rapid.T) []gpProvider {
	names := gpDrawNames(t, "providers", 0, 2)
	out := make([]gpProvider, 0, len(names))
	for _, name := range names {
		p := gpProvider{
			Name:       name,
			Prefix:     "/" + rapid.SampledFrom(gpProviderRoots).Draw(t, "providerRoot") + "/" + name + "/",
			Upstream:   gpDrawURL(t, gpDrawHost(t), false),
			AuthHeader: rapid.SampledFrom(gpAuthHeaders).Draw(t, "authHeader"),
			Credential: gpPtr(gpDrawCredential(t)),
		}
		switch rapid.IntRange(0, 2).Draw(t, "authSchemeKind") {
		case 1:
			p.AuthScheme = gpPtr("")
		case 2:
			p.AuthScheme = gpPtr(rapid.SampledFrom(gpAuthSchemes).Draw(t, "authScheme"))
		}
		out = append(out, p)
	}
	return out
}

func gpDrawMCPServers(t *rapid.T) []gpMCP {
	names := gpDrawNames(t, "mcpServers", 0, 3)
	out := make([]gpMCP, 0, len(names))
	for _, name := range names {
		m := gpMCP{Name: name, URL: gpDrawURL(t, gpDrawHost(t), true), Credential: gpDrawOptCredential(t)}
		switch rapid.IntRange(0, 2).Draw(t, "toolsKind") {
		case 1:
			m.Tools = []string{}
		case 2:
			m.Tools = rapid.SliceOfNDistinct(rapid.SampledFrom(gpToolPool), 1, 4, rapid.ID[string]).Draw(t, "tools")
		}
		out = append(out, m)
	}
	return out
}

// Mutators. Each takes a model and returns a new document or model; the input model is not changed.

// gpSplice is a document the parser must reject, with the Key_Path of the key the mutation touched, in the form
// Parse reports it (table key parts and the key, joined by ".", phase names unquoted).
type gpSplice struct {
	Doc     []byte
	KeyPath string
	Table   gpTableKind
}

// gpUnknownKeys are never valid keys in any table. None is a case variant of a valid key: go-toml matches struct
// fields case-insensitively, so a case variant would decode as the valid key.
var (
	gpUnknownKeys = []string{"bogus", "writeable", "vm_memory_mib", "cpus", "credentials", "tool", "x-extra", "Ünknown key"}
	gpUnknownRaws = []string{"1", `"x"`, "true", "[]", `["a"]`, "1.5"}
	gpWrongRaws   = map[gpValKind][]string{
		gpValString:  {"42", "true", `["x"]`, "1.5"},
		gpValStrings: {`"x"`, "[1]", "7", "[true]"},
		gpValInt:     {`"7"`, "1.5", "true", "[1]"},
	}
)

func gpKeyPathOf(tb gpTable, key string) string {
	return strings.Join(append(slices.Clone(tb.Path), key), ".")
}

// gpSpliceUnknownKey adds an unknown key at a drawn position of a drawn table of d (the root table is always a
// candidate).
func gpSpliceUnknownKey(t *rapid.T, d gpDoc) gpSplice {
	ts := d.tables()
	i := rapid.IntRange(0, len(ts)-1).Draw(t, "spliceTable")
	key := rapid.SampledFrom(gpUnknownKeys).Draw(t, "unknownKey")
	at := rapid.IntRange(0, len(ts[i].KVs)).Draw(t, "spliceAt")
	ts[i].KVs = slices.Insert(ts[i].KVs, at, gpKV{Key: key, Raw: rapid.SampledFrom(gpUnknownRaws).Draw(t, "unknownRaw")})
	return gpSplice{Doc: gpRender(ts), KeyPath: gpKeyPathOf(ts[i], key), Table: ts[i].Kind}
}

// gpSpliceWrongType replaces the value of a drawn key of d with a value of another TOML type. It draws a table that
// writes keys, then a key in it, so small tables such as limits are reached often. If d writes no key,
// package_outputs is added first.
func gpSpliceWrongType(t *rapid.T, d gpDoc) gpSplice {
	ts := d.tables()
	withKeys := func() []int {
		var idx []int
		for i, tb := range ts {
			if len(tb.KVs) > 0 {
				idx = append(idx, i)
			}
		}
		return idx
	}
	cands := withKeys()
	if len(cands) == 0 {
		d = d.clone()
		d.PackageOutputs = []string{"vendor"}
		ts = d.tables()
		cands = withKeys()
	}
	i := rapid.SampledFrom(cands).Draw(t, "wrongTypeTable")
	kv := &ts[i].KVs[rapid.IntRange(0, len(ts[i].KVs)-1).Draw(t, "wrongTypeKey")]
	kv.Raw = rapid.SampledFrom(gpWrongRaws[kv.Kind]).Draw(t, "wrongRaw")
	return gpSplice{Doc: gpRender(ts), KeyPath: gpKeyPathOf(ts[i], kv.Key), Table: ts[i].Kind}
}

// gpBadCredential is a model with one credential field set to a value that is not a Credential_Reference.
type gpBadCredential struct {
	Model gpDoc
	Value string // the bad value
	Field string // the field as Parse names it, for example "egress.providers.credential"
}

// gpWithBadCredential puts a gpDrawBadCredential value into a drawn registry, provider or MCP credential field of
// d, set or not. If d has no entry, a provider is added.
func gpWithBadCredential(t *rapid.T, d gpDoc) gpBadCredential {
	c := d.clone()
	if len(c.Registries)+len(c.Providers)+len(c.MCP) == 0 {
		c.Providers = append(c.Providers, gpAddedProvider(c, gpURL{Host: "api.example.com", Path: "/"}))
	}
	bad := gpDrawBadCredential(t)
	i := rapid.IntRange(0, len(c.Registries)+len(c.Providers)+len(c.MCP)-1).Draw(t, "credentialField")
	var field string
	switch {
	case i < len(c.Registries):
		c.Registries[i].Credential, field = &bad, "egress.registries.credential"
	case i < len(c.Registries)+len(c.Providers):
		c.Providers[i-len(c.Registries)].Credential, field = &bad, "egress.providers.credential"
	default:
		c.MCP[i-len(c.Registries)-len(c.Providers)].Credential, field = &bad, "mcp.credential"
	}
	return gpBadCredential{Model: c, Value: bad, Field: field}
}

// gpHostKind is a position a host can take in a permit.
type gpHostKind int

const (
	gpHostConnect      gpHostKind = iota // [egress] connect_hosts
	gpHostPhaseConnect                   // [phases."<name>"] connect_hosts
	gpHostRegistry                       // a registry route upstream URL
	gpHostProvider                       // a provider upstream URL
	gpHostMCP                            // an MCP server URL

	numGPHostKinds
)

var gpHostKindNames = [numGPHostKinds]string{"connect", "phase-connect", "registry", "provider", "mcp"}

func (k gpHostKind) String() string {
	if k < 0 || k >= numGPHostKinds {
		return "invalid-host-kind"
	}
	return gpHostKindNames[k]
}

func gpEntryNames[E any](entries []E, name func(E) string) []string {
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = name(e)
	}
	return out
}

func gpAddedProvider(d gpDoc, u gpURL) gpProvider {
	name := gpFreshName(gpEntryNames(d.Providers, func(p gpProvider) string { return p.Name }))
	return gpProvider{Name: name, Prefix: "/provider/" + name + "/", Upstream: u, AuthHeader: "x-api-key",
		Credential: gpPtr("keychain:airlock-gp-added")}
}

// gpInsertHost replaces a drawn element of list with host, or inserts host at a drawn index.
func gpInsertHost(t *rapid.T, list []string, host string) []string {
	if len(list) > 0 && rapid.Bool().Draw(t, "replaceHost") {
		list[rapid.IntRange(0, len(list)-1).Draw(t, "hostIndex")] = host
		return list
	}
	return slices.Insert(gpNonNil(list), rapid.IntRange(0, len(list)).Draw(t, "hostAt"), host)
}

// gpWithHost returns a copy of d with host, verbatim, in a drawn position of kind: a Connect_Host list element or
// the host part of an upstream or MCP URL (port, path and query are kept). If d has no position of that kind, an
// entry is added. It also returns the field as Parse names it (for phase Connect_Hosts, with the phase name).
func gpWithHost(t *rapid.T, d gpDoc, kind gpHostKind, host string) (gpDoc, string) {
	c := d.clone()
	switch kind {
	case gpHostConnect:
		c.ConnectHosts = gpInsertHost(t, c.ConnectHosts, host)
		return c, "egress.connect_hosts"
	case gpHostPhaseConnect:
		if len(c.Phases) == 0 {
			c.Phases = append(c.Phases, gpPhase{Name: rapid.SampledFrom(gpPhaseNames).Draw(t, "hostPhase")})
		}
		ph := &c.Phases[rapid.IntRange(0, len(c.Phases)-1).Draw(t, "hostPhaseIndex")]
		ph.ConnectHosts = gpInsertHost(t, ph.ConnectHosts, host)
		return c, "phases." + ph.Name + ".connect_hosts"
	case gpHostRegistry:
		if len(c.Registries) == 0 {
			name := gpFreshName(nil)
			c.Registries = append(c.Registries, gpRegistry{Name: name, Routes: []gpRoute{{Prefix: "/pkg/" + name + "/", Upstream: gpURL{Host: host, Path: "/"}}}})
			return c, "egress.registries.routes.upstream"
		}
		r := &c.Registries[rapid.IntRange(0, len(c.Registries)-1).Draw(t, "hostRegistry")]
		r.Routes[rapid.IntRange(0, len(r.Routes)-1).Draw(t, "hostRoute")].Upstream.Host = host
		return c, "egress.registries.routes.upstream"
	case gpHostProvider:
		if len(c.Providers) == 0 {
			c.Providers = append(c.Providers, gpAddedProvider(c, gpURL{Host: host, Path: "/"}))
			return c, "egress.providers.upstream"
		}
		c.Providers[rapid.IntRange(0, len(c.Providers)-1).Draw(t, "hostProvider")].Upstream.Host = host
		return c, "egress.providers.upstream"
	case gpHostMCP:
		if len(c.MCP) == 0 {
			name := gpFreshName(nil)
			c.MCP = append(c.MCP, gpMCP{Name: name, URL: gpURL{Host: host, Path: "/"}})
			return c, "mcp.url"
		}
		c.MCP[rapid.IntRange(0, len(c.MCP)-1).Draw(t, "hostMCP")].URL.Host = host
		return c, "mcp.url"
	default:
		panic("gpWithHost: invalid host kind " + kind.String())
	}
}

// Sanity tests for the generators themselves.

// TestPermitGeneratorsAccepted checks that Parse accepts every generated document and that each generator reaches
// every feature it advertises in one run.
func TestPermitGeneratorsAccepted(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	cases := []struct {
		name string
		gen  *rapid.Generator[gpGenerated]
		want []gpFeature
	}{
		{"base", genPermitDoc(), gpBaseFeatures()},
		{"protected", genPermitDocProtected(), nil}, // nil: every feature
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var seen gpFeatureCounts
			rapid.Check(t, func(rt *rapid.T) {
				g := tc.gen.Draw(rt, "permit")
				gpMustParse(rt, g.Doc)
				if g.Features != g.Model.features() {
					rt.Fatalf("Features does not match the model")
				}
				seen.add(g.Features)
			})
			seen.requireReached(t, tc.want...)
			least := tc.want
			if least == nil {
				least = gpBaseFeatures()
				least = append(least, gpProtectFeatures...)
			}
			lo := slices.MinFunc(least, func(a, b gpFeature) int { return seen[a] - seen[b] })
			t.Logf("least reached feature: %v in %d documents", lo, seen[lo])
		})
	}
	t.Run("genPermit", func(t *testing.T) {
		rapid.Check(t, func(rt *rapid.T) { genPermit().Draw(rt, "permit") })
	})
}

// TestPermitGeneratorParsedContent spot-checks that the parsed Permit holds what the model says, so a generator
// that silently dropped a section would be caught.
func TestPermitGeneratorParsedContent(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		p := gpMustParse(rt, g.Doc)
		d := g.Model
		if len(p.registries) != len(d.Registries) || len(p.providers) != len(d.Providers) || len(p.mcp) != len(d.MCP) ||
			len(p.phases) != len(d.Phases) || !slices.Equal(p.agents, d.Agents) {
			rt.Fatalf("parsed Permit entry counts differ from the model\n%s", g.Doc)
		}
		for _, ph := range d.Phases {
			id, err := ParsePhase(ph.Name)
			if err != nil {
				rt.Fatalf("model has phase %q: %v", ph.Name, err)
			}
			rules := p.phases[id]
			if len(rules.writable) != len(ph.Writable) || len(rules.canaries) != len(ph.Canaries) {
				rt.Fatalf("phase %s: parsed pattern counts differ from the model\n%s", ph.Name, g.Doc)
			}
			for i, w := range ph.Writable {
				if rules.writable[i].src != w {
					rt.Fatalf("phase %s writable %d: parsed %q, model %q", ph.Name, i, rules.writable[i].src, w)
				}
			}
		}
	})
}

// TestPermitMutators checks that each rejecting mutator yields a document Parse rejects with ErrInvalidPermit, that
// the splices reach every table kind and value kind, and that gpWithHost with an ordinary host, or a
// GitHub_Archive_Host in a registry position, keeps the document valid.
func TestPermitMutators(t *testing.T) {
	var unknownTables, wrongTables [numGPTableKinds]int
	var hostKinds [numGPHostKinds]int
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		reject := func(what string, doc []byte) {
			if p, err := Parse(doc); !errors.Is(err, ErrInvalidPermit) || !p.Equal(Permit{}) {
				rt.Fatalf("%s: Parse = %v; want ErrInvalidPermit and the zero Permit\n--- document ---\n%s--- end ---", what, err, doc)
			}
		}

		u := gpSpliceUnknownKey(rt, g.Model)
		reject("unknown key "+u.KeyPath, u.Doc)
		unknownTables[u.Table]++

		w := gpSpliceWrongType(rt, g.Model)
		reject("wrong type at "+w.KeyPath, w.Doc)
		wrongTables[w.Table]++

		b := gpWithBadCredential(rt, g.Model)
		reject("bad credential in "+b.Field, b.Model.render())

		kind := gpHostKind(rapid.IntRange(0, int(numGPHostKinds)-1).Draw(rt, "hostKind"))
		host := gpDrawHost(rt)
		if kind == gpHostRegistry && rapid.Bool().Draw(rt, "archiveHost?") {
			host = rapid.SampledFrom(gpGitHubArchives).Draw(rt, "archiveHost")
		}
		m, field := gpWithHost(rt, g.Model, kind, host)
		if !strings.Contains(string(m.render()), host) {
			rt.Fatalf("gpWithHost(%v, %q) did not put the host in the document (field %s)", kind, host, field)
		}
		gpMustParse(rt, m.render())
		hostKinds[kind]++

		if !slices.Equal(g.Model.render(), g.Doc) {
			rt.Fatalf("a mutator changed its input model")
		}
	})
	for k := range numGPTableKinds {
		if unknownTables[k] == 0 {
			t.Errorf("gpSpliceUnknownKey never reached a %v table", k)
		}
		if wrongTables[k] == 0 {
			t.Errorf("gpSpliceWrongType never reached a %v table", k)
		}
	}
	for k := range numGPHostKinds {
		if hostKinds[k] == 0 {
			t.Errorf("gpWithHost never ran for %v", k)
		}
	}
}
