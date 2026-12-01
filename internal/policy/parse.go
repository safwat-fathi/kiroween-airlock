package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// ErrInvalidPermit is wrapped by every error Parse returns (Requirement 3.17).
var ErrInvalidPermit = errors.New("policy: invalid permit")

// maxPermitBytes is the largest permit document Parse accepts (Requirement 3.4, D-7).
const maxPermitBytes = 1 << 20

// Parse decodes and validates a permit.toml document. It returns the Permit on success. On any failure it returns
// the zero Permit and an error wrapping ErrInvalidPermit; no partially built Permit is ever returned. Parse reads no
// file, environment variable or Keychain item: Credential_References are checked for form only (Requirement 3.16).
// The same bytes always give an Equal Permit or the same error text (Requirement 3.2).
//
// # Wire schema
//
// Every key below is optional unless marked required. Keys are case-sensitive and must be byte-identical to a key
// listed here (permitSchema); any other key, at any level and in standard or inline tables, is rejected with its full
// Key_Path, as is a value of the wrong TOML type. Entries of an array of tables add no index to the Key_Path
// (egress.registries.routes.prefix). An empty document is valid and gives the Zero_Permit (D-13).
//
//	package_outputs = ["node_modules", "vendor"]   # array of single canonical components;
//	                                               # not "*"-bearing, ".git" or ".airlock"; duplicates are dropped
//
//	[egress]
//	connect_hosts = ["proxy.example.com"]          # general Connect_Hosts, both phases
//	agents = ["claude", "opencode"]                # Agent_Names, ^[a-z0-9][a-z0-9-]{0,62}$, unique
//
//	[[egress.registries]]                          # zero or more; owns its routes (D-39)
//	name = "packagist"                             # required, ^[a-z0-9][a-z0-9-]{0,62}$, unique among registries
//	credential = "env:AIRLOCK_PACKAGIST"           # Credential_Reference; omit for none
//	  [[egress.registries.routes]]                 # required: at least one per registry
//	  prefix = "/pkg/packagist/"                   # required, strictly under /pkg/, ends with "/"
//	  upstream = "https://repo.packagist.org/"     # required, https, no user info, query or fragment
//
//	[[egress.providers]]                           # zero or more; one route each
//	name = "anthropic"                             # required, ^[a-z0-9][a-z0-9-]{0,62}$, unique among providers
//	prefix = "/provider/anthropic/"                # required, starts and ends with "/", not under /pkg/ or /mcp/
//	upstream = "https://api.anthropic.com/"        # required, https, no user info, query or fragment
//	auth_header = "x-api-key"                      # required, ^[a-z][a-z0-9-]{0,63}$
//	auth_scheme = "Bearer"                         # "" (the default) or ^[A-Za-z][A-Za-z0-9-]{0,31}$
//	credential = "keychain:airlock-anthropic"      # required Credential_Reference
//
//	[[mcp]]                                        # zero or more
//	name = "docs"                                  # required, ^[a-z0-9][a-z0-9-]{0,62}$, unique among MCP servers
//	url = "https://mcp.example.com/"               # required, https with a host; no user info
//	tools = ["search"]                             # exact tool names, non-empty, unique; may be empty
//	credential = "env:AIRLOCK_DOCS_MCP"            # Credential_Reference; omit for none
//
//	[phases."pkg:install"]                         # only "pkg:install" and "agent:code", byte-exact
//	writable = ["node_modules/**"]                 # Patterns (compilePattern)
//	deny = []                                      # Patterns
//	canaries = [".env", "**/.env", "**/.env.*"]    # Patterns
//	canary_action = "kill"                         # "kill" or "alert"; omit for the phase default
//	connect_hosts = []                             # per-phase Connect_Hosts
//	  [phases."pkg:install".limits]
//	  write_budget_bytes = 2147483648              # integer 0..17179869184; omit for the phase default
//	  session_seconds = 1800                       # integer 1..86400; omit for the phase default
//
// Route prefixes are unique across all registry and provider routes. A route prefix uses only bytes in
// [a-z0-9._/-] and has no empty, "." or ".." segment. Credential_References are keychain:airlock-[a-z0-9-]{1,64}
// or env:AIRLOCK_[A-Z0-9_]{1,64}.
//
// Hosts (every Connect_Host and the host of every URL) are lowercase LDH names of at most 253 bytes with no
// trailing dot and no IP literal. github.com and every *.github.com host are rejected in every position, except
// that api.github.com and codeload.github.com are accepted as registry route upstream hosts (D-8, D-9). A URL port,
// if any, is 1..65535; the stored route Host omits it.
//
// # Errors
//
// Error text names the Key_Path or field, and for syntax errors and duplicate definitions the line and column. It
// never contains a credential value (Requirement 3.13), the text of a URL other than its host, or the text of a
// document line (D-14): decoder errors are rebuilt from their key and position, and the decoder's own message and
// context are dropped; schema errors name only the key and fixed type descriptions. Trusted values that are not
// secrets (patterns, hosts, entry and phase names, key names) are echoed as written.
func Parse(doc []byte) (Permit, error) {
	p, err := parse(doc)
	if err != nil {
		return Permit{}, err
	}
	return p, nil
}

func parse(doc []byte) (Permit, error) {
	if len(doc) > maxPermitBytes {
		return Permit{}, fmt.Errorf("%w: document is %d bytes, over the limit of %d", ErrInvalidPermit, len(doc), maxPermitBytes)
	}
	if !utf8.Valid(doc) {
		return Permit{}, fmt.Errorf("%w: document is not valid UTF-8 (first bad byte at offset %d)", ErrInvalidPermit, firstInvalidUTF8(doc))
	}
	// Pass 1: decode into a generic tree and check every key byte for byte, and every value's TOML type, against
	// permitSchema. go-toml's struct decoding matches keys case-insensitively and shortens key paths inside inline
	// tables, so it must only ever see a document whose keys are already exact.
	var tree tomlTree
	if err := decodeStrict(doc, &tree, ErrInvalidPermit); err != nil {
		return Permit{}, err
	}
	if ke := checkTOMLKeys(tree, permitSchema); ke != nil {
		return Permit{}, fmt.Errorf("%w: %s", ErrInvalidPermit, ke.Describe(0))
	}
	// Pass 2: decode into the wire structs. Every key now matches a toml tag exactly.
	var w wirePermit
	if err := decodeStrict(doc, &w, ErrInvalidPermit); err != nil {
		return Permit{}, err
	}
	return w.build()
}

// firstInvalidUTF8 returns the offset of the first byte that does not start a valid UTF-8 sequence.
func firstInvalidUTF8(b []byte) int {
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && n <= 1 {
			return i
		}
		i += n
	}
	return len(b)
}

// permitSchema is the wire schema in Parse's doc comment, as checkTOMLKeys enforces it: exact keys and TOML types.
// It must list the same keys as the wire structs' toml tags; TestParseUnknownKeys and the generator tests catch a
// drift in either direction.
var permitSchema = tomlTable(map[string]*tomlSchema{
	"package_outputs": tomlStringArray,
	"egress": tomlTable(map[string]*tomlSchema{
		"connect_hosts": tomlStringArray,
		"agents":        tomlStringArray,
		"registries": tomlTableArray(map[string]*tomlSchema{
			"name":       tomlString,
			"credential": tomlString,
			"routes": tomlTableArray(map[string]*tomlSchema{
				"prefix":   tomlString,
				"upstream": tomlString,
			}),
		}),
		"providers": tomlTableArray(map[string]*tomlSchema{
			"name":        tomlString,
			"prefix":      tomlString,
			"upstream":    tomlString,
			"auth_header": tomlString,
			"auth_scheme": tomlString,
			"credential":  tomlString,
		}),
	}),
	"mcp": tomlTableArray(map[string]*tomlSchema{
		"name":       tomlString,
		"url":        tomlString,
		"tools":      tomlStringArray,
		"credential": tomlString,
	}),
	// Phase names are dynamic keys here; buildPhases checks them byte for byte afterwards.
	"phases": tomlMap(tomlTable(map[string]*tomlSchema{
		"writable":      tomlStringArray,
		"deny":          tomlStringArray,
		"canaries":      tomlStringArray,
		"canary_action": tomlString,
		"connect_hosts": tomlStringArray,
		"limits":        limitsSchema(),
	})),
})

// limitsSchema derives the limits table's keys from limitTable, the single source of limit keys.
func limitsSchema() *tomlSchema {
	fields := make(map[string]*tomlSchema, len(limitTable))
	for i := range limitTable {
		fields[limitTable[i].key] = tomlInt
	}
	return tomlTable(fields)
}

// invalidf returns an ErrInvalidPermit error naming field.
func invalidf(field, format string, args ...any) error {
	return fmt.Errorf("%w: %s: %s", ErrInvalidPermit, field, fmt.Sprintf(format, args...))
}

// Wire structs mirror the schema in Parse's doc comment exactly. Pointer fields tell an absent key from an empty
// value where the two differ.
type wirePermit struct {
	PackageOutputs []string             `toml:"package_outputs"`
	Egress         wireEgress           `toml:"egress"`
	MCP            []wireMCP            `toml:"mcp"`
	Phases         map[string]wirePhase `toml:"phases"`
}

type wireEgress struct {
	ConnectHosts []string       `toml:"connect_hosts"`
	Agents       []string       `toml:"agents"`
	Registries   []wireRegistry `toml:"registries"`
	Providers    []wireProvider `toml:"providers"`
}

type wireRegistry struct {
	Name       string      `toml:"name"`
	Credential *string     `toml:"credential"`
	Routes     []wireRoute `toml:"routes"`
}

type wireRoute struct {
	Prefix   string `toml:"prefix"`
	Upstream string `toml:"upstream"`
}

type wireProvider struct {
	Name       string  `toml:"name"`
	Prefix     string  `toml:"prefix"`
	Upstream   string  `toml:"upstream"`
	AuthHeader string  `toml:"auth_header"`
	AuthScheme string  `toml:"auth_scheme"`
	Credential *string `toml:"credential"`
}

type wireMCP struct {
	Name       string   `toml:"name"`
	URL        string   `toml:"url"`
	Tools      []string `toml:"tools"`
	Credential *string  `toml:"credential"`
}

// wirePhase decodes limits as a generic table so the keys and ranges come from limitTable alone; build rejects any
// key limitTable does not define.
type wirePhase struct {
	Writable     []string       `toml:"writable"`
	Deny         []string       `toml:"deny"`
	Canaries     []string       `toml:"canaries"`
	CanaryAction *string        `toml:"canary_action"`
	ConnectHosts []string       `toml:"connect_hosts"`
	Limits       map[string]any `toml:"limits"`
}

var (
	entryNameRE  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	authHeaderRE = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}$`)
	authSchemeRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}$`)
	credentialRE = regexp.MustCompile(`^(keychain:airlock-[a-z0-9-]{1,64}|env:AIRLOCK_[A-Z0-9_]{1,64})$`)
)

// isCredentialReference reports whether s is a Credential_Reference (D-10).
func isCredentialReference(s string) bool {
	return credentialRE.MatchString(s)
}

// checkCredential validates an optional credential field. The error names the field and the entry by position only,
// never the value (Requirement 3.13).
func checkCredential(field string, entry int, v *string, required bool) (string, error) {
	if v == nil {
		if required {
			return "", fmt.Errorf("%w: %s in entry %d is required and missing", ErrInvalidPermit, field, entry)
		}
		return "", nil
	}
	if !isCredentialReference(*v) {
		return "", fmt.Errorf("%w: %s in entry %d is not a valid Credential_Reference", ErrInvalidPermit, field, entry)
	}
	return *v, nil
}

// checkEntryName validates a registry, provider, agent or MCP name and its uniqueness within seen.
func checkEntryName(field, name string, seen map[string]bool) error {
	if !entryNameRE.MatchString(name) {
		return invalidf(field, "name \"%s\" does not match ^[a-z0-9][a-z0-9-]{0,62}$", name)
	}
	if seen[name] {
		return invalidf(field, "name \"%s\" appears more than once", name)
	}
	seen[name] = true
	return nil
}

// build validates w in a fixed order and converts it to a Permit.
func (w *wirePermit) build() (Permit, error) {
	var p Permit
	var err error
	if p.pkgOut, err = buildPackageOutputs(w.PackageOutputs); err != nil {
		return Permit{}, err
	}
	if p.connect, err = buildConnectHosts("egress.connect_hosts", w.Egress.ConnectHosts); err != nil {
		return Permit{}, err
	}
	if p.agents, err = buildAgents(w.Egress.Agents); err != nil {
		return Permit{}, err
	}
	prefixes := map[string]string{} // route prefix -> owning entry, across registries and providers
	if p.registries, err = buildRegistries(w.Egress.Registries, prefixes); err != nil {
		return Permit{}, err
	}
	if p.providers, err = buildProviders(w.Egress.Providers, prefixes); err != nil {
		return Permit{}, err
	}
	if p.mcp, err = buildMCP(w.MCP); err != nil {
		return Permit{}, err
	}
	if p.phases, err = buildPhases(w.Phases); err != nil {
		return Permit{}, err
	}
	return p, nil
}

// buildPackageOutputs validates package-output names (Requirement 3.9, D-12) and drops exact duplicates.
func buildPackageOutputs(names []string) ([]string, error) {
	const field = "package_outputs"
	var out []string
	for _, n := range names {
		switch {
		case n == "":
			return nil, invalidf(field, "name is empty")
		case strings.Contains(n, "/"):
			return nil, invalidf(field, "name \"%s\" contains \"/\"", n)
		case strings.Contains(n, "*"):
			return nil, invalidf(field, "name \"%s\" contains \"*\"", n)
		}
		canon, err := Canonical(n)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: name \"%s\" is not a valid path component: %w", ErrInvalidPermit, field, n, err)
		}
		if canon != n {
			return nil, invalidf(field, "name \"%s\" is not in canonical form (canonical form is \"%s\")", n, canon)
		}
		if n == ".git" || n == ".airlock" {
			return nil, invalidf(field, "name \"%s\" is reserved", n)
		}
		if !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out, nil
}

func buildConnectHosts(field string, hosts []string) ([]string, error) {
	for _, h := range hosts {
		if err := checkHost(field, hostConnect, h); err != nil {
			return nil, err
		}
	}
	return slices.Clone(hosts), nil
}

func buildAgents(names []string) ([]string, error) {
	seen := map[string]bool{}
	for _, n := range names {
		if err := checkEntryName("egress.agents", n, seen); err != nil {
			return nil, err
		}
	}
	return slices.Clone(names), nil
}

// claimPrefix records prefix for owner, failing if another route already uses it.
func claimPrefix(prefixes map[string]string, field, prefix, owner string) error {
	if other, dup := prefixes[prefix]; dup {
		return invalidf(field, "route prefix \"%s\" of %s is already used by %s", prefix, owner, other)
	}
	prefixes[prefix] = owner
	return nil
}

func buildRegistries(ws []wireRegistry, prefixes map[string]string) ([]registry, error) {
	seen := map[string]bool{}
	var out []registry
	for i, wr := range ws {
		entry := i + 1
		if err := checkEntryName("egress.registries.name", wr.Name, seen); err != nil {
			return nil, err
		}
		cred, err := checkCredential("egress.registries.credential", entry, wr.Credential, false)
		if err != nil {
			return nil, err
		}
		if len(wr.Routes) == 0 {
			return nil, invalidf("egress.registries.routes", "registry \"%s\" has no route", wr.Name)
		}
		r := registry{name: wr.Name, credential: cred, routes: make([]RegistryRoute, 0, len(wr.Routes))}
		for j, wt := range wr.Routes {
			where := fmt.Sprintf("registry \"%s\" route %d", wr.Name, j+1)
			if err := checkRegistryPrefix("egress.registries.routes.prefix ("+where+")", wt.Prefix); err != nil {
				return nil, err
			}
			if err := claimPrefix(prefixes, "egress.registries.routes.prefix", wt.Prefix, where); err != nil {
				return nil, err
			}
			host, err := checkHTTPSURL("egress.registries.routes.upstream ("+where+")", hostRegistryUpstream, urlBase, wt.Upstream)
			if err != nil {
				return nil, err
			}
			r.routes = append(r.routes, RegistryRoute{
				Registry: wr.Name, Prefix: wt.Prefix, Upstream: wt.Upstream, Host: host, Credential: cred,
			})
		}
		out = append(out, r)
	}
	return out, nil
}

func buildProviders(ws []wireProvider, prefixes map[string]string) ([]ProviderRoute, error) {
	seen := map[string]bool{}
	var out []ProviderRoute
	for i, wp := range ws {
		entry := i + 1
		if err := checkEntryName("egress.providers.name", wp.Name, seen); err != nil {
			return nil, err
		}
		where := fmt.Sprintf("provider \"%s\"", wp.Name)
		if err := checkProviderPrefix("egress.providers.prefix ("+where+")", wp.Prefix); err != nil {
			return nil, err
		}
		if err := claimPrefix(prefixes, "egress.providers.prefix", wp.Prefix, where); err != nil {
			return nil, err
		}
		host, err := checkHTTPSURL("egress.providers.upstream ("+where+")", hostProviderUpstream, urlBase, wp.Upstream)
		if err != nil {
			return nil, err
		}
		if !authHeaderRE.MatchString(wp.AuthHeader) {
			return nil, invalidf("egress.providers.auth_header ("+where+")",
				"\"%s\" does not match ^[a-z][a-z0-9-]{0,63}$", wp.AuthHeader)
		}
		if wp.AuthScheme != "" && !authSchemeRE.MatchString(wp.AuthScheme) {
			return nil, invalidf("egress.providers.auth_scheme ("+where+")",
				"\"%s\" is neither empty nor matches ^[A-Za-z][A-Za-z0-9-]{0,31}$", wp.AuthScheme)
		}
		cred, err := checkCredential("egress.providers.credential", entry, wp.Credential, true)
		if err != nil {
			return nil, err
		}
		out = append(out, ProviderRoute{
			Provider: wp.Name, Prefix: wp.Prefix, Upstream: wp.Upstream, Host: host,
			AuthHeader: wp.AuthHeader, AuthScheme: wp.AuthScheme, Credential: cred,
		})
	}
	return out, nil
}

func buildMCP(ws []wireMCP) ([]MCPServer, error) {
	seen := map[string]bool{}
	var out []MCPServer
	for i, wm := range ws {
		entry := i + 1
		if err := checkEntryName("mcp.name", wm.Name, seen); err != nil {
			return nil, err
		}
		where := fmt.Sprintf("MCP server \"%s\"", wm.Name)
		if _, err := checkHTTPSURL("mcp.url ("+where+")", hostMCP, urlAllowQuery, wm.URL); err != nil {
			return nil, err
		}
		tools := map[string]bool{}
		for _, t := range wm.Tools {
			if t == "" {
				return nil, invalidf("mcp.tools ("+where+")", "tool name is empty")
			}
			if tools[t] {
				return nil, invalidf("mcp.tools ("+where+")", "tool \"%s\" appears more than once", t)
			}
			tools[t] = true
		}
		cred, err := checkCredential("mcp.credential", entry, wm.Credential, false)
		if err != nil {
			return nil, err
		}
		out = append(out, MCPServer{Name: wm.Name, URL: wm.URL, Tools: slices.Clone(wm.Tools), Credential: cred})
	}
	return out, nil
}

// buildPhases checks every phase name first, in byte order, so the reported name is deterministic, then builds the
// rules in the same order.
func buildPhases(ws map[string]wirePhase) (map[Phase]phaseRules, error) {
	if len(ws) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(ws))
	for n := range ws {
		names = append(names, n)
	}
	slices.Sort(names)
	phases := make(map[string]Phase, len(names))
	for _, n := range names {
		ph, err := ParsePhase(n)
		if err != nil {
			return nil, fmt.Errorf("%w: phases: unknown phase \"%s\" (only %s and %s, byte-exact): %w",
				ErrInvalidPermit, n, namePkgInstall, nameAgentCode, ErrUnknownPhase)
		}
		phases[n] = ph
	}
	out := make(map[Phase]phaseRules, len(names))
	for _, n := range names {
		r, err := buildPhase(n, ws[n])
		if err != nil {
			return nil, err
		}
		out[phases[n]] = r
	}
	return out, nil
}

func buildPhase(name string, w wirePhase) (phaseRules, error) {
	base := "phases." + name + "."
	var r phaseRules
	var err error
	if r.writable, err = buildPatterns(base+"writable", w.Writable); err != nil {
		return phaseRules{}, err
	}
	if r.deny, err = buildPatterns(base+"deny", w.Deny); err != nil {
		return phaseRules{}, err
	}
	if r.canaries, err = buildPatterns(base+"canaries", w.Canaries); err != nil {
		return phaseRules{}, err
	}
	if w.CanaryAction != nil {
		var a CanaryAction
		switch *w.CanaryAction {
		case "kill":
			a = CanaryKill
		case "alert":
			a = CanaryAlert
		default:
			return phaseRules{}, invalidf(base+"canary_action", "%q is neither \"kill\" nor \"alert\"", *w.CanaryAction)
		}
		r.canaryAction = &a
	}
	if r.connect, err = buildConnectHosts(base+"connect_hosts", w.ConnectHosts); err != nil {
		return phaseRules{}, err
	}
	if r.limits, err = buildLimits(base+"limits", w.Limits); err != nil {
		return phaseRules{}, err
	}
	return r, nil
}

// buildPatterns compiles each pattern; the error keeps the pattern text and any ErrBadPath cause (Decision E).
func buildPatterns(field string, srcs []string) ([]pattern, error) {
	var out []pattern
	for _, s := range srcs {
		pat, err := compilePattern(s)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrInvalidPermit, field, err)
		}
		out = append(out, pat)
	}
	return out, nil
}

// buildLimits checks limit keys in byte order against limitTable: unknown keys are rejected with their Key_Path,
// values must be TOML integers within the inclusive range (Requirement 3.14).
func buildLimits(field string, m map[string]any) (partialLimits, error) {
	var pl partialLimits
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		path := field + "." + k
		f, ok := limitFieldByKey(k)
		if !ok {
			return partialLimits{}, fmt.Errorf("%w: unknown key \"%s\"", ErrInvalidPermit, path)
		}
		spec := &limitTable[f]
		v, isInt := m[k].(int64)
		if !isInt {
			return partialLimits{}, fmt.Errorf("%w: key \"%s\": limit %s must be a TOML integer, not %s",
				ErrInvalidPermit, path, k, tomlTypeName(m[k]))
		}
		if !spec.inRange(v) {
			return partialLimits{}, fmt.Errorf("%w: key \"%s\": limit %s is %d, outside %d..%d",
				ErrInvalidPermit, path, k, v, spec.min, spec.max)
		}
		pl.set(f, v)
	}
	return pl, nil
}
