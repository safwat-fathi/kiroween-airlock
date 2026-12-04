package egress

import (
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"airlock/internal/policy"
)

// This file holds the Handler's front door: Config, New, the halt gate and the dispatch order. Each request that
// passes the halt gate reaches exactly one of five branches (Requirement 4). The branches live in their own files
// and are built by one constructor each, so that a test can replace a branch with a recording function.

// Names of the parts of the Handler. They are the values of Event.Component.
const (
	componentConnect  = "connect"
	componentHTTP     = "http"
	componentFactotum = "factotum"
	componentMCP      = "mcp"
	componentPkg      = "pkg"
)

const (
	// pkgPathPrefix starts every path that the Pkg_Proxy serves (Requirement 4.3).
	pkgPathPrefix = "/pkg/"

	// mcpPath is the MCP_Gateway's own path. The path and everything under mcpPath+"/" go to the gateway
	// (Requirement 4.4).
	mcpPath = "/mcp"
)

// Config configures one Handler for one Session. The zero Config is valid and refuses every request: it has no
// routes, no hosts and an invalid phase (Requirements 2.1, 2.7).
type Config struct {
	// Permit is read once, in New, through its read-only getters (Requirement 2.3).
	Permit policy.Permit
	// Phase is the phase of the Session. An invalid phase leaves the Handler with no Connect_Hosts.
	Phase policy.Phase
	// PkgProxy turns the package cache on. The cache is active only when Phase is policy.PkgInstall as well
	// (PkgProxy_Active, Requirement 4.7).
	PkgProxy bool

	// Halted reports that the Session is ending. It is called once per request, before dispatch. Nil means not
	// halted (Requirement 2.4).
	Halted func() bool
	// Secret resolves a Credential_Reference to its secret. Nil selects Default_Secret_Func (Requirement 2.6).
	Secret func(ref string) (string, error)
	// Emit receives every Deny_Event. It may be called from several goroutines at once. Nil discards events
	// (Requirement 2.5).
	Emit func(Event)

	// PkgCacheDir is the package cache directory, outside the project. An empty value turns the cache off.
	PkgCacheDir string
	// PkgCacheMax is the cache size limit in bytes. A value of 0 or less turns the cache off.
	PkgCacheMax int64

	// ProviderPathPrefixes is the stopgap source of Requirement 13's Path_Restriction (C-2): provider name to the
	// Route_Rest prefixes that provider may be sent. A missing or empty entry means no restriction.
	ProviderPathPrefixes map[string][]string

	// PkgKindAliases maps a Pkg_Kind name to the registry-route sub-name that is looked up in the Permit (design
	// decision C-1). Nil means the identity mapping, so each kind is looked up under its own name.
	PkgKindAliases map[string]string
}

// handler is the http.Handler that New returns. It holds no lock: every field is written before New returns and is
// only read afterwards, so any number of requests may run at once (Requirement 2.8). The state that does change
// (secret cache, MCP sessions, cache directory) belongs to the branches and carries its own synchronisation.
type handler struct {
	phase  policy.Phase
	permit policy.Permit // used only for MCPToolAllowed, the one Permit method called per request

	// The results of the Permit getters, taken once, in newHandler (Requirement 2.3).
	connectHosts []string // the Connect_Hosts of phase; empty when connectErr is not nil
	connectErr   error    // non-nil when phase is not a valid phase; CONNECT and plain HTTP then refuse everything
	registries   []policy.RegistryRoute
	providers    []policy.ProviderRoute
	mcpServers   []policy.MCPServer

	// Private copies of the Config maps, so that a caller changing its own map later changes nothing here.
	providerPathPrefixes map[string][]string
	pkgKindAliases       map[string]string

	pkgActive   bool // PkgProxy && phase == policy.PkgInstall
	pkgCacheDir string
	pkgCacheMax int64

	// The Config callbacks. halted and emit may be nil; secret is nil for the production resolver.
	halted func() bool
	secret func(ref string) (string, error)
	emit   func(Event)

	// secrets is the secret cache that Factotum and the MCP gateway share (secret.go). It resolves through secret,
	// or through Default_Secret_Func when secret is nil (Requirement 2.6). Its slots are the only state that
	// changes after newHandler returns, and each slot carries its own synchronisation.
	secrets *secretCache

	// One handler per branch. newHandler builds each with its constructor; a test may replace one.
	connect  http.HandlerFunc
	plain    http.HandlerFunc
	pkg      http.HandlerFunc
	mcp      http.HandlerFunc
	factotum http.HandlerFunc
}

// New returns a Handler for cfg. New never returns nil and never fails: a Config that is incomplete or malformed
// gives a Handler that refuses what it cannot serve. It never parses a permit and never reads a file for policy
// (Requirements 2.1, 2.3).
func New(cfg Config) http.Handler {
	return newHandler(cfg)
}

// newHandler is New with the concrete type, which the package's own tests need.
func newHandler(cfg Config) *handler {
	// These four calls are the only calls of the Permit getters in the package (Requirement 2.3).
	connectHosts, connectErr := cfg.Permit.ConnectHosts(cfg.Phase)
	registries := cfg.Permit.RegistryRoutes()
	providers := cfg.Permit.ProviderRoutes()
	mcpServers := cfg.Permit.MCPServers()

	h := &handler{
		phase:                cfg.Phase,
		permit:               cfg.Permit,
		connectHosts:         connectHosts,
		connectErr:           connectErr,
		registries:           registries,
		providers:            providers,
		mcpServers:           mcpServers,
		providerPathPrefixes: clonePrefixMap(cfg.ProviderPathPrefixes),
		pkgKindAliases:       maps.Clone(cfg.PkgKindAliases),
		pkgActive:            cfg.PkgProxy && cfg.Phase == policy.PkgInstall,
		pkgCacheDir:          cfg.PkgCacheDir,
		pkgCacheMax:          cfg.PkgCacheMax,
		halted:               cfg.Halted,
		secret:               cfg.Secret,
		emit:                 cfg.Emit,
		secrets:              newSecretCache(cfg.Secret),
	}
	h.connect = newConnectBranch(h)
	h.plain = newPlainBranch(h)
	h.pkg = newPkgBranch(h)
	h.mcp = newMCPBranch(h)
	h.factotum = newFactotumBranch(h)
	return h
}

// clonePrefixMap returns a deep copy of m, or nil for a nil m.
func clonePrefixMap(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}

// ServeHTTP runs the halt gate and then the dispatch rules of Requirement 4.6, in this order, where the first rule
// that matches decides:
//
//  1. halt gate
//  2. method CONNECT
//  3. URL.Host not empty
//  4. decoded path begins with /pkg/, while the Pkg_Proxy is active
//  5. decoded path is /mcp or begins with /mcp/
//  6. Factotum, which refuses what it does not route
//
// The rules match on the decoded URL.Path, so "/%6dcp/x" is an MCP request and "/mcpx" is not.
func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The halt gate asks once for every request, before anything else, and never remembers the answer. A halted
	// Session gets 503 with no event, and its request body is not read (Requirements 3.1 to 3.3).
	if h.halted != nil && h.halted() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	// A request without a URL cannot come from net/http's server. Treat it as an empty URL, which no branch
	// serves, instead of failing on a nil pointer.
	if r.URL == nil {
		r = r.WithContext(r.Context())
		r.URL = &url.URL{}
	}

	switch {
	case r.Method == http.MethodConnect:
		h.connect(w, r)
	case r.URL.Host != "":
		h.plain(w, r)
	case h.pkgActive && strings.HasPrefix(r.URL.Path, pkgPathPrefix):
		h.pkg(w, r)
	case r.URL.Path == mcpPath || strings.HasPrefix(r.URL.Path, mcpPath+"/"):
		h.mcp(w, r)
	default:
		h.factotum(w, r)
	}
}
