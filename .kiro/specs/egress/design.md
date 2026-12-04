# Design Document

## Overview

This design covers build-order step 9 from `.kiro/steering/structure.md`: `internal/egress` (layer 4), the one
`http.Handler` that `cmd/airlock` bridges from vsock port 1027 to `127.0.0.1:8080` inside the guest. The guest has
no network device; every byte it sends to a registry, a model provider or an MCP server passes through this
Handler first. A halt gate sits in front of everything, and each request that passes it reaches exactly one of four
parts: raw `CONNECT`/plain-HTTP proxying to allowlisted hosts, Factotum (the credential broker for model
providers), the MCP gateway (a hand-written JSON-RPC server and client), and the `/pkg/*` package cache
(GET/HEAD-only, active only in `pkg:install`). All four open upstream connections only through `SafeDial`, which
checks the resolved address of every dial attempt — the one load-bearing security control this package owns
outright (steering: "Every upstream dial goes through `SafeDial`").

The package is pure with respect to policy: it takes a `policy.Permit` once, at construction, through the read-only
getters `ConnectHosts`, `RegistryRoutes`, `ProviderRoutes`, `MCPServers` and the lookup `MCPToolAllowed`, and never
parses a permit or touches a file for policy itself. It differs from `internal/policy` in one respect that shapes
most of this design: it is not pure end to end. It dials real upstreams, reads a disk cache, runs one host program
(`/usr/bin/security`), and streams bytes under deadlines and concurrency limits. The design therefore splits each
area into a pure decision/transformation core (host-and-port admission, `isPublicIP`, method-override detection,
path-pattern matching, metadata rewriting, the cache-eviction model) that property-based tests drive directly, and
a thin I/O shell around that core (the actual dial, the actual file write, the actual process start) that example
and concurrency tests exercise against `httptest` mock servers and fakes. This mirrors how `internal/capfs` separated
syscall-adjacent logic from pure validation in the policy-and-capfs design, one layer down.

Every requirement in `requirements.md` carries a conflict (`C-#`), an open question (`Q-#`), a scope note (`S-#`) or
an assumption (`A-#`) through to this design unresolved, rather than silently picking an answer and hiding it. The
section "Decisions on open items" below restates each one, states the default this design adopts, and marks it
`FLAGGED` where the project owner can still overrule it without a second round of requirements work. Nothing here
resolves C-1/Q-1/Q-3 by editing `internal/policy/default-permit.toml` or `permit.toml`; this task does not touch
`internal/policy/`.

Scope boundaries restated from the requirements: no vsock listener, no `127.0.0.1:8080` bridge, no `Config` wiring
and no audit mapping (`cmd/airlock`'s job, Requirement 2 criterion 12's logging ban exists precisely because that
wiring sits outside this package); no interruption of an in-flight tunnel/stream when `Halted` turns true
(`cmd/airlock` stops the VM); no `proto.Sanitize` (the package emits bounded raw strings, the caller sanitizes); no
Keychain writes or `airlock.toml` parsing; no `*.tmp` cleanup on crash; no real `pnpm install`, no guest
`ENETUNREACH` check (`S-1`, left to `make e2e`).

### Research notes informing the design

- **`net.Dialer.Control` runs per attempt, not per `Dial` call.** `Control` is invoked once for every candidate
  address the dialer's resolver produces, including every retry, with the *actual* network and address string of
  that attempt — exactly the hook Requirement 5 needs. `SafeDial` is therefore nothing more than `&net.Dialer{
  Timeout: 20 * time.Second, Control: safeDialControl}`: no custom `Resolver`, no pre-resolution, so DNS answers
  pass through the hook exactly once each (Requirement 5 criteria 2, 5). `net.ParseIP`/`netip.ParseAddr` on the
  address half of the `Control` callback's `address string` (which is already a resolved `host:port`, not a name)
  is all that is needed to classify it; the hostname itself never reaches `isPublicIP`.
- **`netip.Addr` plus a literal CIDR table beats a hand-rolled range check.** `netip.MustParsePrefix` and
  `(netip.Prefix).Contains` give a direct, obviously-correct membership test. The design keeps two independent
  forms of the same range list: `isPublicIP`'s own fast-path logic (so the production code isn't just "call the
  model") and a from-scratch `netip.Prefix` table built only inside the test file for the model-based property
  (Requirement 6 criterion 6), the same separation `internal/policy`'s host-rule tests use.
- **`httputil.ReverseProxy` covers Factotum and plain-HTTP proxying; the MCP gateway does not use it.** `ReverseProxy`
  gives `FlushInterval: -1` SSE passthrough, hop-by-hop header stripping, and a `Director`/`ModifyResponse` pair that
  is exactly where header injection (Requirement 15) and error-body redaction (Requirement 16) belong. Setting
  `ErrorLog: log.New(io.Discard, "", 0)` on every `ReverseProxy` and on the one `http.Server`-adjacent piece this
  package touches (the hijacked tunnel) is what makes Requirement 2 criterion 12 provable by source inspection
  rather than by racing against `log.Default()`. The requirements call the MCP gateway "a hand-written JSON-RPC
  server and client" deliberately: `ReverseProxy` has no hook for "stop forwarding a request and answer locally
  with a different JSON-RPC id/version", so the gateway builds its own `http.Client` with a `Transport` whose
  `DialContext` is the Dial_Seam.
- **Hijacking in `net/http`.** `http.ResponseWriter` implements `http.Hijacker` on every transport `net/http` ships
  for a `CONNECT` request's connection; after `Hijack` the caller owns the raw `net.Conn` and must not call anything
  else on the original `ResponseWriter`. Any bytes the server already buffered while reading the request line are
  returned by `Hijack`'s `*bufio.ReadWriter` and must be written to the upstream before the bidirectional copy
  starts (Requirement 9 criterion 5), or the first bytes of a TLS ClientHello sent eagerly by some clients would be
  lost.
- **No `golang.org/x/sync/singleflight`.** The steering tech table pins no such module, and "do not add a Go module
  without asking" rules it out. Per-route secret resolution (Requirement 14 criterion 3) and per-server MCP session
  bootstrap (Requirement 18 criterion 8) are both hand-rolled with one `sync.Mutex`-guarded map of
  `*secretSlot`/`*mcpSession`, each holding a `sync.Once`-like "in flight" channel that later callers wait on — the
  same pattern `internal/journal` uses for its own in-flight state, one layer down.
- **`text/event-stream` parsing is a line-oriented `bufio.Scanner`, not a library.** An SSE frame for MCP's streamable
  HTTP transport is `data: <json>\n\n`; the gateway only needs to find the first `data:` line whose JSON decodes to
  a JSON-RPC response with a matching `id`, ignore every other field (`event:`, `id:`, comments), and stop reading
  once found. No SSE client library is pinned, and none is needed for this one-shot "find my response" use.
- **`DisallowUnknownFields`-grade strictness does not apply here.** That steering rule binds TOML config parsing in
  `internal/policy`; the MCP gateway parses guest-controlled JSON-RPC, where the opposite property matters
  (Requirement 22 criterion 1): the gateway must build its own outgoing messages field-by-field and never
  re-serialize a guest object, so an unknown guest field is dropped by construction, not by a decode-strictness
  flag.

## Architecture

### Package placement and layering

```mermaid
graph BT
  subgraph Layer0["Layer 0"]
    policy["internal/policy\nPermit, Phase, Permit getters, MCPToolAllowed"]
  end
  subgraph Layer4["Layer 4 — internal/egress"]
    egress["internal/egress\nHandler, SafeDial, Config, Event"]
  end
  policy --- egress
  egress -. "imports nothing else internal" .-> none[" "]
  style none fill:none,stroke:none
```

`internal/egress` imports only `internal/policy` (Requirement 1 criteria 1, 2, 4) and hands every audit fact to its
caller through `Config.Emit`, never importing `internal/audit` (criterion 3). `scripts/kiro-layering-check.py`
already lists `internal/egress: frozenset({"internal/policy"})`, so no change to that script is needed.

### Internal structure

All files are `package egress`; tests, `rapid` properties and fuzz seed corpora live beside the code, under
`internal/egress/testdata/fuzz/<target>/`.

| File | Contents |
| --- | --- |
| `egress.go` | `Config`, `Event`, `New`, the Handler's `ServeHTTP`, the halt gate, dispatch (Requirements 2–4) |
| `dial.go` | `SafeDial`, `isPublicIP`, the unexported `dial` Dial_Seam variable (Requirements 5–7) |
| `hostmatch.go` | the shared host/port admission classifier used by `CONNECT` and plain HTTP (Requirements 8.4–8.9, 10.3) |
| `connect.go` | `CONNECT` admission and the tunnel (Requirements 8, 9) |
| `httpproxy.go` | plain-HTTP proxying (Requirement 10) |
| `factotum.go` | route selection, method/override checks, path restriction (Requirements 11–13) |
| `secret.go` | the per-route secret cache, `Default_Secret_Func`, Credential_Reference grammar (Requirement 14) |
| `factotum_proxy.go` | the Factotum `ReverseProxy` wiring: header stripping/injection, flush, redirect relay (Requirement 15) |
| `redact.go` | upstream error-body peek and redaction (Requirement 16) |
| `mcp.go` | the MCP endpoint, request decoding, dispatch, protocol versions, Upstream_Session (Requirements 17, 18) |
| `mcp_tools.go` | `tools/list` filtering and `tools/call` validation (Requirements 19, 20) |
| `mcp_client.go` | the upstream JSON-RPC client: headers, SSE/JSON reply reading, concurrency, budget, timeout (Requirements 21, 22) |
| `pkgmatch.go` | `Pkg_Kind`, `Pkg_Path_Pattern` regular expressions, request admission (Requirement 23) |
| `pkgproxy.go` | upstream request construction, redirect dispatch for every kind (Requirements 24, 25) |
| `pkgrewrite.go` | metadata fetch, rewrite, idempotence/round-trip helpers (Requirement 26) |
| `pkgstream.go` | artifact streaming, temp-file write, truncation handling (Requirement 27) |
| `pkgstore.go` | cache hit lookup, eviction, file naming (Requirement 28) |
| `events.go` | `Event` construction helpers: truncation, the single-emit-before-status discipline |
| `limits.go` | the package's size/time/count constants (`maxPkgMetaBytes`, `pkgMetaSlots`, …) behind test-lowerable seams |

### Control flow for one request

```mermaid
flowchart TD
  A["ServeHTTP"] --> B{"Halted()?"}
  B -- yes --> H["503, emit nothing"]
  B -- no --> C{"method == CONNECT?"}
  C -- yes --> T["Requirement 8/9: CONNECT admission + tunnel"]
  C -- no --> D{"URL.Host != \"\"?"}
  D -- yes --> P["Requirement 10: plain-HTTP proxy"]
  D -- no --> E{"PkgProxy_Active and path starts with /pkg/?"}
  E -- yes --> K["Requirement 23–28: Pkg_Proxy"]
  E -- no --> F{"path == /mcp or starts with /mcp/?"}
  F -- yes --> M["Requirement 17–22: MCP_Gateway"]
  F -- no --> G["Requirement 11–16: Factotum"]
```

This is Requirement 4 criterion 6's fixed order, first match wins, read top to bottom. Every branch ends in exactly
one response and, on refusal, exactly one `Deny_Event` emitted before `WriteHeader` (Requirement 2 criterion 9);
`events.go`'s helpers make "emit, then write" the only way to produce a non-2xx status from any of the five
branches, so the ordering invariant is structural, not something each branch has to remember.

### Factotum request flow

```mermaid
sequenceDiagram
  participant G as Guest
  participant H as Handler (factotum.go)
  participant S as secret.go
  participant U as Upstream
  G->>H: request to /provider/x/...
  H->>H: select longest Provider_Route prefix (Req 11)
  H->>H: method + override checks (Req 12)
  H->>H: path restriction (Req 13)
  H->>S: secret for Credential (cache or Secret_Func)
  S-->>H: secret, or error → 502 + Deny_Event
  H->>H: strip guest credential headers, inject AuthHeader (Req 15)
  H->>U: forwarded request
  U-->>H: response
  alt status >= 400
    H->>H: peek+redact first 300 bytes (Req 16)
  end
  H-->>G: relayed response
```

### MCP gateway flow

```mermaid
sequenceDiagram
  participant G as Guest
  participant M as mcp.go / mcp_tools.go
  participant C as mcp_client.go
  participant U as MCP Server
  G->>M: POST /mcp/<name>
  M->>M: path/method/size/JSON-RPC envelope checks (Req 17)
  alt method is initialize or ping
    M-->>G: answered locally, nothing upstream (Req 18)
  else tools/list or tools/call
    M->>C: ensure Upstream_Session (bootstrap once, Req 18.8)
    C->>U: initialize + notifications/initialized (first call only)
    M->>C: gateway-built tools/list or tools/call (Req 19/20)
    C->>U: POST (headers from Req 21.2, budget/concurrency checked)
    U-->>C: JSON or SSE reply
    C-->>M: single JSON-RPC response (Req 21.4)
    M->>M: filter tools / relay result (Req 19/20)
    M-->>G: JSON-RPC response with guest's id
  end
```

### Package cache flow

```mermaid
flowchart TD
  A["/pkg/&lt;sub&gt;/&lt;rest&gt;"] --> B["Req 23: method, traversal, kind, query, pattern checks"]
  B -->|refused| X["403/404/400/405"]
  B -->|ok| C{"Metadata_Path or Artifact_Path?"}
  C -- metadata --> D["Req 26: acquire one of 4 slots, fetch ≤32MiB, rewrite, never cached"]
  C -- artifact --> E{"valid Cache_Entry?"}
  E -- yes --> F["Req 28: serve from .bin/.meta, no upstream"]
  E -- no --> G["Req 24/25: GET upstream (redirect only for gh-zip/gh-codeload)"]
  G --> I["Req 27: stream to guest while writing temp file"]
  I --> J["Req 28: rename to .bin/.meta, evict oldest if over Pkg_Cache_Max"]
```

## Components and Interfaces

### Exported surface (Requirement 1 criterion 9 — exactly these five)

```go
package egress

// Config configures one Handler for one Session. The zero Config is valid and refuses every request
// (Requirement 2 criteria 1, 7).
type Config struct {
	Permit   policy.Permit // read once, at New; see "Permit access" below
	Phase    policy.Phase
	PkgProxy bool // PkgProxy_Active = PkgProxy && Phase == policy.PkgInstall

	Halted func() bool          // nil: never halted (A-2)
	Secret func(ref string) (string, error) // nil: Default_Secret_Func (A-2)
	Emit   func(Event)          // nil: discard (A-2)

	PkgCacheDir string // outside the project; chosen by cmd/airlock
	PkgCacheMax int64  // <=0 disables the cache (Requirement 28 criterion 7)

	// ProviderPathPrefixes is the stopgap source of Requirement 13's Path_Restriction (C-2): provider name ->
	// allowed Route_Rest prefixes. A missing or empty entry means no restriction.
	ProviderPathPrefixes map[string][]string

	// PkgKindAliases is a design addition, not in Requirement 2 criterion 2's base list, proposed to resolve C-1
	// without editing internal/policy. It maps a guest-facing Pkg_Kind name to the registry-route sub-name this
	// Handler looks up in the Permit (default: identity, i.e. the Pkg_Kind name itself). See "Decisions on open
	// items", C-1. FLAGGED: cmd/airlock may leave this nil, in which case files-pypi/gh-zip/gh-codeload stay
	// unreachable under the default permit exactly as the requirements describe.
	PkgKindAliases map[string]string
}

// Event is one audit fact. Decision is always "deny" in this spec (Q-3); the field is a plain string, not a new
// exported type, to keep Requirement 1 criterion 9's exported-identifier list at exactly five.
type Event struct {
	Component string // "connect", "http", "factotum", "mcp" or "pkg"
	Phase     policy.Phase
	Target    string // truncated to 128 bytes (Requirement 2 criterion 10)
	Decision  string // "deny"
	Detail    string // never a secret, header, query, body, argument or upstream reply byte (Req 2.11, 22.2, 22.3)
}

// New returns a Handler for cfg. New never returns nil and never parses a permit or reads a file for policy
// (Requirement 2 criteria 1, 3).
func New(cfg Config) http.Handler

// SafeDial is the dialer every upstream connection in this package goes through, directly or via the Dial_Seam.
// Its Control hook refuses any address for which isPublicIP returns false.
var SafeDial = &net.Dialer{Timeout: 20 * time.Second, Control: safeDialControl}

// ErrNonPublicIP is wrapped by every error SafeDial's Control hook returns.
var ErrNonPublicIP = errors.New("egress: address is not a public IP")
```

### Permit access (Requirement 2 criterion 3)

`New` calls `cfg.Permit.ConnectHosts(cfg.Phase)`, `RegistryRoutes()`, `ProviderRoutes()` and `MCPServers()` exactly
once each, and stores their results in unexported fields of the `*handler` the returned `http.Handler` wraps. Every
later request reads only those stored slices; `MCPToolAllowed` is the one Permit method called per request (it is a
pure byte-exact lookup with no allocation to cache, Requirement 12 of `internal/policy`'s own design). Because
`policy.Permit`'s methods are pure value methods with no observable call-counting hook, "called once" is enforced by
code shape (one call site in `New`, none elsewhere) and checked by a source-scan test rather than a runtime spy —
the same limitation the design notes for Requirement 2 criterion 3 in "Decisions on open items".

### Internal types

```go
// dial is the Dial_Seam. Production value: SafeDial.DialContext. Only _test.go files assign it.
var dial = SafeDial.DialContext
// type: func(ctx context.Context, network, address string) (net.Conn, error)

// secretSlot is one entry of the per-route secret cache (Requirement 14).
type secretSlot struct {
	mu    sync.Mutex
	value string // "" until resolved; never cached on failure
	ready bool
}

// mcpSession is one entry of the per-server Upstream_Session table (Requirements 18, 21).
type mcpSession struct {
	bootstrap sync.Mutex // held only while (re)initializing; guards version/sessionID
	version   string
	sessionID string
	sem       chan struct{} // len == MCP_Concurrency_Limit, acquired per call
	budget    atomic.Int64  // counts down from MCP_Request_Budget
}

// pkgMetaSlotsCh bounds concurrent metadata fetch+rewrite operations (Requirement 26.1); buffered chan of size
// pkgMetaSlots, acquired for the duration of one fetch.

// Pkg_Kind and its six values (Requirement 24.1).
type pkgKind string

const (
	pkgKindNPM        pkgKind = "npm"
	pkgKindPyPI       pkgKind = "pypi"
	pkgKindFilesPyPI  pkgKind = "files-pypi"
	pkgKindPackagist  pkgKind = "packagist"
	pkgKindGHZip      pkgKind = "gh-zip"
	pkgKindGHCodeload pkgKind = "gh-codeload"
)

// jsonrpcMessage is the gateway's own wire struct, used only to decode enough of a guest message to classify it
// and to encode every outgoing message the gateway builds (Requirement 22.1). It is never re-serialized from a
// guest object field-for-field; each outgoing message is constructed with named fields.
type jsonrpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonrpcError   `json:"error,omitempty"`
}

type jsonrpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
```

Design points:

- **No mutex on the Handler as a whole.** Every per-request decision (admission, dispatch, pattern matching) is a
  pure function of the immutable stored Permit slices and the request, so the only locks in the package are the
  three narrow ones above: one per secret-route, one per MCP-server session, and the cache-directory-eviction lock
  in `pkgstore.go`. This keeps Requirement 2 criterion 8's "safe for concurrent requests" claim provable by
  inspection of three small critical sections rather than one large one.
- **Secret cache is a map of pointers, not a map of values.** `secret.go` keeps `map[credentialRef]*secretSlot`
  under one outer `sync.Mutex` that is held only long enough to find-or-create the slot; the slot's own mutex is
  held while resolving, so concurrent requests for *different* routes never block each other, and concurrent
  requests for the *same* route block behind one `Secret_Func` call (Requirement 14 criterion 3).
- **`mcpSession.sem` doubles as both the concurrency limiter and the "session exists" signal is avoided on purpose.**
  Keeping `bootstrap` (session setup) and `sem` (per-call concurrency) as separate primitives means a slow
  bootstrap under `MCP_Call_Timeout` cannot be mistaken for a concurrency-limit rejection, and a concurrency
  rejection (Requirement 21.8) never discards or re-initializes the session.

## Data Models

### Event (wire-adjacent, in-memory only)

`Event` (above) is the entire data model this package exposes outward. Every other structure is internal:

| Field | Source | Truncation / redaction |
| --- | --- | --- |
| `Component` | fixed per dispatch branch | none (closed set of 5 values) |
| `Phase` | `Config.Phase` | none |
| `Target` | host:port, path, server name or tool name, as the requirement names it | 128 bytes (Req 2.10) |
| `Decision` | always `"deny"` | — |
| `Detail` | fixed text, or Requirement 16's redacted error-body snippet | secret occurrences replaced with `[REDACTED]`; never a header value, query string, body, tool argument or raw upstream reply otherwise (Req 2.11, 22.2, 22.3) |

### Credential_Reference grammar (shared with `internal/policy`, re-derived here per A-8)

```
keychain:airlock-<x>   <x> matches [a-z0-9-]{1,64}
env:AIRLOCK_<X>        <X> matches [A-Z0-9_]{1,64}
```

`internal/policy` validates this grammar at `Parse` time; `internal/egress` cannot import that validator (layering:
policy exposes no exported grammar-check function, only the stored strings), so `secret.go` re-derives the same two
regular expressions for `Default_Secret_Func`'s own validation (Requirement 14 criterion 8). A `prop_credential_test.go`
property (Property 25 below) cross-checks this copy against example references `internal/policy` accepts, so the two
copies cannot silently drift without a failing test.

### Pkg_Path_Pattern (Requirement 23 glossary, compiled once per kind)

Each pattern is an anchored `regexp.Regexp` built from the segment character class `[A-Za-z0-9._~@+-]+`, with no
empty, `.` or `..` segment, matching the shapes the glossary lists verbatim:

| Pkg_Kind | Pattern (informal) |
| --- | --- |
| `npm` | `<name>(/-/<file>\.tgz)?` or `@<scope>/<name>(/-/<file>\.tgz)?` |
| `pypi` | `simple/` \| `simple/<project>/` \| `pypi/<project>/json` \| `pypi/<project>/<version>/json` |
| `files-pypi` | `packages/<seg>(/<seg>)*` |
| `packagist` | `packages\.json` \| `p2/<vendor>/<package>\.json` \| `p2/<vendor>/<package>~dev\.json` |
| `gh-zip` | `repos/<owner>/<repo>/zipball/<ref>` where `<ref>` is `<seg>(/<seg>)*` |
| `gh-codeload` | `<owner>/<repo>/zip/<ref>` \| `<owner>/<repo>/legacy\.zip/<ref>` |

`Metadata_Path` is every accepted path except the `npm` `/-/<file>.tgz` form and every `files-pypi`/`gh-zip`/
`gh-codeload` path, which are `Artifact_Path` (glossary). This table is the implementer's to finish exactly as
written; the tests check conformance to the glossary's grammar, not an arbitrary implementation.

### Cache_Entry on disk (Requirement 28)

```
<Cache_Dir>/<64-hex Cache_Key>.bin    the body, mode 0600
<Cache_Dir>/<64-hex Cache_Key>.meta   {"status":200,"contentType":"...","size":N}, mode 0600
```

`Cache_Key = hex(sha256(decoded "/pkg/<sub>/<rest>"))`. No guest byte reaches a file name directly; the design's
Property 28 (file-name confinement) is exactly the check that this holds under adversarial guest paths.

## Decisions on open items

Every conflict, question, scope note and assumption `requirements.md` flagged is carried forward here. `FLAGGED`
means the project owner can overrule the default without redoing requirements; everything else is settled by the
requirements themselves and restated for traceability.

- **C-1 (package sub-names).** Default adopted: the six `Pkg_Kind` names are exactly the brief's names
  (`npm`, `pypi`, `files-pypi`, `packagist`, `gh-zip`, `gh-codeload`), matched against the Permit by exact
  `/pkg/<name>/` prefix, with no change to `internal/policy`. `Config.PkgKindAliases` (new, optional) lets
  `cmd/airlock` map a `Pkg_Kind` name to a different prefix sub-name to look up, so a future permit or alias
  config can make `files-pypi`/`gh-zip`/`gh-codeload` reachable without touching `internal/policy`. **FLAGGED:**
  with `PkgKindAliases` nil (the default), those three kinds stay unreachable under the shipped default permit,
  exactly as the requirements describe; the project owner decides whether `cmd/airlock` should populate it.
- **C-2 (route path restrictions).** Default adopted: `Config.ProviderPathPrefixes map[string][]string`, keyed by
  `ProviderRoute.Provider`, is the sole source (A-1). `internal/policy` gets no new field. **FLAGGED:** where this
  map is populated from (a per-provider constant, a future permit field, a CLI flag) is `cmd/airlock`'s decision,
  out of this spec's scope.
- **C-3 (restoring the error body).** Adopted as the requirements resolve it: Requirement 16 delivers only the
  redacted bytes, never the true original bytes, because restoring them would let a secret the upstream echoes
  reach the guest (security invariant 2). Not flagged; this follows from a non-negotiable invariant.
- **S-1 (steps 9 and 10 split).** Restated: this spec's `go test ./internal/egress` covers both Factotum and the
  MCP gateway against mock upstreams; the real ~490-package `pnpm install`, the guest `connect()` → `ENETUNREACH`
  check, and any guest-side agent check belong to `make e2e` with a live VM, not this package's test suite.
- **Q-1 (phase gating of Factotum/MCP).** Default adopted: no phase gating beyond Requirement 4's dispatch, which
  gates only `Pkg_Proxy` behind `PkgProxy_Active`. Factotum and the MCP gateway serve whatever the Permit lists in
  both phases, exactly as every acceptance criterion in Requirements 11–22 states. **FLAGGED:** if the project
  owner decides `pkg:install` should serve neither, the change is a one-line addition to the dispatch rule of
  Requirement 4 (`phase == policy.AgentCode` guarding the Factotum/MCP branches), with no change to any other
  component; this design leaves that addition out because no acceptance criterion currently asks for it.
- **Q-2 ("1000 server requests/session").** Adopted as the glossary resolves it: `MCP_Request_Budget` counts
  JSON-RPC requests the gateway sends to one server during one Session, including `initialize`. Not flagged.
- **Q-3 (allow events).** Default adopted: `Event.Decision` is always `"deny"`; no allow event is ever emitted
  (A-3). `Event.Decision` is kept as a plain string rather than a two-value enum type, so that adding an `"allow"`
  value later needs no new exported type and does not touch Requirement 1 criterion 9's five-identifier list.
  **FLAGGED:** if the project owner wants audit visibility into successful requests (for rate-limiting or review),
  that is an additive change to `events.go` and to `cmd/airlock`'s audit mapping, not a breaking one.
- **A-1 to A-12.** Adopted exactly as written in `requirements.md`; the Components and Interfaces section above
  gives the concrete Go shapes for A-1 (`Config` fields, `Event`, `New`, `SafeDial`), A-2 (nil-field defaults), A-7
  (the address-range list lives in `dial.go`'s `isPublicIP`), A-9 (MCP protocol details live in `mcp.go`), A-10
  (package-cache details live in `pkgmatch.go`/`pkgstore.go`) and A-12 (no build constraint on any non-test file,
  matching Requirement 1 criterion 6).

### Implementation decisions (new in this design, not previously flagged)

- **I-1 (status-code source of truth).** A-6 fixes every status code the requirements name explicitly. Two codes
  A-6 leaves implicit are fixed here: a `Config.ProviderPathPrefixes`/`Config.PkgCacheDir` validation never fails
  closed with a 5xx at construction time — `New` never returns an error (Requirement 2.1) — so a malformed Config
  behaves as whatever its fields literally mean (e.g. an empty `PkgCacheDir` disables the cache per Requirement
  28.7, not an error). Not flagged; this follows directly from Requirement 2.1's "returns a non-nil Handler for
  every Config" totality.
- **I-2 (constants and test seams).** Every production constant Requirement 31.7 names
  (`maxPkgMetaBytes`, `pkgMetaSlots`, `maxPkgCacheBytes`, `MCP_Request_Cap`, `MCP_Reply_Cap`, `MCP_Call_Timeout`,
  `MCP_Concurrency_Limit`, `MCP_Request_Budget`, `Redirect_Hop_Limit`, `Error_Peek_Limit`, SafeDial's 20s timeout)
  is an unexported `const` or `var` in `limits.go`/`dial.go`, each with an unexported test-only setter
  (`withPkgCacheMaxBytes(n int64) (restore func())`-shaped) so a test can lower it without changing production
  behavior, mirroring `internal/capfs`'s `BoundedRead` maximum pattern.
- **I-3 (secret cache keyed by Credential_Reference, not by route).** Two Provider_Routes or MCP_Servers that share
  one `Credential_Reference` string share one `secretSlot`, so `Secret_Func` is called once for that reference even
  across different routes — a stricter reading of Requirement 14.1's "per Provider_Route" cache, chosen because it
  cannot call `Secret_Func` *more* often than the requirement allows and avoids resolving the same Keychain item
  twice in the same Session. **FLAGGED:** if the project owner wants strictly per-route caching even when two
  routes share a reference, the map key changes from the reference string to `(routeKind, routeName)`.
- **I-4 (JSON-RPC id passthrough).** `jsonrpcMessage.ID` is kept as `json.RawMessage` end to end — decoded from the
  guest, never re-typed into a Go `string`/`float64` — so a guest-supplied numeric id round-trips with its exact
  original formatting (no `1` becoming `1.0`), satisfying Requirement 17.8/20.5 without a canonicalization step
  that the requirements never ask for.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system —
essentially, a formal statement about what the system should do. Properties serve as the bridge between
human-readable specifications and machine-verifiable correctness guarantees.*

The prework above classified every acceptance criterion in `requirements.md`. Most of this package's security rules
are pure classifiers and transformations (host/address admission, path-pattern matching, header stripping, JSON-RPC
shape validation, metadata rewriting, cache eviction) over rich input spaces, which is exactly where
property-based testing earns its cost; these become the properties below. Criteria that name one or two concrete,
low-variance scenarios (a specific status code on a specific condition, a specific header value) become unit/table
tests instead, per Requirement 31.1/31.5, and are not restated as properties. Property reflection merged several
near-duplicate criteria — the CONNECT and plain-HTTP admission rules share one classifier property (Property 12);
the four "never forward a guest header except an allowed subset" rules (plain HTTP, Factotum, MCP, package cache)
stay as four properties because each guards a different allowed-header set and a different upstream, and each has
its own mutation-register entry; the two guest-string-truncation rules (Requirement 2.10 and 20.6) merge into one
(Property 5); the three "no sensitive content leaks" rules (2.11, 22.2, 22.3) merge into one (Property 6).

Each property is implemented by a single `rapid` property test running at least 100 iterations (1,000 under
`-rapid.checks=1000`), tagged `// Feature: egress, Property N: <text>`.

### Property 1: Construction totality

*For any* `Config`, including the zero `Config`, `New(cfg)` returns a non-nil `http.Handler`.

**Validates: Requirements 2.1**

### Property 2: Zero-Config refuses everything

*For any* request sent to a `Handler` built from the zero `Config`, the `Handler` refuses the request and makes
zero Dial_Seam calls.

**Validates: Requirements 2.7**

### Property 3: Halt is absolute

*For any* request of any kind (`CONNECT`, plain HTTP, `/pkg/`, `/mcp/`, provider paths) sent while `Halted` returns
true, the `Handler` responds `503`, makes zero Dial_Seam calls and zero `Secret_Func` calls.

**Validates: Requirements 3.4**

### Property 4: Concurrent callback safety

*For any* set of concurrently issued requests against one `Handler`, `Halted`, `Secret_Func` and `Emit_Func` are
called a number of times and with values consistent with the requests actually made, with no data race (checked
under `-race`).

**Validates: Requirements 2.8**

### Property 5: Guest-chosen strings are truncated before they reach an Event

*For any* guest-chosen string (a host, a path, an MCP server name or an MCP tool name) of any length, the
corresponding field of an emitted `Event` is at most 128 bytes.

**Validates: Requirements 2.10, 20.6**

### Property 6: No sensitive content reaches an Event, an error message or process output

*For any* request whose headers, query string, body, tool arguments or secret value contain a planted unique
marker, no emitted `Event`, JSON-RPC error message or HTTP error body contains that marker, except the redacted
snippet Requirement 16 defines.

**Validates: Requirements 2.11, 22.2, 22.3**

### Property 7: A secret never reaches an unauthorized sink

*For any* resolved secret value, across any sequence of requests to any set of configured routes, the value never
appears in a file, a log, a response to the guest, or a request to any host other than the one Provider_Route or
MCP_Server upstream it was resolved for.

**Validates: Requirements 14.2**

### Property 8: Dispatch falls through to Factotum by exclusion

*For any* decoded request path that neither equals `/mcp` nor begins with `/mcp/` nor begins with `/pkg/`
(including near-misses such as `/mcpx`, `/pkgs/` and `/MCP/x`), the request reaches Factotum.

**Validates: Requirements 4.8**

### Property 9: `isPublicIP` matches an independent CIDR model

*For any* IPv4 or IPv6 address, including the boundary and degenerate cases of Requirement 6 (zero `netip.Addr`,
nil `net.IP`, addresses at and adjacent to every listed range), `isPublicIP` agrees with an independently built
`netip.Prefix`-list membership test.

**Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.6**

### Property 10: IPv4-mapped addresses are never public

*For any* IPv4 address `a`, public or not, `isPublicIP` of the IPv4-mapped IPv6 form of `a` (`::ffff:a.b.c.d`) is
false.

**Validates: Requirements 6.5**

### Property 11: SafeDial's Control hook enforces `isPublicIP` per attempt

*For any* sequence of candidate addresses a resolver returns for one dial, `SafeDial`'s `Control` hook is invoked
once per candidate with that candidate's own address, refuses every candidate for which `isPublicIP` is false (or
the network is not `tcp`/`tcp4`/`tcp6`) with an `ErrNonPublicIP`-wrapping error, and never prevents the dialer from
trying a later candidate.

**Validates: Requirements 5.2, 5.3, 5.4, 5.6**

### Property 12: Host/port admission classifier

*For any* host string (including IP_Literal forms, `github.com` and its subdomains, ASCII case variants of a
configured Registry_Host or Connect_Host, and ordinary hostnames) and port, a `CONNECT` or plain-HTTP request is
admitted if and only if: the port matches the scheme's fixed port (443 or 80), the host is not an IP_Literal, the
host is not a Banned_GitHub_Host, the host is a Connect_Host for the configured phase, and the host is not a
Registry_Host while PkgProxy_Active.

**Validates: Requirements 8.4, 8.5, 8.6, 8.7, 8.9, 10.1, 10.2, 10.3**

### Property 13: Tunnel half-close round trip

*For any* byte sequence of 0 to 65,536 bytes written into an established `CONNECT` tunnel before the writer closes
its write side, an echoing Mock_Upstream returns the same bytes, and the guest reads them completely before the
tunnel closes.

**Validates: Requirements 9.7**

### Property 14: Plain-HTTP header stripping

*For any* generated set of request headers, including `Proxy-Authorization`, every `Proxy-*` name, and every
hop-by-hop header name, the request a Mock_Upstream receives through the plain-HTTP proxy holds none of them.

**Validates: Requirements 10.5**

### Property 15: Factotum routing safety

*For any* set of configured Provider_Routes (including overlapping prefixes) and any request path, including
paths that differ from a configured `Prefix` only in letter case, trailing slash or a percent-encoded `.`, the
Handler sends an upstream request only when the path begins with some Provider_Route `Prefix` byte for byte, the
match is the longest such prefix among the configured routes, and the resulting Route_Rest holds no `.` or `..`
segment after percent-decoding.

**Validates: Requirements 11.1, 11.3, 11.5**

### Property 16: Arbitrary method strings outside GET/HEAD/POST are refused

*For any* HTTP method string not exactly `GET`, `HEAD` or `POST`, a Factotum request is refused with `405`.

**Validates: Requirements 12.1**

### Property 17: Method-override header detection

*For any* header name, a Factotum request is refused with `400` exactly when the name, lowercased with every `_`
replaced by `-`, contains `method-override` or equals `x-http-method` or `x-method`.

**Validates: Requirements 12.2, 12.6**

### Property 18: Method-override query-parameter detection

*For any* raw query string built from pairs separated by `&` or `;`, with keys and values in raw or
percent-escaped form, a Factotum request is refused with `400` exactly when some pair's key, compared raw or
unescaped, is `_method` or `$httpMethod`, or when a key or value fails to unescape.

**Validates: Requirements 12.3, 12.4**

### Property 19: Path-restriction matching

*For any* configured list of allowed Route_Rest prefixes for a Provider_Route and any Route_Rest, a Factotum
request is refused with `403` exactly when the list is non-empty and Route_Rest begins with none of its entries.

**Validates: Requirements 13.1**

### Property 20: Secret resolution is single-flight per credential

*For any* number of concurrent requests that need the same unresolved Credential_Reference, `Secret_Func` is
called exactly once (checked under `-race`).

**Validates: Requirements 14.3**

### Property 21: A failed secret resolution is never cached

*For any* sequence of `Secret_Func` outcomes (errors followed eventually by a success) for one Credential_Reference,
every request before the first success calls `Secret_Func` again, and the first success is the one value later
requests reuse from the cache.

**Validates: Requirements 14.4**

### Property 22: Bad secret values are rejected without ever reaching the guest or the upstream

*For any* `Secret_Func` result that is an error, an empty string, or a string containing a byte below `0x20` or
equal to `0x7f`, or any route with an empty `Credential`, the Handler responds `502`, opens no upstream connection,
and emits a Deny_Event that names only the Credential_Reference.

**Validates: Requirements 14.5**

### Property 23: Credential_Reference grammar is total

*For any* string, `Default_Secret_Func` returns an error without reading the environment or starting a process
exactly when the string does not match the `keychain:airlock-<x>` or `env:AIRLOCK_<X>` grammar.

**Validates: Requirements 14.8**

### Property 24: Factotum header stripping and injection

*For any* generated set of guest request headers, including every Guest_Credential_Headers name with arbitrary
values, the request a Mock_Upstream receives holds none of the guest's Guest_Credential_Headers values and holds
the injected `AuthHeader` exactly once, with the resolved secret (and `AuthScheme`, when set).

**Validates: Requirements 15.1, 15.7**

### Property 25: Upstream error-body redaction

*For any* resolved secret and any upstream error body (status >= 400) in which the secret starts and ends within
the first 300 bytes, neither the emitted `Event` nor the guest-visible response body contains the secret.

**Validates: Requirements 16.1, 16.2, 16.4**

### Property 26: MCP server-name dispatch is exact-match only

*For any* configured MCP_Server name and any request path under `/mcp/`, the request reaches that server's gateway
code if and only if the text after `/mcp/` holds no `/` and equals the configured name byte for byte — a case
variant, a Unicode-normalized variant or a trailing-whitespace variant of the name does not match.

**Validates: Requirements 17.1**

### Property 27: MCP request body size is enforced before any other effect

*For any* request body size, the MCP_Gateway reads and processes the body only when its size is at most
MCP_Request_Cap; otherwise it responds `413`, resolves no secret and sends nothing upstream.

**Validates: Requirements 17.3**

### Property 28: MCP JSON-RPC envelope validation is total

*For any* byte string up to MCP_Request_Cap, the MCP_Gateway responds `400` with code `-32700` when the bytes are
not valid JSON, and `400` with code `-32600` when they decode to JSON that is not a single object, lacks
`"jsonrpc":"2.0"`, has a non-string `method`, or has an `id` that is present but is neither a JSON string nor a JSON
number.

**Validates: Requirements 17.4, 17.5, 17.8**

### Property 29: Unknown JSON-RPC methods are rejected with the guest's id

*For any* `method` string not in `{initialize, ping, tools/list, tools/call}`, the MCP_Gateway responds `200` with
a JSON-RPC error of code `-32601` carrying the original request `id`.

**Validates: Requirements 17.7**

### Property 30: Protocol-version negotiation falls back to the newest version

*For any* string that is not one of the three MCP_Versions (including a missing field, on `initialize`, and
including any such string an upstream server answers with, on session bootstrap), the negotiated version is
`2025-11-25`, and an unsupported upstream answer discards the Upstream_Session.

**Validates: Requirements 18.3, 18.6**

### Property 31: MCP upstream session bootstrap is single-flight per server

*For any* number of concurrent calls to one MCP_Server that need a new Upstream_Session, exactly one `initialize`
request and one `notifications/initialized` notification are sent (checked under `-race`), and a bootstrap or call
failure causes the next call to bootstrap again.

**Validates: Requirements 18.8**

### Property 32: `tools/list` filtering is a complete, order-preserving subsequence

*For any* upstream `tools` array and any tool allowlist (including names that differ from an allowlist entry only
by case, Unicode normalization, trailing whitespace, or the literal entry `*`), the answer's `tools` array holds
exactly the upstream entries whose `name` matches an allowlist entry byte for byte, in upstream order, with no other
field of the upstream result present.

**Validates: Requirements 19.2, 19.4, 19.5, 19.6**

### Property 33: `tools/call` parameter validation is total

*For any* JSON value for `params` and, when `params` is an object, any JSON value for `arguments`, the MCP_Gateway
answers with a JSON-RPC error of code `-32602` and sends nothing upstream exactly when `params` is not an object,
`params.name` is not a string, or `arguments` is present and is not a JSON object (including `null`, an array, a
string or a number).

**Validates: Requirements 20.1, 20.3**

### Property 34: MCP upstream client never forwards a guest header

*For any* generated set of guest request headers, the request a Mock_Upstream receives for an upstream MCP call
holds only `Content-Type`, `Accept`, `MCP-Protocol-Version`, `Mcp-Session-Id` and, when configured, `Authorization`
— never a guest-supplied header of any name.

**Validates: Requirements 21.2**

### Property 35: SSE reply reading finds the matching response and ignores the rest

*For any* generated sequence of SSE events (unrelated notifications, requests the server should not send, and
exactly one JSON-RPC response whose `id` matches the outgoing request) placed in any order and at any position
within MCP_Reply_Cap bytes, the MCP_Gateway returns that one response and nothing else, and a reply exceeding the
cap or using an unrecognized content type yields `502`.

**Validates: Requirements 21.4, 21.5**

### Property 36: MCP per-server concurrency limit holds and recycles

*For any* number of calls issued concurrently to one MCP_Server, at most MCP_Concurrency_Limit are in flight at
once, any excess are refused with `429` and send nothing upstream, and every call that completes, fails or times
out frees its slot for a later call (checked under `-race`).

**Validates: Requirements 21.8**

### Property 37: MCP request budget is enforced as a running count

*For any* sequence of calls to one MCP_Server, including the `initialize`/`notifications/initialized` bootstrap
pair in the count, calls succeed in reaching the upstream until the MCP_Request_Budget is spent, after which every
further call is refused with `403` and sends nothing upstream.

**Validates: Requirements 21.9**

### Property 38: A non-2xx MCP upstream status never leaks its body

*For any* non-2xx upstream status and any upstream body containing a planted marker, the MCP_Gateway responds
`502`, and the marker appears in neither the guest-visible response nor any `Event` or process output.

**Validates: Requirements 21.10**

### Property 39: Only gateway-built messages leave the host to an MCP server

*For any* guest JSON-RPC request body up to MCP_Request_Cap bytes, including extra top-level fields, `_meta`,
nested `arguments` structures and unknown methods, every request a Mock_Upstream receives is one of exactly four
shapes (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`) built by the gateway with only the
fields the gateway sets, never a guest field verbatim.

**Validates: Requirements 20.4, 22.1, 22.4**

### Property 40: Package-cache request admission is a model-based gate

*For any* decoded request path and method, including encoded `.`/`..` segments, encoded `/`, extra segments,
trailing text and non-ASCII bytes, a Mock_Upstream receives a request through the Pkg_Proxy if and only if the
method is `GET` or `HEAD`, the path has no `.`/`..` segment, `<sub>` is a configured Pkg_Kind, the raw query string
is empty, and `<rest>` matches that kind's Pkg_Path_Pattern in full.

**Validates: Requirements 23.1, 23.2, 23.3, 23.5, 23.8**

### Property 41: Package-cache registry requests never carry a guest header beyond `Accept`

*For any* generated set of guest request headers, including `Authorization` and `Cookie`, the request a registry
Mock_Upstream receives holds only the guest's `Accept` header and headers the Handler builds itself.

**Validates: Requirements 23.7**

### Property 42: Upstream package requests are safely re-encoded, never a raw guest-byte copy

*For any* `(Pkg_Kind, rest)` pair accepted by Requirement 23's admission gate, decoding the path the Handler sends
upstream reproduces exactly the matched segments of `rest`, so no guest byte reaches the upstream request in a
position the admission gate did not already validate.

**Validates: Requirements 24.2**

### Property 43: GitHub redirect following is a model-based gate

*For any* `Location` value, including other hosts, `http` URLs, user information, look-alike hosts, uppercase
hosts, IP literals, other ports, relative references and chains longer than Redirect_Hop_Limit, the Pkg_Proxy opens
a connection for it only when every condition of Requirement 25 criterion 1 holds, and a refused redirect's
Deny_Event names the host but never the query string.

**Validates: Requirements 25.1, 25.3, 25.5**

### Property 44: Metadata rewriting is idempotent and matches no leftover occurrence

*For any* metadata response body, including Rewrite_Match occurrences in both plain and JSON-escaped form and
overlapping matches, the rewritten body contains no occurrence of a Rewrite_Match, and rewriting the rewritten body
again produces identical bytes.

**Validates: Requirements 26.7**

### Property 45: Metadata rewriting round-trips when the rewrite target is absent

*For any* metadata response body containing no occurrence of the Rewrite_Base, rewriting the body and then
substituting every occurrence of Rewrite_Base-followed-by-`Prefix` back to the corresponding Rewrite_Match
reproduces the original bytes exactly.

**Validates: Requirements 26.8**

### Property 46: Metadata fetch concurrency is bounded

*For any* number of concurrent metadata requests, at most Pkg_Meta_Slots run their fetch-and-rewrite at once, and
the rest proceed once a slot frees or abort cleanly if the guest disconnects while waiting (checked under `-race`).

**Validates: Requirements 26.1**

### Property 47: Artifact size handling respects the cache size cap

*For any* announced and actual artifact body size relative to Max_Pkg_Cache_Bytes, the Pkg_Proxy stores a cache
entry if and only if the final body size is within the cap, and the guest always receives the complete body
regardless of whether it was stored.

**Validates: Requirements 27.2**

### Property 48: Truncated or disconnected artifact transfers leave no cache artifact

*For any* artifact body length from 1 to 1,048,576 bytes, when a Mock_Upstream announces the full length but sends
only a strict prefix before closing, or when the guest disconnects at any offset within the body, the affected
transfer ends in a guest-visible transfer error, and the Cache_Dir holds no `.bin`, `.meta` or `.tmp` file for that
key afterward.

**Validates: Requirements 27.3, 27.7, 27.8**

### Property 49: Cache file names never carry a guest byte

*For any* guest-supplied request path, including paths crafted to resemble file-system metacharacters, every file
the Pkg_Proxy creates in the Cache_Dir has a name matching `^[0-9a-f]{64}\.(bin|meta|tmp)$`, derived only from the
Cache_Key and a fixed suffix.

**Validates: Requirements 28.2**

### Property 50: Cache hit/miss classification matches the stated validity rule

*For any* constructed state of a cache entry's `.bin` and `.meta` files (both present and consistent, one missing,
sizes mismatched, or `.meta` undecodable), a request for that Artifact_Path is served from the cache without an
upstream call if and only if both files exist, `.meta` decodes, and the recorded size equals the `.bin` file's
size; an invalid entry's files are both removed.

**Validates: Requirements 28.3, 28.4**

### Property 51: Cache eviction keeps the total size bounded and evicts the oldest first

*For any* sequence of 1 to 40 stores with body sizes from 1 to 4,096 bytes and a Pkg_Cache_Max from 1 to 16,384,
the total cache size never exceeds Pkg_Cache_Max immediately after a store, never exceeds the Evict_Target after an
eviction runs, and every entry an eviction removes is among the oldest remaining entries by the stated tie-break
(`.meta` modification time, then Cache_Key).

**Validates: Requirements 28.5, 28.6, 28.8**

### Property 52: Concurrent cache access never serves a short body

*For any* interleaving of concurrent stores, hits and evictions touching overlapping cache keys, the Pkg_Proxy
never answers a request from a `.bin` file shorter than the size recorded in its `.meta` file at the moment of
reading (checked under `-race`).

**Validates: Requirements 28.9**

## Error Handling

### The one sentinel

| Sentinel | Raised when |
| --- | --- |
| `ErrNonPublicIP` | `SafeDial`'s `Control` hook refuses a dial attempt's address (Requirement 5.3, 5.6) |

Every other failure in this package is an HTTP status code and, where the requirements specify it, a `Deny_Event`
— there is no second exported sentinel, because nothing else in this package's public contract needs one:
`New` never fails (Requirement 2.1) and the Handler never panics or returns a Go `error` to its caller. Internal
helpers that can fail (`Default_Secret_Func`, the cache's file operations, JSON-RPC decoding) return ordinary
wrapped errors (`%w`) that this package's own code inspects with `errors.Is`/`errors.As`; none of those internal
errors is exported.

### Design rules for error construction

- **Fail closed, mechanically.** Every `switch` over an HTTP method, a `Pkg_Kind`, a `Phase` or a JSON-RPC method
  has a `default` branch that refuses (Requirement 29.5); this is what makes Properties 16, 29, 32 and 40's
  "exactly these methods/kinds/values succeed" totality claims hold rather than silently falling through.
- **Refusal implies no side effect, structurally.** `events.go` exposes one helper, `deny(w, status, ev, before
  func())`, that runs `before` (dial, secret resolution, cache read — whichever the branch needs to skip), then
  calls `Emit_Func` with exactly one `Deny_Event`, then calls `WriteHeader(status)`. Every refusal branch calls
  `deny` instead of writing a status directly, so Requirement 2 criterion 9's ordering and Requirement 31.2's "zero
  upstream, zero secret calls on refusal" are enforced by using one code path rather than by convention across
  eighteen call sites.
- **No secret or guest-content leakage in error text.** `Event.Detail` and every JSON-RPC error `message` are built
  from fixed strings and the already-truncated `Target`, never from a header value, a query string, a body, or an
  unredacted upstream reply — the same discipline `internal/policy`'s parser errors use for credential values,
  extended here to cover request/response content generally (Properties 6, 7, 25, 38, 39).
- **Resource safety on every path.** A dial that fails, a secret resolution that fails, or a cache write that fails
  always closes whatever it opened (the upstream connection, the temp file) before the Handler returns a response;
  `pkgstream.go`'s truncation and disconnect paths (Property 48) are the sharpest tests of this rule, since they
  are the paths most tempted to leave a partial file behind.
- **TLS and proxy environment are never consulted for trust decisions.** `http.Transport.Proxy` is left `nil`
  (Requirement 7.4) and every `https` dial verifies the certificate chain and host name with no
  `InsecureSkipVerify` in non-test code (Requirement 7.5); a test-only seam injects a trusted test CA rather than
  disabling verification (Requirement 30.2).

## Testing Strategy

### Dual approach

- **Property tests (`pgregory.net/rapid` v1.3.0)** implement the 52 correctness properties above, one `rapid`
  property each, minimum 100 iterations (1,000 under `-rapid.checks=1000`), tagged
  `// Feature: egress, Property N: <text>`. `rapid` is the pinned, project-wide property library; property-based
  testing is applied, not written from scratch.
- **Unit / table tests** cover the EXAMPLE- and EDGE_CASE-classified criteria from the prework: the dispatch,
  CONNECT/plain-HTTP admission, Factotum-check-order, MCP-check-order and Pkg_Proxy-check-order decision tables of
  Requirement 31.1; one test per `IF` criterion (Requirement 31.5); the production-constant assertions of
  Requirement 31.7; and the source-scan tests of Requirement 31.8 (import purity, confinement, `InsecureSkipVerify`
  absence, `net.Dial*`/`http.DefaultTransport` absence, no-`os`-functions-outside-Cache_Dir).
- **Vacuity pairing (Requirement 31.3).** Every refusal test (property or unit) has a sibling control test that
  sends the same request with the refusing condition removed and asserts the Mock_Upstream *does* receive a
  request — so a refusal test cannot pass merely because the upstream was unreachable, matching the steering rule
  that "attack fixtures include a vacuity check".
- **Fuzz targets**, seeded under `internal/egress/testdata/fuzz/<target>/` (Requirement 31.6):
  - `FuzzMCPDecode` — arbitrary bytes into the MCP request decoder; never panics; a Mock_Upstream request, when one
    occurs, implies the decoded message satisfied Requirements 17.4/17.5's envelope checks.
  - `FuzzPkgPath` — arbitrary decoded paths into the Pkg_Proxy's admission gate; never panics; a Mock_Upstream
    request implies a full Pkg_Path_Pattern match (Property 40).
  - `FuzzMethodOverride` — arbitrary header-name and query-string bytes into the method-override detectors; never
    panics; a refusal implies the detection rule of Properties 17/18 actually matched.
  Seeds include the glossary's own worked examples (encoded `.`/`..`, `@scope/name/-/file.tgz`, a `_method` query
  pair split on `;`, an `x_http_method` header, a batch-array JSON-RPC body, an oversize body at the exact cap
  boundary).

### Test isolation (Requirement 30)

- **No real network, Keychain or home directory.** A shared `TestMain` aborts (non-zero, before any test) when
  `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an existing path, mirroring `internal/policy`'s and
  `internal/capfs`'s `TestMain` exactly (see that design's Decision G and its reconciliation note, which applies
  unchanged here). Every test that touches files sets those three variables to `t.TempDir()` subpaths.
- **`httptest` mock servers everywhere an upstream is needed.** Every component test starts an `httptest.Server`
  or `httptest.NewTLSServer` (or a raw loopback `net.Listener` for the MCP SSE/half-close tests that need low-level
  control) and substitutes the Dial_Seam with a function that connects only to that server's address, failing the
  test immediately for any other address — this is what makes "the Mock_Upstream received zero requests" assertions
  (Requirement 31.2) trustworthy rather than merely unobserved. TLS trust for an `httptest.NewTLSServer` is injected
  through an unexported `tls.Config`-building seam, never `InsecureSkipVerify` (Requirement 30.2).
- **Injectable `Secret_Func` and a never-called process runner.** Every test that resolves a credential sets
  `Config.Secret` directly; every test of `Default_Secret_Func` other than its own command-line test replaces the
  unexported process-runner variable with a function that fails the test if called, so no test ever starts
  `/usr/bin/security` (Requirement 30.3). `Default_Secret_Func`'s command line (path, arguments, environment) is
  tested by building the `*exec.Cmd` and inspecting it, never by running it (Requirement 30.4).
- **No non-loopback listener, no file outside `t.TempDir()`.** Enforced by code review convention and the shared
  test harness (`newMockUpstream(t)`, `newEgressTestConfig(t)` helpers in a `*_test.go` support file), checked by
  running the full suite with `git status --porcelain` before/after comparison in CI, same as the policy-and-capfs
  suite.
- **`-race` everywhere.** `go test -race -count=1 ./internal/egress` is the baseline command (Requirement 33.1);
  Properties 4, 20, 31, 36, 46 and 52 specifically exist to be run under `-race`, per Requirement 31.9.

### Mutation discipline (Requirement 32)

`internal/egress/mutation_register_test.go` adds a `Security_Rule_Register` in the same Go-table-plus-JSON-export
shape `internal/policy`'s register uses (same field names, same `-register.out` flag, same
`TestSecurityRuleRegisterExport`/`TestSecurityRuleRegister` pair), so `scripts/kiro-mutation-check.py --package
internal/egress` runs it with no script change. The register must cover, at minimum, the exact criteria Requirement
32 criterion 2 lists: Requirement 2 criteria 9, 10, 11, 12; Requirement 3 criterion 1; Requirement 4 criterion 7;
Requirement 5 criteria 2, 3; Requirement 6 criteria 1, 2, 5; Requirement 7 criteria 1, 4, 5; Requirement 8 criteria
3–7; Requirement 9 criterion 1; Requirement 10 criteria 1, 2, 3, 5; Requirement 11 criteria 3, 4; Requirement 12
criteria 1–4; Requirement 13 criterion 1; Requirement 14 criteria 2, 4, 5, 8; Requirement 15 criteria 1, 2, 3, 5;
Requirement 16 criteria 1, 2; Requirement 17 criteria 1, 3; Requirement 19 criterion 2; Requirement 20 criteria 2,
3, 4; Requirement 21 criteria 1, 2, 5, 7, 8, 9; Requirement 22 criteria 1, 2; Requirement 23 criteria 1–5, 7;
Requirement 24 criteria 3, 4; Requirement 25 criterion 1; Requirement 26 criteria 2, 3; Requirement 27 criteria 2,
3; Requirement 28 criteria 4, 5. Each entry names the criteria, the catching test(s) (usually the `rapid` property
test for that criterion's Property above, since a property test over a rich input space is normally the first thing
a weakening mutation breaks), and one source mutation (exact old text, weakened replacement). `Mutation_Command`
must report every entry `CAUGHT` (Requirement 32.3), and each catching test must fail — never hang — when its
mutation is applied (Requirement 32.4), re-using the same 300-second per-entry budget and whole-suite baseline
check `scripts/kiro-mutation-check.py` already implements.

### Import purity and surface tests

- An `Import_Purity_Test` parses every non-test `.go` file in `internal/egress/` with `go/parser`, independent of
  build constraints, and fails naming the file and import if anything other than the Go standard library and
  `internal/policy` is imported (Requirement 1 criteria 1, 4, 6); a sibling test covers `_test.go` files, allowing
  `pgregory.net/rapid` in addition (criterion 2).
- A golden **exported-surface test** (the same pattern `internal/capfs` uses) asserts the package's exported
  identifiers are exactly `{Config, Event, New, SafeDial, ErrNonPublicIP}` and fails on any addition, removal or
  signature change (Requirement 1 criterion 9).
- Source-scan tests assert: no `net.Dial`/`net.DialTimeout`/`(*net.Dialer).Dial*` outside `dial.go`'s definition of
  `SafeDial`, and no `http.DefaultTransport`/`http.DefaultClient`/`http.Get`/`http.Head`/`http.Post` anywhere
  (Requirement 7.2); no `InsecureSkipVerify` (Requirement 7.5); no `os` file function outside the Cache_Dir code
  path without an `airlock:allow-host-fs` comment, no `filepath.EvalSymlinks`/`Walk`/`WalkDir`, no bare
  `O_NOFOLLOW`, no import of `internal/capfs` (Requirement 29.1, 29.2); no `_ =` discarding the error of a
  security-deciding call (Requirement 29.6). These reuse `scripts/kiro-confinement-check.py` and
  `scripts/kiro-secret-scan.py` unchanged, run from the repository root against the new package (Requirement 29.7).

### Generators

- **Request generator.** Builds `*http.Request` values across all five dispatch branches: methods (including
  arbitrary strings for the method-validation properties), paths (valid, percent-encoded, traversal attempts,
  near-miss `/mcp`/`/pkg` prefixes), header sets (including every Guest_Credential_Headers name, Proxy-* names,
  hop-by-hop names, and Method_Override_Header shapes), and query strings (including `&`/`;`-separated
  Method_Override_Param shapes and percent-escape edge cases).
- **Address/host generator.** IPv4 and IPv6 addresses biased toward the boundaries of every CIDR range in
  Requirement 6, IPv4-mapped forms, IP_Literal strings in every accepted syntax (dotted-decimal, octal, hex,
  all-digit-last-label names), and host strings in every ASCII case variant of a configured Registry_Host,
  Connect_Host or Banned_GitHub_Host.
- **MCP generator.** JSON-RPC bodies ranging from well-formed to adversarial (missing `jsonrpc`, non-string
  `method`, batch arrays, scalars, extra top-level fields, deeply nested `arguments`, non-object `arguments` of
  every JSON kind), SSE event sequences with noise events around a matching-id response, and tool-name lists with
  case/Unicode-normalization/whitespace near-misses against an allowlist.
- **Package-cache generator.** Paths built from each Pkg_Kind's grammar plus systematic corruptions (encoded dots,
  encoded slashes, extra segments, non-ASCII bytes, query strings), and store/evict sequences (size, count, cap)
  for the eviction model property, mirroring `internal/policy`'s permit/path generator split between "valid
  documents" and "attack inputs" generators.

### Why property-based testing fits here

The security-critical parts of this package are classifiers and transformations over large input spaces — which
host/address strings are reachable, which paths match a package-registry grammar, which JSON-RPC shapes are valid,
which bytes a rewrite must remove — the same shape of problem `internal/policy`'s `Canonical`/`Decide`/pattern
matcher solved, one layer down, where property-based testing was already the right tool. The parts that are mostly
I/O (the tunnel's hijack-and-copy, the cache's file renames, the MCP client's HTTP round trip) are covered by a
smaller number of concurrency and round-trip/truncation properties over generated byte lengths, offsets and
interleavings, backed by the example and decision-table tests the requirements enumerate directly. Nothing in this
package is IaC, UI rendering, or simple CRUD, so no part of the Testing Strategy is replaced by snapshot or schema
testing.
