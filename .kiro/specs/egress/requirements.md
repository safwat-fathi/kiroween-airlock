# Requirements Document

## Introduction

This spec covers step 9 of the build order in `.kiro/steering/structure.md`: `internal/egress` (layer 4). The guest
has no network device. It talks to `127.0.0.1:8080`, which `cmd/airlock` bridges over vsock port 1027 to one
`http.Handler`. This package is that Handler. A halt gate sits in front of the Handler, and each request that passes
the gate goes to one of four parts:

- raw `CONNECT` tunnels and plain-HTTP proxying to allowlisted hosts;
- Factotum, the credential broker that injects real keys into requests for model providers;
- the MCP gateway, a hand-written JSON-RPC server and client that exposes allowlisted tools of remote MCP servers;
- the `/pkg/*` package cache, GET and HEAD only, active only in `pkg:install`.

All four open upstream connections only through `SafeDial`, which checks the resolved address of every attempt.

The package imports only `internal/policy` and sends audit facts out through a callback. The requirements use the
APIs that already exist. From `internal/policy`: the `Permit` methods `ConnectHosts(Phase) ([]string, error)`,
`RegistryRoutes()`, `ProviderRoutes()`, `MCPServers()`, `MCPServer(name)` and `MCPToolAllowed(server, tool)`; the
value types `RegistryRoute` (`Registry`, `Prefix`, `Upstream`, `Host`, `Credential`), `ProviderRoute` (`Provider`,
`Prefix`, `Upstream`, `Host`, `AuthHeader`, `AuthScheme`, `Credential`) and `MCPServer` (`Name`, `URL`, `Tools`,
`Credential`); and the `Phase` values `PkgInstall`, `AgentCode` and `PhaseInvalid`. Credential references reach this
package as strings. The policy package never resolves one, so this package does.

The step 9 check in `structure.md` becomes statements that this spec makes testable at package level: a
non-allowlisted host is refused, a registry `CONNECT` is refused while the package proxy is on, and a dial to a
non-public address fails. Verification is `go test -race -count=1 ./internal/egress` with `httptest` mock servers,
`rapid` properties, fuzz seeds, the layering, confinement and secret-scan hook scripts, and the mutation check in
`scripts/kiro-mutation-check.py`. No test uses the real network, the real Keychain or `/usr/bin/security`.

**Requirement map.** Requirements 1 to 4 cover the Handler and dispatch. Requirements 5 to 7 cover `SafeDial`.
Requirements 8 to 10 cover `CONNECT` and plain HTTP. Requirements 11 to 16 cover Factotum. Requirements 17 to 22
cover the MCP gateway. Requirements 23 to 28 cover the package cache. Requirements 29 to 33 cover hygiene and
verification.

**Conflicts and open items, flagged and not silently resolved.** Each needs a decision from the project owner. The
requirements below state the reading each one takes, so that the document stays testable.

- **C-1, package sub-names.** The brief names six package kinds: `npm`, `pypi`, `files-pypi`, `packagist`, `gh-zip`
  and `gh-codeload`. The embedded default permit (`internal/policy/default-permit.toml`, mirrored by `permit.toml`)
  uses the registry route prefixes `/pkg/npm/`, `/pkg/pypi/`, `/pkg/pypi-files/`, `/pkg/packagist/`,
  `/pkg/packagist-dist/` (upstream `codeload.github.com`) and `/pkg/packagist-api/` (upstream `api.github.com`). The
  names `files-pypi`, `gh-zip` and `gh-codeload` match none of them. These requirements use the brief's names and
  serve a kind only when the Permit holds a Registry_Route whose prefix is exactly `/pkg/<name>/`. Under the default
  permit the kinds `files-pypi`, `gh-zip` and `gh-codeload` are therefore unreachable. Options: rename the default
  permit prefixes (a change to `internal/policy`, which this task may not edit), add an alias table in this package,
  or correct the brief.
- **C-2, route path restrictions.** The brief asks for "route path-prefix restrictions" enforced before any secret is
  resolved. `policy.ProviderRoute` has no field that carries one. These requirements make the restriction optional
  and take it from a `Config` field (assumption A-1). Where the restriction should come from is open.
- **C-3, restoring the error body.** The brief says to read up to 300 bytes of an upstream error body, replace the
  secret with `[REDACTED]`, emit a deny event and "restore" the body. Restoring the original bytes would pass a secret
  that the upstream echoes to the guest, which breaks invariant 2 ("Real secrets never enter the guest") in
  `security-invariants.md`. Requirement 16 therefore delivers the redacted bytes. A secret that starts after byte 300,
  or that straddles byte 300, is not covered. Whether to scan further is open.
- **S-1, steps 9 and 10.** `structure.md` puts the Factotum fake-key check (HTTP 401) and the MCP mock-server check in
  step 10, and the layer table puts Factotum and the MCP gateway in this package. This spec covers both, with mock
  upstreams, at package level. The real `pnpm install` of about 490 packages, the guest `connect()` that must fail
  with `ENETUNREACH`, and the guest-side checks of step 10 need `cmd/airlock` and a VM. They belong to `make e2e`.
- **Q-1, phase gating.** The brief does not gate Factotum or the MCP gateway by phase. Whatever the Permit lists is
  served in both phases. A hostile `postinstall` could then use a listed provider route. Whether `pkg:install` should
  serve neither is open.
- **Q-2, "1000 server requests/session".** Read here as: at most 1000 JSON-RPC requests that the gateway sends to one
  MCP server during one Session (the life of one Handler). The other reading, a cap on requests that a server sends to
  the client, is not used.
- **Q-3, allow events.** The brief names only deny and error events. This spec emits no `allow` event, so a long
  install cannot fill the audit log. Whether `allow` events are wanted is open.

**Decisions taken where the brief was silent.** Each is a candidate for review.

- **A-1, names.** The brief fixes the names `PkgProxy`, `PkgCacheMax`, `Halted`, `Secret`, `Config`, `New` and
  `SafeDial`. These names are assumed: the `Config` fields `Permit`, `Phase`, `Emit`, `PkgCacheDir` and
  `ProviderPathPrefixes` (a map from provider name to allowed path prefixes, the stopgap source for C-2), the type
  `Event`, and the sentinel `ErrNonPublicIP`. The design may rename them.
- **A-2, nil fields.** A nil `Halted` means "not halted". A nil `Emit` discards events. A nil `Secret` selects the
  production resolver. The zero `Config` has no routes, no hosts and an invalid phase, so the Handler refuses every
  request.
- **A-3, events.** Every refusal that the Handler itself produces emits one deny event before the response status is
  written. The `503` halt response emits none, because the session is already ending. An upstream status that the
  Handler only relays emits no event, except the Factotum status of 400 or more that the brief names. Events carry no
  `allow` decision (Q-3).
- **A-4, package proxy flag.** The package cache is active only when `PkgProxy` is true and the phase is `PkgInstall`.
- **A-5, host comparison.** Hosts compare after ASCII lowercasing. A trailing dot is not stripped, so a name with a
  trailing dot matches nothing. The `github.com` rule uses the policy definition of a banned GitHub host: `github.com`
  and any name under it.
- **A-6, status codes the brief does not give.** Plain-HTTP and registry-host refusals use `403`. Factotum upstream
  failure uses `502`. MCP uses `404` (unknown server), `405`, `429` (too many concurrent calls), `403` (request
  budget spent), `502` (upstream failure) and `504` (timeout). Package cache uses `404` (unknown kind or path
  shape), `400` (a query string) and `502` (oversize metadata, refused redirect, upstream failure). JSON-RPC errors
  use the standard codes: `-32700` and `-32600` come with HTTP `400`, `-32601` and `-32602` with HTTP `200`.
- **A-7, address ranges.** "Test, benchmark and reserved IPv4 ranges" means `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `198.18.0.0/15` and `240.0.0.0/4`. Every `::ffff:0:0/96` address is refused whatever IPv4 address
  it embeds. An address that does not parse, and any network other than `tcp`, `tcp4` and `tcp6`, is refused.
- **A-8, Factotum details.** The credential headers stripped are listed in the glossary. Query pairs split on `&` and
  `;`. Header names and query keys compare without case. The keychain call is
  `/usr/bin/security find-generic-password -s airlock-<x> -w`. A resolved secret that is empty or holds a control
  byte counts as a failure, which blocks header injection. A failed resolution is not cached.
- **A-9, MCP details.** `ping` is answered locally. `tools/list` sends no cursor, drops `nextCursor`, and so returns
  only the first page. The gateway asks upstream for `2025-11-25`. Upstream authentication is
  `Authorization: Bearer <secret>`. Requests and notifications that the upstream server sends to the client are
  ignored and never forwarded. A `null` value for `arguments` is rejected.
- **A-10, package cache details.** Accepted path shapes are in the glossary. A request with a query string is
  refused. Only the `Accept` header of the guest reaches the registry. The GitHub redirect limit is 2 hops. A
  redirect on any other kind is refused. A `HEAD` of a metadata path carries no `Content-Length`. A request that
  needs a metadata slot waits until one frees or the guest disconnects. The cache key is the SHA-256 of the decoded
  request path. Cache directory mode is `0700` and file mode is `0600`, and no cache file is fsynced (`tech.md`: fsync
  only what must survive a crash). A `PkgCacheMax` of 0 or less, or an empty `PkgCacheDir`, turns the cache off.
- **A-11, registry credentials.** A `RegistryRoute.Credential` is not injected. The brief is silent and the default
  permit sets none.
- **A-12, tests and build.** The package carries no build constraint. Fuzz targets and paired vacuity controls are
  added to match `security-invariants.md`, although the brief does not list them.

Out of scope for this spec:

- Listening on vsock port 1027, bridging `127.0.0.1:8080`, choosing `PkgCacheDir`, building `Config`, and mapping an
  `Event` to an audit record (`cmd/airlock`). Note for that wiring: a failed audit append must set the `Halted`
  value, because `Emit` returns no error.
- Interrupting a tunnel, stream or download that is already running when `Halted` turns true. `cmd/airlock` stops
  the VM.
- Sanitizing text for a terminal (`proto.Sanitize`). The package emits bounded raw strings and the caller sanitizes.
- Storing keys in the Keychain (`airlock setup`) and parsing or narrowing `permit.toml` (`internal/policy`).
- Cleaning `*.tmp` files that a crash leaves in the cache directory.
- Phase gating of Factotum and the MCP gateway (Q-1), and credential injection for registries (A-11).
- The guest side of the bridge, the real `pnpm` install and the guest `ENETUNREACH` check (S-1).

## Glossary

- **Module**: The Go module `airlock` defined by `go.mod` at the repository root.
- **Go_Env**: The environment `DEVELOPER_DIR=/Library/Developer/CommandLineTools` on an Apple Silicon macOS host.
- **Egress_Package**: The Go package `internal/egress`.
- **Policy_Package**: The Go package `internal/policy`.
- **Audit_Package**: The Go package `internal/audit`. The Egress_Package never imports it.
- **Permit**: The `policy.Permit` value that the Config carries.
- **Phase**: A `policy.Phase` value. The valid values are `policy.PkgInstall` and `policy.AgentCode`.
- **Registry_Route**, **Provider_Route**, **MCP_Server**: The values of `policy.RegistryRoute`,
  `policy.ProviderRoute` and `policy.MCPServer` that the Permit getters return.
- **Connect_Host**: A host in the list that `Permit.ConnectHosts(Config.Phase)` returns.
- **Registry_Host**: The `Host` field of any Registry_Route that `Permit.RegistryRoutes()` returns.
- **Banned_GitHub_Host**: A host equal to `github.com` or ending in `.github.com`.
- **IP_Literal**: A host that is an IPv4 or IPv6 address in any form: text that `net/netip` parses as an address, text
  with `:` or `[`, one to four dot-separated parts that are each a decimal, octal or `0x` hexadecimal number, or a
  name whose last label is all digits.
- **Credential_Reference**: A string of the form `keychain:airlock-<x>` with `<x>` matching `[a-z0-9-]{1,64}`, or
  `env:AIRLOCK_<X>` with `<X>` matching `[A-Z0-9_]{1,64}`.
- **Config**: The struct that `New` takes. Its fields are listed in requirement 2.
- **Handler**: The `http.Handler` that `New` returns.
- **Session**: The life of one Handler.
- **Guest**: The untrusted Linux guest. Every request the Handler receives is untrusted input.
- **Halted_Func**: The `Config.Halted` field, of type `func() bool`.
- **Halted_Response**: The HTTP `503` response that the Handler sends while Halted_Func returns true.
- **Secret_Func**: The `Config.Secret` field, of type `func(ref string) (string, error)`.
- **Default_Secret_Func**: The production resolver that the Handler uses when Secret_Func is nil. It reads
  `env:AIRLOCK_<X>` from the environment and `keychain:airlock-<x>` from the Keychain_Tool.
- **Keychain_Tool**: The host program `/usr/bin/security`.
- **Emit_Func**: The `Config.Emit` field, of type `func(Event)`.
- **Event**: The value passed to Emit_Func. It carries the component (`connect`, `http`, `factotum`, `mcp` or
  `pkg`), the Phase, a target string, a decision and a detail string.
- **Deny_Event**: An Event whose decision is `deny`. This spec emits no other decision.
- **Handler_Refusal**: Any non-success HTTP response, and any JSON-RPC error response that the MCP_Gateway builds
  itself, that the Handler produces without relaying an upstream response, except the Halted_Response.
- **Public_IP**: An address for which the function `isPublicIP` returns true.
- **SafeDial**: The exported dialer of the Egress_Package: a `net.Dialer` with a `Timeout` of 20 seconds and a
  `Control` hook. Its `DialContext` method has the signature `func(ctx, network, address string) (net.Conn, error)`.
- **ErrNonPublicIP**: The exported sentinel error that the `Control` hook of SafeDial wraps when it refuses an
  address. Callers compare with `errors.Is`.
- **Dial_Seam**: The one unexported package-level variable through which every upstream dial passes. Its production
  value is SafeDial. Only `_test.go` files assign it.
- **PkgProxy_Active**: True when `Config.PkgProxy` is true and `Config.Phase` is `policy.PkgInstall`.
- **Tunnel**: The pair of connections, guest side and upstream side, that a hijacked `CONNECT` request produces.
- **Route_Rest**: For a Factotum request, the decoded request path after the matched Provider_Route prefix is cut.
- **Method_Override_Header**: A request header whose name, lowercased with each `_` replaced by `-`, contains
  `method-override` or equals `x-http-method` or `x-method`.
- **Method_Override_Param**: A query parameter whose key, in raw or unescaped form and compared without case, is
  `_method` or `$httpMethod`.
- **Path_Restriction**: The list of allowed path prefixes that `Config.ProviderPathPrefixes` holds for a Provider_Route.
  An empty or missing list means no restriction.
- **Guest_Credential_Headers**: The request headers that Factotum removes: `Authorization`, `Proxy-Authorization`,
  `X-Api-Key`, `Api-Key`, `Cookie`, `Cookie2`, `Forwarded`, every `X-Forwarded-*`, `X-Real-Ip`, `Accept-Encoding`, and
  the `AuthHeader` of the matched Provider_Route.
- **Redaction_Marker**: The text `[REDACTED]`.
- **Error_Peek_Limit**: 300 bytes.
- **MCP_Gateway**: The part of the Handler that serves `POST /mcp/<name>`.
- **MCP_Versions**: The protocol versions `2025-03-26`, `2025-06-18` and `2025-11-25`.
- **MCP_Request_Cap**: 1,048,576 bytes (1 MiB), the largest guest request body the MCP_Gateway reads.
- **MCP_Reply_Cap**: 4,194,304 bytes (4 MiB), the most bytes the MCP_Gateway reads from one upstream reply.
- **MCP_Call_Timeout**: 2 minutes.
- **MCP_Concurrency_Limit**: 4 calls in flight to one MCP_Server.
- **MCP_Request_Budget**: 1000 JSON-RPC requests sent to one MCP_Server during one Session (Q-2).
- **Upstream_Session**: The MCP session that the MCP_Gateway opens with one MCP_Server through its own `initialize`
  request, a `notifications/initialized` notification and, when the server assigns one, an `Mcp-Session-Id`.
- **Pkg_Proxy**: The part of the Handler that serves `/pkg/<sub>/<rest>` while PkgProxy_Active.
- **Pkg_Kind**: One of exactly six values of `<sub>`: `npm`, `pypi`, `files-pypi`, `packagist`, `gh-zip` and
  `gh-codeload`. A Pkg_Kind is served only when the Permit holds a Registry_Route whose Prefix is `/pkg/<sub>/` (C-1).
- **Pkg_Path_Pattern**: The strict, anchored shape of `<rest>` that a Pkg_Kind accepts. Each shape is built from
  segments that use only `A-Z`, `a-z`, `0-9`, `.`, `_`, `~`, `@`, `+` and `-`, and holds no empty, `.` or `..` segment.
  The shapes are assumptions that the design turns into regular expressions:
  `npm` is `<name>`, `@<scope>/<name>`, and either followed by `/-/<file>.tgz`;
  `pypi` is `simple/`, `simple/<project>/`, `pypi/<project>/json` and `pypi/<project>/<version>/json`;
  `files-pypi` is `packages/` followed by one or more segments;
  `packagist` is `packages.json`, `p2/<vendor>/<package>.json` and `p2/<vendor>/<package>~dev.json`;
  `gh-zip` is `repos/<owner>/<repo>/zipball/<ref>`;
  `gh-codeload` is `<owner>/<repo>/zip/<ref>` and `<owner>/<repo>/legacy.zip/<ref>`.
  A `<ref>` is one or more segments.
- **Artifact_Path**: A path that a Pkg_Path_Pattern accepts and that names a file to download: the `/-/<file>.tgz`
  form of `npm`, and every accepted path of `files-pypi`, `gh-zip` and `gh-codeload`.
- **Metadata_Path**: Every other path that a Pkg_Path_Pattern accepts.
- **Rewrite_Base**: The text `http://127.0.0.1:8080`.
- **Rewrite_Match**: For one Registry_Route, its `Upstream` URL with a trailing `/` added when absent, and the same
  text with each `/` written as `\/` (the JSON-escaped form).
- **Max_Pkg_Meta_Bytes**: `maxPkgMetaBytes`, 33,554,432 bytes (32 MiB).
- **Pkg_Meta_Slots**: `pkgMetaSlots`, 4.
- **Max_Pkg_Cache_Bytes**: `maxPkgCacheBytes`, 268,435,456 bytes (256 MiB).
- **Redirect_Hop_Limit**: 2.
- **GitHub_Redirect_Allowlist**: The single host `codeload.github.com` (https, port 443 or none, no user information).
- **Cache_Dir**: The directory in `Config.PkgCacheDir`. It is outside the project, and `cmd/airlock` chooses it.
- **Pkg_Cache_Max**: The `Config.PkgCacheMax` field, a byte count.
- **Cache_Key**: The lowercase hexadecimal SHA-256 of the decoded request path `/pkg/<sub>/<rest>`.
- **Cache_Entry**: The pair of files `<Cache_Key>.bin` (the body) and `<Cache_Key>.meta` (a JSON record of the status,
  `Content-Type` and body size) in the Cache_Dir.
- **Evict_Target**: Pkg_Cache_Max multiplied by 9 and divided by 10, with integer division.
- **Mock_Upstream**: An `httptest` server, or a raw TCP listener, on a loopback address that a test uses in place of a
  real upstream.
- **Layering_Check**: The script `scripts/kiro-layering-check.py`.
- **Confinement_Check**: The script `scripts/kiro-confinement-check.py`. A flagged line is a line that the script
  reports.
- **Secret_Scan**: The script `scripts/kiro-secret-scan.py`.
- **Go_Check**: The script `scripts/kiro-go-check.sh`.
- **Security_Rule_Register**: The table, exported by a test named `TestSecurityRuleRegisterExport` in the file
  `mutation_register_test.go`. Each entry names one security rule, the acceptance criteria that state it, the tests
  that catch its removal, and one source mutation.
- **Mutation_Command**: `python3 scripts/kiro-mutation-check.py` run with `--package internal/egress`.
- **Test_Suite**: The `_test.go` files, `rapid` properties and fuzz seed corpora of the Egress_Package.

## Requirements

### Requirement 1: Package layering, dependencies and surface

**User Story:** As the airlock developer, I want the egress package at layer 4 with no new dependency and a small
public surface, so that the layering table in `.kiro/steering/structure.md` keeps holding and `cmd/airlock` is the
only place that wires audit into it.

#### Acceptance Criteria

1. THE non-test files of the Egress_Package SHALL import, from the Module, only `internal/policy`.
2. THE `_test.go` files of the Egress_Package SHALL import, from the Module, only `internal/policy`.
3. THE Egress_Package SHALL hand every audit fact to the caller of `New` only through Emit_Func and SHALL NOT import the
   Audit_Package.
4. THE non-test files of the Egress_Package SHALL import only the Go standard library and `internal/policy`, and the
   `_test.go` files SHALL import additionally only `pgregory.net/rapid`.
5. THE implementation of this feature SHALL add or change files only under `internal/egress/`, so that `go.mod`,
   `go.sum`, `Makefile` and every file under `internal/policy/` stay byte-identical before and after.
6. THE non-test files of the Egress_Package SHALL carry no build constraint.
7. WHEN the Layering_Check runs from the repository root in Go_Env after the package exists, THE Layering_Check SHALL
   exit with status 0 and write nothing to standard output or standard error.
8. WHEN the Go_Check runs from the repository root in Go_Env, THE Go_Check SHALL exit with status 0 and write nothing
   to standard output or standard error.
9. THE exported identifiers of the Egress_Package SHALL be `Config`, `Event`, `New`, `SafeDial` and `ErrNonPublicIP`,
   and no others.

### Requirement 2: Config, constructor and event sink

**User Story:** As the developer of `cmd/airlock`, I want one constructor that takes the permit, the phase and a few
callbacks, so that the session wires egress once and tests can drive the Handler with fakes.

#### Acceptance Criteria

1. THE Egress_Package SHALL provide `New(cfg Config) http.Handler`, and `New` SHALL return a non-nil Handler for every
   Config, including the zero Config.
2. THE Config SHALL carry the Permit, the Phase, `PkgProxy`, Halted_Func, Secret_Func, Emit_Func, `PkgCacheDir`,
   `PkgCacheMax` and `ProviderPathPrefixes` (A-1).
3. THE Handler SHALL take Connect_Hosts, Registry_Routes, Provider_Routes and MCP_Servers only from the Permit
   getters, once, when `New` runs, and SHALL parse no permit and read no file for policy.
4. WHERE Halted_Func is nil, THE Handler SHALL treat the Session as not halted.
5. WHERE Emit_Func is nil, THE Handler SHALL discard events.
6. WHERE Secret_Func is nil, THE Handler SHALL resolve credentials with Default_Secret_Func.
7. FOR ALL requests sent to a Handler built from the zero Config, THE Handler SHALL refuse the request and SHALL open
   no upstream connection.
8. THE Handler SHALL be safe for concurrent requests, with Halted_Func, Secret_Func and Emit_Func called from several
   goroutines at the same time.
9. WHEN the Handler produces a Handler_Refusal, THE Handler SHALL call Emit_Func exactly once with a Deny_Event, on the
   request goroutine, before the Handler writes the response status.
10. THE Handler SHALL truncate each guest-chosen string (host, path, server name, tool name) that the Handler places in
    an Event to at most 128 bytes.
11. THE Handler SHALL place no secret, header value, query string, request body, tool argument or upstream reply
    content in an Event, except the redacted snippet that requirement 16 defines.
12. THE Handler SHALL write nothing to standard output, standard error or the default logger of the `log` package,
    including through the `ErrorLog` of any `httputil.ReverseProxy`.

### Requirement 3: Halt gate

**User Story:** As the airlock operator, I want every request refused the moment the session halts, so that a canary
kill leaves the guest with no way to reach a registry, a provider or an MCP server while the VM stops.

#### Acceptance Criteria

1. WHEN Halted_Func returns true at the start of a request, THE Handler SHALL respond with status `503` and SHALL NOT
   dial, call Secret_Func, read or write the Cache_Dir, or read the request body.
2. THE Handler SHALL call Halted_Func once per request, before dispatch, for every request kind including `CONNECT`,
   and SHALL NOT reuse a result for a later request.
3. WHEN the Handler produces a Halted_Response, THE Handler SHALL emit no Event.
4. FOR ALL requests of any kind (`CONNECT`, plain HTTP, `/pkg/`, `/mcp/` and provider paths) sent while Halted_Func
   returns true, THE Handler SHALL respond with `503`, open zero upstream connections and make zero Secret_Func calls.

### Requirement 4: Dispatch

**User Story:** As the airlock developer, I want a fixed dispatch order, so that each request reaches exactly one part
of the Handler and no path can fall through to a more privileged one.

#### Acceptance Criteria

1. WHEN the request method is `CONNECT`, THE Handler SHALL pass the request to the tunnel code of requirements 8 and 9.
2. WHEN the request method is not `CONNECT` and `URL.Host` is not empty, THE Handler SHALL pass the request to the
   plain-HTTP code of requirement 10.
3. WHILE PkgProxy_Active, WHEN the decoded `URL.Path` begins with `/pkg/`, THE Handler SHALL pass the request to the
   Pkg_Proxy.
4. WHEN the decoded `URL.Path` equals `/mcp` or begins with `/mcp/`, THE Handler SHALL pass the request to the
   MCP_Gateway.
5. WHEN no earlier rule of this requirement matches, THE Handler SHALL pass the request to Factotum.
6. THE Handler SHALL evaluate the rules in this order: halt gate, `CONNECT`, `URL.Host`, `/pkg/`, `/mcp`, Factotum,
   and the first rule that matches SHALL decide.
7. THE Handler SHALL enable the Pkg_Proxy only when PkgProxy_Active is true, so that a Config with `PkgProxy` true and
   a Phase other than `policy.PkgInstall` leaves `/pkg/` paths to Factotum, which refuses them with `404`.
8. FOR ALL decoded paths that neither equal `/mcp`, begin with `/mcp/` nor begin with `/pkg/`, including `/mcpx`,
   `/pkgs/` and `/MCP/x`, THE Handler SHALL pass the request to Factotum.

### Requirement 5: SafeDial checks every connection attempt

**User Story:** As the airlock operator, I want every upstream connection checked at the moment of connecting, so that
a host name that resolves to a private address, or that changes its answer between attempts, cannot reach the host
network.

#### Acceptance Criteria

1. THE Egress_Package SHALL export SafeDial as a `net.Dialer` with a `Timeout` of 20 seconds and a `Control` hook.
2. WHEN SafeDial makes a connection attempt, THE `Control` hook SHALL run once for that attempt, with the actual
   remote address of the attempt, and SHALL pass that address to `isPublicIP`. Every resolved candidate and every
   retry is a separate attempt.
3. IF `isPublicIP` returns false for the address of an attempt, or the address does not parse as an IP address and
   port, or the network is not `tcp`, `tcp4` or `tcp6`, THEN THE `Control` hook SHALL return an error for which
   `errors.Is(err, ErrNonPublicIP)` is true, and SHALL cause no connection to the address.
4. WHEN a host name resolves to several addresses and at least one is not a Public_IP, THE SafeDial SHALL make no
   connection to any non-public address, and a refused candidate SHALL NOT stop the dialer from trying the next
   candidate.
5. THE SafeDial SHALL pass the host name unchanged to the `net.Dialer`, so that the resolver answer of each attempt
   reaches the `Control` hook, and SHALL NOT resolve the name before the dial.
6. IF a dial to a host name that resolves only to loopback addresses is made, THEN SafeDial SHALL return an error for
   which `errors.Is(err, ErrNonPublicIP)` is true.

### Requirement 6: Public address rules

**User Story:** As the airlock operator, I want a complete list of address ranges that an upstream dial may never
reach, so that the proxy cannot be turned against the host, the LAN or a tunnel endpoint.

#### Acceptance Criteria

1. IF an address is IPv4 and is in any of `0.0.0.0/8` (which holds the unspecified address), `10.0.0.0/8`,
   `100.64.0.0/10` (carrier-grade NAT), `127.0.0.0/8` (loopback), `169.254.0.0/16` (link-local), `172.16.0.0/12`,
   `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15` (benchmarking), `198.51.100.0/24`,
   `203.0.113.0/24`, `224.0.0.0/4` (multicast) or `240.0.0.0/4` (reserved), or is `255.255.255.255` (broadcast),
   THEN `isPublicIP` SHALL return false.
2. IF an address is IPv6 and is the unspecified address `::`, loopback `::1`, in `fc00::/7` (unique local),
   `fe80::/10` (link-local unicast), `ff00::/8` (multicast, which holds link-local multicast `ff02::/16` and
   interface-local multicast `ff01::/16`), `::ffff:0:0/96` (IPv4-mapped), `64:ff9b::/96` (NAT64), `2001::/32`
   (Teredo), `2002::/16` (6to4) or `100::/64` (discard), THEN `isPublicIP` SHALL return false. An address with a zone
   is judged by its address part.
3. IF the address is the zero `netip.Addr` or a nil `net.IP`, THEN `isPublicIP` SHALL return false.
4. WHEN the address is in none of the ranges of criteria 1 and 2 and is a valid unicast address, including `1.1.1.1`,
   `8.8.8.8` and `2606:4700:4700::1111`, THE `isPublicIP` function SHALL return true.
5. FOR ALL IPv4 addresses `a`, `isPublicIP` of the IPv4-mapped IPv6 form of `a` SHALL be false, whether or not
   `isPublicIP(a)` is true.
6. FOR ALL IP addresses, `isPublicIP` SHALL equal the result of an independent reference model that lists the ranges
   of criteria 1 and 2 as CIDR prefixes and tests membership with `netip.Prefix.Contains` (the model-based property).
7. THE Test_Suite SHALL include a boundary table that holds, for each CIDR range of criteria 1 and 2, the first
   address of the range, the last address of the range, the address before the first and the address after the last,
   with the expected result of each.

### Requirement 7: Every upstream dial goes through SafeDial

**User Story:** As the airlock operator, I want a single route to the network that tests cannot confuse with the
production route, so that no code path reaches an upstream without the address check.

#### Acceptance Criteria

1. THE Handler SHALL open every connection to an upstream through the Dial_Seam: tunnel dials, plain-HTTP requests,
   Factotum requests, MCP requests, package cache requests and each GitHub redirect hop.
2. THE non-test files of the Egress_Package SHALL contain no call of `net.Dial`, `net.DialTimeout` or
   `(*net.Dialer).Dial*` outside the definition of SafeDial, and no use of `http.DefaultTransport`,
   `http.DefaultClient`, `http.Get`, `http.Head` or `http.Post`.
3. THE Dial_Seam SHALL be unexported and SHALL hold SafeDial in every build of the non-test files, and a test that
   leaves the Dial_Seam at its production value SHALL show that a request whose upstream is a loopback Mock_Upstream
   gets a Handler_Refusal and that the Mock_Upstream receives no connection.
4. THE Handler SHALL ignore the environment variables `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` when the Handler dials
   an upstream.
5. THE Handler SHALL verify the TLS certificate chain and the host name of every https upstream, and the non-test
   files SHALL contain no `InsecureSkipVerify`.

### Requirement 8: CONNECT admission

**User Story:** As the airlock operator, I want a `CONNECT` tunnel only to an allowlisted name on port 443, and never to
a registry while the package proxy is on, so that a package manager cannot bypass the GET-only `/pkg/*` cache and
upload stolen secrets.

#### Acceptance Criteria

1. WHEN a `CONNECT` request arrives, THE Handler SHALL read `host:port` from the request target, lowercase the ASCII
   letters of the host, and use that lowercase host in every comparison of this requirement and of requirement 10.
2. IF the target has no port, an empty host, or a port that is not a decimal number, THEN THE Handler SHALL refuse the
   request with status `403`.
3. IF the port is not `443`, THEN THE Handler SHALL refuse the request with status `403`.
4. IF the host is an IP_Literal, THEN THE Handler SHALL refuse the request with status `403`, even when the host is a
   Connect_Host.
5. IF the host is a Banned_GitHub_Host, THEN THE Handler SHALL refuse the request with status `403`, even when the host
   is a Connect_Host.
6. IF `Permit.ConnectHosts(Config.Phase)` returns an error, or the returned list holds no entry equal to the host byte
   for byte, THEN THE Handler SHALL refuse the request with status `403`.
7. WHILE PkgProxy_Active, IF the host equals a Registry_Host, THEN THE Handler SHALL refuse the request with status
   `403`, even when the host is a Connect_Host.
8. WHEN the Handler refuses a `CONNECT` request under this requirement, THE Handler SHALL call the Dial_Seam zero times
   and SHALL emit one Deny_Event whose component is `connect` and whose target is the host and port.
9. FOR ALL ASCII case variants of a Registry_Host or a Banned_GitHub_Host, WHILE PkgProxy_Active, THE Handler SHALL
   refuse a `CONNECT` request for port `443` and SHALL call the Dial_Seam zero times.

### Requirement 9: CONNECT tunnel

**User Story:** As the airlock operator, I want the tunnel to start only after the upstream is reachable, and to move
bytes in both directions without inspecting them, so that TLS stays end to end and a failed dial is reported as an
HTTP error.

#### Acceptance Criteria

1. WHEN a `CONNECT` request passes requirement 8, THE Handler SHALL dial `host:443` through the Dial_Seam before the
   Handler hijacks the client connection.
2. IF the dial fails, THEN THE Handler SHALL respond with status `502` on the unhijacked connection and SHALL open no
   Tunnel.
3. WHEN the dial succeeds, THE Handler SHALL hijack the client connection, write `HTTP/1.1 200 Connection Established`
   and an empty line to it, and then copy bytes in both directions until both directions end.
4. IF the response writer cannot be hijacked, or the hijack fails, THEN THE Handler SHALL close the upstream
   connection, and SHALL respond with status `500` when no byte of the response has been written.
5. THE Handler SHALL forward to the upstream any bytes that the HTTP server had already buffered from the client when
   the hijack happened.
6. WHEN one copy direction reaches end of stream, THE Handler SHALL close the write side of the other connection,
   SHALL keep copying the opposite direction until that direction ends, and SHALL then close both connections.
7. FOR ALL byte sequences of 0 to 65,536 bytes that a client writes into a Tunnel before it closes its write side,
   an echoing Mock_Upstream SHALL return the same bytes and the client SHALL read them completely before the Tunnel
   closes (the half-close round-trip property).

### Requirement 10: Plain HTTP proxying

**User Story:** As the airlock operator, I want plain-HTTP proxying only to allowlisted names on port 80, with proxy
headers removed, so that the proxy path is no wider than the tunnel path.

#### Acceptance Criteria

1. IF a request that is not `CONNECT` has a `URL.Host` and its scheme is not `http`, THEN THE Handler SHALL refuse the
   request with status `403`.
2. IF the port of `URL.Host` is present and is not `80`, THEN THE Handler SHALL refuse the request with status `403`.
3. IF the host is an IP_Literal or a Banned_GitHub_Host, or is not a Connect_Host, or, WHILE PkgProxy_Active, equals a
   Registry_Host, THEN THE Handler SHALL refuse the request with status `403`, with the same comparison rules as
   requirement 8.
4. WHEN a plain-HTTP request passes criteria 1 to 3, THE Handler SHALL dial `host:80` through the Dial_Seam and
   forward the request with the `Host` header set to `URL.Host`, whatever the guest sent in its own `Host` header.
5. THE Handler SHALL remove `Proxy-Authorization`, `Proxy-Connection`, every other header whose name begins with
   `Proxy-`, and the hop-by-hop headers from a plain-HTTP request before forwarding.
6. THE Handler SHALL NOT follow a redirect from a plain-HTTP upstream, and SHALL relay the redirect response to the
   guest.
7. IF the dial or the transport fails, THEN THE Handler SHALL respond with status `502`.
8. WHEN the Handler refuses a plain-HTTP request under this requirement, THE Handler SHALL call the Dial_Seam zero
   times and SHALL emit one Deny_Event whose component is `http`.

### Requirement 11: Factotum routing

**User Story:** As the airlock developer, I want a guest path mapped to exactly one provider route and one upstream
host, so that the real key can only ever be sent where the permit says.

#### Acceptance Criteria

1. WHEN a request reaches Factotum, THE Handler SHALL select the Provider_Route whose `Prefix` is the longest byte-exact
   prefix of the decoded `URL.Path`, and SHALL compute Route_Rest as the rest of the decoded path.
2. IF no Provider_Route matches, THEN THE Handler SHALL refuse the request with status `404`, call no Secret_Func and
   open no upstream connection.
3. IF any `/`-separated segment of Route_Rest equals `.` or `..` after percent-decoding, THEN THE Handler SHALL refuse
   the request with status `404`, call no Secret_Func and open no upstream connection.
4. THE Handler SHALL build the upstream URL from the `Upstream` of the matched Provider_Route, the path of that
   Upstream joined with Route_Rest, and the guest query string unchanged, and SHALL send the request only to the
   `Host` of that Upstream.
5. FOR ALL request paths, including paths that differ from a Provider_Route `Prefix` only in letter case, in a
   trailing slash or in a percent-encoded `.`, THE Handler SHALL send an upstream request only for a path that begins
   with a Provider_Route `Prefix` byte for byte and whose Route_Rest holds no `.` or `..` segment.

### Requirement 12: Factotum methods and method overrides

**User Story:** As the airlock operator, I want only the three methods a model API needs and no way to tunnel another
method through them, so that a guest cannot reach a destructive upstream endpoint with the real key.

#### Acceptance Criteria

1. IF the request method is not exactly `GET`, `HEAD` or `POST`, THEN THE Handler SHALL refuse the request with status
   `405`.
2. IF any request header is a Method_Override_Header, whatever its value, THEN THE Handler SHALL refuse the request
   with status `400`.
3. IF the query string holds a Method_Override_Param, THEN THE Handler SHALL refuse the request with status `400`. THE
   Handler SHALL split the raw query into pairs at `&` and `;`, SHALL take the key as the text before the first `=`,
   and SHALL test the key in raw form and in unescaped form.
4. IF a query key or value fails to unescape, THEN THE Handler SHALL refuse the request with status `400`.
5. WHEN the Handler refuses a request under criteria 1 to 4, THE Handler SHALL call no Secret_Func and open no
   upstream connection.
6. FOR ALL header names, THE Handler SHALL refuse a request exactly when the name, lowercased with `_` replaced by
   `-`, contains `method-override` or equals `x-http-method` or `x-method`, so that case variants, underscore
   variants and names with a prefix or suffix around `method-override` are refused and unrelated names are not
   (the model-based property).

### Requirement 13: Route path restrictions

**User Story:** As the airlock operator, I want a provider route limited to the API paths I expect, checked before any
secret is read, so that a guest cannot use a real key against another endpoint of the same provider.

#### Acceptance Criteria

1. WHERE `Config.ProviderPathPrefixes` holds a non-empty Path_Restriction for the matched Provider_Route, WHEN
   Route_Rest does not begin with any entry of that Path_Restriction, THE Handler SHALL refuse the request with status
   `403`, call no Secret_Func and open no upstream connection.
2. THE Handler SHALL apply the Path_Restriction after the checks of requirements 11 and 12 and before it resolves any
   secret.
3. WHERE the matched Provider_Route has no Path_Restriction, THE Handler SHALL apply no path rule beyond requirement
   11.

### Requirement 14: Secret resolution and cache

**User Story:** As the airlock operator, I want the real key read on the host only when a request is allowed to use it,
and never stored or shown anywhere else, so that the guest holds nothing but a placeholder.

#### Acceptance Criteria

1. WHEN a Factotum request passes requirements 11 to 13, THE Handler SHALL obtain the secret for the
   `Credential` of the matched Provider_Route from the per-route cache, or from Secret_Func when the cache is empty.
2. THE Handler SHALL keep a resolved secret in memory only, per Provider_Route, and SHALL NOT write it to a file, an
   Event, a log, a response to the guest or a request to any host other than the matched Upstream.
3. WHEN several requests for one Provider_Route arrive at the same time while its cache is empty, THE Handler SHALL
   call Secret_Func once for that route (checked under `-race`).
4. THE Handler SHALL NOT cache a failed resolution, so that the next request for the route calls Secret_Func again.
5. IF Secret_Func returns an error, an empty string or a string that holds a byte below `0x20` or equal to `0x7f`, or
   the route has an empty `Credential`, THEN THE Handler SHALL respond with status `502`, open no upstream
   connection, and emit a Deny_Event that names the Credential_Reference and carries no error text and no secret.
6. WHEN Default_Secret_Func receives `env:AIRLOCK_<X>`, THE Default_Secret_Func SHALL return the value of the environment
   variable `AIRLOCK_<X>`, and SHALL return an error when the variable is unset or empty.
7. WHEN Default_Secret_Func receives `keychain:airlock-<x>`, THE Default_Secret_Func SHALL run the Keychain_Tool by
   the absolute path `/usr/bin/security` with the arguments `find-generic-password`, `-s`, `airlock-<x>` and `-w`,
   SHALL remove one trailing newline from the output, and SHALL return an error when the exit status is not 0.
8. IF the reference is not a Credential_Reference, THEN THE Default_Secret_Func SHALL return an error before it reads
   the environment or starts a process.
9. THE Default_Secret_Func SHALL start the Keychain_Tool with an environment that holds no variable whose name begins
   with `AIRLOCK_`, and with the request context.

### Requirement 15: Factotum request and response handling

**User Story:** As the airlock operator, I want the guest's own credentials and identity headers removed and the real
key put in by the host, so that the guest cannot choose what authenticates the request.

#### Acceptance Criteria

1. WHEN the Handler forwards a Factotum request, THE Handler SHALL remove every Guest_Credential_Headers header from
   the request, whatever the value, and SHALL remove them before it injects the credential.
2. THE Handler SHALL set the header named by `ProviderRoute.AuthHeader` to the secret, or to `AuthScheme`, one space
   and the secret when `AuthScheme` is not empty.
3. THE Handler SHALL set the outgoing `Host` to the host of the parsed Upstream URL, whatever `Host` the guest sent.
4. THE Handler SHALL flush the response to the guest after every upstream write (`FlushInterval` of -1), so that
   server-sent events arrive without delay.
5. THE Handler SHALL NOT follow a redirect from the upstream, and SHALL relay the redirect response to the guest.
6. IF the transport to the upstream fails, including a refusal with `ErrNonPublicIP`, THEN THE Handler SHALL respond
   with status `502`.
7. FOR ALL sets of guest request headers, including generated names and values, the request that a Mock_Upstream
   receives SHALL hold none of the Guest_Credential_Headers values that the guest sent, and SHALL hold the injected
   `AuthHeader` value exactly once (the model-based property).

### Requirement 16: Redacting upstream error bodies

**User Story:** As the airlock operator, I want an upstream error that echoes the key to be redacted, so that the
audit log and the guest never see the real secret.

#### Acceptance Criteria

1. WHEN the upstream status of a Factotum response is 400 or more, THE Handler SHALL read at most the
   Error_Peek_Limit of body bytes, replace every occurrence of the resolved secret in those bytes with the
   Redaction_Marker, and emit one Deny_Event whose detail holds the status and the redacted bytes, before the Handler
   writes the response status to the guest.
2. THE Handler SHALL deliver to the guest the redacted bytes followed by the remaining upstream bytes, with the
   `Content-Length` header removed or recomputed so that the header matches the delivered body (C-3).
3. WHEN the upstream status is below 400, THE Handler SHALL read no body bytes before it starts to stream, and SHALL
   emit no Event.
4. FOR ALL secrets and upstream bodies in which the secret starts within the first Error_Peek_Limit bytes and ends
   within them, neither the Event nor the guest-visible body SHALL contain the secret.

### Requirement 17: MCP gateway endpoint and request limits

**User Story:** As the airlock developer, I want one POST endpoint per allowlisted MCP server with a hard size limit
on what the guest sends, so that the guest can reach only configured servers and cannot exhaust host memory.

#### Acceptance Criteria

1. IF the decoded path is `/mcp` or `/mcp/`, or the text after `/mcp/` holds a `/`, or that text equals no
   `MCP_Server.Name` byte for byte, THEN THE Handler SHALL refuse the request with status `404`.
2. IF the request method is not `POST`, THEN THE Handler SHALL refuse the request with status `405`.
3. THE MCP_Gateway SHALL read at most the MCP_Request_Cap of request body, and IF the body is longer, THEN THE
   MCP_Gateway SHALL respond with status `413`, send nothing upstream and resolve no secret.
4. IF the body is not valid JSON, THEN THE MCP_Gateway SHALL respond with status `400` and a JSON-RPC error of code
   `-32700` and `id` null.
5. IF the body is valid JSON but is not a single JSON object (a batch array or a scalar), or lacks `"jsonrpc":"2.0"`,
   or has a `method` that is not a string, THEN THE MCP_Gateway SHALL respond with status `400` and a JSON-RPC error
   of code `-32600` and `id` null.
6. WHEN the request is a JSON-RPC notification (it has no `id`), THE MCP_Gateway SHALL respond with status `202` and an
   empty body and SHALL send nothing upstream.
7. IF the `method` of a JSON-RPC request is not `initialize`, `ping`, `tools/list` or `tools/call`, THEN THE
   MCP_Gateway SHALL respond with status `200` and a JSON-RPC error of code `-32601` that carries the request `id`.
8. IF the `id` of a request is neither a JSON string nor a JSON number, THEN THE MCP_Gateway SHALL respond as in
   criterion 5.

### Requirement 18: MCP protocol versions and upstream session

**User Story:** As the developer of an agent, I want the gateway to speak the MCP versions that clients use today, so
that standard clients work through it unchanged.

#### Acceptance Criteria

1. THE MCP_Gateway SHALL support exactly the MCP_Versions.
2. WHEN `initialize` arrives and `params.protocolVersion` is one of the MCP_Versions, THE MCP_Gateway SHALL answer
   locally with that version, the capability `tools` only, and a `serverInfo` that the gateway built.
3. WHEN `initialize` arrives and `params.protocolVersion` is missing or is not one of the MCP_Versions, THE MCP_Gateway
   SHALL answer locally with `2025-11-25`.
4. WHEN `ping` arrives, THE MCP_Gateway SHALL answer locally with an empty result and send nothing upstream.
5. WHEN a call needs the upstream and the MCP_Server has no Upstream_Session, THE MCP_Gateway SHALL send an
   `initialize` request that asks for `2025-11-25`, and then a `notifications/initialized` notification, and SHALL
   build both messages itself.
6. IF the upstream answers `initialize` with a version that is not one of the MCP_Versions, THEN THE MCP_Gateway SHALL
   respond with status `502`, discard the Upstream_Session and resolve nothing further for that call.
7. WHEN the Upstream_Session exists, THE MCP_Gateway SHALL send `MCP-Protocol-Version` with the negotiated version on
   every later upstream request, and `Mcp-Session-Id` when the upstream assigned one.
8. THE MCP_Gateway SHALL hold at most one Upstream_Session per MCP_Server, SHALL open it once when several calls
   arrive together, and SHALL discard it after an upstream failure so that the next call opens a new one.

### Requirement 19: tools/list filtering

**User Story:** As the airlock operator, I want the guest to see only the tools the permit allows, so that the agent
never learns of, or is invited to call, a tool that the policy forbids.

#### Acceptance Criteria

1. WHEN `tools/list` arrives, THE MCP_Gateway SHALL send the upstream a `tools/list` request that the gateway built
   with no `params`, and SHALL ignore any `params` of the guest request, including a `cursor`.
2. THE MCP_Gateway SHALL answer the guest with a result whose `tools` array holds, in upstream order, exactly those
   upstream entries that are JSON objects with a string `name` for which `Permit.MCPToolAllowed(server, name)` is
   true, and SHALL put no other field of the upstream result, including `nextCursor`, in the answer.
3. IF the upstream result has no `tools` array, THEN THE MCP_Gateway SHALL respond with status `502`.
4. WHEN no upstream tool is allowed, THE MCP_Gateway SHALL answer with an empty `tools` array.
5. FOR ALL upstream tool lists and allowlists, THE answer SHALL hold only names in the allowlist, SHALL be a
   subsequence of the upstream order, and SHALL hold every upstream entry whose name is in the allowlist (the
   model-based property).
6. THE MCP_Gateway SHALL compare tool names byte for byte, so that `Search`, `search ` and a Unicode-normalized variant
   of `search` do not match an allowlist entry `search`, and the entry `*` matches only a tool named `*`.

### Requirement 20: tools/call validation

**User Story:** As the airlock operator, I want a tool call forwarded only when the tool is allowlisted and the
arguments have the expected shape, and only in a message the gateway built, so that the guest cannot smuggle extra
fields to the server.

#### Acceptance Criteria

1. IF `params` is not a JSON object or `params.name` is not a JSON string, THEN THE MCP_Gateway SHALL answer with a
   JSON-RPC error of code `-32602` that carries the request `id`.
2. IF `Permit.MCPToolAllowed(server, name)` is false, THEN THE MCP_Gateway SHALL answer with a JSON-RPC error of code
   `-32602`, send nothing upstream, resolve no secret and spend nothing from the MCP_Request_Budget.
3. IF `params.arguments` is present and is not a JSON object, including `null`, an array, a string and a number, THEN
   THE MCP_Gateway SHALL answer with a JSON-RPC error of code `-32602`, send nothing upstream and resolve no secret.
4. WHEN `tools/call` passes criteria 1 to 3, THE MCP_Gateway SHALL send the upstream a `tools/call` request that the
   gateway built, with a gateway-assigned `id`, the `name`, and the `arguments` object when present, and SHALL copy no
   other field of the guest request, including `_meta`.
5. WHEN the upstream answers, THE MCP_Gateway SHALL answer the guest with the upstream `result` or `error` object and
   the `id` of the guest request.
6. WHEN the MCP_Gateway echoes a tool name in a JSON-RPC error message or an Event, THE MCP_Gateway SHALL truncate the
   name to at most 128 bytes.

### Requirement 21: MCP upstream client

**User Story:** As the airlock operator, I want the gateway's upstream calls bounded in size, time, concurrency and
count, and unable to follow redirects, so that a slow, large or hostile MCP server cannot hold or exhaust the host.

#### Acceptance Criteria

1. THE MCP_Gateway SHALL send each upstream request as a `POST` to the `URL` of the MCP_Server as written, through the
   Dial_Seam, and SHALL NOT follow a redirect, so that a `3xx` status is an upstream failure.
2. THE MCP_Gateway SHALL send only these headers upstream: `Content-Type: application/json`,
   `Accept: application/json, text/event-stream`, `MCP-Protocol-Version`, `Mcp-Session-Id`, and, when the MCP_Server
   `Credential` is not empty, `Authorization: Bearer <secret>`. THE MCP_Gateway SHALL copy no guest header.
3. WHERE the MCP_Server `Credential` is not empty, THE MCP_Gateway SHALL resolve the secret as requirement 14 describes,
   per MCP_Server, and IF the resolution fails, THEN THE MCP_Gateway SHALL respond with status `502`.
4. WHEN the upstream reply has `Content-Type: application/json`, THE MCP_Gateway SHALL read the body as one JSON-RPC
   message. WHEN the reply has `Content-Type: text/event-stream`, THE MCP_Gateway SHALL read server-sent events and
   stop at the first JSON-RPC response whose `id` equals the `id` of the upstream request.
5. THE MCP_Gateway SHALL read at most the MCP_Reply_Cap of bytes from one upstream reply, and IF the cap is exceeded or
   the reply has another content type or is not a JSON-RPC response, THEN THE MCP_Gateway SHALL respond with status
   `502`.
6. THE MCP_Gateway SHALL ignore, and SHALL NOT forward to the guest or answer, every request and notification that the
   upstream sends to the client.
7. IF an upstream call, including session setup, runs longer than the MCP_Call_Timeout, THEN THE MCP_Gateway SHALL
   cancel the call and respond with status `504`.
8. WHILE the MCP_Concurrency_Limit calls to one MCP_Server are in flight, WHEN another call for that server arrives,
   THE MCP_Gateway SHALL respond with status `429` and send nothing upstream, and every completed, failed or timed-out
   call SHALL free its place.
9. IF the MCP_Request_Budget of a MCP_Server is spent, THEN THE MCP_Gateway SHALL respond with status `403` and send
   nothing upstream, counting every JSON-RPC request the gateway sent to that server, including `initialize`.
10. IF the upstream answers with a status that is not `2xx`, THEN THE MCP_Gateway SHALL respond with status `502` and
    SHALL NOT relay or log the upstream body.

### Requirement 22: MCP message provenance and secrecy

**User Story:** As the airlock operator, I want only gateway-built messages to leave the host and no tool argument to
reach the audit log, so that the gateway cannot be used to exfiltrate through fields I did not approve.

#### Acceptance Criteria

1. THE MCP_Gateway SHALL send upstream only JSON-RPC messages that the gateway built, and the only methods in them
   SHALL be `initialize`, `notifications/initialized`, `tools/list` and `tools/call`.
2. THE MCP_Gateway SHALL place no byte of a tool `arguments` value in an Event, a JSON-RPC error message, an HTTP error
   body or any output of the process.
3. THE MCP_Gateway SHALL place no byte of an upstream reply in an Event.
4. FOR ALL guest request bodies of up to the MCP_Request_Cap bytes, including bodies with extra fields, `_meta`, nested
   `arguments` and unknown methods, every request that a Mock_Upstream receives SHALL be one of the four messages of
   criterion 1 with only the fields that the gateway builds.

### Requirement 23: Package cache request checks

**User Story:** As the airlock operator, I want `/pkg/*` to accept only a plain GET or HEAD for a known path shape, so
that the package route cannot carry an upload, a traversal or a free-form URL to a registry.

#### Acceptance Criteria

1. WHILE PkgProxy_Active, IF the method of a `/pkg/` request is not `GET` or `HEAD`, THEN THE Handler SHALL refuse the
   request with status `405`.
2. IF any `/`-separated segment of the decoded path after `/pkg/` equals `.` or `..` after percent-decoding, THEN THE
   Handler SHALL refuse the request with status `400`.
3. IF `<sub>` is not a Pkg_Kind, or the Permit holds no Registry_Route whose `Prefix` is `/pkg/<sub>/`, THEN THE Handler
   SHALL refuse the request with status `404`.
4. IF the raw query string is not empty, THEN THE Handler SHALL refuse the request with status `400`.
5. IF `<rest>` does not match the Pkg_Path_Pattern of the Pkg_Kind from its first character to its last, THEN THE
   Handler SHALL refuse the request with status `404`.
6. THE Handler SHALL apply criteria 1 to 5 in that order, and SHALL do so before it reads the Cache_Dir, calls
   Secret_Func or opens an upstream connection.
7. THE Handler SHALL send to a registry only the guest `Accept` header and headers that the Handler builds, and SHALL
   NOT send `Authorization`, `Cookie` or any other guest header.
8. FOR ALL request paths and methods, including generated paths with encoded dots, encoded slashes, extra segments,
   trailing text and non-ASCII bytes, THE Mock_Upstream SHALL receive a request only when the method is `GET` or
   `HEAD` and the decoded path matches a Pkg_Path_Pattern in full.

### Requirement 24: Package kinds and upstream requests

**User Story:** As the airlock developer, I want a closed set of package kinds with a fixed upstream per kind, so that
`pnpm`, `pip` and `composer` work through the cache and nothing else does.

#### Acceptance Criteria

1. THE Pkg_Proxy SHALL serve exactly the six Pkg_Kinds `npm`, `pypi`, `files-pypi`, `packagist`, `gh-zip` and
   `gh-codeload`.
2. WHEN a request passes requirement 23, THE Pkg_Proxy SHALL send a `GET`, or a `HEAD` for a guest `HEAD`, through the
   Dial_Seam to the `Upstream` of the Registry_Route whose `Prefix` is `/pkg/<sub>/`, with a path built from the
   path of that Upstream and the matched segments of `<rest>` re-encoded by the Handler, and SHALL NOT copy raw guest
   path bytes into the upstream request.
3. THE Pkg_Proxy SHALL send each request only to the `Host` of that Registry_Route.
4. IF the upstream answers a redirect status (`301`, `302`, `303`, `307` or `308`) and the Pkg_Kind is not `gh-zip` or
   `gh-codeload`, THEN THE Handler SHALL respond with status `502`.
5. IF the transport to the upstream fails, including a refusal with `ErrNonPublicIP`, THEN THE Handler SHALL respond
   with status `502`.
6. WHEN the upstream answers any other status, THE Pkg_Proxy SHALL relay the status and body to the guest as
   requirements 26 and 27 describe, and SHALL emit no Event for a relayed status.

### Requirement 25: GitHub redirects for Packagist archives

**User Story:** As the airlock developer, I want Composer archive downloads to work when GitHub redirects the API
download to its archive host, without opening any other redirect, so that the one redirect Composer needs does not
become a way out.

#### Acceptance Criteria

1. WHERE the Pkg_Kind is `gh-zip` or `gh-codeload`, WHEN the upstream answers a redirect status, THE Pkg_Proxy SHALL
   follow the `Location` only when, after resolution against the current URL, all of these hold: the scheme is
   `https`; the host equals the GitHub_Redirect_Allowlist host; the port is absent or `443`; the URL has no user
   information; the Permit holds a Registry_Route whose `Host` is `codeload.github.com`; the path matches the
   Pkg_Path_Pattern of `gh-codeload`; and fewer than the Redirect_Hop_Limit redirects have been followed.
2. THE Pkg_Proxy SHALL send each redirect hop as a `GET` through the Dial_Seam, with verified TLS, and with no guest
   header and no credential.
3. IF a redirect fails any condition of criterion 1, THEN THE Handler SHALL respond with status `502`, SHALL NOT follow
   the redirect and SHALL NOT relay the `Location` to the guest, and the Deny_Event SHALL name the redirect host and
   SHALL NOT contain its query string.
4. THE Pkg_Proxy SHALL NOT follow a redirect for any other Pkg_Kind or for any other host.
5. FOR ALL `Location` values, including other hosts, `http` URLs, user information such as
   `codeload.github.com@host`, names such as `codeload.github.com.example`, uppercase hosts, IP literals, other
   ports, relative references and chains longer than the Redirect_Hop_Limit, THE Pkg_Proxy SHALL open a connection
   only for a value that criterion 1 allows (the model-based property).

### Requirement 26: Metadata rewriting

**User Story:** As the user of `pnpm`, `pip` and `composer`, I want the download links inside registry metadata to point
back at the cache, so that every file the package manager fetches goes through the same GET-only route.

#### Acceptance Criteria

1. WHEN the request path is a Metadata_Path, THE Pkg_Proxy SHALL hold one of the Pkg_Meta_Slots while it fetches and
   rewrites the response, SHALL run at most the Pkg_Meta_Slots such operations at the same time, and SHALL make a
   request that finds no free slot wait until a slot frees or the guest disconnects.
2. THE Pkg_Proxy SHALL read at most Max_Pkg_Meta_Bytes of a metadata response, and IF the body is longer, THEN THE
   Handler SHALL respond with status `502` and deliver no byte of the body.
3. THE Pkg_Proxy SHALL replace each occurrence of a Rewrite_Match in the body with the Rewrite_Base followed by the
   `Prefix` of the same Registry_Route, written with `\/` for each `/` when the matched text is the JSON-escaped form,
   SHALL prefer the longest Rewrite_Match where two overlap, and SHALL leave every other byte unchanged, including
   the query and the fragment of each URL.
4. THE Pkg_Proxy SHALL set `Content-Length` of a rewritten response to the length of the rewritten body, and SHALL
   remove `Content-Encoding`, `ETag`, `Content-MD5` and `Digest`.
5. WHEN the method is `HEAD` and the path is a Metadata_Path, THE Pkg_Proxy SHALL send no body and no `Content-Length`.
6. THE Pkg_Proxy SHALL NOT store a metadata response in the Cache_Dir.
7. FOR ALL bodies, THE rewritten body SHALL hold no Rewrite_Match, and rewriting the rewritten body SHALL give the
   same bytes (the idempotence property).
8. FOR ALL bodies that hold no occurrence of the Rewrite_Base, replacing each Rewrite_Base-and-`Prefix` in the
   rewritten body with its Rewrite_Match SHALL give the original body (the round-trip property).

### Requirement 27: Artifact streaming

**User Story:** As the user of `pnpm`, `pip` and `composer`, I want large archives streamed to me while they are cached,
and a cut-off download to fail loudly, so that a short file is never mistaken for a whole one.

#### Acceptance Criteria

1. WHEN the path is an Artifact_Path, the method is `GET`, the cache is on and no valid Cache_Entry exists, THE
   Pkg_Proxy SHALL stream a `200` response to the guest while writing the body to a temporary file in the Cache_Dir.
2. IF the announced length exceeds Max_Pkg_Cache_Bytes, THEN THE Pkg_Proxy SHALL create no temporary file, and IF the
   body grows past Max_Pkg_Cache_Bytes, THEN THE Pkg_Proxy SHALL delete the temporary file, store nothing and keep
   streaming to the guest.
3. IF the upstream body ends before the announced `Content-Length` or a read error occurs in the middle of the body,
   THEN THE Handler SHALL abort the guest connection so that the guest sees a failed transfer and not a short body,
   SHALL delete the temporary file and SHALL store nothing.
4. WHEN the whole body has arrived, THE Pkg_Proxy SHALL rename the temporary file to `<Cache_Key>.bin`, and then write
   `<Cache_Key>.meta` through a temporary file and rename that to `<Cache_Key>.meta`, so that a reader that finds the
   `.meta` file finds a complete `.bin` file.
5. THE Pkg_Proxy SHALL store only a `200` response to a `GET`, and SHALL relay any other status and any `HEAD`
   response without storing it.
6. IF a cache operation fails (creating the temporary file, writing, renaming), THEN THE Pkg_Proxy SHALL still deliver
   the complete body to the guest and SHALL store nothing.
7. IF the guest disconnects in the middle of the body, THEN THE Pkg_Proxy SHALL delete the temporary file and store
   nothing.
8. FOR ALL bodies of 1 to 1,048,576 bytes, WHEN a Mock_Upstream announces the full length, sends a strict prefix of the
   body and closes the connection, THE guest SHALL receive a transfer error, and the Cache_Dir SHALL hold no `.bin`,
   no `.meta` and no temporary file afterwards (the truncation property).

### Requirement 28: Cache hits, integrity and eviction

**User Story:** As the user of `pnpm`, I want a repeated install to come from disk and the cache to stay within its
size limit, so that the 490-package install is fast and the cache cannot fill the host disk.

#### Acceptance Criteria

1. THE Pkg_Proxy SHALL create the Cache_Dir with permission bits `0700` when the directory is missing, SHALL create
   each cache file with permission bits `0600`, and SHALL call no `Sync` on a cache file.
2. THE Pkg_Proxy SHALL derive every cache file name from the Cache_Key and a fixed suffix (`.bin`, `.meta` or `.tmp`),
   so that no guest byte forms part of a file name or path.
3. WHEN a `GET` or `HEAD` arrives for an Artifact_Path and a valid Cache_Entry exists, THE Pkg_Proxy SHALL answer from
   the Cache_Entry with status `200`, and the `Content-Type` and `Content-Length` of the `.meta` file, and SHALL open
   no upstream connection. A Cache_Entry is valid when both files exist, the `.meta` file decodes, and the size of
   the `.bin` file equals the size in the `.meta` file.
4. IF a Cache_Entry is not valid, THEN THE Pkg_Proxy SHALL treat the request as a miss and SHALL remove both files of
   the entry.
5. WHEN a store completes and the total size of all `.bin` and `.meta` files in the Cache_Dir is greater than
   Pkg_Cache_Max, THE Pkg_Proxy SHALL remove Cache_Entries from the oldest first, by the modification time of the
   `.meta` file and then by Cache_Key in ascending order, until the total size is not greater than the Evict_Target,
   and SHALL remove each `.meta` file before its `.bin` file.
6. WHEN the Pkg_Proxy evicts, THE Pkg_Proxy SHALL remove every `.bin` or `.meta` file that has no partner before it
   removes any complete entry, and SHALL leave `.tmp` files alone.
7. WHERE Pkg_Cache_Max is 0 or less, or `PkgCacheDir` is empty, THE Pkg_Proxy SHALL read and write no cache file and
   SHALL stream every artifact from the upstream.
8. FOR ALL sequences of 1 to 40 stores with body sizes from 1 to 4,096 bytes and Pkg_Cache_Max from 1 to 16,384, THE
   total size after each store SHALL NOT exceed Pkg_Cache_Max, WHEN eviction ran THE total size SHALL NOT exceed the
   Evict_Target, and the entries that eviction removed SHALL be the oldest ones (the model-based property).
9. WHEN stores, hits and evictions run concurrently, THE Pkg_Proxy SHALL never answer from a `.bin` file that is
   shorter than the size in its `.meta` file (checked under `-race`).

### Requirement 29: Host access, host programs and error handling

**User Story:** As the airlock developer, I want the few host files and programs this package touches to be marked,
absolute and fail-closed, so that the confinement and secret-scan hooks stay quiet for the right reasons.

#### Acceptance Criteria

1. THE non-test files of the Egress_Package SHALL use `os` file functions only on the Cache_Dir and the paths inside
   it, and each line that the Confinement_Check flags SHALL carry the comment `// airlock:allow-host-fs <reason>` on
   the same line or on the line above.
2. THE non-test files SHALL contain no call of `filepath.EvalSymlinks`, `filepath.Walk` or `filepath.WalkDir`, no use
   of `O_NOFOLLOW` that is not part of `O_NOFOLLOW_ANY`, and no import of `internal/capfs`.
3. THE Egress_Package SHALL start no host program other than the Keychain_Tool, SHALL start it by the absolute path
   `/usr/bin/security`, and SHALL NOT search `PATH`.
4. THE Egress_Package SHALL wrap every error that it returns or records with `%w`, and SHALL compare sentinel errors
   with `errors.Is`.
5. THE Egress_Package SHALL give every `switch` over a method, a Pkg_Kind, a Phase or a JSON-RPC method a `default`
   branch that refuses.
6. THE Egress_Package SHALL NOT discard with `_ =` the error of a call that decides whether a request is allowed.
7. WHEN the Confinement_Check runs from the repository root in a git working tree in which the files of the package
   are untracked or changed relative to `HEAD`, THE Confinement_Check SHALL exit with status 0 and write nothing to
   standard output or standard error. WHEN the Secret_Scan runs, THE Secret_Scan SHALL exit with status 0 and write
   nothing, and any fake credential in a test fixture SHALL carry `airlock:allow-secret` with a reason.

### Requirement 30: Test isolation

**User Story:** As the airlock developer, I want the tests unable to reach the real network, the real Keychain or the
real home directory, so that a green run proves the logic and a red run is never caused by the machine.

#### Acceptance Criteria

1. THE Test_Suite SHALL include a `TestMain` that exits with a non-zero status before any test runs when
   `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an existing path, and SHALL set those three variables to
   paths below `t.TempDir()` in every test that touches files.
2. THE Test_Suite SHALL replace the Dial_Seam, in every test that sends a request upstream, with a function that
   connects only to the address of a Mock_Upstream that the test started and fails the test for any other address,
   and SHALL make the Handler trust the certificate of an https Mock_Upstream through an unexported seam and not
   through `InsecureSkipVerify`.
3. THE Test_Suite SHALL inject Secret_Func in every test that resolves a credential, and SHALL replace the process
   runner of Default_Secret_Func with a function that fails the test when called, in every test that does not test the
   command line, so that no test starts `/usr/bin/security`.
4. THE Test_Suite SHALL test the command line of Default_Secret_Func (the path, the arguments and the environment)
   by building the command without starting it.
5. THE Test_Suite SHALL start no listener on a non-loopback address, SHALL contact no real host, and SHALL leave no
   file outside `t.TempDir()` directories.

### Requirement 31: Test content and properties

**User Story:** As the airlock developer, I want tests that prove each refusal by what the upstream did not receive, so
that a passing run shows the rule holds and a broken rule turns a test red.

#### Acceptance Criteria

1. THE Test_Suite SHALL include decision tables for dispatch (requirement 4), `CONNECT` and plain-HTTP admission
   (requirements 8 and 10), the order of Factotum checks (requirements 11 to 13), the order of MCP checks
   (requirements 17 and 20) and the order of Pkg_Proxy checks (requirement 23).
2. THE Test_Suite SHALL include, for each Handler_Refusal in this document, a test that asserts the response status,
   the Deny_Event component and target, and that the Mock_Upstream received zero requests and Secret_Func was called
   zero times wherever the criterion says so.
3. THE Test_Suite SHALL pair each refusal test with a control test that sends the same request with the refusing
   condition removed and shows that the Mock_Upstream receives the request, so that no refusal test passes because
   the upstream was never reachable (the vacuity check).
4. THE Test_Suite SHALL include a `rapid` property for each criterion of this document that begins with `FOR ALL`, and
   each property SHALL pass with `-rapid.checks=1000`.
5. THE Test_Suite SHALL include a test for each criterion of this document that begins with `IF`.
6. THE Test_Suite SHALL include fuzz targets for the MCP request decoder, for `/pkg/` path matching and for
   method-override detection, each with a seed corpus under `testdata/fuzz/`, and each target SHALL return without a
   panic for every input and SHALL assert that a Mock_Upstream request implies the matching acceptance criteria.
7. THE Test_Suite SHALL include a test that asserts the production values `maxPkgMetaBytes` of 33,554,432,
   `pkgMetaSlots` of 4, `maxPkgCacheBytes` of 268,435,456, the MCP_Request_Cap, the MCP_Reply_Cap, the
   MCP_Call_Timeout, the MCP_Concurrency_Limit, the MCP_Request_Budget, the Redirect_Hop_Limit, the Error_Peek_Limit
   and the SafeDial timeout, and SHALL test each cap through an unexported seam that lowers it for the test.
8. THE Test_Suite SHALL include source-scan tests for criteria 2 and 5 of requirement 7, criterion 12 of requirement
   2, criterion 9 of requirement 1 and criterion 1 of requirement 29.
9. THE Test_Suite SHALL test the concurrency of requirement 2 criterion 8, requirement 14 criterion 3, requirement
   21 criterion 8 and requirement 28 criterion 9 under `-race`.

### Requirement 32: Mutation discipline

**User Story:** As the airlock developer, I want every security rule of the package to have a test that fails when the
rule is removed, so that a passing test suite proves something.

#### Acceptance Criteria

1. THE Test_Suite SHALL include a Security_Rule_Register exported by `TestSecurityRuleRegisterExport` in the file
   `mutation_register_test.go`, in the format that `scripts/kiro-mutation-check.py` reads.
2. THE Security_Rule_Register SHALL contain an entry for each of these criteria: requirement 2 criteria 9, 10, 11 and
   12; requirement 3 criterion 1; requirement 4 criterion 7; requirement 5 criteria 2 and 3; requirement 6 criteria
   1, 2 and 5; requirement 7 criteria 1, 4 and 5; requirement 8 criteria 3 to 7; requirement 9 criterion 1;
   requirement 10 criteria 1, 2, 3 and 5; requirement 11 criteria 3 and 4; requirement 12 criteria 1 to 4;
   requirement 13 criterion 1; requirement 14 criteria 2, 4, 5 and 8; requirement 15 criteria 1, 2, 3 and 5;
   requirement 16 criteria 1 and 2; requirement 17 criteria 1 and 3; requirement 19 criterion 2; requirement 20
   criteria 2, 3 and 4; requirement 21 criteria 1, 2, 5, 7, 8 and 9; requirement 22 criteria 1 and 2; requirement 23
   criteria 1 to 5 and 7; requirement 24 criteria 3 and 4; requirement 25 criterion 1; requirement 26 criteria 2
   and 3; requirement 27 criteria 2 and 3; requirement 28 criteria 4 and 5.
3. WHEN the Mutation_Command runs from the repository root in Go_Env, THE Mutation_Command SHALL report every entry as
   CAUGHT and exit with status 0.
4. THE named catching tests of every entry SHALL fail, and SHALL NOT hang, when the mutation of the entry is applied.

### Requirement 33: Verification gates

**User Story:** As the airlock developer, I want one set of commands that shows the package is done, so that step 9
can be closed with evidence.

#### Acceptance Criteria

1. WHEN `go test -race -count=1 ./internal/egress` runs in Go_Env, THE package SHALL cause the command to exit with
   status 0.
2. WHEN `go vet ./internal/egress` runs in Go_Env, THE package SHALL cause the command to exit with status 0, and
   WHEN `gofmt -l internal/egress` runs, THE command SHALL print nothing.
3. WHEN `go build ./...` runs in Go_Env, THE Module SHALL build with exit status 0.
4. WHEN `go test -race -count=1 ./internal/policy ./internal/capfs` runs in Go_Env after this feature is added, THE
   Policy_Package and the Capfs_Package tests SHALL pass without any change to those packages.
5. WHEN the Layering_Check, the Confinement_Check, the Secret_Scan and the Go_Check run from the repository root,
   each SHALL exit with status 0 and write nothing to standard output or standard error.
6. WHEN `go test -race -count=1 ./internal/egress -rapid.checks=1000` runs in Go_Env, THE package SHALL cause the
   command to exit with status 0.
