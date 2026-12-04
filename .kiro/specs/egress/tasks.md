# Implementation Plan: egress

## Overview

This plan builds step 9 of the build order in `.kiro/steering/structure.md`: `internal/egress` (layer 4), the one
`http.Handler` that `cmd/airlock` bridges from vsock port 1027 to `127.0.0.1:8080`. It works bottom-up: package
skeleton, limits and test isolation; `SafeDial` and the address rules; the Handler core (config, events, halt gate,
dispatch); host admission with `CONNECT` and plain HTTP; secret resolution; Factotum; the MCP gateway; the package
cache; cross-cutting properties and source scans; the mutation register; and a full verification pass. Each task adds
code and its tests together, and each group ends with a checkpoint that must pass before the next group starts. All
code is Go. The package imports only the standard library and `internal/policy`.

Conventions for every task:

- Run every `go` command with `DEVELOPER_DIR=/Library/Developer/CommandLineTools` set.
- Add no Go module. Non-test files import only the standard library and `internal/policy`. Test files may also
  import `pgregory.net/rapid`, which `go.mod` already pins. `go.mod`, `go.sum`, `Makefile` and everything under
  `internal/policy/` stay byte-identical (Requirement 1.5). Create and change files only under `internal/egress/`.
  Do not edit `scripts/`, `README.md` or the steering files.
- The exported surface is exactly `Config`, `Event`, `New`, `SafeDial` and `ErrNonPublicIP` (Requirement 1.9).
  Everything else is unexported. No file carries a build constraint (Requirement 1.6).
- Every refusal the Handler produces itself goes through one helper in `events.go` that emits exactly one
  `Deny_Event` and then writes the status. That includes the `500` and `502` responses it builds after a failed
  hijack, dial, secret resolution or transport, and every JSON-RPC error the MCP gateway builds. Only the `503` halt
  response emits nothing. A relayed upstream status emits nothing (Requirement 2.9, A-3).
- Nothing in the package prints or logs: no `fmt.Print*`, `println`, `os.Stdout`, `os.Stderr` or default `log`
  logger. Every `httputil.ReverseProxy` sets `ErrorLog` to `log.New(io.Discard, "", 0)` (Requirement 2.12). No
  secret, header value, query string, request body, tool argument or upstream reply byte goes into an `Event`, except
  the redacted snippet of Requirement 16.
- Every `switch` over a method, `Pkg_Kind`, `Phase` or JSON-RPC method has a `default` that refuses. Never discard
  with `_ =` the error of a call that decides whether a request is allowed. Wrap errors with `%w` and compare
  sentinels with `errors.Is` (Requirements 29.4 to 29.6).
- Every upstream connection goes through the unexported `dial` seam. The only host program is `/usr/bin/security`,
  started by absolute path. Every `os` file call touches only the cache directory and carries
  `// airlock:allow-host-fs cache dir is outside the project` on the same line or the line above (Requirement 29.1).
- Tests use loopback `httptest` servers or raw loopback listeners only, never the real network, Keychain or home
  directory. They write only under `t.TempDir()`, call `isolateEnv(t)` when they touch files, and install the `dial`
  seam through the helper from task 3.3 so a connection to any other address fails the test (Requirement 30).
- Every wait in a test has a deadline, so a broken rule makes a test fail instead of hang. The Mutation_Command gives
  each entry 300 seconds and requires the catching tests to fail, not hang (Requirement 32.4).
- A test that lowers a limit from `limits.go` uses the `withLimit` helper from task 1.3, restores it with
  `t.Cleanup` and never calls `t.Parallel`.
- Every refusal test asserts the status, the Deny_Event component and target (not for `503`), and that the Mock_Upstream
  received zero requests and `Secret_Func` was called zero times where the criterion says so. Each refusal test has a
  control test that sends the same request with the refusing condition removed and shows the Mock_Upstream receives
  it (Requirement 31.3).
- Each `rapid` property is one test function tagged `// Feature: egress, Property N: <text>`. Build the Handler once
  per test, not per iteration, so `-rapid.checks=1000` stays fast. A property that depends on reaching a case counts
  occurrences and fails on zero. Fake credentials in fixtures use values that match no secret-scan pattern, or carry
  `airlock:allow-secret <reason>`.

## Tasks

- [x] 1. Package skeleton, limits and test isolation
  - [x] 1.1 Create `internal/egress/limits.go` with the package limits and their test seams
    - Unexported package `var`s, each initialised to its production value and assigned only by `_test.go` files:
      `maxPkgMetaBytes` 33,554,432; `pkgMetaSlots` 4; `maxPkgCacheBytes` 268,435,456; the MCP request cap 1,048,576,
      the MCP reply cap 4,194,304, the MCP call timeout 2 minutes, the MCP concurrency limit 4, the MCP request budget
      1,000, the redirect hop limit 2 and the error peek limit 300
    - Unexported constants for the SafeDial timeout (20 seconds) and the 128-byte limit on guest strings in an Event
    - Every use reads the var at use time, so a lowered value takes effect. `pkgMetaSlots` is read once per `New`, so
      tests lower it before `New`
    - _Requirements: 2.10, 5.1, 16.1, 17.3, 21.5, 21.7, 21.8, 21.9, 25.1, 26.1, 26.2, 27.2, 31.7_
  - [x] 1.2 Create `internal/egress/main_test.go` and `internal/egress/purity_test.go`
    - `TestMain`: for each of `AIRLOCK_STATE`, `AIRLOCK_HOME`, `AIRLOCK_CACHE`, if set, non-empty and `os.Lstat`
      succeeds (a dangling symlink counts), print an error naming the variable to stderr and `os.Exit(1)`. Never
      inspect `HOME`. Helper `isolateEnv(t)` sets the three variables to `t.TempDir()` subpaths with `t.Setenv`
    - Import_Purity_Test with `go/parser` (`ImportsOnly`), ignoring build constraints: every non-test file imports only
      the standard library (first path element has no dot) and `<module>/internal/policy`, with the module path read
      from `go.mod` at test time; test files may also import `pgregory.net/rapid`; fail naming file and import; fail
      when zero non-test files are found; fail on an import of `internal/audit` or `internal/capfs`
    - Fail if any non-test file has a `//go:build` or `// +build` line. Fail if any file other than `secret.go` and
      `secret_test.go` names `/usr/bin/security`
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.6, 29.2, 29.3, 30.1, 30.5_
  - [x] 1.3 Write `internal/egress/limits_test.go`
    - Assert the production value of every var from task 1.1 and the SafeDial timeout constant against the literal
      numbers in Requirement 31.7
    - Generic helper `withLimit[T any](t *testing.T, p *T, v T)` that assigns and restores with `t.Cleanup`; a test
      shows the value is restored after the subtest ends
    - _Requirements: 31.7_

- [x] 2. SafeDial and address rules
  - [x] 2.1 Implement `internal/egress/dial.go`
    - `ErrNonPublicIP`; `isPublicIP(netip.Addr) bool` over a table of `netip.Prefix` values for the ranges of
      Requirement 6.1 and 6.2, plus `255.255.255.255`. The zero `netip.Addr` is false. Every `::ffff:0:0/96` address is
      false without unmapping. A zone is ignored. A nil `net.IP` converts through `netip.AddrFromSlice` to the zero
      value
    - `safeDialControl(network, address string, _ syscall.RawConn) error`: refuse a network other than `tcp`, `tcp4`
      and `tcp6`, an address that `netip.ParseAddrPort` rejects, and a non-public address, each with an error that
      wraps `ErrNonPublicIP` through `%w`
    - `SafeDial = &net.Dialer{Timeout: <20 s constant>, Control: safeDialControl}` with no `Resolver`, so the resolver
      answer of every attempt reaches the hook. `var dial = SafeDial.DialContext` is the Dial_Seam; only `_test.go`
      files assign it
    - `var upstreamRootCAs *x509.CertPool` (nil means system roots) is the TLS trust seam; only `_test.go` files assign
      it. `newTransport() *http.Transport` is the one constructor of upstream transports: `DialContext` calls `dial`
      at call time, `Proxy` is nil, `TLSClientConfig` sets `RootCAs: upstreamRootCAs` and `MinVersion` TLS 1.2, no
      `InsecureSkipVerify`
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 6.1, 6.2, 6.3, 6.4, 6.5, 7.1, 7.4, 7.5_
  - [x] 2.2 Write address and SafeDial tests in `internal/egress/dial_test.go`
    - Boundary table (Requirement 6.7): for each CIDR of 6.1 and 6.2, the first address, the last address, the
      address before and the address after, with the expected result; the examples of 6.4 (`1.1.1.1`, `8.8.8.8`,
      `2606:4700:4700::1111`); the zero address; a nil `net.IP`; an address with a zone
    - Control hook table: `tcp`, `tcp4`, `tcp6` accepted for a public address; `udp`, `unix`, an empty network, an
      unparsable address and a name instead of an address each return an `ErrNonPublicIP`-wrapping error
    - `SafeDial.Timeout` is 20 s and `SafeDial.Resolver` is nil (Requirement 5.5). A dial to `localhost` returns an
      error with `errors.Is(err, ErrNonPublicIP)` and the loopback test listener sees no connection (5.6)
    - A copy of `*SafeDial` with a test-owned `net.Resolver` whose `Dial` points at an in-process DNS responder on a
      loopback UDP socket answers one name with a public and a loopback address: the hook runs once per candidate,
      refuses the loopback one and the dialer still tries the other (5.2, 5.4)
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 6.1, 6.2, 6.3, 6.4, 6.7_
  - [x] 2.3 Write property test for the CIDR model in `internal/egress/prop_ispublic_model_test.go`
    - **Property 9: `isPublicIP` matches an independent CIDR model** (the model is a `netip.Prefix` list written in
      the test from the CIDR strings of Requirement 6, tested with `Contains`; addresses biased to range boundaries)
    - **Validates: Requirements 6.1, 6.2, 6.3, 6.4, 6.6**
  - [x] 2.4 Write property test for mapped addresses in `internal/egress/prop_ispublic_mapped_test.go`
    - **Property 10: IPv4-mapped addresses are never public** (public and non-public IPv4 inputs)
    - **Validates: Requirements 6.5**
  - [x] 2.5 Write property test for the Control hook in `internal/egress/prop_safedial_control_test.go`
    - **Property 11: SafeDial's Control hook enforces `isPublicIP` per attempt** (candidate sequences through the
      in-process DNS responder of task 2.2; counts hook calls; fails if no sequence mixed public and non-public)
    - **Validates: Requirements 5.2, 5.3, 5.4, 5.6**

- [x] 3. Handler core: Config, Event, halt gate and dispatch
  - [x] 3.1 Implement `internal/egress/events.go`
    - `Event` (`Component`, `Phase`, `Target`, `Decision`, `Detail`; `Decision` is always `"deny"`)
    - `truncateField(s string) string`: at most 128 bytes, cut at a UTF-8 boundary. Apply it to every guest-chosen
      string (host, path, server name, tool name) that enters an Event
    - One refusal helper, for example `refuse(w, emit, status, ev)`, that calls `emit` exactly once (skipped when
      `emit` is nil) and only then calls `WriteHeader`. No branch writes a refusal status any other way
    - `discardLog` (`log.New(io.Discard, "", 0)`) for every `ReverseProxy.ErrorLog`
    - _Requirements: 2.5, 2.9, 2.10, 2.11, 2.12_
  - [x] 3.2 Implement `internal/egress/egress.go` and the five branch files as fail-closed stubs
    - `Config` with `Permit`, `Phase`, `PkgProxy`, `Halted`, `Secret`, `Emit`, `PkgCacheDir`, `PkgCacheMax`,
      `ProviderPathPrefixes` and the design's optional `PkgKindAliases` (a nil map means the identity mapping). `New`
      never returns nil and never fails
    - `New` calls `ConnectHosts(cfg.Phase)`, `RegistryRoutes()`, `ProviderRoutes()` and `MCPServers()` once each and
      stores the results, the `ConnectHosts` error state, copies of the two Config maps, `pkgActive`
      (`PkgProxy && Phase == policy.PkgInstall`), and the three callbacks in an unexported `handler`. No other code
      calls those getters. `MCPToolAllowed` is the one Permit method called per request
    - `ServeHTTP`: call `Halted` once per request before anything else (nil means not halted); on true write `503`,
      emit nothing, read no body. Then dispatch in the fixed order of Requirement 4.6: `CONNECT`, non-empty `URL.Host`,
      `/pkg/` while `pkgActive`, `/mcp` or `/mcp/`, then Factotum. The match is on the decoded `URL.Path`
    - The handler holds one `http.HandlerFunc` field per branch (`connect`, `plain`, `pkg`, `mcp`, `factotum`) so the
      dispatch test can replace them. Each is built by its own constructor (`newConnectBranch`, `newPlainBranch`,
      `newPkgBranch`, `newMCPBranch`, `newFactotumBranch`) in `connect.go`, `httpproxy.go`, `pkgproxy.go`, `mcp.go`
      and `factotum.go`. Each constructor starts as a stub that refuses with `404` through the helper of task 3.1, and
      tasks 5, 7, 9 and 11 replace the stub bodies. Later tasks do not edit `egress.go`, except task 6.1, which adds
      the shared `secrets` field
    - _Requirements: 1.9, 2.1, 2.2, 2.3, 2.4, 2.5, 3.1, 3.2, 3.3, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7_
  - [x] 3.3 Write the shared test support in `internal/egress/helpers_test.go`
    - `mustPermit(t, tomlDoc)` through `policy.Parse`; `newEgressTestConfig(t, permit, ...)` with a recording `Emit`,
      a switchable `Halted`, and a recording `Secret` stub
    - `useDial(t, map[string]string)` replaces the `dial` seam with a function that connects only to the mapped
      loopback address, counts every attempt, and calls `t.Errorf` and returns an error for any other address;
      restore with `t.Cleanup`
    - `newMockUpstream(t)` (plain HTTP) and `newTLSMockUpstream(t, names...)` (a test CA built with `crypto/x509`
      issues a certificate for each permit host name; `useTestCA` installs the CA pool through `upstreamRootCAs`),
      both recording method, raw and decoded path, headers, body and request count, with a deadline on every client
    - `serve(t, h, req)` runs a request against a `ResponseWriter` wrapper and fails the test if `Emit` runs after the
      status was written (Requirement 2.9). `serveOverHTTP(t, h)` starts an `httptest.NewServer` for tests that need
      `CONNECT`, hijack or streaming
    - Test the helpers: use a `recordingTB` that embeds `testing.TB` and overrides `Errorf`, `Helper` and `Cleanup`
      to show that `useDial` reports an unexpected address, and show that the recorder counts requests
    - _Requirements: 30.1, 30.2, 30.3, 30.5, 31.2, 31.3_
  - [x] 3.4 Write Handler core tests in `internal/egress/egress_test.go`
    - `New` returns non-nil for the zero Config and for a full Config. Nil `Halted` means not halted; nil `Emit`
      discards events without a panic; the production `Secret` default is covered by task 6.2
    - Halt gate: `Halted` called exactly once per request for each request kind, not cached between requests; `503`,
      zero events, zero dials, zero `Secret` calls, and a request body that fails the test when read
    - Dispatch decision table with recording branch functions: one row per rule of Requirement 4 (`CONNECT` before a
      host, a host before `/pkg/`, `/pkg/` only while `pkgActive` is true, `PkgProxy` true with phase `agent:code`
      sends `/pkg/x` to Factotum, `/mcp` and `/mcp/x` to MCP, `/mcpx`, `/pkgs/` and `/MCP/x` to Factotum); each row
      paired with a control row that flips one condition
    - Refusal helper: emit happens once and before the status; Target and Detail truncated to 128 bytes at a UTF-8
      boundary; `Decision` is `deny`
    - _Requirements: 2.1, 2.4, 2.5, 2.9, 2.10, 3.1, 3.2, 3.3, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 31.1_
  - [x] 3.5 Write the exported-surface test in `internal/egress/surface_test.go`
    - Build the set of exported package-level identifiers with `go/parser` and `go/ast` over the non-test files and
      compare with exactly `Config`, `Event`, `New`, `SafeDial`, `ErrNonPublicIP`; report each addition or removal
    - _Requirements: 1.9_
  - [x] 3.6 Write property test for dispatch fall-through in `internal/egress/prop_dispatch_fallthrough_test.go`
    - **Property 8: Dispatch falls through to Factotum by exclusion** (generated paths include `/mcpx`, `/pkgs/`,
      `/MCP/x` and `/pkg` with no trailing slash; recording branch functions)
    - **Validates: Requirements 4.8**

- [x] 4. Checkpoint: foundation passes
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/egress` and
    `go test -race -count=1 ./internal/egress -rapid.checks=1000`
  - `gofmt -l internal/egress` prints nothing; `go vet ./internal/egress` is silent;
    `python3 scripts/kiro-layering-check.py` is silent

- [x] 5. Host admission, CONNECT tunnel and plain HTTP
  - [x] 5.1 Implement the host classifier in `internal/egress/hostmatch.go`
    - Pure function over its inputs, for example `admitHost(host string, sets hostSets) (ok bool, reason string)`
      with `hostSets{connect, registry []string; pkgActive bool}`, so tests can pass a synthetic list that holds an IP
      literal or `github.com`, which no parsed Permit can hold
    - Lowercase ASCII letters only; a trailing dot is not stripped. Refuse in this order: IP_Literal, Banned_GitHub_Host
      (`github.com` or any name ending in `.github.com`), host not byte-equal to a Connect_Host, host equal to a
      Registry_Host while `pkgActive`. IP_Literal means `netip.ParseAddr` success, text with `:` or `[`, one to four
      dot-separated parts that are each decimal, octal or `0x` hexadecimal, or a name whose last label is all digits
    - `reason` is a fixed string, never guest text
    - _Requirements: 8.1, 8.4, 8.5, 8.6, 8.7, 10.3_
  - [x] 5.2 Implement `CONNECT` in `internal/egress/connect.go`
    - Replace the stub body of `newConnectBranch`. Split `host:port` with `net.SplitHostPort`; refuse with `403` an
      empty host, a missing port, a non-decimal port, a port other than `443`, and any host the classifier refuses.
      Each refusal emits one Deny_Event with component `connect` and target `host:port`, and makes zero `dial` calls
    - Dial `host:443` through `dial` with the request context before hijacking. A failed dial gives `502` and an event
      on the unhijacked connection, with no tunnel. A writer that is not an `http.Hijacker`, or a failed hijack, closes
      the upstream and gives `500` when nothing was written
    - On success hijack, write `HTTP/1.1 200 Connection Established` and an empty line, forward the bytes the server
      had buffered (from the `*bufio.ReadWriter`) to the upstream, then copy both directions. When one direction ends,
      close the write side of the other connection (`CloseWrite`), keep copying the opposite direction, then close both
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8, 9.1, 9.2, 9.3, 9.4, 9.5, 9.6_
  - [x] 5.3 Implement plain HTTP proxying in `internal/egress/httpproxy.go`
    - Replace the stub body of `newPlainBranch`. Refuse with `403` a scheme other than `http`, a port other than `80`,
      and any host the classifier refuses; emit one Deny_Event with component `http` and make zero `dial` calls
    - Forward with an `httputil.ReverseProxy` that uses `Rewrite`, a transport from `newTransport()` dialing `host:80`,
      `ErrorLog: discardLog`, and an `ErrorHandler` that emits an event and writes `502`. Set the outgoing `Host` to
      `URL.Host`; remove `Proxy-Authorization`, `Proxy-Connection`, every other `Proxy-*` header and the hop-by-hop
      headers; never follow a redirect, so a redirect response reaches the guest
    - _Requirements: 4.2, 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 10.7, 10.8_
  - [x] 5.4 Write classifier tests in `internal/egress/hostmatch_test.go`
    - Table over the classifier with synthetic lists: IP literals in every accepted syntax (`1.2.3.4`, `0x7f.1`,
      `0177.0.0.1`, `2130706433`, `1.2.3`, `[::1]`, `::1`, `host.123`) refused even when listed; `github.com`,
      `api.github.com`, `x.y.github.com` refused even when listed; `notgithub.com` and `github.com.evil.test` are not
      GitHub hosts; ASCII case variants of a listed host match; a trailing dot matches nothing; a Registry_Host is
      refused only while `pkgActive`; each row has a control row
    - _Requirements: 8.4, 8.5, 8.6, 8.7, 10.3, 31.1_
  - [x] 5.5 Write `CONNECT` tests in `internal/egress/connect_test.go`
    - Decision table for Requirement 8 through `serveOverHTTP` and a raw loopback client: no port, empty host,
      non-numeric port, port 80, IP literal, `github.com`, non-allowlisted host, registry host with `PkgProxy` on, each
      with status `403`, one Deny_Event (component `connect`, target `host:port`), zero `dial` calls; the same
      registry host is admitted with `PkgProxy` off. The non-allowlisted-host and registry-`CONNECT` rows are the step
      9 statements of the Introduction
    - Tunnel: dial failure gives `502` and no tunnel (the event is emitted); a writer without `Hijacker` gives `500`
      and the upstream is closed; bytes buffered before the hijack reach the upstream; half-close lets the reply finish
      before both sides close
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7, 8.8, 9.1, 9.2, 9.3, 9.4, 9.5, 9.6, 31.1, 31.2, 31.3, 31.5_
  - [x] 5.6 Write plain-HTTP tests in `internal/egress/httpproxy_test.go`
    - Decision table for Requirement 10: scheme `https`, port 8080, IP literal, `github.com`, non-allowlisted host,
      registry host with `PkgProxy` on, each `403` with one Deny_Event (component `http`) and zero dials; each paired
      with an admitted control
    - A guest `Host` header is replaced by `URL.Host`; `Proxy-Authorization`, `Proxy-Connection`, `Proxy-X` and
      `Connection`-listed headers do not reach the upstream; a `302` is relayed with its `Location` and the upstream
      sees one request; a failed dial gives `502` and an event
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 10.7, 10.8, 31.1, 31.2, 31.3, 31.5_
  - [x] 5.7 Write property test for host admission in `internal/egress/prop_admission_test.go`
    - **Property 12: Host/port admission classifier** (model written in the test; hosts include IP literal forms,
      `github.com` names, ASCII case variants of listed hosts; drives `CONNECT` and plain HTTP through the Handler and
      counts `dial` calls; fails if no host was admitted)
    - **Validates: Requirements 8.4, 8.5, 8.6, 8.7, 8.9, 10.1, 10.2, 10.3**
  - [x] 5.8 Write property test for the tunnel in `internal/egress/prop_tunnel_roundtrip_test.go`
    - **Property 13: Tunnel half-close round trip** (0 to 65,536 bytes, echoing loopback upstream, deadline on every read)
    - **Validates: Requirements 9.7**
  - [x] 5.9 Write property test for plain-HTTP headers in `internal/egress/prop_http_headers_test.go`
    - **Property 14: Plain-HTTP header stripping** (generated `Proxy-*` and hop-by-hop names, including `Connection`
      tokens naming other headers)
    - **Validates: Requirements 10.5**

- [x] 6. Secret resolution
  - [x] 6.1 Implement `internal/egress/secret.go` and add the `secrets` field to `handler`
    - Shared cache `secrets` (one outer mutex around a map of `*secretSlot`, each with its own mutex), keyed by
      Credential_Reference (decision I-3), used by Factotum and the MCP gateway. Concurrent callers for one unresolved
      reference block behind one `Secret_Func` call. A failed resolution is never cached
    - Accept a value only when it is non-empty and holds no byte below `0x20` and no `0x7f`; an empty `Credential`
      is a failure. The caller turns a failure into `502` plus a Deny_Event that names the reference and carries no
      error text. Secrets live in memory only
    - Default_Secret_Func: validate the reference against `keychain:airlock-[a-z0-9-]{1,64}` and
      `env:AIRLOCK_[A-Z0-9_]{1,64}` before reading the environment or starting a process; `env:` returns the variable
      or an error when unset or empty; `keychain:` runs `/usr/bin/security find-generic-password -s airlock-<x> -w`
      by absolute path with `exec.CommandContext` and the request context, removes one trailing newline, and errors
      on a non-zero exit. The child environment is the host environment minus every `AIRLOCK_*` variable
    - Split `buildSecurityCmd(ctx, name) *exec.Cmd` from a `keychainRunner` var (`func(*exec.Cmd) ([]byte, error)`)
      that only `_test.go` files assign
    - _Requirements: 2.6, 14.1, 14.2, 14.3, 14.4, 14.5, 14.6, 14.7, 14.8, 14.9, 29.3, 29.4_
  - [x] 6.2 Write secret tests in `internal/egress/secret_test.go`
    - An `init()` in this file sets `keychainRunner` to a function that panics, so no test starts `/usr/bin/security`
      (Requirement 30.3); the command-line test installs its own recording runner with `t.Cleanup`
    - Cache: the second request reuses the value; two routes that share one reference call `Secret_Func` once (I-3); a
      failure is retried; a value of empty, `"a\nb"`, `"a\x7f"` or an error is refused
    - `env:` path with `t.Setenv`: set, unset, empty. `keychain:` path through `buildSecurityCmd` without starting it:
      `Path` is `/usr/bin/security`, `Args` are `security find-generic-password -s airlock-<x> -w`, `Env` holds no
      `AIRLOCK_*` entry, the command is bound to the context. The recording runner returns `"v\n"` and `"v\n\n"`;
      only one newline is removed. A non-zero exit is an error
    - A malformed reference returns an error with the runner never called and a matching `AIRLOCK_*` variable never
      read. `Config.Secret` nil selects Default_Secret_Func (Requirement 2.6)
    - _Requirements: 2.6, 14.1, 14.2, 14.4, 14.5, 14.6, 14.7, 14.8, 14.9, 30.3, 30.4_
  - [x] 6.3 Write property test for single-flight in `internal/egress/prop_secret_singleflight_test.go`
    - **Property 20: Secret resolution is single-flight per credential** (concurrent callers under `-race`)
    - **Validates: Requirements 14.3**
  - [x] 6.4 Write property test for failure caching in `internal/egress/prop_secret_failure_test.go`
    - **Property 21: A failed secret resolution is never cached** (generated outcome sequences, errors then a success)
    - **Validates: Requirements 14.4**
  - [x] 6.5 Write property test for the reference grammar in `internal/egress/prop_credential_grammar_test.go`
    - **Property 23: Credential_Reference grammar is total** (model regexes written in the test; a spy runner and a
      planted `AIRLOCK_*` variable show that an invalid reference reads and starts nothing; a second assertion feeds
      each valid generated reference to `policy.Parse` in a small permit and requires acceptance, so the copy of the
      grammar cannot drift)
    - **Validates: Requirements 14.8**

- [x] 7. Factotum
  - [x] 7.1 Implement `internal/egress/redact.go`
    - Upstream error-body handling for `ReverseProxy.ModifyResponse`: for status 400 or more, read at most the error
      peek limit, replace every occurrence of the resolved secret with `[REDACTED]`, emit one Deny_Event (component
      `factotum`, detail with the status and the redacted bytes) before the status is written, and set the response
      body to the redacted bytes followed by the unread upstream bytes, with `Content-Length` removed. For a status
      below 400 read nothing and emit nothing. A secret that straddles or follows byte 300 is not covered (C-3)
    - _Requirements: 2.11, 16.1, 16.2, 16.3_
  - [x] 7.2 Implement `internal/egress/factotum_proxy.go`
    - `httputil.ReverseProxy` with `Rewrite` (the standard library removes hop-by-hop headers before `Rewrite`, so a
      guest `Connection` token cannot strip the injected header), `FlushInterval: -1`, a transport from
      `newTransport()`, `ErrorLog: discardLog`, `ModifyResponse` from task 7.1, and an `ErrorHandler` that emits an
      event and writes `502`
    - Remove `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `Api-Key`, `Cookie`, `Cookie2`, `Forwarded`, every
      `X-Forwarded-*`, `X-Real-Ip`, `Accept-Encoding` and the route's `AuthHeader`; then `Header.Set` the `AuthHeader`
      to the secret, or to `AuthScheme`, one space and the secret. Set the outgoing `Host` to the Upstream host
    - Never follow a redirect. A transport failure, including `ErrNonPublicIP`, gives `502`
    - _Requirements: 2.12, 7.1, 7.4, 7.5, 15.1, 15.2, 15.3, 15.4, 15.5, 15.6_
  - [x] 7.3 Implement `internal/egress/factotum.go`
    - Replace the stub body of `newFactotumBranch`. Pipeline, in this order: longest byte-exact `Prefix` match on the
      decoded path and Route_Rest (no match: `404`); a `.` or `..` segment in Route_Rest after percent-decoding
      (`404`); method not exactly `GET`, `HEAD` or `POST` (`405`); a Method_Override_Header (`400`); a
      Method_Override_Param, or a query key or value that fails to unescape (`400`); the `ProviderPathPrefixes`
      restriction (`403`); the secret from task 6.1 (`502` on failure); then forward. Every refusal before the secret
      step calls no `Secret_Func` and dials nothing
    - Header rule: lowercase the name, replace `_` with `-`, refuse when it contains `method-override` or equals
      `x-http-method` or `x-method`. Query rule: split the raw query at `&` and `;`, take the key before the first
      `=`, test it raw and unescaped without case against `_method` and `$httpMethod`
    - Upstream URL: scheme and host of the matched `Upstream`, its path joined to Route_Rest by concatenation (no
      `path.Clean`), and the guest raw query unchanged. Emit Deny_Events with component `factotum`
    - _Requirements: 4.5, 4.7, 11.1, 11.2, 11.3, 11.4, 11.5, 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 13.1, 13.2, 13.3, 14.1, 14.5_
  - [x] 7.4 Write Factotum check tests in `internal/egress/factotum_test.go`
    - Decision table for the order of Requirements 11 to 13 and 14.5: no route, `..`, `%2e%2e`, `%2E%2E`,
      `a/%2e%2e/b`, `PUT`, `DELETE`, `PATCH`, `OPTIONS`, lowercase `get`, each override header spelling
      (`X-HTTP-Method-Override`, `x_http_method_override`, `X-Method`, `X-HTTP-Method`, `Foo-Method-Override-Bar`),
      `_method=DELETE`, `%5Fmethod=DELETE`, `$httpMethod=PUT`, `;`-separated pairs, `%zz`, a path outside a
      restriction, an empty `Credential`, a `Secret_Func` error; each with its status, one Deny_Event, zero upstream
      requests and zero `Secret_Func` calls where the criterion says so, and a control that removes the condition
    - `404` for `/pkg/x` when `PkgProxy` is true and the phase is `agent:code`; a path that differs from a `Prefix`
      only in case, in a trailing slash, or in an encoded `.` is not forwarded
    - Upstream URL: query string unchanged, Upstream path joined to Route_Rest, only the Upstream host is dialed
    - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 12.1, 12.2, 12.3, 12.4, 12.5, 13.1, 13.2, 13.3, 14.5, 31.1, 31.2, 31.3, 31.5_
  - [x] 7.5 Write Factotum forwarding tests in `internal/egress/factotum_proxy_test.go`
    - Every guest credential header is removed, the `AuthHeader` arrives once with and without `AuthScheme`, and a
      guest `Connection: x-api-key` does not strip the injected header; `Host` is the Upstream host; a `302` is
      relayed and the upstream sees one request; a refused address (production `dial`, loopback upstream) gives `502`
      with `ErrNonPublicIP` and an event; an https upstream with an untrusted certificate gives `502` and a trusted
      one succeeds; a server-sent event reaches the guest before the upstream finishes, with a deadline
    - _Requirements: 7.1, 7.5, 15.1, 15.2, 15.3, 15.4, 15.5, 15.6, 31.3_
  - [x] 7.6 Write redaction tests in `internal/egress/redact_test.go`
    - Status 401 echoing the secret: the Event detail and guest body hold `[REDACTED]` and not the secret; status 200
      emits no Event and the body is untouched; `Content-Length` matches the delivered body; bytes after byte 300
      still arrive; an error body shorter than the secret; a secret at the start and at the end of the first 300 bytes
    - _Requirements: 16.1, 16.2, 16.3, 31.5_
  - [x] 7.7 Write property test for Factotum routing in `internal/egress/prop_factotum_routing_test.go`
    - **Property 15: Factotum routing safety** (overlapping prefixes; case, trailing-slash and encoded-dot variants)
    - **Validates: Requirements 11.1, 11.3, 11.5**
  - [x] 7.8 Write property test for methods in `internal/egress/prop_factotum_methods_test.go`
    - **Property 16: Arbitrary method strings outside GET/HEAD/POST are refused**
    - **Validates: Requirements 12.1**
  - [x] 7.9 Write property test for override headers in `internal/egress/prop_override_header_test.go`
    - **Property 17: Method-override header detection** (model written in the test; case, underscore, prefix and suffix variants)
    - **Validates: Requirements 12.2, 12.6**
  - [x] 7.10 Write property test for override parameters in `internal/egress/prop_override_query_test.go`
    - **Property 18: Method-override query-parameter detection** (`&` and `;` separators, raw and escaped keys, bad escapes)
    - **Validates: Requirements 12.3, 12.4**
  - [x] 7.11 Write property test for path restrictions in `internal/egress/prop_path_restriction_test.go`
    - **Property 19: Path-restriction matching**
    - **Validates: Requirements 13.1**
  - [x] 7.12 Write property test for bad secrets in `internal/egress/prop_secret_reject_test.go`
    - **Property 22: Bad secret values are rejected without ever reaching the guest or the upstream** (Secret_Func
      errors, empty strings, bytes below `0x20` and `0x7f`, empty `Credential`)
    - **Validates: Requirements 14.5**
  - [x] 7.13 Write property test for Factotum headers in `internal/egress/prop_factotum_headers_test.go`
    - **Property 24: Factotum header stripping and injection** (model-based; every Guest_Credential_Headers name with
      generated values and case variants)
    - **Validates: Requirements 15.1, 15.7**
  - [x] 7.14 Write property test for redaction in `internal/egress/prop_redaction_test.go`
    - **Property 25: Upstream error-body redaction** (secret placed anywhere that starts and ends inside the first 300 bytes)
    - **Validates: Requirements 16.1, 16.2, 16.4**
  - [x] 7.15 Write `FuzzMethodOverride` in `internal/egress/fuzz_override_test.go` with its seed corpus
    - Arbitrary header names and raw query strings; never panics; a refusal implies the detection rule of Properties
      17 and 18 matched; an upstream request implies neither matched
    - Seeds under `internal/egress/testdata/fuzz/FuzzMethodOverride/`: a `_method` pair split on `;`, `x_http_method`,
      `X-HTTP-Method-Override`, `%5Fmethod`, `$httpMethod`, `%zz`, an empty query, a key with no `=`
    - _Requirements: 31.6_

- [x] 8. Checkpoint: CONNECT, plain HTTP, secrets and Factotum pass
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/egress` and
    `go test -race -count=1 ./internal/egress -rapid.checks=1000`
  - `gofmt -l internal/egress` prints nothing; `go vet ./internal/egress` is silent; the layering and secret-scan
    scripts are silent

- [x] 9. MCP gateway
  - [x] 9.1 Implement the upstream client in `internal/egress/mcp_client.go`
    - Per-server `mcpSession` (design struct): a `bootstrap` mutex, negotiated `version`, `sessionID`, a buffered
      channel of the concurrency limit used as a non-blocking semaphore, and an atomic request budget. The table of
      sessions is created once in `newMCPBranch` and holds at most one Upstream_Session per server
    - Bootstrap once when several calls arrive together: build and send `initialize` asking for `2025-11-25`, read the
      negotiated version (an answer outside the three MCP_Versions gives `502` and discards the session), save
      `Mcp-Session-Id` if present, then send `notifications/initialized`. Send `MCP-Protocol-Version` and
      `Mcp-Session-Id` on every later request. Any upstream failure discards the session so the next call bootstraps again
    - Each upstream message is a `POST` to the `MCPServer.URL` as written, through a client whose transport is
      `newTransport()` and whose `CheckRedirect` returns `http.ErrUseLastResponse` (a `3xx` is a failure). Headers:
      only `Content-Type: application/json`, `Accept: application/json, text/event-stream`, `MCP-Protocol-Version`,
      `Mcp-Session-Id` and, when `Credential` is not empty, `Authorization: Bearer <secret>` from task 6.1 (failure
      gives `502`). No guest header is copied
    - Read the reply by media type: `application/json` is one JSON-RPC message; `text/event-stream` is read line by
      line, `data:` events only, stopping at the first response whose `id` equals the request `id` and ignoring every
      request or notification the server sends. At most the MCP reply cap in bytes; over the cap, another content
      type, or a non-response gives `502`. A non-2xx status gives `502` and the body is neither relayed nor logged
    - One `context.WithTimeout` of the MCP call timeout covers session setup and the call (`504` on expiry). A full
      semaphore gives `429` with nothing sent; every outcome frees the slot. A spent budget gives `403` with nothing
      sent. The budget counts JSON-RPC requests (`initialize`, `tools/list`, `tools/call`); see the Notes on
      Requirement 21.9
    - _Requirements: 18.5, 18.6, 18.7, 18.8, 21.1, 21.2, 21.3, 21.4, 21.5, 21.6, 21.7, 21.8, 21.9, 21.10, 22.1, 22.3_
  - [x] 9.2 Implement `internal/egress/mcp_tools.go`
    - `tools/list`: send a gateway-built request with no `params`, ignore any guest `params` including `cursor`,
      answer with a result holding only `tools`, containing in upstream order exactly the entries that are JSON objects
      with a string `name` for which `Permit.MCPToolAllowed(server, name)` is true. Drop `nextCursor` and every other
      field. A result without a `tools` array gives `502`; an empty allowlist result is an empty array
    - `tools/call`: `params` must be an object and `params.name` a string, else `-32602`; then
      `MCPToolAllowed` (false gives `-32602`, sends nothing, resolves no secret and spends no budget); then
      `arguments`, when the key is present, must start with `{` after trimming (`null`, arrays, strings and numbers
      give `-32602`); build `{"jsonrpc":"2.0","id":<gateway id>,"method":"tools/call","params":{"name":...,"arguments":...}}`
      with named fields and copy nothing else, including `_meta`
    - Answer the guest with the upstream `result` or `error` and the guest's `id` (raw bytes, never re-typed).
      Truncate a tool name echoed in an error message or Event to 128 bytes. Put no `arguments` byte and no upstream
      reply byte in an Event, error message or HTTP error body
    - _Requirements: 19.1, 19.2, 19.3, 19.4, 19.6, 20.1, 20.2, 20.3, 20.4, 20.5, 20.6, 22.1, 22.2, 22.3_
  - [x] 9.3 Implement `internal/egress/mcp.go`
    - Replace the stub body of `newMCPBranch`. Order of checks: the decoded path must be `/mcp/<name>` with no further
      `/` and a byte-exact configured name (else `404`); the method must be `POST` (else `405`); read at most the
      request cap plus one byte (over the cap gives `413`, nothing sent, no secret); invalid JSON gives `400` with
      `-32700` and `id` null; a body that is not a single object, lacks `"jsonrpc":"2.0"`, has a non-string `method`,
      or has an `id` that is neither a string nor a number (including `null`) gives `400` with `-32600` and `id`
      null; no `id` key gives `202` and an empty body; a method outside `initialize`, `ping`, `tools/list`,
      `tools/call` gives `200` with `-32601` and the request `id`
    - `initialize` answers locally: the requested version when it is one of `2025-03-26`, `2025-06-18`, `2025-11-25`,
      else `2025-11-25`; capability `tools` only; a gateway-built `serverInfo`. `ping` answers locally with an empty result
    - Use the `jsonrpcMessage` wire struct with `json.RawMessage` for `id`, `params` and `result`. Every JSON-RPC
      error the gateway builds emits one Deny_Event (component `mcp`, target the truncated server name) before the status
    - _Requirements: 4.4, 17.1, 17.2, 17.3, 17.4, 17.5, 17.6, 17.7, 17.8, 18.1, 18.2, 18.3, 18.4, 22.2_
  - [x] 9.4 Write the MCP mock server in `internal/egress/mcp_helpers_test.go`
    - A TLS mock (task 3.3 helpers) that records every JSON-RPC message with its headers, answers `initialize`,
      `tools/list` and `tools/call` from a script, can reply as JSON or as `text/event-stream` (with noise events
      before the response), can pause, return a status, redirect, send an oversize reply, or announce a chosen version
    - _Requirements: 31.2_
  - [x] 9.5 Write gateway tests in `internal/egress/mcp_test.go`
    - Decision table for the check order of Requirements 17 and 20: `/mcp`, `/mcp/`, `/mcp/a/b`, unknown name, case
      variant of a name, `GET`, a body one byte over the cap and exactly at the cap, invalid JSON, a batch array, a
      scalar, missing `jsonrpc`, `"jsonrpc":"1.0"`, non-string `method`, `id` as object, array, bool and `null`, a
      notification, an unknown method with a string and a numeric `id`; each with status, JSON-RPC code, `id` echo
      (the numeric `id` keeps its exact bytes, for example `1` and `1.0`), one Deny_Event for gateway-built errors,
      zero upstream requests; each row has a control
    - `initialize` with each of the three versions, an unknown version and no `protocolVersion`; `ping`; neither sends
      anything upstream. `tools/list`: guest `cursor` ignored, `nextCursor` dropped, entries without a string `name`
      dropped, `Search`, `search ` and a normalized variant not allowed, entry `*` matches only a tool named `*`,
      missing `tools` gives `502`. `tools/call`: every `-32602` row of Requirement 20, `_meta` not forwarded,
      `arguments` forwarded as the object, a 300-byte tool name truncated to 128 bytes in the message and the Event
    - _Requirements: 17.1, 17.2, 17.3, 17.4, 17.5, 17.6, 17.7, 17.8, 18.1, 18.2, 18.3, 18.4, 19.1, 19.2, 19.3, 19.4, 19.6, 20.1, 20.2, 20.3, 20.4, 20.5, 20.6, 22.2, 31.1, 31.2, 31.3, 31.5_
  - [x] 9.6 Write upstream client tests in `internal/egress/mcp_client_test.go`
    - Bootstrap sends `initialize` (asking `2025-11-25`) then `notifications/initialized`, then the call, with
      `MCP-Protocol-Version` and `Mcp-Session-Id` on every later request; an unsupported upstream version gives `502`
      and the next call bootstraps again; concurrent first calls send one `initialize` (under `-race`)
    - Exactly the allowed headers reach the upstream and no guest header, with and without a credential; a failed
      secret gives `502`; a `301` gives `502`; JSON and SSE replies, with server requests and notifications ignored;
      a reply over the lowered cap, `text/plain`, a non-response and a non-2xx status each give `502` and the body
      marker appears nowhere; a lowered timeout gives `504` and frees its slot; a full semaphore gives `429` and later
      calls succeed; a lowered budget gives `403`; `ping` and local answers spend nothing
    - _Requirements: 18.5, 18.6, 18.7, 18.8, 21.1, 21.2, 21.3, 21.4, 21.5, 21.6, 21.7, 21.8, 21.9, 21.10, 31.2, 31.3, 31.5, 31.7, 31.9_
  - [x] 9.7 Write property test for server-name dispatch in `internal/egress/prop_mcp_server_name_test.go`
    - **Property 26: MCP server-name dispatch is exact-match only** (case, NFC/NFD, trailing space, embedded `/`)
    - **Validates: Requirements 17.1**
  - [x] 9.8 Write property test for body size in `internal/egress/prop_mcp_body_size_test.go`
    - **Property 27: MCP request body size is enforced before any other effect** (lowered cap, sizes around it)
    - **Validates: Requirements 17.3**
  - [x]* 9.9 Write property test for the envelope in `internal/egress/prop_mcp_envelope_test.go`
    - **Property 28: MCP JSON-RPC envelope validation is total**
    - **Validates: Requirements 17.4, 17.5, 17.8**
  - [x]* 9.10 Write property test for unknown methods in `internal/egress/prop_mcp_unknown_method_test.go`
    - **Property 29: Unknown JSON-RPC methods are rejected with the guest's id**
    - **Validates: Requirements 17.7**
  - [x]* 9.11 Write property test for version negotiation in `internal/egress/prop_mcp_version_test.go`
    - **Property 30: Protocol-version negotiation falls back to the newest version**
    - **Validates: Requirements 18.3, 18.6**
  - [x]* 9.12 Write property test for bootstrap in `internal/egress/prop_mcp_bootstrap_test.go`
    - **Property 31: MCP upstream session bootstrap is single-flight per server** (concurrent calls under `-race`)
    - **Validates: Requirements 18.8**
  - [x] 9.13 Write property test for `tools/list` in `internal/egress/prop_mcp_tools_list_test.go`
    - **Property 32: `tools/list` filtering is a complete, order-preserving subsequence** (model-based; case,
      normalization, whitespace and `*` near-misses)
    - **Validates: Requirements 19.2, 19.4, 19.5, 19.6**
  - [x] 9.14 Write property test for `tools/call` parameters in `internal/egress/prop_mcp_tools_call_test.go`
    - **Property 33: `tools/call` parameter validation is total** (any JSON value for `params` and `arguments`)
    - **Validates: Requirements 20.1, 20.3**
  - [x] 9.15 Write property test for upstream headers in `internal/egress/prop_mcp_headers_test.go`
    - **Property 34: MCP upstream client never forwards a guest header**
    - **Validates: Requirements 21.2**
  - [x] 9.16 Write property test for SSE reading in `internal/egress/prop_mcp_sse_test.go`
    - **Property 35: SSE reply reading finds the matching response and ignores the rest** (noise events in any order
      and position, replies over the lowered cap, unknown content types)
    - **Validates: Requirements 21.4, 21.5**
  - [x] 9.17 Write property test for concurrency in `internal/egress/prop_mcp_concurrency_test.go`
    - **Property 36: MCP per-server concurrency limit holds and recycles** (under `-race`)
    - **Validates: Requirements 21.8**
  - [x] 9.18 Write property test for the budget in `internal/egress/prop_mcp_budget_test.go`
    - **Property 37: MCP request budget is enforced as a running count** (lowered budget; counts requests, not notifications)
    - **Validates: Requirements 21.9**
  - [x]* 9.19 Write property test for upstream statuses in `internal/egress/prop_mcp_upstream_status_test.go`
    - **Property 38: A non-2xx MCP upstream status never leaks its body** (planted marker)
    - **Validates: Requirements 21.10**
  - [x] 9.20 Write property test for provenance in `internal/egress/prop_mcp_provenance_test.go`
    - **Property 39: Only gateway-built messages leave the host to an MCP server** (extra fields, `_meta`, nested
      `arguments`, unknown methods; every upstream message is one of four shapes with only the gateway's fields)
    - **Validates: Requirements 20.4, 22.1, 22.4**
  - [x] 9.21 Write `FuzzMCPDecode` in `internal/egress/fuzz_mcp_test.go` with its seed corpus
    - Arbitrary bytes as the request body with the request cap lowered to 64 bytes so boundary seeds stay small;
      never panics; an upstream message implies the envelope checks of Requirements 17.4 and 17.5 passed
    - Seeds under `internal/egress/testdata/fuzz/FuzzMCPDecode/`: a batch array, a scalar, a notification, `null` id,
      a body at the lowered cap and one byte over, a `tools/call` with `_meta` and nested `arguments`, an unknown method
    - _Requirements: 31.6_

- [x] 10. Checkpoint: MCP gateway passes
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/egress` and
    `go test -race -count=1 ./internal/egress -rapid.checks=1000`
  - `go test -run '^$' -fuzz=FuzzMCPDecode -fuzztime=30s ./internal/egress` and the same for `FuzzMethodOverride`
  - `gofmt -l internal/egress` prints nothing; `go vet ./internal/egress` is silent

- [x] 11. Package cache
  - [x] 11.1 Implement `internal/egress/pkgmatch.go`
    - `pkgKind` with the six values `npm`, `pypi`, `files-pypi`, `packagist`, `gh-zip`, `gh-codeload`; one anchored
      pattern per kind compiled once (`\A...\z`) from the segment class `[A-Za-z0-9._~@+-]+` with no empty, `.` or
      `..` segment, using the shapes of the Pkg_Path_Pattern glossary entry. `@scope%2fname` decodes to `@scope/name`
      before matching, which is how `pnpm` asks for scoped packages
    - Classify each accepted path as Artifact_Path (`npm` `/-/<file>.tgz`, and every `files-pypi`, `gh-zip` and
      `gh-codeload` path) or Metadata_Path
    - `admitPkg(method, decodedPath, rawQuery)` applies, in this order: method `GET` or `HEAD` (`405`); a `.` or `..`
      segment (`400`); a kind that is not one of the six, or no Registry_Route with `Prefix` `/pkg/<sub>/` (`404`); a
      non-empty raw query (`400`); `<rest>` not matching the kind pattern in full (`404`). `PkgKindAliases` maps a kind
      to the sub-name looked up in the Permit (nil: identity)
    - _Requirements: 23.1, 23.2, 23.3, 23.4, 23.5, 23.6, 24.1_
  - [x] 11.2 Implement `internal/egress/pkgstore.go`
    - Cache_Key is the lowercase hex SHA-256 of the decoded `/pkg/<sub>/<rest>`; every file name is the key plus
      `.bin`, `.meta` or `.tmp`. Create the directory `0700` and files `0600`; call no `Sync`. Mark each `os` call
      with `// airlock:allow-host-fs cache dir is outside the project`
    - `.meta` is JSON `{"status":200,"contentType":"...","size":N}`. `lookup(key)` returns a hit only when both files
      exist, `.meta` decodes and the `.bin` size equals `size`; any other state removes both files and is a miss. Open
      `.bin` first and compare the open file's size with `.meta` before serving, so a concurrent replacement never
      yields a short body
    - `commit(key, tmp)`: rename `.tmp` to `.bin`, write `.meta` through its own temp file and rename it, so a reader
      that finds `.meta` finds a complete `.bin`. Then evict under one mutex
    - Eviction is a pure plan over a listing (`[]cacheFile{name, size, mtime}`, total of `.bin` and `.meta` sizes):
      when the total exceeds `PkgCacheMax`, first every `.bin` or `.meta` with no partner, then complete entries by
      `.meta` mtime ascending and Cache_Key ascending, `.meta` before `.bin`, until the total is at most
      `PkgCacheMax*9/10` (integer division); `.tmp` files are left alone. A thin shell lists the directory and removes
    - Caching is off when `PkgCacheMax <= 0` or `PkgCacheDir` is empty. Only one download per key writes `<key>.tmp`:
      an in-process set of keys in flight plus `O_EXCL`; when the file exists the response is streamed without caching
    - _Requirements: 28.1, 28.2, 28.3, 28.4, 28.5, 28.6, 28.7, 28.9, 29.1_
  - [x] 11.3 Implement `internal/egress/pkgrewrite.go`
    - For each Registry_Route build two Rewrite_Match texts: the `Upstream` with a trailing `/` added when absent, and
      the same text with each `/` written as `\/`. Each maps to `http://127.0.0.1:8080` plus the route `Prefix`, with
      `/` written as `\/` in the replacement of the escaped form
    - `rewriteMeta(body []byte) []byte`: one left-to-right pass that, at each position, takes the longest matching
      Rewrite_Match and leaves every other byte, including the query and fragment of each URL, unchanged. Cost is
      linear in the body length times the number of matches
    - _Requirements: 26.3, 26.7, 26.8_
  - [x] 11.4 Implement `internal/egress/pkgproxy.go`
    - Replace the stub body of `newPkgBranch`: admit through `admitPkg` (refusals emit one Deny_Event, component
      `pkg`, target the truncated path, and touch no upstream, no cache and no secret), then build the upstream URL from
      the Registry_Route `Upstream` and the matched segments re-encoded by the Handler, never raw guest bytes
    - Send `GET`, or `HEAD` for a guest `HEAD`, through a client built on `newTransport()` that never follows
      redirects itself. The request carries only the guest `Accept` and headers the Handler builds; never
      `Authorization`, `Cookie` or any other guest header. Send only to the `Host` of that route
    - Redirects: `301`, `302`, `303`, `307`, `308` on a kind other than `gh-zip` and `gh-codeload` gives `502`. For those
      two kinds, resolve `Location` against the current URL and follow only when scheme is `https`, the lowercased host
      is `codeload.github.com`, the port is absent or `443`, there is no user information, the Permit holds a route
      with that host, the decoded path matches the `gh-codeload` pattern, and fewer than the hop limit were followed.
      Each hop is a `GET` through `dial` with no guest header. A refused redirect gives `502`, relays no `Location`, and
      the Deny_Event names the host and omits the query. A transport failure, including `ErrNonPublicIP`, gives `502`
    - Metadata_Path: hold one of `pkgMetaSlots` slots (a buffered channel created in `newPkgBranch`) while fetching,
      waiting until one frees or the request context ends; read at most `maxPkgMetaBytes` plus one byte into memory (over
      the cap gives `502` and delivers no body byte); apply `rewriteMeta`; set `Content-Length` to the new length and
      remove `Content-Encoding`, `ETag`, `Content-MD5` and `Digest`; a `HEAD` sends no body and no `Content-Length`;
      store nothing
    - Artifact_Path: `relayArtifact` copies the upstream status and body to the guest without caching. It stays in use
      when the cache is off
    - _Requirements: 2.9, 2.12, 7.1, 23.1, 23.2, 23.3, 23.4, 23.5, 23.6, 23.7, 24.2, 24.3, 24.4, 24.5, 24.6, 25.1, 25.2, 25.3, 25.4, 26.1, 26.2, 26.4, 26.5, 26.6_
  - [x] 11.5 Implement `internal/egress/pkgstream.go`
    - `serveArtifact` replaces the direct `relayArtifact` call for `GET` and `HEAD` of an Artifact_Path: a valid
      Cache_Entry answers `200` with the stored `Content-Type` and `Content-Length` and opens no upstream connection (a
      `HEAD` sends no body); a miss goes to the upstream and, for a `200` `GET` only, streams to the guest while writing
      `<key>.tmp`
    - An announced length over `maxPkgCacheBytes` creates no temp file; a body that grows past it deletes the temp
      file and keeps streaming. A body shorter than the announced `Content-Length`, or a read error mid-body, deletes the
      temp file, stores nothing and aborts the guest connection with `panic(http.ErrAbortHandler)`, so the guest sees a
      failed transfer. A guest disconnect deletes the temp file. Any cache failure still delivers the whole body
    - On a complete body call `commit` from task 11.2. Any other status, and every `HEAD`, is relayed and not stored
    - _Requirements: 27.1, 27.2, 27.3, 27.4, 27.5, 27.6, 27.7, 28.3, 28.7_
  - [x] 11.6 Write admission and shared helpers in `internal/egress/pkgmatch_test.go` and `internal/egress/pkg_helpers_test.go`
    - `pkg_helpers_test.go`: a Permit builder with the `/pkg/<name>/` routes of the six kinds, a TLS registry mock,
      `newPkgConfig(t, ...)` with a `t.TempDir()` cache directory
    - Table for Requirement 23 in order: `POST`, `PUT`, `..`, `%2e%2e`, an unknown kind, a kind without a route, a
      query string, an unmatched shape for each kind, a trailing extra segment, a non-ASCII byte, an encoded slash;
      each with its status, one Deny_Event, zero upstream requests, zero `Secret_Func` calls, and a matching control.
      Accepted examples per kind from the glossary, including `@scope%2fname`
    - Under the default permit `files-pypi`, `gh-zip` and `gh-codeload` return `404` with `PkgKindAliases` nil, and
      are served once an alias maps them to a route the Permit holds (C-1)
    - _Requirements: 23.1, 23.2, 23.3, 23.4, 23.5, 23.6, 24.1, 31.1, 31.2, 31.3, 31.5_
  - [x] 11.7 Write rewrite tests in `internal/egress/pkgrewrite_test.go`
    - Plain and JSON-escaped matches, two routes whose upstreams overlap (the longer wins), a match followed by a
      query and a fragment, bytes with no match unchanged, an empty body, the Rewrite_Base already present
    - _Requirements: 26.3, 26.7, 26.8_
  - [x] 11.8 Write proxy tests in `internal/egress/pkgproxy_test.go`
    - Upstream path built from re-encoded segments; only `Accept` reaches the registry (`Authorization` and `Cookie`
      do not); non-`gh` kinds give `502` on each redirect status; transport failure and a refused address give `502`
      with an event; an untrusted certificate gives `502`; any other status is relayed with no event
    - Redirect table for `gh-zip` and `gh-codeload`: followed once with a `GET`; `http`, other host,
      `codeload.github.com.example`, `codeload.github.com@host`, port 8443, an IP literal, a path that does not match,
      a third hop, and a Permit without a `codeload.github.com` route are each refused with `502`, no `Location` in the
      response, and a Deny_Event that names the host and not the query; an uppercase host and a relative `Location`
      resolved onto `codeload.github.com` are followed
    - Metadata: rewritten body with correct `Content-Length` and the four headers removed; `HEAD` has no body and no
      `Content-Length`; a body over the lowered cap gives `502` with no body byte; nothing is written to the cache
      directory; a fifth concurrent request waits for a slot and a guest that disconnects while waiting never reaches
      the upstream
    - _Requirements: 7.5, 23.7, 24.2, 24.3, 24.4, 24.5, 24.6, 25.1, 25.2, 25.3, 25.4, 26.1, 26.2, 26.4, 26.5, 26.6, 31.2, 31.3, 31.5_
  - [x] 11.9 Write store tests in `internal/egress/pkgstore_test.go`
    - Directory `0700`, files `0600`, names match `^[0-9a-f]{64}\.(bin|meta|tmp)$`; a hit needs both files, a decodable
      `.meta` and an equal size; a missing partner, a size mismatch and a corrupt `.meta` each remove both files and
      miss; eviction plan table: orphans first, then oldest by `.meta` mtime, ties by key, `.meta` before `.bin`,
      `.tmp` untouched, stops at `PkgCacheMax*9/10`; `PkgCacheMax` 0 or less and an empty `PkgCacheDir` read and write
      nothing; a second download of one key does not share its temp file
    - _Requirements: 28.1, 28.2, 28.3, 28.4, 28.5, 28.6, 28.7, 31.5_
  - [x] 11.10 Write streaming tests in `internal/egress/pkgstream_test.go`
    - Miss then hit (the second request opens no upstream connection and a `HEAD` hit has no body); non-`200` and
      `HEAD` responses are not stored; an announced length over a lowered cap creates no temp file; a body that grows
      past it deletes the temp file and the guest still gets every byte; a short body with a full `Content-Length`
      aborts the guest transfer and leaves no `.bin`, `.meta` or `.tmp`; a guest that disconnects mid-body leaves
      nothing; a cache directory that cannot be written (replaced by a file) still delivers the whole body
    - _Requirements: 27.1, 27.2, 27.3, 27.4, 27.5, 27.6, 27.7, 28.3, 28.7, 31.3, 31.5_
  - [x] 11.11 Write property test for admission in `internal/egress/prop_pkg_admission_test.go`
    - **Property 40: Package-cache request admission is a model-based gate** (encoded dots and slashes, extra
      segments, trailing text, non-ASCII; the model is written in the test)
    - **Validates: Requirements 23.1, 23.2, 23.3, 23.5, 23.8**
  - [x] 11.12 Write property test for registry headers in `internal/egress/prop_pkg_headers_test.go`
    - **Property 41: Package-cache registry requests never carry a guest header beyond `Accept`**
    - **Validates: Requirements 23.7**
  - [x]* 11.13 Write property test for re-encoding in `internal/egress/prop_pkg_reencode_test.go`
    - **Property 42: Upstream package requests are safely re-encoded, never a raw guest-byte copy**
    - **Validates: Requirements 24.2**
  - [x] 11.14 Write property test for redirects in `internal/egress/prop_pkg_redirect_test.go`
    - **Property 43: GitHub redirect following is a model-based gate** (the model applies the criteria of 25.1 with
      ASCII-lowercased host comparison; counts connections; Deny_Event names the host and never the query)
    - **Validates: Requirements 25.1, 25.3, 25.5**
  - [x] 11.15 Write property test for rewrite idempotence in `internal/egress/prop_pkg_rewrite_idempotent_test.go`
    - **Property 44: Metadata rewriting is idempotent and matches no leftover occurrence** (plain, escaped and overlapping matches)
    - **Validates: Requirements 26.7**
  - [x] 11.16 Write property test for rewrite round trip in `internal/egress/prop_pkg_rewrite_roundtrip_test.go`
    - **Property 45: Metadata rewriting round-trips when the rewrite target is absent**
    - **Validates: Requirements 26.8**
  - [x]* 11.17 Write property test for metadata slots in `internal/egress/prop_pkg_meta_slots_test.go`
    - **Property 46: Metadata fetch concurrency is bounded** (under `-race`)
    - **Validates: Requirements 26.1**
  - [x] 11.18 Write property test for the size cap in `internal/egress/prop_pkg_size_cap_test.go`
    - **Property 47: Artifact size handling respects the cache size cap** (lowered cap; the guest always gets the whole body)
    - **Validates: Requirements 27.2**
  - [x] 11.19 Write property test for truncation in `internal/egress/prop_pkg_truncation_test.go`
    - **Property 48: Truncated or disconnected artifact transfers leave no cache artifact** (lengths 1 to 1,048,576;
      strict prefix then close; guest disconnect at any offset; directory listing must be empty)
    - **Validates: Requirements 27.3, 27.7, 27.8**
  - [x] 11.20 Write property test for file names in `internal/egress/prop_pkg_cache_names_test.go`
    - **Property 49: Cache file names never carry a guest byte**
    - **Validates: Requirements 28.2**
  - [x] 11.21 Write property test for entry validity in `internal/egress/prop_pkg_cache_validity_test.go`
    - **Property 50: Cache hit/miss classification matches the stated validity rule**
    - **Validates: Requirements 28.3, 28.4**
  - [x] 11.22 Write property test for eviction in `internal/egress/prop_pkg_eviction_test.go`
    - **Property 51: Cache eviction keeps the total size bounded and evicts the oldest first** (1 to 40 stores, sizes 1
      to 4,096, `PkgCacheMax` 1 to 16,384; the eviction plan with generated mtimes and ties, plus one real-directory
      run that checks the listing and removal wiring)
    - **Validates: Requirements 28.5, 28.6, 28.8**
  - [x] 11.23 Write property test for concurrent cache access in `internal/egress/prop_pkg_cache_concurrent_test.go`
    - **Property 52: Concurrent cache access never serves a short body** (stores, hits and evictions on overlapping keys, under `-race`)
    - **Validates: Requirements 28.9**
  - [x] 11.24 Write `FuzzPkgPath` in `internal/egress/fuzz_pkgpath_test.go` with its seed corpus
    - Arbitrary decoded paths and raw queries into the Handler with a registry mock; never panics; an upstream request
      implies a full Pkg_Path_Pattern match with an empty query
    - Seeds under `internal/egress/testdata/fuzz/FuzzPkgPath/`: encoded `.` and `..`, `@scope/name/-/file.tgz`,
      `simple/`, `p2/vendor/pkg~dev.json`, `packages/a/b/c.whl`, an encoded slash, a non-ASCII segment, a query
    - _Requirements: 31.6_

- [x] 12. Checkpoint: package cache passes
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/egress` and
    `go test -race -count=1 ./internal/egress -rapid.checks=1000`
  - `go test -run '^$' -fuzz=FuzzPkgPath -fuzztime=30s ./internal/egress`
  - `gofmt -l internal/egress` prints nothing; `go vet ./internal/egress` is silent;
    `python3 scripts/kiro-confinement-check.py` is silent (every cache `os` call carries the marker)

- [x] 13. Cross-cutting properties, source scans and integration checks
  - [x] 13.1 Write the source-scan tests in `internal/egress/scan_test.go`
    - Parse every non-test file with `go/parser` and `go/ast`. Fail on: any call of `net.Dial`, `net.DialTimeout` or a
      `Dial*` method of `net.Dialer` outside the definition of `SafeDial`, and any use of `http.DefaultTransport`,
      `http.DefaultClient`, `http.Get`, `http.Head` or `http.Post` (7.2); `InsecureSkipVerify` (7.5); `fmt.Print*`,
      `println`, `os.Stdout`, `os.Stderr`, `log.Print*`, `log.Fatal*`, `log.Panic*` (2.12); a `ReverseProxy` literal
      without `ErrorLog` (2.12); `filepath.EvalSymlinks`, `filepath.Walk`, `filepath.WalkDir`, a bare `O_NOFOLLOW`,
      an import of `internal/capfs` (29.2); an `os` file function outside `pkgstore.go` and `pkgstream.go`, or on a
      line without the `airlock:allow-host-fs` marker on the same line or the line above (29.1); `exec` use other than
      `/usr/bin/security` and any `LookPath` (29.3); an expression `switch` with no `default` (29.5); a `_ =` or `_, _ =`
      discard of the error of a decision call from a list kept in the test (29.6); a `fmt.Errorf` that wraps an
      `err` argument without `%w` (29.4)
    - Each scanner has a vacuity check: run it over a small synthetic source string that holds the violation and
      require a finding
    - _Requirements: 2.12, 7.2, 7.5, 29.1, 29.2, 29.3, 29.4, 29.5, 29.6, 31.8_
  - [x] 13.2 Write integration checks in `internal/egress/integration_test.go`
    - Production `dial` left in place: a request to each of `CONNECT`, plain HTTP, Factotum, MCP and `/pkg/` whose
      upstream is a loopback mock gets a Handler_Refusal and the mock receives no connection (7.3). The same five
      requests succeed with the seam installed (control)
    - `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` set to a recording loopback listener: no upstream request reaches it (7.4)
    - A TLS upstream whose certificate does not match the host name, and one signed by an untrusted CA, each give a
      Handler_Refusal; the trusted one succeeds (7.5)
    - _Requirements: 7.3, 7.4, 7.5, 31.3_
  - [x] 13.3 Write property test for the zero Config in `internal/egress/prop_zero_config_test.go`
    - **Property 2: Zero-Config refuses everything** (requests of all five kinds; counts `dial` calls; paired with a
      full-Config control that reaches an upstream)
    - **Validates: Requirements 2.7**
  - [x] 13.4 Write property test for the halt gate in `internal/egress/prop_halt_test.go`
    - **Property 3: Halt is absolute** (real branches; counts `dial` and `Secret_Func` calls and Events; unhalted control)
    - **Validates: Requirements 3.4**
  - [x] 13.5 Write property test for concurrent callbacks in `internal/egress/prop_concurrent_callbacks_test.go`
    - **Property 4: Concurrent callback safety** (concurrent requests of every kind against one Handler under `-race`;
      callback counts match the requests made)
    - **Validates: Requirements 2.8**
  - [x] 13.6 Write property test for Event truncation in `internal/egress/prop_event_truncation_test.go`
    - **Property 5: Guest-chosen strings are truncated before they reach an Event** (hosts, paths, server names and
      tool names of 0 to 4,096 bytes through the real branches)
    - **Validates: Requirements 2.10, 20.6**
  - [x] 13.7 Write property test for leaked content in `internal/egress/prop_no_sensitive_content_test.go`
    - **Property 6: No sensitive content reaches an Event, an error message or process output** (a planted marker in
      headers, query, body, tool arguments and the secret; checks Events, JSON-RPC messages, HTTP error bodies, and
      that nothing was written to the process's standard output or error)
    - **Validates: Requirements 2.11, 22.2, 22.3**
  - [x] 13.8 Write property test for secret sinks in `internal/egress/prop_secret_sinks_test.go`
    - **Property 7: A secret never reaches an unauthorized sink** (generated route sets; the value never appears in
      the cache directory, an Event, a guest response, or a request to another host)
    - **Validates: Requirements 14.2**
  - [x]* 13.9 Write property test for construction in `internal/egress/prop_new_total_test.go`
    - **Property 1: Construction totality** (generated Configs with nil and set callbacks, invalid phases, empty maps)
    - **Validates: Requirements 2.1**

- [x] 14. Checkpoint: cross-cutting checks pass
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/egress` and
    `go test -race -count=1 ./internal/egress -rapid.checks=1000`
  - `gofmt -l internal/egress` prints nothing; `go vet ./internal/egress` is silent; `sh scripts/kiro-go-check.sh`,
    `python3 scripts/kiro-layering-check.py`, `python3 scripts/kiro-confinement-check.py` and
    `python3 scripts/kiro-secret-scan.py` are silent

- [x] 15. Mutation discipline
  - [x] 15.1 Write the register harness in `internal/egress/mutation_register_test.go`
    - Same shape and JSON as `internal/policy/mutation_register_test.go`: `secregEntry` (`id`, `criteria`, `tests`,
      `file`, `old`, `new`), `secregExclusion`, `secregDocument` with `"package": "internal/egress"`, the
      `-register.out` flag, and one `var secregEntries []secregEntry`. Entry groups are added by an `init()` in each of
      the files of tasks 15.2 to 15.5, so the groups can be written in parallel
    - `secregRequired` holds exactly the criteria listed in Requirement 32 criterion 2
    - `TestSecurityRuleRegister` checks: ids unique; every listed test is a top-level `Test` or `Fuzz` function in a
      `_test.go` file of the package; each `old` text occurs exactly once in its non-test file of `internal/egress/`;
      the criteria of the entries cover `secregRequired`; no `old` or `new` text contains an import the purity test forbids
    - `TestSecurityRuleRegisterExport` writes the table as JSON to the `-register.out` path and does nothing when the
      flag is empty. This function name and file are fixed by Requirement 32 criterion 1
    - _Requirements: 32.1, 32.2_
  - [x] 15.2 Write the core entries in `internal/egress/mutation_entries_core_test.go`
    - One entry per rule, each with catching tests and one compilable, vet-clean mutation, for: 2.9 (status written
      before the event), 2.10 (limit raised), 2.11 (query string put in an Event), 2.12 (`ErrorLog` dropped), 3.1 (halt
      gate bypassed), 4.7 (`pkgActive` ignores the phase), 5.2 and 5.3 (Control hook skipped, refusal ignored), 6.1,
      6.2 and 6.5 (a range removed, a mapped address unmapped), 7.1 (a dial that bypasses the seam), 7.4 (`Proxy`
      set to `http.ProxyFromEnvironment`), 7.5 (`InsecureSkipVerify`), 8.3 to 8.7 (port, IP literal, GitHub, connect
      list and registry checks removed), 9.1 (hijack before dial), 10.1, 10.2, 10.3 and 10.5 (scheme, port, host and
      `Proxy-*` checks removed)
    - Where the catching test is a source scan or the purity test, the mutation edits the non-test file in place
    - _Requirements: 32.1, 32.2, 32.4_
  - [x] 15.3 Write the Factotum entries in `internal/egress/mutation_entries_factotum_test.go`
    - Entries for 11.3 (traversal check removed), 11.4 (query or host taken from the guest), 12.1 to 12.4 (method list,
      override header, override parameter, unescape error), 13.1 (restriction skipped), 14.2 (secret written to an
      Event), 14.4 (failure cached), 14.5 (empty or control-byte secret accepted), 14.8 (grammar check removed), 15.1
      (a credential header kept), 15.2 (scheme dropped), 15.3 (guest `Host` kept), 15.5 (redirect followed), 16.1 (no
      redaction), 16.2 (`Content-Length` kept after redaction)
    - _Requirements: 32.1, 32.2, 32.4_
  - [x] 15.4 Write the MCP entries in `internal/egress/mutation_entries_mcp_test.go`
    - Entries for 17.1 (name match folded), 17.3 (size check removed), 19.2 (filter removed, `nextCursor` kept), 20.2
      (allowlist skipped), 20.3 (`null` arguments accepted), 20.4 (a guest field copied upstream), 21.1 (redirect
      followed), 21.2 (a guest header copied), 21.5 (reply cap removed), 21.7 (timeout removed), 21.8 (semaphore removed),
      21.9 (budget not counted), 22.1 (a guest method forwarded), 22.2 (arguments placed in an Event)
    - _Requirements: 32.1, 32.2, 32.4_
  - [x] 15.5 Write the package cache entries in `internal/egress/mutation_entries_pkg_test.go`
    - Entries for 23.1 (method check removed), 23.2 (traversal check removed), 23.3 (kind check removed), 23.4 (query
      allowed), 23.5 (pattern unanchored), 23.7 (a guest header copied), 24.3 (host taken from the guest), 24.4 (redirect
      allowed for every kind), 25.1 (host or hop check weakened), 26.2 (metadata cap removed), 26.3 (shortest match
      wins), 27.2 (size cap removed), 27.3 (short body treated as complete), 28.4 (invalid entry served), 28.5 (oldest-first
      order reversed)
    - _Requirements: 32.1, 32.2, 32.4_

- [x] 16. Final checkpoint: full verification
  - Ensure all tests pass, ask the user if questions arise.
  - With `DEVELOPER_DIR=/Library/Developer/CommandLineTools`: `go test -race -count=1 ./internal/egress`;
    `go test -race -count=1 ./internal/egress -rapid.checks=1000`; `go vet ./internal/egress`;
    `gofmt -l internal/egress` prints nothing; `go build ./...`; `sh scripts/kiro-go-check.sh` is silent
  - `go test -race -count=1 ./internal/policy ./internal/capfs` still passes with no change to those packages
  - Run each fuzz target on its own for 30 seconds: `go test -run '^$' -fuzz=<target> -fuzztime=30s ./internal/egress`
    for `FuzzMCPDecode`, `FuzzPkgPath` and `FuzzMethodOverride`
  - `python3 scripts/kiro-layering-check.py`, `python3 scripts/kiro-confinement-check.py` and
    `python3 scripts/kiro-secret-scan.py` exit 0 and print nothing; `python3 -B -m unittest discover -s scripts -p 'test_*.py'` passes
  - `python3 scripts/kiro-mutation-check.py --package internal/egress` reports every entry CAUGHT and exits 0
  - `git status --porcelain` before and after the test run is identical, and the only changed paths are under
    `internal/egress/` and `.kiro/specs/egress/`; `go.mod`, `go.sum`, `Makefile` and `internal/policy/` are unchanged
  - The three step 9 statements of the Introduction have named passing tests: a `CONNECT` to a non-allowlisted host is
    refused (task 5.5), a registry `CONNECT` is refused while the package proxy is on (task 5.5), and a dial to a
    non-public address fails (task 2.2). The real `pnpm install`, the guest `ENETUNREACH` check and the guest-side
    agent checks belong to `make e2e` (S-1)
  - _Requirements: 1.5, 1.7, 1.8, 29.7, 30.5, 31.4, 32.3, 33.1, 33.2, 33.3, 33.4, 33.5, 33.6_

## Notes

- Test sub-tasks are not marked optional where the requirements mandate them: Requirement 31.4 needs a property for
  each `FOR ALL` criterion, 31.5 a test for each `IF` criterion, 31.9 the concurrency tests, and Requirement 32 a
  catching test for every registered rule. The optional sub-tasks are the eight design properties that no requirement
  mandates and that other tests cover: 9.9 (Property 28), 9.10 (29), 9.11 (30), 9.12 (31), 9.19 (38), 11.13 (42), 11.17
  (46) and 13.9 (Property 1). Their criteria keep non-optional table or unit tests in tasks 3.4, 9.5, 9.6 and 11.8.
- Sub-task IDs follow creation order inside each group. The dependency graph below is the execution order. Checkpoints
  sit in waves of their own, so each component group finishes and passes before the next starts.
- Open items from the requirements stay open and are not resolved by these tasks: C-1 (the default permit has no
  `files-pypi`, `gh-zip` or `gh-codeload` prefix, so those kinds are unreachable unless `PkgKindAliases` maps them),
  C-2 (`ProviderPathPrefixes` is the stopgap source), C-3 (a secret that starts after byte 300 is not redacted), Q-1 (no
  phase gating of Factotum and MCP) and Q-3 (no `allow` events).
- `PkgKindAliases` is a design addition to the Config list of Requirement 2.2. It defaults to nil and no criterion
  tests it beyond task 11.6. Say if it should be dropped.
- The secret cache is keyed by Credential_Reference (design decision I-3), which is stricter than the per-route cache of
  Requirement 14.1. Two routes that share a reference resolve once.
- Requirement 21.9 counts JSON-RPC requests, so the budget counts `initialize`, `tools/list` and `tools/call` and not
  the `notifications/initialized` notification. Design Property 37 says the bootstrap pair is counted. Tasks 9.1 and 9.18
  follow the requirement. Confirm which reading is wanted before task 9.18 runs.
- The task 11.2 rule for `<key>.tmp` (one writer per key, no caching when the file exists) is an implementation choice
  the requirements leave open. A temp file that a crash leaves behind disables caching of that key until it is removed;
  cleaning crash leftovers is out of scope.
- Each property maps to exactly one sub-task: P1 (13.9), P2 (13.3), P3 (13.4), P4 (13.5), P5 (13.6), P6 (13.7), P7
  (13.8), P8 (3.6), P9-P11 (2.3-2.5), P12-P14 (5.7-5.9), P15-P19 (7.7-7.11), P20-P21 (6.3-6.4), P22 (7.12), P23 (6.5),
  P24-P25 (7.13-7.14), P26-P39 (9.7-9.20), P40-P52 (11.11-11.23).
- Requirements 8.2, 8.3 and 8.8 ask for a `403` and one Deny_Event for every `CONNECT` target without a decimal
  port. `net/http`'s server parses the target before the Handler runs and answers `400 Bad Request` itself, with no
  call into the Handler, for a port that holds a sign or a letter (`host:+443`, `host:https`) and for a second colon
  (`host:443:443`), so no event is possible for those. The Handler's own checks still refuse the same targets with `403`
  and one event, which task 5.5 asserts by calling the Handler directly. Over a real server the same rows assert `400`,
  zero events and zero dials. `host:`, `:443`, `host:0443` and `host` reach the Handler and get `403` with an event.
- The register (tasks 15.1 to 15.5) differs from the task text in a few mutations, each still removing or weakening the
  named rule and each caught by named quick unit tests: 9.1 changes the dialled port (the hijack order is not a
  one-line edit); 14.2 writes the secret to a file, which the source scan catches (an Event is covered by the 2.11
  entry); 15.5 drops the `Location` header of a relayed redirect, because `httputil.ReverseProxy` never follows one;
  8.6 has no mutation of the connect-list error path, because the Handler already holds an empty list on error. The
  21.1, 21.7 and 21.8 entries are caught by tests that end after their own 30 second guard (about 30 to 60 seconds).
- The "vacuous run" guards of the property tests (a class of input that the generator never drew) fail the test only
  from 500 checks on (`vacuous` in `helpers_test.go`), because a rare class is missed now and then in the default 100
  checks. The checkpoint runs with `-rapid.checks=1000` and the mutation script enforce them. Two properties (P2, P3)
  wait for an upstream to count a CONNECT connection before they read the next iteration's counters.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "2.1", "3.1"] },
    { "id": 2, "tasks": ["2.2", "2.3", "2.4", "2.5", "3.2"] },
    { "id": 3, "tasks": ["3.3"] },
    { "id": 4, "tasks": ["3.4", "3.5", "3.6"] },
    { "id": 5, "tasks": ["4"] },
    { "id": 6, "tasks": ["5.1", "6.1", "7.1"] },
    { "id": 7, "tasks": ["5.2", "5.3", "5.4", "6.2", "6.3", "6.4", "6.5", "7.2"] },
    { "id": 8, "tasks": ["5.5", "5.6", "5.7", "5.8", "5.9", "7.3"] },
    { "id": 9, "tasks": ["7.4", "7.5", "7.6", "7.7", "7.8", "7.9", "7.10", "7.11", "7.12", "7.13", "7.14", "7.15"] },
    { "id": 10, "tasks": ["8"] },
    { "id": 11, "tasks": ["9.1", "9.4"] },
    { "id": 12, "tasks": ["9.2"] },
    { "id": 13, "tasks": ["9.3"] },
    { "id": 14, "tasks": ["9.5", "9.6", "9.7", "9.8", "9.9", "9.10", "9.11", "9.12", "9.13", "9.14", "9.15", "9.16", "9.17", "9.18", "9.19", "9.20", "9.21"] },
    { "id": 15, "tasks": ["10"] },
    { "id": 16, "tasks": ["11.1", "11.2", "11.3"] },
    { "id": 17, "tasks": ["11.4", "11.6", "11.7", "11.9", "11.15", "11.16"] },
    { "id": 18, "tasks": ["11.5", "11.8", "11.11", "11.12", "11.13", "11.14", "11.17", "11.24"] },
    { "id": 19, "tasks": ["11.10", "11.18", "11.19", "11.20", "11.21", "11.22", "11.23"] },
    { "id": 20, "tasks": ["12"] },
    { "id": 21, "tasks": ["13.1", "13.2", "13.3", "13.4", "13.5", "13.6", "13.7", "13.8", "13.9"] },
    { "id": 22, "tasks": ["14"] },
    { "id": 23, "tasks": ["15.1"] },
    { "id": 24, "tasks": ["15.2", "15.3", "15.4", "15.5"] },
    { "id": 25, "tasks": ["16"] }
  ]
}
```
