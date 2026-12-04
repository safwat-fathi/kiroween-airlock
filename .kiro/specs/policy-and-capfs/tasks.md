# Implementation Plan: policy-and-capfs

## Overview

This plan builds steps 1 and 2 of the build order in `.kiro/steering/structure.md`: the Go module, then
`internal/policy` (layer 0, pure logic), then `internal/capfs` (layer 1, the only host file access), then the
mutation tooling and a full verification pass. Each task adds code and its tests together, so every rule is checked
as soon as it exists. All code is Go, with stdlib-only Python for the mutation script.

This revision applies the user's final decisions (D-1, D-5, D-8, D-9, D-17, D-23, D-24, D-30, D-31, D-35, D-39,
D-40, D-45, D-48 and Decisions A to G in the design). Completed tasks keep their IDs and text; where a decision needs
more work on finished code, a new task does it (1.2, 3.10, 3.11, 15.9).

Conventions for every task:

- Run every `go` command with `DEVELOPER_DIR=/Library/Developer/CommandLineTools` set.
- Add no Go module beyond the four pins (`github.com/pelletier/go-toml/v2 v2.4.3`, `golang.org/x/sys v0.50.0`,
  `golang.org/x/text v0.44.0`, `pgregory.net/rapid v1.3.0`). Task 1.1 added all four, so no later task adds a
  requirement.
- The module path is `airlock` (D-1, task 1.2). Only `go.mod` holds the literal. Tests and scripts read the module
  path from `go.mod` (or `go list -m`) and never hard-code it.
- Do not modify `scripts/kiro-confinement-check.py` or `scripts/test_kiro_hooks.py` (D-5). New script tests go in
  new files.
- The Limits fields, ranges and defaults (D-35: `write_budget_bytes`, `session_seconds`) live in one Go table in
  `internal/policy/limits.go` and in `default-permit.toml`.
- Tests assert the exact `Verdict` and the exact sentinel or `unix.Errno` with `errors.Is` (Requirement 22.5). Every
  capfs refusal test also asserts the Outside_Sentinel or target is unchanged in existence, bytes, mode and mtime
  (Requirement 22.6). Every test writes only under `t.TempDir()` (Requirement 23.3).
- Each `rapid` property is one test function tagged `// Feature: policy-and-capfs, Property N: <text>`. A property
  that depends on reaching a case counts occurrences and fails on zero (Requirements 21.10, 22.7).

## Tasks

- [x] 1. Initialize the Go module
  - [x] 1.1 Create `go.mod` and `go.sum` at the repository root
    - `module github.com/airlock/airlock` (placeholder, D-1: change this line if the user supplies a real path)
    - `go 1.27.4`, no `toolchain` line (D-3), no `replace` or `retract`
    - Write the `require` block for the four pins by hand, with no `// indirect` comments (`go get` on a module with
      no importing code would mark them indirect), then run `go mod download` for the four `module@version` pairs to
      fill `go.sum`
    - If a later build reports a missing `go.sum` entry, run `go mod download <module>`; that changes only `go.sum`
    - `go mod verify` exits 0. `go mod tidy -diff` only passes once code imports all four modules; task 21 checks it
      and, if needed, runs `go mod tidy` and confirms the four pins are still the only direct requirements
    - _Requirements: 1.1, 1.2, 1.3_
  - [x] 1.2 Change the module path in `go.mod` to `airlock`
    - Replace the line `module github.com/airlock/airlock` with `module airlock`; change nothing else in `go.mod` or
      `go.sum` (D-1)
    - Confirm `go.mod` has no `toolchain` directive and still lists exactly the four pins
    - Grep the repository (excluding `.kiro/`) for `github.com/airlock/airlock` and confirm nothing else uses it;
      `go build ./...`, `go vet ./...` and `go test -race -count=1 ./internal/...` still pass (the purity tests read
      the path from `go.mod`)
    - _Requirements: 1.1, 1.4, 2.1, 2.2_

- [x] 2. Policy package skeleton, phases and purity guard
  - [x] 2.1 Create `internal/policy/phase.go` with phases and canary content
    - `Phase` (`PhaseInvalid` zero value, `PkgInstall`, `AgentCode`), `ParsePhase` with byte-exact matching, `ErrUnknownPhase`
    - `CanaryAction` (`CanaryKill` zero value, `CanaryAlert`), `CanaryContent()` returning a fresh copy of the 14-byte
      constant `# placeholder\n`
    - Every `switch` over phases has a `default` that fails closed
    - _Requirements: 7.1, 7.2, 7.7, 7.8_
  - [x] 2.2 Create `internal/policy/main_test.go` with `TestMain` and the env isolation helper
    - Before `m.Run()`, for each of `AIRLOCK_STATE`, `AIRLOCK_HOME`, `AIRLOCK_CACHE`: if set, non-empty and `os.Lstat`
      succeeds (a dangling symlink counts), print an error naming the variable to stderr and `os.Exit(1)`. Never
      inspect `HOME` (D-53)
    - Helper `isolateEnv(t)` sets the three variables to `t.TempDir()` subpaths with `t.Setenv`
    - _Requirements: 23.4, 23.10_
  - [x] 2.3 Write the policy Import_Purity_Test in `internal/policy/purity_test.go`
    - Parse every non-test `.go` file in the directory with `go/parser` (`ImportsOnly`), ignoring build constraints;
      fail naming file and import for any import from Requirement 2.4's banned list (renamed, dot and blank count)
    - Fail when zero non-test files are found
    - Parse every `.go` file including `_test.go` and fail on any import that begins with the module path, read from
      `go.mod` at test time (D-4)
    - Fail if any non-test source contains the string `airlock:allow-host-fs`
    - Fail if any `.go` file in the package names `/usr/bin/security`
    - _Requirements: 2.1, 2.4, 2.7, 2.8, 23.8_
  - [x] 2.4 Write unit tests for phases and canary content in `internal/policy/phase_test.go`
    - `ParsePhase` table: both valid names; empty string, `PKG:install`, leading/trailing space, trailing NUL, a Unicode
      lookalike, an NFD form, `pkg`, `agent:code:x` all return the zero Phase and `ErrUnknownPhase`
    - `CanaryContent` equals exactly 14 bytes ending in a single 0x0A; mutating a returned slice does not change the next call
    - _Requirements: 7.1, 7.2, 7.7, 7.8_

- [x] 3. Canonical path normalization
  - [x] 3.1 Implement `Canonical` in `internal/policy/canonical.go`
    - `ErrBadPath`; empty input returns `""`, nil (project root)
    - Reject in this order, returning `""` and an `ErrBadPath`-wrapping error: input over 4,096 bytes, invalid UTF-8,
      leading `/`, any Rejected_Rune (Cc, Cf, Default_Ignorable_Code_Point, variation selectors), empty or `.` or `..`
      component, component over 255 bytes
    - Per component: `NFC(fullCasefold(NFD(c)))` with `golang.org/x/text/cases.Fold()` and `unicode/norm`; then
      re-check `.`/`..`/empty, the 255-byte component limit and the 4,096-byte total on the output
    - Only `/` separates components; `\` is ordinary (D-19); Cn runes are accepted (D-18)
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 5.8, 5.9, 5.13_
  - [x] 3.2 Write shared path generators in `internal/policy/gen_paths_test.go`
    - `rapid` generators for components and paths mixing ASCII and non-ASCII letters with case and NFC/NFD variants,
      `.git`/`.airlock` prefixes and look-alikes (`.gitignore`, `.github`, `.airlock-old`), canary shapes (`.env`,
      `x/.env.local`), `..`, `.`, empty components, Rejected_Runes, and lengths near 255 and 4,096 bytes
    - A `variantOf(path)` generator applying any sequence of full upper, lower, title, NFC, NFD
    - _Requirements: 5.11, 6.5, 21.1_
  - [x] 3.3 Write Canonicalizer table tests in `internal/policy/canonical_test.go`
    - One row per criterion of Requirement 5: `ß` → `ss` growth that crosses 255 bytes is rejected (5.13); exactly
      4,096 bytes with 255-byte components is accepted (5.8); each Rejected_Rune example in 5.6; surrogate halves,
      overlong and truncated UTF-8 (5.7); `/`, `/a`, `a/`, `a//b`, `./a`, `a/..` (5.3-5.5); `...` and `a..b` accepted
    - Every rejection asserts `""` and `errors.Is(err, ErrBadPath)`
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.7, 5.8, 5.9, 5.13_
  - [x] 3.10 Reject Ypogegrammeni_Runes in `internal/policy/case_unstable.go` and `internal/policy/canonical.go`
    - Add a precomputed `unicode.RangeTable` `ypogegrammeni` to `case_unstable.go`: U+0345 plus every scalar value
      whose NFD contains U+0345 (the iota-subscript runes in U+1F80 to U+1FFC), with a doc comment giving the
      `ᾼ͂` → `ᾶι` versus `ΑΙ͂` → `αῖ` counterexample (Decision B)
    - Add `isYpogegrammeni(r)` and a third case in `findBadRune` with kind "ypogegrammeni rune", so the input and the
      transformed output are both checked; update the `Canonical` doc comment
    - Keep every error path-free: rune value, byte offset and component index only (Decision D)
    - _Requirements: 5.12, 5.16, 5.17_
  - [x] 3.11 Write ypogegrammeni, chained-mapping and error-text tests in `internal/policy/canonical_chain_test.go`
    - `TestYpogegrammeniTable`: loop over every Unicode scalar value, recompute the set (U+0345 or NFD contains
      U+0345), fail on any difference and print the replacement table, like `TestCaseUnstableTable`
    - Table rows: U+0345, U+1FB3 `ᾳ`, U+1FBC `ᾼ`, U+1FB7 `ᾷ`, U+1FC3, U+1FCC, U+1FF3, U+1FFC and `ᾼ͂` each return
      `ErrBadPath`; `ᾶ` (U+1FB6, no ypogegrammeni) and plain `ι` are accepted
    - Chained invariance: for a fixed list of accepted Greek, Latin, Cherokee and Turkic samples, every chain of up to
      4 of upper, lower, title, NFC, NFD that `Canonical` accepts gives the same Canonical_Form
    - Error text: for rejected inputs containing a distinctive marker component (for example `zq7marker`), the error
      text never contains the marker or the full input (Decision D)
    - _Requirements: 5.11, 5.15, 5.16, 5.17_
  - [x] 3.4 Write property test for Canonical idempotence in `internal/policy/prop_canonical_idempotent_test.go`
    - **Property 1: Canonical idempotence**
    - **Validates: Requirements 5.10, 21.1**
  - [x] 3.5 Write property test for Canonical variant-invariance in `internal/policy/prop_canonical_variants_test.go`
    - **Property 2: Canonical variant-invariance** (chains of up to 4 mappings; a rune generator local to this file
      adds Greek with diacritics, Cherokee and Turkic dotted/dotless letters; fails if no non-ASCII variant was generated)
    - **Validates: Requirements 5.11, 5.15, 5.16**
  - [x] 3.6 Write property test for the Canonical output shape in `internal/policy/prop_canonical_shape_test.go`
    - **Property 3: Canonical output shape invariant** (includes no Case_Unstable_Rune and no Ypogegrammeni_Rune)
    - **Validates: Requirements 5.12**
  - [x] 3.7 Write property test for Canonical totality and determinism in `internal/policy/prop_canonical_total_test.go`
    - **Property 4: Canonical totality and determinism** (raw byte strings of 0 to 8,192 bytes)
    - **Validates: Requirements 5.14, 5.9**
  - [x] 3.8 Write `FuzzCanonical` in `internal/policy/fuzz_canonical_test.go` with its seed corpus
    - Check no panic, accepted inputs satisfy idempotence and the shape invariant, rejected inputs return `""` and `ErrBadPath`
    - Seed files in Go corpus format under `internal/policy/testdata/fuzz/FuzzCanonical/`: `.GIT/config`; `.git`+U+200B;
      `.git`+U+FE0F; `.Git/hooks/pre-commit`; `.git/café` in NFC and NFD (D-50); a U+212A path; `a/../.git`; `/etc`;
      `a//b`; one 255-byte component; one 256-byte component; a 4,097-byte path; invalid UTF-8; a path with U+0131;
      a path with U+1FB3
    - _Requirements: 21.3, 21.4, 21.7, 21.9, 21.11_
  - [~]* 3.9 Write the opt-in APFS case-folding comparison in `internal/policy/apfs_manual_test.go`
    - Guarded by `//go:build apfsmanual` so the default `go test -race -count=1` never compiles it and has zero skips
      (D-17); on a case-insensitive APFS volume under `t.TempDir()`, create a name, look up its Unicode case-fold
      partner, and fail when APFS and `Canonical` disagree
    - Run with `go test -tags apfsmanual -run TestAPFSCaseFolding ./internal/policy`
    - _Requirements: 5.11 (residual risk D-17), 23.1_

- [x] 4. Pattern matching
  - [x] 4.1 Implement patterns in `internal/policy/pattern.go`
    - `compilePattern`: reject empty patterns, components the Canonicalizer rejects, components not already in
      Canonical_Form (D-11), `**` mixed with other characters, any of `? [ ] { }`, and patterns beyond 64 components,
      16 `**` components or 16 `*` in one component (D-21). Error text contains the pattern
    - Component kinds: literal, star-segment, doublestar. `match` is anchored at the root and uses a memoized
      (component index × path index) table so adversarial inputs stay polynomial
    - `covers(pattern, canonicalPath)` checks the path and each leading run of its components
    - `matchPath`/`coversPath` canonicalize first and return the wrapped `ErrBadPath` on rejection (6.6)
    - _Requirements: 3.8, 6.1, 6.2, 6.3, 6.4, 6.6, 6.7_
  - [x] 4.2 Write pattern unit tests in `internal/policy/pattern_test.go`
    - Every example in Requirement 6.1 to 6.4 as a table row; a bad path returns an error that `errors.Is` matches to `ErrBadPath`
    - Pattern errors contain the pattern text (Decision E)
    - Timing test: a 64-component pattern with 16 `**` and `a*a*…b` components against a 4,096-byte path of `a`;
      canonicalize the path before starting the timer and time only `match`/`covers`, at most 10 ms, also under
      `-race` (Decision F)
    - _Requirements: 3.8, 6.1, 6.2, 6.3, 6.4, 6.6, 6.7_
  - [x] 4.3 Write property test for match and Covers under variants in `internal/policy/prop_pattern_covers_test.go`
    - **Property 5: Match and Covers relation under variants** (at least 1,000 pairs per run, with non-ASCII variants)
    - **Validates: Requirements 6.4, 6.5**

- [x] 5. Permit model, limits and strict parser
  - [x] 5.1 Define the Permit model in `internal/policy/permit.go` and the Limits table in `internal/policy/limits.go`
    - Exported value types `RegistryRoute`, `ProviderRoute`, `MCPServer` (with `Credential`) and
      `Limits{WriteBudgetBytes, SessionSeconds int64}` as in the design
    - Unexported `Permit` fields per the design data model: per-phase `phaseRules` (writable, deny, canaries, optional
      canary action, per-phase Connect_Hosts, `partialLimits`), package-output names, general Connect_Hosts,
      registries each owning their routes, provider routes, Agent_Names, MCP servers, all in document order
    - `Permit.Equal` compares lists positionally and maps by key set and value (D-15); an unexported deep `clone()`
    - `limits.go`: `partialLimits` (which keys were present) and one range/default table with exactly
      `write_budget_bytes` 0..16 GiB (defaults 2 GiB / 4 GiB) and `session_seconds` 1..86400 (1800 / 7200) (D-35)
    - _Requirements: 3.1, 3.14, 4.2, 13.4_
  - [x] 5.2 Add `Permit.LimitsFor` to `internal/policy/limits.go`
    - `Permit.LimitsFor(ph)` returns the set value, else the per-phase default, a fresh value each call;
      `ErrUnknownPhase` and zero `Limits` for an invalid phase. A present 0 is distinct from a missing key
    - _Requirements: 13.1, 13.2, 13.3, 13.6_
  - [x] 5.3 Implement `Parse` in `internal/policy/parse.go` and host rules in `internal/policy/hosts.go`
    - Fix and document (in `parse.go`'s doc comment) the wire schema from the design: `package_outputs`; `[egress]`
      `connect_hosts` and `agents`; `[[egress.registries]]` (`name`, optional `credential`, `[[egress.registries.routes]]`
      with `prefix` and `upstream`); `[[egress.providers]]` (`name`, `prefix`, `upstream`, `auth_header`, optional
      `auth_scheme`, `credential`); `[[mcp]]` (`name`, `url`, `tools`, optional `credential`); `[phases."<name>"]` with
      `writable`, `deny`, `canaries`, `canary_action`, `connect_hosts` and `[phases."<name>".limits]`
    - Check size (at most 1 MiB, D-7) and UTF-8 before decoding; decode with go-toml/v2 `DisallowUnknownFields` into
      the wire struct
    - Translate `*toml.StrictMissingError` and type errors into `ErrInvalidPermit` errors naming the Key_Path; translate
      `toml.DecodeError` without echoing the raw line (D-14); wrap pattern errors with `ErrInvalidPermit` (Decision E)
    - `hosts.go`: host syntax (LDH labels, at most 253 bytes, lowercase, no trailing `.`), IP-literal rejection, https
      URL validation (host required; no user info, query or fragment), route-prefix validation, and the GitHub rule by
      position: reject `github.com` and every `*.github.com` for Connect_Hosts, provider upstreams and MCP URLs; for
      registry upstreams accept only `api.github.com` and `codeload.github.com` (D-8, D-9). Errors name the field and host
    - Validate: phase names byte-exact (error names the phase); canary action exactly `kill`/`alert`; patterns via
      `compilePattern`; package-output names single canonical components, not `*`, `**`, `.git`, `.airlock` (D-12);
      registry, provider, agent and MCP names `^[a-z0-9][a-z0-9-]{0,62}$` and unique per kind; every registry has at
      least one route; route prefixes unique across all routes, registry prefixes under `/pkg/`, provider prefixes not
      under `/pkg/` or `/mcp/`; `auth_header` and `auth_scheme` grammar; MCP tool names non-empty and unique (D-33);
      credential grammar `keychain:airlock-[a-z0-9-]{1,64}` / `env:AIRLOCK_[A-Z0-9_]{1,64}` with errors naming the
      field and never the value through the whole unwrap chain (D-10); provider credential required; limits integer
      and in range, any other limits key unknown
    - An empty document is valid (D-13). Every failure returns the zero `Permit` and an `ErrInvalidPermit`-wrapping error.
      Reads no file, env var or Keychain item
    - _Requirements: 3.1, 3.3, 3.4, 3.5, 3.6, 3.7, 3.8, 3.9, 3.10, 3.11, 3.12, 3.13, 3.14, 3.15, 3.16, 3.17, 3.18, 3.19, 3.20_
  - [x] 5.4 Write parser table tests in `internal/policy/parse_test.go`
    - One or more rows per criterion of Requirement 3, each asserting `ErrInvalidPermit`, zero Permit and the required
      text (Key_Path, phase name, pattern, credential field, host field) and, for credentials, absence of the value in
      every unwrapped error
    - Host rows per position: `github.com`, `api.github.com`, `codeload.github.com`, `gist.github.com`, `GitHub.com`,
      `github.com.`, `1.2.3.4`, `[::1]`; `api.github.com`/`codeload.github.com` accepted only as registry upstreams
    - Route rows: missing routes, prefix outside `/pkg/`, duplicate prefix across a registry and a provider, provider
      prefix under `/mcp/`, `http://` upstream, upstream with a query; agent name rules; `vm_memory_mib` under
      `limits` rejected as an unknown key
    - Size boundary: exactly 1,048,576 bytes accepted, one more rejected; duplicate key/table rejected
    - Limits: each end of each range accepted, one past rejected, a float or string rejected; a 0 budget differs from missing
    - Parsing with fake `AIRLOCK_*` vars set and unset (via `isolateEnv`) gives Equal Permits (3.16). Fake credential
      strings carry `airlock:allow-secret <reason>` where the secret scan would match
    - _Requirements: 3.1-3.20, 13.1, 13.2, 23.9_
  - [x] 5.5 Write the permit document generator in `internal/policy/gen_permit_test.go`
    - Generates documents the parser accepts covering both phases, both canary actions, exact and wildcard canaries,
      package-output names, general and per-phase Connect_Hosts, registries with one or more routes (some with
      GitHub_Archive_Host upstreams), providers with and without an auth scheme, Agent_Names, MCP servers with empty
      and non-empty allowlists, both credential forms, present and missing limits
    - A second generator adds writable patterns `.git`, `.git/**`, `**` or `.airlock` to attack built-in protections
    - Helpers to splice an unknown key or a wrong-typed value at any nesting level, a bad credential into any
      credential field, and a chosen host into any host position
    - _Requirements: 4.6, 21.1_
  - [x] 5.6 Write property test for parser determinism in `internal/policy/prop_parse_determinism_test.go`
    - **Property 6: Parser determinism**
    - **Validates: Requirements 3.2**
  - [x] 5.7 Write property test for credential redaction in `internal/policy/prop_parse_credentials_test.go`
    - **Property 9: Credential values never appear in parser errors**
    - **Validates: Requirements 3.13**
  - [x] 5.8 Write property test for Key_Path in schema errors in `internal/policy/prop_parse_keypath_test.go`
    - **Property 10: Schema errors name the Key_Path**
    - **Validates: Requirements 3.3, 3.15**
  - [x] 5.9 Write property test for limits ranges in `internal/policy/prop_limits_range_test.go`
    - **Property 22: Limits are always within range**
    - **Validates: Requirements 13.5, 13.1, 13.2**
  - [x] 5.10 Write property test for the GitHub host rule in `internal/policy/prop_github_hosts_test.go`
    - **Property 33: GitHub host rule by position** (fails if no GitHub_Archive_Host was generated in a registry position)
    - **Validates: Requirements 3.11, 3.12, 15.6**

- [x] 6. Canary settings on a Permit
  - [x] 6.1 Add `Permit.CanaryAction` and `Permit.ExactCanaries` to `internal/policy/phase.go`
    - `CanaryAction`: invalid phase → `CanaryKill`; unset → kill for `pkg:install`, alert for `agent:code`; set → the set value
    - `ExactCanaries`: canonical, wildcard-free, deduplicated in first-seen order, freshly allocated; empty for an
      invalid phase or a phase with no exact canary
    - _Requirements: 7.3, 7.4, 7.5, 7.6, 7.9, 7.10, 7.11_
  - [x] 6.2 Write property test for canary action defaults in `internal/policy/prop_canary_action_test.go`
    - **Property 11: Canary action defaults and invalid-phase fallback**
    - **Validates: Requirements 7.3, 7.4, 7.5, 7.6**
  - [x] 6.3 Write property test for the Exact_Canary list in `internal/policy/prop_exact_canaries_test.go`
    - **Property 12: Exact_Canary list is canonical, deduped, wildcard-free and stable**
    - **Validates: Requirements 7.9, 7.10, 7.11**
  - [x] 6.4 Add canary unit tests to `internal/policy/phase_test.go`
    - Zero Permit gives kill/alert; each action set on each phase independently; out-of-range `Phase(99)` gives kill;
      `.ENV` and `.env` yield one entry; `**/.env` is not an Exact_Canary; mutating the returned list does not change
      the next call
    - _Requirements: 7.3, 7.4, 7.5, 7.6, 7.9, 7.10, 7.11_

- [x] 7. Printer, default permit and drift check
  - [x] 7.1 Implement `Print` in `internal/policy/print.go`
    - Emit a deterministic document in a fixed key order, preserving list order, writing every limit explicitly (D-36),
      and every registry with its routes, provider, agent and Connect_Host
    - Re-validate before emitting; return nil bytes and an `ErrInvalidPermit` error for a Permit the parser would reject
      (zero-value phase key, undefined canary action) (D-16)
    - _Requirements: 4.1, 4.5, 4.7_
  - [x] 7.2 Create `internal/policy/default-permit.toml`, `internal/policy/embed.go` and the root `permit.toml`
    - `embed.go` holds the only `//go:embed default-permit.toml` directive and `DefaultPermitBytes()` returning a copy
    - The default follows the design's "Default content": canaries `.env`, `**/.env` and `**/.env.*` for both phases
      (D-24); kill/alert; package outputs `node_modules` and `vendor`; registries `npm`, `pypi` and `packagist` with
      `codeload.github.com`/`api.github.com` only as packagist registry route upstreams; provider `anthropic`; agents
      `claude` and `opencode`; no Connect_Hosts, no MCP servers; both limits for both phases at the D-35 defaults;
      only Credential_References; no `github.com` host and no `airlock:allow-secret` marker
    - Copy it byte-for-byte to the root `permit.toml`
    - _Requirements: 2.5, 13.4, 15.1, 15.2, 15.4, 15.5, 15.6, 15.7, 15.8, 15.9, 15.10_
  - [x] 7.3 Write property test for the permit round trip in `internal/policy/prop_roundtrip_test.go`
    - **Property 7: Permit round trip**
    - **Validates: Requirements 4.2, 4.3, 4.1, 21.1**
  - [x] 7.4 Write property test for printer byte-stability in `internal/policy/prop_print_stable_test.go`
    - **Property 8: Printer byte-stability**
    - **Validates: Requirements 4.5**
  - [x] 7.5 Write default permit and drift tests in `internal/policy/default_permit_test.go`
    - Drift check reads `../../permit.toml` with `os.ReadFile`, fails (never skips) on a missing file or any byte or
      length difference, reporting the first differing offset (the shorter length for a prefix) and both lengths
    - Default parses; prints and re-parses Equal (4.4); canary actions kill/alert (15.5, 15.8); `ExactCanaries`
      contains `.env` for both phases (15.4); no Banned_GitHub_Host outside registry routes and no `github.com` at
      all (15.6); every credential field is a reference; every limit set for both phases within range
    - Printer rejects a hand-built Permit with a zero-phase key and one with an undefined canary action (4.7)
    - Source check: exactly one `//go:embed` in the package, naming only `default-permit.toml` (2.5)
    - _Requirements: 2.5, 4.4, 4.7, 13.4, 15.1, 15.2, 15.3, 15.4, 15.5, 15.6, 15.7, 15.8, 15.9_

- [x] 8. Decider
  - [x] 8.1 Implement the Decider in `internal/policy/decide.go`
    - `Op` (zero value `OpInvalid`) and `Verdict` (`Deny` zero value, `Allow`, `Canary`); read-class and write-class sets
    - `Option`, `WithProtected(path)`: canonicalize; reject `""` (D-27) and bad paths with `ErrBadPath`, returning no Decider;
      `*` in the path is compiled as a pattern
    - `Permit.Decider(opts...)` compiles everything once into immutable data; `Decide` takes no lock and never panics
    - `Decide` follows the design ladder: invalid phase/op or `Canonical` error → `Deny`; then rules (a) to (h) of
      Requirement 10.6 in order, with root-anchored `.git` and `.airlock` (D-23); every `switch` has a denying `default`
    - _Requirements: 8.1-8.9, 9.1, 9.2, 9.3, 9.5, 10.1-10.7, 10.11_
  - [x] 8.2 Write decision table tests in `internal/policy/decide_table_test.go`
    - Rows per criterion of Requirements 8, 9 and 10 for both phases, asserting the exact Verdict: `.git`, `.GIT/config`,
      `.Git/HOOKS/post-checkout` writes denied; `.airlock`/`.AIRLOCK/state` every op denied; `.gitignore`, `.github/...`,
      `.airlock-old` follow the remaining rules (8.8); `sub/.git/config` is not built-in protected (D-23);
      `Link`/`Mknod` denied everywhere; root writes denied under `**`; `WithProtected` coverage and no effect on other
      paths (8.9); `WithProtected("")` and a bad path return `ErrBadPath`
    - Canary over writable/deny (9.3); a canary of the other phase has no effect (9.5); deny beats writable (10.11);
      writable in the other phase does not allow (10.7); zero Op and zero Phase deny
    - Default permit: `Read` of `.env`, `sub/.env`, `a/b/.env`, `.env.local`, `a/b/.env.production` returns `Canary`
      in both phases, and a `Write` of each returns `Deny` (15.4)
    - _Requirements: 8.1-8.9, 9.1, 9.2, 9.3, 9.5, 10.2-10.7, 10.11, 15.4_
  - [x] 8.3 Write property test for Decide totality in `internal/policy/prop_decide_total_test.go`
    - **Property 13: Decide totality and fail-closed** (any Phase and Op integer, raw paths including invalid UTF-8 and over 4,096 bytes)
    - **Validates: Requirements 10.1, 10.2, 10.3, 10.4, 10.5**
  - [x] 8.4 Write property test for the precedence ladder in `internal/policy/prop_decide_ladder_test.go`
    - **Property 14: Decide follows the precedence ladder** (compare against an independent reference evaluator written in the test)
    - **Validates: Requirements 10.6, 10.7, 10.11, 8.7, 9.3**
  - [x] 8.5 Write property test for `.git` write protection in `internal/policy/prop_git_readonly_test.go`
    - **Property 15: `.git` is never writable** (uses the attacking permit generator; fails if no `.git`-covered path was generated)
    - **Validates: Requirements 8.1, 15.4, 21.1, 21.10**
  - [x] 8.6 Write property test for built-in protections in `internal/policy/prop_builtin_protections_test.go`
    - **Property 16: Built-in all-op protections hold against any permit** (fails if no Hidden_Path was generated)
    - **Validates: Requirements 8.2, 8.3, 8.5, 8.6, 22.7**
  - [x] 8.7 Write property test for canary verdicts in `internal/policy/prop_canary_never_allow_test.go`
    - **Property 17: Canary paths never yield Allow**
    - **Validates: Requirements 9.1, 9.2, 9.4**
  - [x] 8.8 Write property test for variant-invariant verdicts in `internal/policy/prop_decide_variants_test.go`
    - **Property 18: Decide verdict is invariant under case and normalization** (fails if no `Deny` case was reached)
    - **Validates: Requirements 10.10, 9.6, 21.1, 21.10**
  - [x] 8.9 Write property test for determinism and concurrency in `internal/policy/prop_decide_concurrent_test.go`
    - **Property 19: Decide determinism and concurrency equivalence** (8 goroutines × 1,000 calls under `-race`)
    - **Validates: Requirements 10.8, 10.9, 21.1**
  - [x] 8.10 Write `FuzzDecideProtects` in `internal/policy/fuzz_decide_test.go` with its seed corpus
    - Inputs: path, Op, Phase, `WithProtected` path. Evaluate against the default permit and a permit with `**` writable
      in both phases; check `.git`/protected writes deny, Hidden_Path all-op deny, `Link`/`Mknod` and root writes deny
      (D-51), rejected paths deny; a rejected `WithProtected` path makes building the Decider fail
    - Seeds under `internal/policy/testdata/fuzz/FuzzDecideProtects/` with the same path values as task 3.8, and at
      least one seed reaching each case (a `.git` path, a Hidden_Path, a rejected protected path)
    - _Requirements: 21.3, 21.5, 21.7, 21.9, 21.11, 22.7_

- [x] 9. Checkpoint: canonical, patterns, parser and Decider
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/policy`

- [x] 10. Symlink target rules
  - [x] 10.1 Implement `Permit.CheckSymlink` in `internal/policy/symlink.go`
    - Reject targets that are empty, over 4,095 bytes, invalid UTF-8, absolute, or contain NUL, a Rejected_Rune, or an
      empty component (`//`, trailing `/`, including `./`); reject a link path `Canonical` rejects
    - Collapse `.` components (D-30): evaluate the Collapsed_Target, so `./bin/cli.js` is checked as `bin/cli.js`;
      reject an empty Collapsed_Target (`.`, `./.`); reject a component other than `.`/`..` that `Canonical` rejects
    - No `..` in the target: accept. With `..`: find the Outermost_Package_Output_Tree among the link's parent and its
      ancestors (link path itself excluded) by canonical equality with listed names only; none → reject; lexically
      resolve the Collapsed_Target against the parent; reject if it climbs above the root or is neither that tree nor a
      component descendant of it, including pnpm workspace links (D-31, D-32, D-34)
    - Never touches the filesystem; returns nil on accept, a non-nil error on reject; validates only, never rewrites the target
    - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 11.6, 11.8, 11.9, 11.10, 11.11, 11.12_
  - [x] 10.2 Write symlink unit tests in `internal/policy/symlink_test.go`
    - Every example in Requirement 11: `node_modules/a/l` with `../b` accepted, `../../src/x` and `../../../x` rejected,
      target `..` accepted; `Node_Modules` treated as listed; `node_modules2`, `my_node_modules` rejected (11.10);
      `my_node_modules/node_modules/a/l` with `../../b` rejected (11.11); no package-output names → every `..` target
      rejected; a symlink named `node_modules` is not its own tree
    - `.` handling: `./bin/cli.js`, `bin/./cli.js` and `node_modules/a/l` → `./../b` accepted; `.`, `./.`, `./`, `bin/`,
      `a//b` rejected
    - pnpm workspace link `node_modules/@scope/pkg` → `../../packages/pkg` rejected (11.12)
    - _Requirements: 11.1-11.6, 11.8, 11.10, 11.11, 11.12_
  - [x] 10.3 Write property test for symlink containment in `internal/policy/prop_symlink_containment_test.go`
    - **Property 20: Symlink containment** (its own generator of link paths with and without package-output ancestors
      and targets with and without `..` and `.` components; fails if no accepted `..` target or no accepted target
      with a `.` component was generated)
    - **Validates: Requirements 11.7, 11.1, 11.5, 11.9, 11.12, 21.1, 21.10**
  - [x] 10.4 Write `FuzzSymlinkTargetOK` in `internal/policy/fuzz_symlink_test.go` with its seed corpus
    - Check no panic and containment for every accepted input
    - Seeds under `internal/policy/testdata/fuzz/FuzzSymlinkTargetOK/`: the task 3.8 values as targets, plus one `..`
      target that stays inside the outermost tree, one that leaves it, `./bin/cli.js` and `.`
    - _Requirements: 11.7, 21.3, 21.6, 21.7, 21.9, 21.11, 22.7_

- [x] 11. MCP tool rules, read-only surface and defensive copies
  - [x] 11.1 Implement MCP rules in `internal/policy/mcp.go`
    - `Permit.MCPServer(name)` returns a deep copy (URL, tools, credential reference) on a byte-exact name match, else `false`
    - `Permit.MCPToolAllowed(server, tool)` is true only for a non-empty tool equal byte-for-byte to an entry of that
      server's allowlist; no folding, normalization, trimming or wildcards
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5, 12.7_
  - [x] 11.5 Implement the read-only Permit surface in `internal/policy/egress.go`
    - `PackageOutputNames`, `ConnectHosts(ph)` (general then per-phase, deduped first-seen; `ErrUnknownPhase` and an
      empty list for an invalid phase), `RegistryRoutes`, `ProviderRoutes`, `MCPServers`, `Agents`
    - Every result is a fresh deep copy in document order; Zero_Permit gives empty lists; credential references are
      returned as strings and never resolved
    - _Requirements: 24.1, 24.2, 24.3, 24.4, 24.5, 24.6, 24.7, 24.8, 24.9, 24.10, 24.11_
  - [x] 11.2 Write MCP unit tests in `internal/policy/mcp_test.go`
    - Case, NFC/NFD, trailing space and NUL variants of server and tool names are undefined or not allowed; a tool
      allowlisted only on another server is refused; empty allowlist refuses `""` and `*`; entry `*` matches only `*`;
      Zero_Permit has no servers; mutating a returned config leaves later results unchanged
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5, 12.7_
  - [x] 11.6 Write read-only surface unit tests in `internal/policy/egress_test.go`
    - A parsed document with general and per-phase Connect_Hosts (including a host listed in both), two registries
      with several routes, two providers, agents and MCP servers: each getter returns the documented fields in
      document order; `ConnectHosts(PhaseInvalid)` and `ConnectHosts(Phase(99))` return `ErrUnknownPhase`
    - Zero_Permit returns empty lists; mutating returned slices and nested `Tools` leaves later results unchanged
    - _Requirements: 24.1-24.9, 24.11_
  - [x] 11.3 Write property test for exact-match MCP rules in `internal/policy/prop_mcp_exact_test.go`
    - **Property 21: MCP tool allow is exact-match only** (names of 0 to 65,536 bytes including invalid UTF-8 and control bytes)
    - **Validates: Requirements 12.3, 12.4, 12.5, 12.6**
  - [x] 11.4 Write property test for defensive copies in `internal/policy/prop_defensive_copies_test.go`
    - **Property 23: Returned values are defensive copies** (`CanaryContent`, `ExactCanaries`, `MCPServer`/`Tools`,
      `LimitsFor` and every task 11.5 getter; Permit_Equal Permits give equal getter results)
    - **Validates: Requirements 7.8, 12.7, 13.6, 24.9, 24.11**

- [x] 12. Narrowing with airlock.toml
  - [x] 12.1 Implement `Narrow` in `internal/policy/narrow.go`
    - Wire schema: top-level `registries`, `agents`, `providers`, each an optional array of strings; nothing else
    - Check size (at most 65,536 bytes) and UTF-8 first; decode with `DisallowUnknownFields`; unknown keys named by Key_Path
    - For each category: absent → keep all base entries; present (even empty) → exactly the named entries; a name not
      in the base or repeated is an error naming the category and the entry, echoed names cut to at most 128 bytes at
      a UTF-8 boundary (D-37, D-38, D-40)
    - A dropped registry or provider takes all its routes and their hosts with it (D-39)
    - Work on a `clone()` of the base; never change limits, path rules, canaries, package outputs, canary actions, MCP
      servers or Connect_Hosts. Every error wraps `ErrInvalidAirlockToml`
    - _Requirements: 14.1, 14.2, 14.3, 14.4, 14.5, 14.6, 14.9, 14.11, 14.12, 14.13, 14.14, 14.15_
  - [x] 12.2 Write narrowing unit tests in `internal/policy/narrow_test.go`
    - Size boundary (65,536 accepted, one more rejected); unknown key at top level and nested named by Key_Path;
      non-UTF-8, invalid TOML, wrong types; unknown name and case variant rejected naming category and entry; duplicate
      rejected; empty list selects none; empty and comment-only documents behave like the base; every error wraps `ErrInvalidAirlockToml`
    - Dropping `packagist` removes its `/pkg/packagist*` routes and the `codeload.github.com`/`api.github.com` hosts from
      `RegistryRoutes`; dropping a provider removes its route; Connect_Hosts are unchanged
    - A 300-byte unknown name is echoed as at most 128 bytes, and a multi-byte rune at the cut is not split
    - _Requirements: 14.1-14.6, 14.12, 14.13, 14.14, 14.15_
  - [x] 12.3 Write the airlock.toml generator in `internal/policy/gen_airlock_test.go`
    - Given a base Permit, generates accepted documents selecting subsets (including empty lists and absent categories)
      and rejected documents (unknown names, duplicates, unknown keys)
    - _Requirements: 14.7, 14.8, 21.10_
  - [x] 12.4 Write property test for no-widening in `internal/policy/prop_narrow_no_widen_test.go`
    - **Property 24: Narrowing never widens** (includes paths the Canonicalizer rejects; fails if no non-empty accepted document was generated)
    - **Validates: Requirements 14.7, 14.8, 21.1, 21.10**
  - [x] 12.5 Write property test for preserved policy in `internal/policy/prop_narrow_preserves_test.go`
    - **Property 25: Narrowing preserves non-selectable policy**
    - **Validates: Requirements 14.9, 14.6**
  - [x] 12.6 Write property test for narrowing idempotence in `internal/policy/prop_narrow_idempotent_test.go`
    - **Property 26: Narrowing is idempotent**
    - **Validates: Requirements 14.10**
  - [x] 12.7 Write property test for base immutability in `internal/policy/prop_narrow_no_mutation_test.go`
    - **Property 27: Narrowing does not mutate the base**
    - **Validates: Requirements 14.11**
  - [x] 12.8 Write property test for route removal in `internal/policy/prop_narrow_routes_test.go`
    - **Property 32: Narrowing removes a dropped entry's routes** (fails if no registry or provider was dropped)
    - **Validates: Requirements 14.1, 14.14**

- [x] 13. Checkpoint: build-order step 1 (`policy`) passes
  - Ensure all tests pass, ask the user if questions arise.
  - `go test -race -count=1 ./internal/policy`, `go test ./internal/policy -rapid.checks=1000`, and
    `go test -fuzz=<target> -fuzztime=30s ./internal/policy` for each of the three fuzz targets, all with `DEVELOPER_DIR` set
  - `gofmt -l internal` prints nothing; `python3 scripts/kiro-layering-check.py` and
    `python3 scripts/kiro-confinement-check.py` are silent

- [x] 14. Confinement check full-file scan (Option A for Requirement 2.12)
  - [x] 14.1 Extend `scripts/kiro-confinement-check.py`
    - For every non-test `.go` file under `internal/policy/` present in the working tree, scan every line regardless
      of git state (untracked, changed or committed and unchanged)
    - In `internal/policy/` files, report any occurrence of `airlock:allow-host-fs` (code, comment or string) as a
      violation; there the marker never exempts a line
    - Keep the changed-lines behaviour for the rest of `internal/**` and `cmd/airlock/**`; keep `internal/capfs/` and
      `cmd/airlock-init/` exempt from the pattern scan, as the design states
    - Stay stdlib-only; update the module docstring; same output format and exit codes (clean: silent, exit 0; findings: stderr, exit 1)
    - _Requirements: 2.6, 2.12_
  - [x] 14.2 Update `ConfinementTests` in `scripts/test_kiro_hooks.py`
    - Revise `test_only_added_lines_are_reported` and `test_deleted_file_is_ignored` so they still describe the
      changed-lines scope outside `internal/policy/`
    - Add: a committed, unchanged violation in `internal/policy/` is reported; an `airlock:allow-host-fs` marker in an
      `internal/policy/` file is reported on its own; the marker still silences a flagged line elsewhere in scope;
      a clean `internal/policy/` tree is silent
    - `python3 -B -m unittest discover -s scripts -p 'test_*.py'` passes
    - _Requirements: 2.6, 2.12, 23.6_

- [x] 15. capfs root, path validation and operations
  - [x] 15.1 Create `internal/capfs/errors.go` and `internal/capfs/flags.go`
    - Sentinels `ErrEscapes`, `ErrInvalidPath`, `ErrSymlink`, `ErrClosed`, `ErrFlags`, `ErrNotRegular`, `ErrTooLarge`, `ErrSelfTest`
    - Untyped constants `oNofollowAny = 0x20000000` and `atSymlinkNofollowAny = 0x0800`
    - `validateFlags`: refuse any bit outside `O_RDONLY|O_WRONLY|O_RDWR|O_CREAT|O_EXCL|O_TRUNC|O_APPEND` (so caller
      `O_CLOEXEC` and `O_NOFOLLOW_ANY` are refused, D-46) and any access mode other than exactly one of the three;
      then OR in `oNofollowAny|O_CLOEXEC`. Mask create mode to permission bits (D-46)
    - _Requirements: 16.10, 18.4, 18.6_
  - [x] 15.2 Implement the root in `internal/capfs/capfs.go`
    - `Open(hostPath)`: resolve symlinks in the host path only (D-41), open one directory fd with `O_DIRECTORY|O_CLOEXEC`,
      wrap any `unix.Errno` with `%w`, leak no fd on failure
    - Path validation before any syscall: `ErrEscapes` (leading `/` or a `..` component) takes precedence over
      `ErrInvalidPath` (empty or `.` component, NUL, empty path where a name is required). Only `Stat`, `ReadDir`,
      `Chmod`, `Chtimes` accept `""` (D-44)
    - Atomic state guard (in-flight counter plus closed flag) so operations after or racing `Close` return `ErrClosed`
      and never use a reused fd number; second `Close` returns `ErrClosed` without closing anything
    - Component walk helper: open each intermediate directory with `openat(..., O_DIRECTORY|oNofollowAny|O_CLOEXEC)`
      and map `ELOOP`/`ENOTDIR` caused by a symlink to `ErrSymlink` (wrapping the errno)
    - _Requirements: 16.1, 16.2, 16.3, 16.4, 16.5, 16.6, 16.7, 16.9, 16.11, 16.12, 16.13, 17.1_
  - [x] 15.9 Tighten the root open and the symlink probe in `internal/capfs/capfs.go`
    - `Open`: after `filepath.EvalSymlinks`, open the resolved path with `O_RDONLY|O_DIRECTORY|oNofollowAny|O_CLOEXEC`,
      so a symlink swapped into the resolved path between the two steps is refused (Requirement 18.4; the design's
      "Root open" point). A `t.TempDir()` root under `/var` → `/private/var` must still open
    - `isSymlinkAt`: pass `atSymlinkNofollowAny` instead of `AT_SYMLINK_NOFOLLOW` so every `fstatat` uses the
      no-follow-any flag (Requirement 17.10); behaviour is unchanged because the name is one component
    - Keep `walkParent`/`openDirAt` as they are: they already meet the parent descriptor discipline
    - _Requirements: 16.1, 17.10, 18.4_
  - [x] 15.3 Implement the Root_Operations in `internal/capfs/ops.go`
    - `OpenFile`, `Stat`, `Readlink`, `ReadDir`, `Mkdir`, `Remove`, `Rename`, `Chmod`, `Chtimes`, `Symlink` and
      `Truncate`, each following the design's "Parent descriptor discipline" table: validate with `checkPaths`, get
      `(parentFd, name)` from `walkParent`, issue one final call on that pair, close the parent before returning
    - `Stat`: `fstatat(..., atSymlinkNofollowAny)` (`fstat(rootFd)` for `""`); the returned `os.FileInfo` has
      `Sys()` of type `*unix.Stat_t` and `Name` `.` for `""`
    - `Remove`: `fstatat` without following, then `unlinkat(parentFd, name, AT_REMOVEDIR)` for a directory and
      `unlinkat(parentFd, name, 0)` for anything else; a non-empty directory returns the wrapped `ENOTEMPTY`
    - `Truncate`: negative size → wrapped `EINVAL` before any open; `openat(parentFd, name,
      O_WRONLY|O_NONBLOCK|oNofollowAny|O_CLOEXEC)`, `fstat` the fd, non-regular → `ErrNotRegular`, else `ftruncate`,
      close on every path
    - `Chmod`/`Chtimes` use `fchmodat`/`utimensat` with `atSymlinkNofollowAny` (fall back to an
      `O_SYMLINK|oNofollowAny` fd if the kernel refuses the flag on a final symlink)
    - Final-component symlink: refused for open/read/write/list/truncate; acted on itself for stat, readlink, remove,
      rename, chmod, chtimes; create over a symlink returns `ErrSymlink` or `EEXIST` (D-45)
    - Returned `*os.File` has `FD_CLOEXEC`. No link, mknod, mkfifo or bind call anywhere
    - _Requirements: 16.7, 17.1, 17.2, 17.3, 17.4, 17.10, 18.1, 18.2, 18.4, 18.5, 25.1-25.9_
  - [x] 15.4 Create `internal/capfs/main_test.go` and `internal/capfs/purity_test.go`
    - `TestMain` with the same env abort rule as task 2.2 (never inspecting `HOME`) and an `isolateEnv(t)` helper
    - Purity test: parses every `.go` file (tests included, build constraints ignored), fails on any import that begins
      with the module path read from `go.mod`, fails on zero files, fails if any file names `/usr/bin/security`
    - _Requirements: 2.2, 23.4, 23.8, 23.10_
  - [x] 15.5 Write root lifecycle tests in `internal/capfs/root_test.go`
    - fd counting (count entries of `/dev/fd`) for `Open`/`Close` success and each failure (`ENOENT`, `ENOTDIR`, `EACCES`)
    - Root under a `/var` → `/private/var` temp path opens; renamed root keeps working and nothing appears at the old path
      even after a new directory is created there; `os.Chdir` elsewhere does not redirect
    - Syscall errors wrap `ENOENT`/`EEXIST` and are not `ErrEscapes`/`ErrInvalidPath`
    - After `Close`, every operation returns `ErrClosed` while a new directory reusing the fd number stays unchanged;
      second `Close` returns `ErrClosed`; operations racing `Close` either succeed on the root or return `ErrClosed`
    - _Requirements: 16.1, 16.2, 16.5, 16.6, 16.7, 16.9, 16.11, 16.12, 16.13_
  - [x] 15.6 Write property test for path-argument classification in `internal/capfs/prop_path_args_test.go`
    - **Property 28: capfs path-argument classification** (every Root_Operation including `Truncate`, and both rename
      arguments; tree inside and outside unchanged)
    - **Validates: Requirements 16.3, 16.4**
  - [x] 15.7 Write flag tests in `internal/capfs/flags_test.go`
    - Assert `oNofollowAny == 0x20000000` and `atSymlinkNofollowAny == 0x0800`
    - Table: `O_NONBLOCK`, `O_DIRECTORY`, `O_NOFOLLOW`, `O_SYMLINK`, `O_SHLOCK`, `O_EXLOCK`, `O_EVTONLY`, `O_CLOEXEC`,
      `oNofollowAny` and `O_WRONLY|O_RDWR`, each with `O_CREAT|O_TRUNC` on an existing and an absent file; assert
      `ErrFlags`, absent stays absent, existing content and size unchanged
    - _Requirements: 16.10, 18.6, 18.7_
  - [x] 15.8 Write property test for open-flag validation in `internal/capfs/prop_flags_test.go`
    - **Property 29: capfs open-flag validation**
    - **Validates: Requirements 18.6**
  - [x] 15.10 Write Truncate, Remove and Stat tests in `internal/capfs/ops_test.go`
    - `Truncate`: shrink and grow a regular file; size 0; negative size → `EINVAL` with no open; final symlink →
      `ErrSymlink` with the target unchanged; directory, FIFO with no reader and Unix socket refused within 1 s
      (`ErrNotRegular` or the wrapped errno) and unchanged
    - `Remove`: regular file, symlink to a directory (only the link goes), empty directory, non-empty directory
      (`ENOTEMPTY`, nothing removed)
    - `Stat`: `Sys()` is `*unix.Stat_t`; `Ino` matches `os.Lstat` on the host path; `Nlink` is 1 for a new file;
      `Name`, `Size`, `Mode`, `ModTime` agree with the `Stat_t`; `""` reports the root with `Name` `.`
    - fd count unchanged after each group
    - _Requirements: 25.1-25.9, 22.6_

- [x] 16. capfs symlink refusal and surface
  - [x] 16.1 Write the per-operation symlink table in `internal/capfs/symlink_table_test.go`
    - For each Root_Operation (including `Truncate` and `BoundedRead`) and each path argument: a middle component that
      is a symlink to a directory holding an Outside_Sentinel, and one to a directory inside the root, to a regular
      file, and to a missing path; assert `ErrSymlink`, sentinel content/size/mode/mtime unchanged, no new entry next
      to the sentinel
    - Final-component cases for 17.2, 17.3 and the act-on-the-link cases of 17.4 (stat reports a symlink, readlink
      returns the raw string, remove/rename/chmod/chtimes leave the target unchanged)
    - Returned files have `FD_CLOEXEC` per `fcntl(F_GETFD)`
    - _Requirements: 17.1, 17.2, 17.3, 17.4, 17.6, 17.10, 18.4, 18.5, 22.6, 25.3_
  - [x] 16.2 Write property test for confinement under swap races in `internal/capfs/prop_swap_race_test.go`
    - **Property 31: capfs confinement holds under swap races and concurrency** (8+ callers, at least one swapping
      goroutine, 10,000+ operations covering every Root_Operation including `BoundedRead` and `Truncate`; fails if no
      swap happened; one combined assertion on sentinel content, size, mode, uid/gid and mtime)
    - **Validates: Requirements 17.5, 17.7, 17.8, 16.8, 19.6, 25.10, 22.7**
  - [x] 16.3 Write the surface and source-scan tests in `internal/capfs/surface_test.go`
    - Build the exported API with `go/parser` + `go/ast` (functions and methods of exported types with full
      signatures) and compare with the reviewed golden list from the design's capfs surface, including
      `func (*Root) Truncate(path string, size int64) error`; report each added, removed or changed entry
    - Fail if any non-test source calls `link`, `linkat`, `mknod`, `mknodat`, `mkfifo`, `mkfifoat`, `bind` or their `unix` wrappers
    - _Requirements: 18.1, 18.2, 18.3_

- [x] 17. Bounded regular-file read
  - [x] 17.1 Implement `BoundedRead` in `internal/capfs/read.go`
    - Reject `max` outside 1..1,048,576 before opening (D-43); open once from the parent fd with
      `O_RDONLY|O_NONBLOCK|oNofollowAny|O_CLOEXEC` so a FIFO cannot block; `fstat` the same fd for type
      (`ErrNotRegular`, symlink → `ErrSymlink`) and size (`ErrTooLarge`); read at most `max+1` bytes through an
      `io.LimitReader`; close the fd on every path; return nil bytes with any error
    - _Requirements: 19.1, 19.2, 19.3, 19.4, 19.5, 19.6, 19.7, 19.8_
  - [x] 17.2 Write BoundedRead tests in `internal/capfs/read_test.go`
    - 0-byte file; symlink final component (`ErrSymlink`, target unread); directory, FIFO with no writer (returns within
      1 s), Unix socket (`ErrNotRegular`); `max+1` bytes rejected; out-of-range `max` rejected with no open; a file that
      grows between check and read; fd count unchanged across 1,000 calls covering every case
    - _Requirements: 19.1, 19.2, 19.3, 19.4, 19.5, 19.7, 19.8, 22.6_
  - [x] 17.3 Write property test for bounded reads in `internal/capfs/prop_bounded_read_test.go`
    - **Property 30: BoundedRead returns exactly the file's bytes within budget**
    - **Validates: Requirements 19.1, 19.4, 19.8**

- [x] 18. SelfTest
  - [x] 18.1 Implement `SelfTest` in `internal/capfs/selftest.go`
    - Fixture under `os.MkdirTemp("", "airlock-selftest-*")` (outside any project) with separate `root/` and `outside/`
      entries
    - Check 1: read through a middle-component symlink to `outside/` returns an error and zero bytes; sentinel unchanged
    - Check 2: at least 2,000 open-and-read attempts while a goroutine swaps the directory component between a real
      directory and the symlink; require at least one completed swap during the attempts, no sentinel byte returned,
      sentinel unchanged
    - Always stop the swapper and remove the fixture; return `ErrSelfTest` errors naming each failed check, fixture
      setup or fixture removal. Unexported function variables for fixture steps let tests inject failures
    - Finish within 2 seconds, including under `-race`
    - _Requirements: 20.1, 20.2, 20.3, 20.4, 20.5, 20.6, 20.7, 20.9, 20.10_
  - [x] 18.2 Write SelfTest tests in `internal/capfs/selftest_test.go`
    - Passing run returns nil within 2 s under `-race`, leaves no `airlock-selftest-*` entry in the temp dir and changes
      nothing outside the fixture (point `TMPDIR` at a `t.TempDir()` for the test)
    - Injected setup failure and injected removal failure each return `ErrSelfTest` naming the step; an injected check
      failure names the failed check
    - _Requirements: 20.1, 20.4, 20.5, 20.6, 20.7, 20.9, 20.10_

- [x] 19. Checkpoint: build-order step 2 (`capfs`) passes
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/capfs` shows the middle-component
    symlink refusal and swap-race refusal passing; `gofmt -l internal` prints nothing; the layering check is silent

- [x] 20. Mutation discipline
  - [x] 20.1 Write the policy Security_Rule_Register in `internal/policy/mutation_register_test.go`
    - A Go table of entries: unique id, requirement criteria covered, catching test names, and one mutation (non-test
      file, exact old text, replacement). Plus exclusion lines (criterion number and a one-sentence reason) so every
      criterion of Requirements 3, 5, 7-12, 14, 15 and 24 is accounted for
    - Include at least: Import_Purity_Test with `_ "os"` added (2.10); MCP case-insensitive compare, normalized compare,
      empty allowlist allows all (12.8); `.git` write check removed; `.airlock` check removed; canary branch returning
      `Allow`; `Canonical` skipping Rejected_Rune, case-unstable, ypogegrammeni or case folding; symlink `..`
      containment removed; `.` collapsing that also drops `..`; GitHub_Archive_Host allowed outside registry routes;
      narrowing keeping unlisted entries or a dropped entry's routes; a getter returning the internal slice
    - `TestSecurityRuleRegister` checks: ids unique, every listed test function exists in the package's `_test.go`
      files, each old text occurs exactly once in its file, and the accounted criteria cover the required set
    - `TestSecurityRuleRegisterExport` writes the table as JSON to the path given by a `-register.out` test flag and
      does nothing when the flag is empty
    - _Requirements: 2.10, 12.8, 22.1, 22.5_
  - [x] 20.2 Write the capfs Security_Rule_Register in `internal/capfs/mutation_register_test.go`
    - Same structure, JSON format and two tests as task 20.1, covering Requirements 16, 17, 18, 20 and 25
    - Include at least: one Root_Operation opened without `oNofollowAny` (17.9); `oNofollowAny` replaced by `O_NOFOLLOW`
      in the open path, caught by a SelfTest test asserting `ErrSelfTest` (20.8); a final `*at` call given the
      multi-component path instead of `(parentFd, name)` (17.10); `validateFlags` accepting extra bits; `ErrEscapes`
      check removed; closed-state guard removed; `Truncate` skipping the regular-file check
    - _Requirements: 17.9, 20.8, 22.1_
  - [x] 20.3 Write the Mutation_Command `scripts/kiro-mutation-check.py`
    - Stdlib only, run from the repository root, `DEVELOPER_DIR` set for every `go` call
    - First run `go test -race -count=1 ./internal/policy ./internal/capfs`; on failure apply nothing, report, exit non-zero
    - Load both registers via the export tests; back up every `internal/policy` and `internal/capfs` source file
    - Per entry: verify the old text occurs exactly once and the mutated packages build (else report invalid); run only
      the entry's named tests with `go test -race -count=1 -rapid.checks=1000 -run '^(TestA|TestB)$'` built with
      `re.escape` (fuzz targets on seeds only); 300 s timeout counts as not caught; restore the file byte-identically
    - Restore all files on any exit, including SIGINT/SIGTERM and internal errors; print the classified exit reason
      and every uncaught, timed-out or invalid id; exit 0 only when every entry was caught
    - _Requirements: 22.2, 22.3, 22.4, 22.8, 22.9, 22.10, 22.11_
  - [~]* 20.4 Write tests for the Mutation_Command in `scripts/test_kiro_mutation_check.py`
    - A new file (D-5: `scripts/test_kiro_hooks.py` is not modified), picked up by `-p 'test_*.py'`
    - Using a tiny temporary Go module: a caught mutation exits 0; an uncaught one, a missing old text and a build
      failure each exit non-zero naming the id; the `-run` pattern contains only the entry's tests; files are
      byte-identical afterwards, including after SIGTERM
    - _Requirements: 22.4, 22.8, 22.10, 22.11, 23.6_
  - [x] 20.5 Add a short "Mutation check" section to `README.md`
    - The command `python3 scripts/kiro-mutation-check.py`, where the registers live, how an entry's tests are
      selected with `-run`, and how to add an entry (D-48)
    - _Requirements: 22.4_

- [x] 21. Final checkpoint: full verification
  - Ensure all tests pass, ask the user if questions arise.
  - With `DEVELOPER_DIR=/Library/Developer/CommandLineTools`: `go.mod` says `module airlock` with no `toolchain` line;
    `go mod verify`; `go mod tidy -diff` prints nothing; `go build -mod=readonly ./...` and
    `go list -mod=readonly -m all` leave `go.mod`/`go.sum` unchanged; `go vet ./...` is silent; `gofmt -l internal`
    is silent; `sh scripts/kiro-go-check.sh` is silent
  - `go test -race -count=1 ./internal/policy ./internal/capfs` reports `ok` for both, zero skips, under 120 s; repeat with
    `HOME`, `AIRLOCK_STATE`, `AIRLOCK_HOME`, `AIRLOCK_CACHE` set to distinct non-existent paths (and `GOCACHE`,
    `GOMODCACHE`, `GOPATH` set to existing dirs) and confirm none of the four paths exists afterwards
    - Requirement 23.7 is verified by running the compiled test binaries (`go test -race -c`) from each package
      directory under the isolated environment; `go test` itself writes Go toolchain telemetry files under the fake
      `HOME`, which the Test_Suite does not create
  - `git status --porcelain` is identical before and after the test run
  - `python3 scripts/kiro-layering-check.py`, `python3 scripts/kiro-confinement-check.py` and
    `python3 scripts/kiro-secret-scan.py` are silent; `python3 -B -m unittest discover -s scripts -p 'test_*.py'` passes
  - `python3 scripts/kiro-mutation-check.py` exits 0
  - _Requirements: 1.1, 1.4, 1.5, 1.6, 1.7, 1.8, 2.3, 2.6, 2.9, 2.11, 2.12, 23.1, 23.2, 23.3, 23.5, 23.6, 23.7_

## Notes

- Most test sub-tasks are not marked optional because the requirements themselves mandate them: Requirement 22.1
  needs a catching test for every security criterion, and Requirements 4.6, 5.15, 5.16, 6.5, 11.7, 21, 23 and 25 name
  specific properties, tables, fuzz targets and checks. Only the opt-in APFS comparison (3.9, D-17) and the
  Mutation_Command's own tests (20.4) are optional.
- New tasks in this revision: 1.2 (module path), 3.10 and 3.11 (Decision B), 5.10 (Property 33), 11.5 and 11.6
  (Requirement 24), 12.8 (Property 32), 15.9 (root open and probe flags) and 15.10 (Requirement 25). Task 1 is
  reopened only because its new sub-task 1.2 is open; 1.1 stays done.
- Sub-task IDs follow creation order, so 3.10, 3.11, 11.5, 11.6 and 15.9 appear before higher-numbered siblings
  they must precede. The dependency graph below is the execution order.
- Requirement 2.9 needs no script change: `scripts/kiro-layering-check.py` already lists `internal/policy` and
  `internal/capfs` with empty allowed sets. Requirement 2.11 is covered by the existing `LayeringTests`. Requirement
  2.12 matches the scripts completed in task 14 (D-5).
- Each property maps to exactly one sub-task: P1 (3.4), P2 (3.5), P3 (3.6), P4 (3.7), P5 (4.3), P6 (5.6), P7-P8
  (7.3-7.4), P9-P10 (5.7-5.8), P11-P12 (6.2-6.3), P13-P19 (8.3-8.9), P20 (10.3), P21 (11.3), P22 (5.9), P23 (11.4),
  P24-P27 (12.4-12.7), P28 (15.6), P29 (15.8), P30 (17.3), P31 (16.2), P32 (12.8), P33 (5.10).
- Added after the spec was completed: `Root.OpenRegular(path)`, an unbounded read-only open for callers that read a
  project file of any size after a `Stat` (the journal's pre-image copy and `Diff`). It opens once with
  `O_RDONLY|O_NONBLOCK|O_NOFOLLOW_ANY|O_CLOEXEC`, checks the type with `fstat` on that descriptor (`ErrNotRegular`
  otherwise) and clears `O_NONBLOCK` before returning the file, so a FIFO swapped in after the `Stat` cannot block the
  open. `OpenFile` still rejects `O_NONBLOCK` (Requirement 18.7). No requirement names it, so it has no register
  entry; `TestOpenRegularCases`, `TestOpenRegularBlockingCloexec`, the surface list and the symlink table cover it.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.2", "2.4", "3.10", "4.2", "4.3", "5.1", "15.3", "15.4", "15.9"] },
    { "id": 1, "tasks": ["3.4", "3.5", "3.6", "3.7", "3.8", "3.9", "3.11", "5.2", "15.7", "15.8", "15.10", "17.1", "18.1"] },
    { "id": 2, "tasks": ["5.3", "15.5", "15.6", "16.1", "16.2", "17.2", "17.3", "18.2"] },
    { "id": 3, "tasks": ["5.4", "5.5", "6.1", "7.2", "10.1", "11.1", "11.5", "12.1", "16.3"] },
    { "id": 4, "tasks": ["5.6", "5.7", "5.8", "5.9", "5.10", "6.2", "6.3", "6.4", "7.1", "8.1", "10.2", "10.3", "10.4", "11.2", "11.3", "11.6", "12.2", "12.3"] },
    { "id": 5, "tasks": ["7.3", "7.4", "7.5", "8.2", "8.3", "8.4", "8.5", "8.6", "8.7", "8.8", "8.9", "8.10", "11.4", "12.4", "12.5", "12.6", "12.7", "12.8"] },
    { "id": 6, "tasks": ["20.1", "20.2"] },
    { "id": 7, "tasks": ["20.3", "20.5"] },
    { "id": 8, "tasks": ["20.4"] }
  ]
}
```
