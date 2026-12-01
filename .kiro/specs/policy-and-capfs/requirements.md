# Requirements Document

## Introduction

This spec covers steps 1 and 2 of the build order in `.kiro/steering/structure.md`: initializing the Go module and
building the two lowest-layer packages of airlock.

- `internal/policy` (layer 0) is pure logic. It parses the host user's `permit.toml`, canonicalizes guest-supplied
  paths for matching, decides whether a filesystem operation is allowed in a phase, narrows a permit with a project's
  `airlock.toml`, exposes limits, MCP tool rules and symlink target rules, and embeds the default permit. It also
  exposes a read-only view of the egress configuration (CONNECT hosts, registry routes, provider routes, agents, MCP
  servers) and the package-output names, so that `journal`, `egress` and `cmd/airlock` never parse `permit.toml`
  themselves. The root `permit.toml` is a byte-identical copy of the embedded default.
- `internal/capfs` (layer 1) is the only code that touches project files on the host. It holds one root directory
  file descriptor, performs every operation with `*at` syscalls and `O_NOFOLLOW_ANY`, and provides a `SelfTest` that
  proves a symlink in a middle path component and a symlink swap race are both refused.

Both packages are verified with `go test -race ./internal/policy ./internal/capfs`, including `rapid` properties, fuzz
seeds, the `permit.toml` drift check, and mutation-discipline tests: every security rule has a test that fails when
the rule is removed or weakened.

Out of scope for this spec: the 9P server (`p9fs`), journal, quota and audit packages; loading permits from disk and
printing notices (`cmd/airlock`); enforcing egress rules at runtime (`egress`); and any guest code. Where a
requirement below hands a duty to a later component, that is stated.

## Glossary

- **Module**: The Go module defined by `go.mod` at the repository root.
- **Policy_Package**: The Go package `internal/policy`.
- **Capfs_Package**: The Go package `internal/capfs`.
- **Permit**: The in-memory value produced by parsing a `permit.toml` document. It holds per-phase path rules, canary
  settings, package-output tree names, egress entries (general and per-Phase Connect_Hosts, registries with their
  Registry_Routes, providers with their Provider_Routes, Agent_Names), MCP servers with tool allowlists, and Limits.
- **Connect_Host**: A host name to which the `egress` component may open a raw `CONNECT` tunnel. A Permit holds a
  general list that applies to both Phases and a list per Phase.
- **Registry_Route**: A `/pkg/*` route of a registry entry: the registry's name, a route prefix that starts with
  `/pkg/`, an `https` upstream URL, that URL's host, and an optional Credential_Reference. The `egress` component
  serves every Registry_Route as GET and HEAD only. One registry entry may own several Registry_Routes.
- **Provider_Route**: The Factotum route of a provider entry: the provider's name, a route prefix, an `https` upstream
  base URL, that URL's host, the HTTP header and optional scheme used to inject the credential, and a
  Credential_Reference.
- **Agent_Name**: The name of an AI coding agent (for example `claude` or `opencode`) that the Permit allows.
- **GitHub_Archive_Host**: Exactly `api.github.com` or exactly `codeload.github.com`. These are the only hosts under
  `github.com` that a Permit may name, and only as the upstream host of a Registry_Route.
- **Banned_GitHub_Host**: A host that equals `github.com` or ends with `.github.com`.
- **Zero_Permit**: The zero value of the Permit type.
- **Permit_Equal**: Two Permits are Permit_Equal when every field holds the same value, including Limits, MCP tool
  allowlists and Credential_References. List fields compare element by element in order. Map fields compare by key
  set and by value per key.
- **Permit_Parser**: The Policy_Package function that turns `permit.toml` bytes into a Permit.
- **Permit_Printer**: The Policy_Package function that turns a Permit into `permit.toml` bytes.
- **Valid_Permit_Document**: A byte string for which the Permit_Parser returns a Permit and a nil error, for example
  a `rapid`-generated document, the Default_Permit, the Root_Permit or a fuzz seed.
- **Key_Path**: The dot-joined chain of table and key names from the TOML document root down to a key, for example
  `egress.registries.extra`.
- **Default_Permit**: The file `internal/policy/default-permit.toml`, embedded in the Policy_Package binary.
- **Root_Permit**: The file `permit.toml` at the repository root.
- **Phase**: One of exactly two values, `pkg:install` or `agent:code`. The zero value of the Phase type is not a valid
  Phase.
- **Canonicalizer**: The Policy_Package function `Canonical`, which converts a slash-separated relative path into the
  form used for matching. Its output is used for matching only, never for filesystem access.
- **Canonical_Form**: The output of the Canonicalizer for a given input.
- **Path_Error**: An error returned by the Canonicalizer for an input it rejects.
- **Rejected_Rune**: A rune that is in Unicode general category Cc or Cf, has the Default_Ignorable_Code_Point
  property, or is a variation selector (U+FE00 to U+FE0F, U+E0100 to U+E01EF).
- **Case_Unstable_Rune**: A rune that is not a Rejected_Rune and whose full uppercase, full lowercase or full
  titlecase mapping has a different Canonical_Form transform from the rune itself. For the `golang.org/x/text`
  v0.44.0 tables (Unicode 17.0.0) the set is exactly U+0131 LATIN SMALL LETTER DOTLESS I.
- **Ypogegrammeni_Rune**: U+0345 COMBINING GREEK YPOGEGRAMMENI, or any rune whose canonical decomposition (NFD)
  contains U+0345, for example U+1FB3 `ᾳ`, U+1FBC `ᾼ`, U+1FB7 `ᾷ`, U+1FC3 `ῃ`, U+1FCC `ῌ`, U+1FF3 `ῳ`, U+1FFC `ῼ` and
  the other runes in U+1F80 to U+1FFC that decompose to it.
- **Pattern**: A path pattern in a Permit. It consists of Canonical_Form components, where a component may contain
  `*` or may be exactly `**`.
- **Deny_Pattern**: A Pattern listed in a Phase's deny rules.
- **Writable_Pattern**: A Pattern listed in a Phase's writable rules.
- **Covers**: A purely lexical relation. A Pattern covers a path when the Pattern matches the path's Canonical_Form or
  the Canonical_Form made of any leading run of the path's components. The filesystem is never consulted.
- **Op**: A filesystem operation kind passed to the Decider. Read-class Ops are `Lookup`, `Read` and `Readlink`.
  Write-class Ops are `Write`, `Create`, `Remove`, `Rename`, `Symlink` and `SetAttr`. `Link` and `Mknod` are also
  Ops. Any other value of the Op type is an undefined Op.
- **Verdict**: The result of the Decider: `Deny`, `Allow` or `Canary`. The zero value of the Verdict type is `Deny`.
- **Decider**: The Policy_Package function `Decide(phase, op, path)` evaluated against a Permit.
- **Protected_Path**: A path whose writes are always denied: any path covered by `.git`, plus any path registered with
  the `WithProtected` option (used when the active permit file lives inside the project).
- **Hidden_Path**: Any path covered by `.airlock`. Every Op on a Hidden_Path is denied.
- **Canary_Pattern**: A Pattern listed as a canary for a Phase, such as `.env` or `**/.env.*`.
- **Exact_Canary**: A Canary_Pattern that contains no `*` and no `**` component.
- **Canary_Action**: `kill` or `alert`, the reaction a later component takes when a canary is opened.
- **Canary_Content**: The decoy bytes served instead of a canary file: `# placeholder\n`.
- **Package_Output_Tree**: A directory whose last Canonical_Form component is one of the package-output names listed
  in the Permit (for example `node_modules`).
- **Outermost_Package_Output_Tree**: For a link path, the shortest Package_Output_Tree among the candidate
  directories. The candidates are the link's parent directory and every directory above it, up to the first
  component. The link path itself is excluded, so a symlink named `node_modules` is not its own Package_Output_Tree.
- **Symlink_Checker**: The Policy_Package function that decides whether a symlink with a given link path and target
  may be created.
- **Lexical_Resolution**: Joining the link path's parent directory and the target, then processing components left to
  right, where each `.` is dropped and each `..` removes the component before it. The resolution climbs above the
  project root when a `..` has no component left to remove. The filesystem is never consulted.
- **Collapsed_Target**: A symlink target with every `.` component removed. For example `./bin/cli.js` and
  `bin/./cli.js` both have the Collapsed_Target `bin/cli.js`.
- **Component_Descendant**: Path B is a Component_Descendant of directory A when B has more components than A and A's
  Canonical_Form components are a prefix of B's Canonical_Form components. A raw string prefix does not count.
- **MCP_Rules**: The Policy_Package functions that report whether an MCP server is defined and whether a tool on that
  server is allowlisted.
- **Limits**: Per-Phase numeric bounds defined in a Permit. There are exactly two: `write_budget_bytes` and
  `session_seconds`. Their ranges and per-Phase defaults are fixed in the design. VM sizing (CPU count, memory) is not
  a Limit; it belongs to `~/.config/airlock/setup.toml`, outside this spec.
- **Airlock_Toml**: The bytes of a project's `airlock.toml`. Untrusted input.
- **Narrower**: The Policy_Package function `Narrow(base Permit, airlockToml []byte)` that returns a Permit no more
  permissive than the base.
- **Credential_Reference**: A string naming where a secret comes from, of the form `keychain:airlock-<name>` with
  `<name>` matching `[a-z0-9-]{1,64}`, or `env:AIRLOCK_<NAME>` with `<NAME>` matching `[A-Z0-9_]{1,64}`.
- **Capfs_Root**: The Capfs_Package value that holds one open directory file descriptor for a project root and
  performs every file operation relative to it.
- **Root_Operation**: Any exported Capfs_Root method that takes a path argument.
- **Bounded_Read**: The Root_Operation that takes a path and a maximum size and returns the contents of a regular file
  no larger than that maximum.
- **ErrEscapes**: The Capfs_Package sentinel error for a path argument that is absolute or contains a `..` component.
- **ErrInvalidPath**: The Capfs_Package sentinel error for a path argument that is empty where a name is required, or
  contains an empty component, a `.` component, or a NUL byte.
- **ErrSymlink**: The Capfs_Package sentinel error for an operation refused because a path component is a symlink.
- **ErrFlags**: The Capfs_Package sentinel error for open flags outside the allowed set or with an invalid access
  mode.
- **ErrNotRegular**: The Capfs_Package sentinel error for a Bounded_Read whose final component exists but is not a
  regular file. A symlink gets ErrSymlink instead.
- **ErrTooLarge**: The Capfs_Package sentinel error for a Bounded_Read whose file holds more bytes than the maximum.
- **Self_Test**: The Capfs_Package function `SelfTest` that checks, on the running host, that confinement holds.
- **Swap_Race**: A concurrent attack in which a directory component of a path is repeatedly replaced by a symlink
  pointing outside the root, and back, while operations run.
- **Outside_Sentinel**: A file placed outside a test's Capfs_Root whose content and metadata a test checks are never
  read or changed through the Capfs_Root.
- **Security_Rule_Register**: A table that lists every security rule in this spec with an identifier, the test or
  tests that catch its removal, and the mutation used to confirm that. It is kept as Go tables in
  `internal/policy/mutation_register_test.go` and `internal/capfs/mutation_register_test.go`.
- **Mutation_Check**: Applying a recorded mutation that removes or inverts one security rule, running the named
  tests, observing at least one failure, then reverting the mutation.
- **Mutation_Command**: The single command required by Requirement 22 criterion 4:
  `python3 scripts/kiro-mutation-check.py`, a stdlib-only Python script.
- **Test_Suite**: All `_test.go` files, `rapid` properties and fuzz seed corpora in the Policy_Package and the
  Capfs_Package.
- **Import_Purity_Test**: The Test_Suite test required by Requirement 2 criterion 8.
- **Layering_Check**: The script `scripts/kiro-layering-check.py`, run as `python3 scripts/kiro-layering-check.py`.
- **Confinement_Check**: The script `scripts/kiro-confinement-check.py`, run as
  `python3 scripts/kiro-confinement-check.py`.
- **Secret_Scan_Script**: The script `scripts/kiro-secret-scan.py`. It checks only lines added since `HEAD` in tracked
  files and every line of untracked, non-ignored files.
- **Confinement_Violation**: In a non-test `.go` file that the Confinement_Check scans, either a line whose code
  matches one of the Confinement_Check's forbidden host-filesystem patterns (an `os` file call,
  `filepath.EvalSymlinks`, `filepath.Walk`, `filepath.WalkDir` or `O_NOFOLLOW`) without an `airlock:allow-host-fs`
  marker on that line or the line above, or, in a Policy_Package file, any occurrence of `airlock:allow-host-fs`.
  The Confinement_Check scans every line of every Policy_Package non-test file in the working tree, and only lines
  added since `HEAD` in the other in-scope files (the rest of `internal/` and `cmd/airlock/`). It does not scan
  `internal/capfs/` or `cmd/airlock-init/`.
- **Hook_Script_Tests**: The Python unittest suites matched by `scripts/test_*.py`.
- **Go_Env**: The environment `DEVELOPER_DIR=/Library/Developer/CommandLineTools` on an Apple Silicon macOS host.

## Requirements

### Requirement 1: Go module initialization

**User Story:** As the airlock developer, I want a pinned Go module at the repository root, so that the packages build
reproducibly and the existing Kiro hooks start checking Go code.

#### Acceptance Criteria

1. THE Module SHALL have a regular file named `go.mod` at the repository root. The file SHALL contain a `module`
   directive with the value exactly `airlock`, exactly one `go` directive with the value `1.27.4`, and no `toolchain`
   directive.
2. THE Module SHALL list exactly four requirements in `go.mod` that are not marked `// indirect`:
   `github.com/pelletier/go-toml/v2 v2.4.3`, `golang.org/x/sys v0.50.0`, `golang.org/x/text v0.44.0` and
   `pgregory.net/rapid v1.3.0`. It SHALL contain no `replace` directive and no `retract` directive.
3. THE Module SHALL have a regular file named `go.sum` at the repository root. When `go mod verify` runs in Go_Env, it
   SHALL exit with status 0.
4. WHEN `go build ./...` and `go list -m all` run in Go_Env with `-mod=readonly`, THE Module SHALL cause both commands
   to exit with status 0, and `go.mod` and `go.sum` SHALL be byte-identical before and after the commands.
5. WHEN `go mod tidy -diff` runs in Go_Env, THE Module SHALL cause the command to exit with status 0 and print
   nothing.
6. WHEN `go vet ./...` runs in Go_Env from the repository root, THE Module SHALL cause the command to exit with status
   0 and print nothing to stdout or stderr.
7. WHEN `gofmt -l` runs on whichever of the `cmd` and `internal` directories exist at the repository root, THE Module
   SHALL cause the command to exit with status 0 and print nothing to stdout or stderr.
8. WHEN `sh scripts/kiro-go-check.sh` runs from the repository root in Go_Env with `go` on `PATH`, THE Module SHALL
   cause the script to exit with status 0 and print nothing to stdout or stderr. The script SHALL also have run its
   `gofmt` and `go vet` checks, which requires criterion 1's `go.mod` to be present.

### Requirement 2: Package layering and purity

**User Story:** As the airlock developer, I want `policy` and `capfs` to stay at layers 0 and 1, so that policy logic
stays pure and all host file access stays in one place.

#### Acceptance Criteria

1. THE Policy_Package SHALL import no package whose import path begins with the Module path. This counts renamed, dot
   and blank (`_`) imports in both non-test and `_test.go` files, built for both `GOOS=darwin GOARCH=arm64` and
   `GOOS=linux GOARCH=arm64`.
2. THE Capfs_Package SHALL import no package whose import path begins with the Module path. This counts renamed, dot
   and blank (`_`) imports in both non-test and `_test.go` files, built for both `GOOS=darwin GOARCH=arm64` and
   `GOOS=linux GOARCH=arm64`.
3. WHEN the Layering_Check runs from the repository root under Go_Env, with `go.mod` present and the Policy_Package
   and the Capfs_Package both present, THE Layering_Check SHALL exit with status 0 and write zero bytes to standard
   output and to standard error.
4. THE Policy_Package non-test source files SHALL contain no import declaration of `os`, `os/exec`, `net`,
   `net/http`, `syscall`, `unsafe`, `io/ioutil`, `path/filepath` or any package whose import path begins with
   `golang.org/x/sys`. This counts renamed, dot and blank (`_`) imports, and files excluded by build constraints.
5. THE Policy_Package SHALL obtain the Default_Permit bytes through exactly one `//go:embed` directive, and that
   directive SHALL name only the file `default-permit.toml`.
6. WHEN the Confinement_Check runs from the repository root in a git working tree where every non-test `.go` file of
   the Policy_Package and the Capfs_Package is untracked or changed relative to `HEAD`, THE Confinement_Check SHALL
   exit with status 0 and write zero bytes to standard output and to standard error.
7. THE Policy_Package non-test source files SHALL contain the string `airlock:allow-host-fs` nowhere, including in
   comments and string literals.
8. THE Test_Suite SHALL include an Import_Purity_Test with three properties: it parses every non-test `.go` file in
   the Policy_Package directory, regardless of build constraints; it fails, and names the file and the import path,
   when any of those files imports a package listed in criterion 4; it fails when it finds zero non-test `.go` files
   to parse.
9. THE Layering_Check SHALL list `internal/policy` and `internal/capfs` with empty allowed-import sets, matching
   layers 0 and 1 of the package layering table in `.kiro/steering/structure.md`.
10. WHEN a Mutation_Check adds the import `_ "os"` to one Policy_Package non-test source file, THE Import_Purity_Test
    SHALL fail, and SHALL pass again after the mutation is reverted.
11. IF a non-test source file of the Policy_Package or the Capfs_Package imports a package of the Module, THEN THE
    Layering_Check SHALL exit with status 1 and write to standard error a line that names the importing package and
    the imported package.
12. IF a non-test `.go` file that the Confinement_Check scans contains a Confinement_Violation, THEN THE
    Confinement_Check SHALL exit with a non-zero status. For a Policy_Package file this SHALL hold whether the file is
    untracked, changed relative to `HEAD`, or committed and unchanged since `HEAD`, and on any line. For any other
    scanned file it SHALL hold when the violation is on a line added since `HEAD` (including every line of an
    untracked file); a committed and unchanged line outside the Policy_Package is out of scope, as stated in
    `.kiro/steering/security-invariants.md`.

### Requirement 3: Strict permit parsing

**User Story:** As the host user, I want my `permit.toml` parsed strictly, so that a typo or an unsupported setting
is reported instead of silently weakening the policy.

#### Acceptance Criteria

1. WHEN the Permit_Parser receives a document that is valid UTF-8, valid TOML, at most 1,048,576 bytes long, and meets
   every other constraint in this requirement, THE Permit_Parser SHALL return a Permit holding the rules, canary
   settings, package-output names, egress entries, MCP servers and Limits that the document defines, and a nil error.
2. WHEN the Permit_Parser receives the same document bytes twice, THE Permit_Parser SHALL return two Permits that
   compare equal, or two errors with identical text.
3. IF the document contains a key that the permit schema does not define, at any nesting level including inside phase
   tables, MCP server entries and Limits tables, THEN THE Permit_Parser SHALL return an error whose text contains the
   key's Key_Path, and return no Permit.
4. IF the document is longer than 1,048,576 bytes, THEN THE Permit_Parser SHALL return an error and return no Permit,
   whatever the document contains. A document of exactly 1,048,576 bytes that meets every other constraint SHALL be
   accepted.
5. IF the document contains a byte sequence that is not valid UTF-8, or is not valid TOML (including a key or table
   defined twice), THEN THE Permit_Parser SHALL return an error and return no Permit.
6. IF the document defines rules for a phase name other than exactly `pkg:install` or `agent:code`, compared
   byte-for-byte and case-sensitively (so `PKG:INSTALL` and `pkg:install ` are rejected), THEN THE Permit_Parser SHALL
   return an error whose text contains the phase name, and return no Permit.
7. IF the document sets a Canary_Action to any value other than the exact lowercase strings `kill` or `alert`,
   including an empty string, `Kill` or a non-string value, THEN THE Permit_Parser SHALL return an error and return no
   Permit.
8. IF a Pattern in the document is empty, contains a component that the Canonicalizer rejects with a Path_Error,
   contains a component in which `**` appears together with any other character (for example `a**` or `**b`), or
   contains any of the characters `?`, `[`, `]`, `{`, `}`, THEN THE Permit_Parser SHALL return an error whose text
   contains the Pattern and for which `errors.Is(err, policy.ErrInvalidPermit)` is true. The Pattern comes from the
   trusted permit, so echoing it is allowed; the Path_Error text it wraps never contains the Pattern's raw path text
   (Requirement 5 criterion 17).
9. IF a package-output name in the document is empty, contains `/`, or is not accepted by the Canonicalizer as a
   single component, THEN THE Permit_Parser SHALL return an error and return no Permit.
10. IF an MCP server entry has a URL that does not parse as an absolute URL with scheme `https` and a non-empty host,
    or has a name that does not match `^[a-z0-9][a-z0-9-]{0,62}$`, or has a name byte-identical to the name of another
    MCP server entry in the same document, or has a tool allowlist with an empty tool name or the same tool name twice,
    THEN THE Permit_Parser SHALL return an error and return no Permit.
11. IF a host in the document is empty, is longer than 253 bytes, contains an uppercase letter, ends with `.`, is an
    IP address literal, or contains a dot-separated label that does not match `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`,
    THEN THE Permit_Parser SHALL return an error and return no Permit. This applies to every Connect_Host (general and
    per-Phase) and to the host of every Registry_Route upstream URL, Provider_Route upstream URL and MCP server URL.
12. IF a Connect_Host, the host of a Provider_Route upstream URL, or the host of an MCP server URL is a
    Banned_GitHub_Host, or the host of a Registry_Route upstream URL is a Banned_GitHub_Host that is not a
    GitHub_Archive_Host, THEN THE Permit_Parser SHALL return an error that names the field and the host, and return no
    Permit. As a result `github.com` itself is rejected in every host position, and `api.github.com` and
    `codeload.github.com` are accepted only as Registry_Route upstream hosts.
13. IF a credential field holds a value that is not a Credential_Reference (for example a raw key, an empty string, a
    bare `keychain:` or `env:` prefix, or a name without the `airlock-` or `AIRLOCK_` prefix), THEN THE Permit_Parser
    SHALL return an error whose text names the credential field, whose text (including the text of every error
    reachable through `errors.Unwrap`) does not contain the field's value, and SHALL return no Permit.
14. IF a Limits value has a TOML type other than integer, or is below the minimum or above the maximum (both
    inclusive) that the design defines for that limit, THEN THE Permit_Parser SHALL return an error whose text names
    the limit, and return no Permit.
15. IF a key that the permit schema defines holds a value of a different TOML type than the schema specifies (for
    example a string where an array of Patterns is expected, or a table where a string is expected), THEN THE
    Permit_Parser SHALL return an error whose text contains the key's Key_Path, and return no Permit.
16. WHEN the Permit_Parser parses a document that contains Credential_References, THE Permit_Parser SHALL return the
    same result whether or not the referenced Keychain items or `AIRLOCK_*` environment variables exist. The
    Permit_Parser reads no file, environment variable or Keychain item.
17. WHEN the Permit_Parser returns an error for any reason in this requirement, THE Permit_Parser SHALL return an
    error for which `errors.Is(err, policy.ErrInvalidPermit)` is true, together with the zero Permit value. No
    partially populated Permit is returned.
18. IF a registry entry has a name that does not match `^[a-z0-9][a-z0-9-]{0,62}$` or repeats another registry's
    name, has no Registry_Route, or has a Registry_Route whose prefix does not start with `/pkg/`, does not end with
    `/`, contains an empty, `.` or `..` segment, contains a byte outside `[a-z0-9._/-]`, or equals the prefix of any
    other Registry_Route or Provider_Route in the document, or whose upstream URL is not an absolute `https` URL with a
    non-empty host and no user information, query or fragment, THEN THE Permit_Parser SHALL return an error and
    return no Permit.
19. IF a provider entry has a name that does not match `^[a-z0-9][a-z0-9-]{0,62}$` or repeats another provider's
    name; or a route prefix that does not start and end with `/`, starts with `/pkg/` or `/mcp/`, contains an empty,
    `.` or `..` segment, contains a byte outside `[a-z0-9._/-]`, or equals the prefix of any other route in the
    document; or an upstream base URL that is not an absolute `https` URL with a non-empty host and no user
    information, query or fragment; or an auth header that does not match `^[a-z][a-z0-9-]{0,63}$`; or an auth scheme
    that is neither empty nor matches `^[A-Za-z][A-Za-z0-9-]{0,31}$`; or no credential, THEN THE Permit_Parser SHALL
    return an error and return no Permit.
20. IF an Agent_Name is empty, does not match `^[a-z0-9][a-z0-9-]{0,62}$`, or appears twice, THEN THE Permit_Parser
    SHALL return an error and return no Permit.

### Requirement 4: Permit printing and round trip

**User Story:** As the airlock developer, I want to print a Permit back to TOML, so that the parser can be checked
with a round-trip property and tools such as `airlock policy check` can show the effective permit.

#### Acceptance Criteria

1. WHEN the Permit_Printer receives a Permit returned by the Permit_Parser with a nil error, THE Permit_Printer SHALL
   return a nil error and UTF-8 TOML bytes, no longer than 1,048,576 bytes, for which the Permit_Parser returns a
   Permit and a nil error.
2. WHEN the Permit_Parser parses the bytes the Permit_Printer returned for a Permit P, where P was returned by the
   Permit_Parser with a nil error, THE Permit_Parser SHALL return a Permit that is Permit_Equal to P.
3. WHEN a Valid_Permit_Document is parsed to a Permit P1, P1 is printed by the Permit_Printer, and the printed bytes
   are parsed to a Permit P2, THE Policy_Package SHALL produce a P2 that is Permit_Equal to P1.
4. WHEN the Permit_Printer receives the Permit parsed from the Default_Permit, THE Permit_Printer SHALL return a nil
   error and bytes that the Permit_Parser parses, with a nil error, to a Permit that is Permit_Equal to the Permit
   parsed from the Default_Permit.
5. WHEN the Permit_Printer receives Permit_Equal Permits on separate calls, including a Permit P and the Permit
   obtained by parsing the Permit_Printer output for P, THE Permit_Printer SHALL return byte-identical output on every
   call.
6. THE Test_Suite SHALL include `rapid` properties for criteria 2, 3 and 5 that pass under
   `go test -race ./internal/policy -rapid.checks=1000` in Go_Env. Across one run, their generators SHALL produce
   inputs that include rules for both Phases, both Canary_Actions, Exact_Canary and wildcard Canary_Patterns,
   package-output names, general and per-Phase Connect_Hosts, registries with one or more Registry_Routes (including
   GitHub_Archive_Host upstreams), providers, Agent_Names, MCP servers with non-empty and empty tool allowlists, both
   Credential_Reference forms, and Limits.
7. IF the Permit_Printer receives a Permit whose printed form the Permit_Parser would reject under Requirement 3 (for
   example, a rule keyed by the zero-value Phase or an undefined Canary_Action), THEN THE Permit_Printer SHALL return
   a non-nil error for which `errors.Is(err, policy.ErrInvalidPermit)` is true and SHALL return no bytes.

### Requirement 5: Canonical path normalization

**User Story:** As the airlock developer, I want one canonical form for guest-supplied paths, so that case, Unicode
normalization and invisible characters cannot make a denied path look different from its rule.

#### Acceptance Criteria

1. WHEN the Canonicalizer receives a slash-separated relative path whose components are all accepted, THE
   Canonicalizer SHALL return a nil error and a Canonical_Form with the same number of components, joined by single
   `/` characters, in which component i equals `NFC(toCasefold(NFD(c)))` for input component c at position i.
   `toCasefold` is Unicode full case folding: the status C and F mappings, with status T excluded. Only `/` (U+002F)
   separates components. Every other accepted rune, including `\` (U+005C), is an ordinary character within a
   component.
2. WHEN the Canonicalizer receives the empty string, THE Canonicalizer SHALL return the empty string and a nil error.
   The empty string denotes the project root.
3. IF the input starts with `/`, including the input `/` alone, THEN THE Canonicalizer SHALL return a Path_Error.
4. IF any component of the input equals `..`, before or after the transformation in criterion 1, THEN THE
   Canonicalizer SHALL return a Path_Error.
5. IF any component of the input is empty or equals `.`, before or after the transformation in criterion 1, THEN THE
   Canonicalizer SHALL return a Path_Error. Inputs with a trailing `/` or with `//` contain an empty component, so
   this criterion covers them.
6. IF the input contains a Rejected_Rune at any position, THEN THE Canonicalizer SHALL return a Path_Error. This
   includes NUL (U+0000), other Cc runes such as U+0009, U+007F and U+0085, Cf runes such as U+200B, U+200D, U+202E
   and U+FEFF, and every variation selector.
7. IF the input is not valid UTF-8, including encoded surrogate halves, overlong encodings and truncated sequences,
   THEN THE Canonicalizer SHALL return a Path_Error.
8. IF the input is longer than 4,096 bytes, or any input component is longer than 255 bytes, THEN THE Canonicalizer
   SHALL return a Path_Error. An input of exactly 4,096 bytes whose components are each at most 255 bytes, and which
   is otherwise accepted, SHALL NOT be rejected under this criterion.
9. WHEN the Canonicalizer returns a Path_Error, THE Canonicalizer SHALL return an empty string and an error `err` for
   which `errors.Is(err, policy.ErrBadPath)` is true.
10. FOR ALL inputs the Canonicalizer accepts, applying the Canonicalizer to its own output SHALL return the same output
    and a nil error (idempotence property).
11. FOR ALL inputs the Canonicalizer accepts, every variant that the Canonicalizer also accepts SHALL produce the same
    Canonical_Form as the input. A variant here is the input after any one of these Unicode mappings, or any chained
    sequence of them: full uppercase, full lowercase, full titlecase, NFC, NFD. Criteria 15 and 16 exist so that this
    holds for chained sequences too.
12. FOR ALL inputs the Canonicalizer accepts, the Canonical_Form SHALL contain no Rejected_Rune, no
    Case_Unstable_Rune, no Ypogegrammeni_Rune, no `..` component, no `.` component, no empty component and no leading
    `/`, and SHALL be valid UTF-8 in NFC.
13. IF the transformation in criterion 1 produces a Canonical_Form longer than 4,096 bytes, or a component longer than
    255 bytes, THEN THE Canonicalizer SHALL return a Path_Error. Full case folding can make a string longer, for
    example `ß` becomes `ss`.
14. FOR ALL byte strings of length 0 to 8,192 bytes, THE Canonicalizer SHALL return without panicking. It SHALL return
    exactly one of two results: a nil error with a Canonical_Form, or a Path_Error with an empty string. Repeated
    calls with the same input SHALL return the same result (totality and determinism property).
15. IF the input contains a Case_Unstable_Rune at any position, THEN THE Canonicalizer SHALL return a Path_Error. The
    set SHALL be a precomputed table in the Policy_Package, and the Test_Suite SHALL include an exhaustive test over
    every Unicode scalar value that recomputes the set from the `golang.org/x/text` tables and fails, printing the
    replacement table, on any difference.
16. IF the input contains a Ypogegrammeni_Rune at any position, THEN THE Canonicalizer SHALL return a Path_Error. For
    example, `ᾼ͂` (U+1FBC U+0342) is rejected, because its Canonical_Form would be `ᾶι` while its uppercase `ΑΙ͂`
    canonicalizes to `αῖ`. The set SHALL be a precomputed table checked by an exhaustive test, as in criterion 15.
17. WHEN the Canonicalizer returns a Path_Error, THE error text SHALL NOT contain the input path or any of its
    components, except a component that is exactly `.` or `..`. It SHALL identify the problem only by rune value
    (in `U+XXXX` form), byte offset, component index and byte length.

### Requirement 6: Pattern matching

**User Story:** As the host user, I want simple, predictable patterns in my permit, so that I can tell exactly which
paths a rule covers.

#### Acceptance Criteria

1. WHEN the Policy_Package matches a path against a Pattern, THE Policy_Package SHALL compare the path's
   Canonical_Form with the Pattern's Canonical_Form one component at a time, anchored at the project root. The Pattern
   matches only if every Pattern component consumes path components under criteria 2 and 3 and no path components are
   left over. A Pattern component without `*` matches a path component only when the two are byte-identical. For
   example, Pattern `.env` matches `.env` and does not match `a/.env` or `.env/x`. Pattern `src/a` does not match
   `src`.
2. WHEN a Pattern component contains one or more `*` and is not exactly `**`, THE Policy_Package SHALL match it
   against exactly one path component. Each `*` matches zero or more characters of that component, a leading `.` is
   one of those characters, and a `*` never matches `/`. For example, `*.js` matches `a.js` and `.js`, and does not
   match `a/b.js`. `.env.*` matches `.env.` and `.env.local`, and does not match `.env`. `*` matches `.git` and does
   not match `a/b`.
3. WHEN a Pattern component is exactly `**`, THE Policy_Package SHALL let that component match zero or more whole path
   components at the position where it appears (first, middle or last). For example, `**/.env.*` matches `.env.local`
   and `a/b/.env.local`. `a/**/b` matches `a/b` and `a/x/y/b`. `a/**` matches `a` and `a/x/y`. A Pattern with two or
   more `**` components matches when at least one assignment of path components to those `**` components satisfies
   criteria 1 to 3.
4. THE Policy_Package SHALL report that a Pattern Covers a path if and only if the Pattern matches the path's
   Canonical_Form or the Canonical_Form made of any leading run of the path's components. The Policy_Package SHALL
   decide this from the path text alone, without reading the filesystem. For example, `node_modules` Covers
   `node_modules` and `node_modules/x/y.js`, and does not Cover `a/node_modules`. `.git` Covers
   `.git/hooks/pre-commit`.
5. THE Policy_Package SHALL return the same match result and the same Covers result for every path variant that the
   Canonicalizer accepts and that differs from another variant only in letter case or in Unicode normalization form
   (at least NFC and NFD). A `rapid` property test SHALL check this with at least 1,000 generated Pattern and path
   pairs per run, including paths with non-ASCII letters that have case or normalization variants.
6. IF the Canonicalizer returns a Path_Error for the path being matched, THEN THE Policy_Package SHALL return that
   Path_Error, wrapped so that `errors.Is` finds it, instead of a match or Covers result. A caller must not be able to
   mistake the error for "no match".
7. THE Policy_Package SHALL finish matching any Pattern of up to 64 components, with up to 16 `**` components and up
   to 16 `*` per component, against any already-canonical path of up to 4,096 bytes in at most 10 ms on the Go_Env
   host. The bound covers the matcher only, not the Canonicalizer. A test SHALL check this with adversarial inputs
   such as `**/**/…/a*a*a*…b` against a long path made of `a` characters, timing the internal match and Covers
   functions on input canonicalized before the timer starts, so the bound also holds under `-race`.

### Requirement 7: Phases, canary actions and canary content

**User Story:** As the host user, I want only the two defined phases to exist and canaries to react predictably, so
that a mistyped or forged phase never gets a more permissive treatment.

#### Acceptance Criteria

1. WHEN the phase parser receives a string whose bytes are exactly `pkg:install` or exactly `agent:code`, THE
   Policy_Package SHALL return the matching Phase and a nil error.
2. IF the phase parser receives any other string, THEN THE Policy_Package SHALL return the zero Phase and an error for
   which `errors.Is(err, policy.ErrUnknownPhase)` is true. This applies to the empty string, a case variant (such as
   `PKG:install`), a valid name with leading or trailing whitespace or a trailing NUL byte, a Unicode lookalike or
   differently normalized form of a valid name, and a prefix or extension of a valid name (such as `pkg` or
   `agent:code:x`).
3. WHEN the Canary_Action is requested for `pkg:install` from a Permit that sets no Canary_Action for `pkg:install`
   (including the Zero_Permit), THE Policy_Package SHALL report `kill`.
4. WHEN the Canary_Action is requested for `agent:code` from a Permit that sets no Canary_Action for `agent:code`
   (including the Zero_Permit), THE Policy_Package SHALL report `alert`.
5. WHEN the Canary_Action is requested for a valid Phase from a Permit that sets a Canary_Action for that Phase, THE
   Policy_Package SHALL report the set value. Each of `kill` and `alert` SHALL be accepted for each Phase, and the
   value set for one Phase SHALL NOT change the value reported for the other Phase.
6. IF the Canary_Action is requested for a Phase value that is not one of the two valid Phases, including the zero
   Phase and any out-of-range value of the Phase type, THEN THE Policy_Package SHALL report `kill`, whatever
   Canary_Actions the Permit sets.
7. THE Policy_Package SHALL define Canary_Content as exactly the 14 bytes `# placeholder\n`, ending in a single
   line-feed byte (0x0A) with no carriage return. The same bytes SHALL be used for every Phase and every
   Canary_Pattern.
8. IF a caller modifies a byte sequence that the Policy_Package returned as Canary_Content, THEN THE Policy_Package
   SHALL still return exactly `# placeholder\n` as Canary_Content on every later request.
9. WHEN the Exact_Canary list is requested for a valid Phase, THE Policy_Package SHALL return the Canonical_Form of
   every Exact_Canary for that Phase, so that a later component can plant them even when the files are absent. The
   list SHALL contain each Canonical_Form at most once (for example, `.ENV` and `.env` produce one entry), SHALL
   contain no Canary_Pattern with a `*` or `**` component, and SHALL come back with the same entries in the same order
   on every request against the same Permit.
10. WHEN the Exact_Canary list is requested for a valid Phase that has no Exact_Canary, THE Policy_Package SHALL
    return an empty list.
11. IF the Exact_Canary list is requested for a Phase value that is not one of the two valid Phases, including the
    zero Phase, THEN THE Policy_Package SHALL return an empty list.

### Requirement 8: Built-in protections

**User Story:** As the host user, I want `.git`, the active permit file and `.airlock` protected regardless of what
any permit says, so that a guest can never plant hooks, rewrite my policy or see airlock's own state.

#### Acceptance Criteria

1. FOR ALL Permits (including the Default_Permit and a Permit with no path rules), both Phases, every write-class Op
   and every path whose Canonical_Form is covered by `.git`, THE Decider SHALL return `Deny`. This covers the path
   `.git` itself, every descendant such as `.git/hooks/pre-commit`, and every case or Unicode normalization variant
   such as `.GIT/config` or `.Git/HOOKS/post-checkout`.
2. FOR ALL Permits, both Phases, every Op (read-class, write-class, `Link` and `Mknod`) and every path whose
   Canonical_Form is covered by `.airlock`, THE Decider SHALL return `Deny`. This covers the path `.airlock` itself,
   every descendant, and every case or Unicode normalization variant such as `.AIRLOCK/state`.
3. WHERE a Decider is built with one or more `WithProtected(path)` options, THE Decider SHALL return `Deny` for every
   write-class Op, in both Phases, on every path whose Canonical_Form is covered by the Canonical_Form of any
   registered path. This includes case and Unicode normalization variants of the registered path.
4. IF any path given to `WithProtected` is rejected by the Canonicalizer, THEN THE Policy_Package SHALL return an error
   for which `errors.Is(err, policy.ErrBadPath)` is true and SHALL return no Decider, even when every other option is
   valid.
5. FOR ALL Permits, both Phases and all paths (including the empty string and paths covered by a Writable_Pattern of
   the Phase), THE Decider SHALL return `Deny` for the `Link` Op and for the `Mknod` Op.
6. FOR ALL Permits (including a Permit whose Writable_Patterns include `**`) and both Phases, THE Decider SHALL return
   `Deny` for every write-class Op on the project root path (the empty string).
7. IF a Permit has a Writable_Pattern, a Deny_Pattern or a Canary_Pattern for either Phase that covers a
   Protected_Path or a Hidden_Path (for example `**`, `.git/**`, `.git/hooks/*` or `.airlock`), THEN THE Decider SHALL
   still return the Verdicts that criteria 1, 2 and 3 of this requirement require for those paths.
8. IF the first component of a path's Canonical_Form starts with `.git` or `.airlock` but is not exactly `.git` or
   `.airlock` (for example `.gitignore`, `.gitattributes`, `.github/workflows/ci.yml` or `.airlock-old`), and the path
   is not covered by a path registered with `WithProtected`, THEN THE Decider SHALL NOT apply criteria 1 and 2 to that
   path and SHALL return the Verdict produced by the remaining rules of Requirement 10, criterion 6.
9. WHEN a Decider is built from a Permit with `WithProtected` options, THE Decider SHALL return, for every Phase, Op
   and path not covered by any registered path, the same Verdict as a Decider built from the same Permit without those
   options.

### Requirement 9: Canary decisions

**User Story:** As the host user, I want reads of secret-looking files to get a decoy and writes to them refused, so
that real secrets never leave the host and the attempt is visible.

#### Acceptance Criteria

1. WHEN the Decider receives a valid Phase, a read-class Op (`Lookup`, `Read` or `Readlink`) and a path that the
   Canonicalizer accepts, that a Canary_Pattern of that Phase Covers, and that is not a Hidden_Path, THE Decider SHALL
   return `Canary`.
2. WHEN the Decider receives a valid Phase, a write-class Op (`Write`, `Create`, `Remove`, `Rename`, `Symlink` or
   `SetAttr`), the `Link` Op or the `Mknod` Op, and a path that a Canary_Pattern of that Phase Covers, THE Decider
   SHALL return `Deny`.
3. WHEN a Canary_Pattern of the Phase Covers a path that a Writable_Pattern or a Deny_Pattern of the same Phase also
   Covers, THE Decider SHALL return the Verdict that criteria 1 and 2 give for that Op: `Canary` for a read-class Op
   on a path that is not a Hidden_Path, and `Deny` for every other Op.
4. FOR ALL Permits, valid Phases, Ops and paths that a Canary_Pattern of that Phase Covers, the Decider SHALL never
   return `Allow`, and SHALL return `Canary` only when the Op is read-class (property test).
5. WHEN a path is Covered by a Canary_Pattern of one Phase and by no Canary_Pattern of the Phase passed to the
   Decider, THE Decider SHALL return the same Verdict it returns for the same Phase, Op and path under the same Permit
   with every Canary_Pattern removed.
6. FOR ALL Permits, valid Phases and Ops, and every path that a Canary_Pattern of that Phase Covers, the Decider SHALL
   return the same Verdict for every variant of the path that differs only in letter case or in Unicode normalization
   form (NFC or NFD) and that the Canonicalizer accepts (property test).

### Requirement 10: General decision rules

**User Story:** As the host user, I want every filesystem decision to follow one fixed precedence and fail closed, so
that anything unexpected is denied.

#### Acceptance Criteria

1. THE Decider SHALL return exactly one of `Deny`, `Allow` or `Canary` for every call, without panicking, for any
   Phase value, any Op value and any path string. This includes the empty string, invalid UTF-8, and paths longer
   than 4,096 bytes.
2. THE Policy_Package SHALL define the zero value of the Verdict type as `Deny`.
3. IF the Phase is not a valid Phase, including the zero value of the Phase type, THEN THE Decider SHALL return `Deny`
   for every Op and path.
4. IF the Op is an undefined Op, including the zero value of the Op type, THEN THE Decider SHALL return `Deny` for
   every Phase and path.
5. IF the Canonicalizer returns a Path_Error for the path, THEN THE Decider SHALL return `Deny` and SHALL NOT match the
   uncanonicalized path against any Pattern.
6. WHEN the Phase is valid, the Op is defined and the Canonicalizer accepts the path, THE Decider SHALL match only the
   path's Canonical_Form. It SHALL apply the following rules in this order and return the Verdict of the first rule
   that applies:
   - (a) the path is a Hidden_Path: `Deny`;
   - (b) the Op is `Link` or `Mknod`: `Deny`;
   - (c) the Op is write-class and the path is a Protected_Path or the project root (the empty string): `Deny`;
   - (d) a Canary_Pattern of the Phase covers the path: `Canary` for a read-class Op, `Deny` for a write-class Op;
   - (e) a Deny_Pattern of the Phase covers the path: `Deny` for every Op;
   - (f) the Op is write-class and a Writable_Pattern of the Phase covers the path: `Allow`;
   - (g) the Op is read-class: `Allow`;
   - (h) otherwise: `Deny`.
7. WHEN a write-class Op targets a path that no Writable_Pattern of the Phase covers, THE Decider SHALL return `Deny`.
   This holds even when a Writable_Pattern of the other Phase covers that path.
8. FOR ALL Permits, Phases, Ops and paths, the Decider SHALL return the same Verdict each time it is called with the
   same arguments, whatever other Decider calls run in between. Two Deciders built from equal Permits with the same
   options SHALL also return the same Verdict for the same arguments (determinism property).
9. WHILE at least 8 goroutines call the same Decider concurrently, each making at least 1,000 calls, THE Decider SHALL
   return for every call the Verdict that a sequential call with the same arguments returns. `go test -race` under
   Go_Env SHALL report no data race.
10. FOR ALL Permits, Phases, Ops and paths the Canonicalizer accepts, the Decider SHALL return the same Verdict for
    every variant of the path that differs only in letter case or in Unicode normalization form (NFC or NFD).
11. WHEN a Deny_Pattern of the Phase and a Writable_Pattern of the Phase both cover a path, THE Decider SHALL return
    `Deny` for every Op on that path.

### Requirement 11: Symlink target rules

**User Story:** As the host user, I want symlinks created by package managers kept inside the project, so that a
planted link cannot point host tools at files outside it.

#### Acceptance Criteria

1. IF the symlink target is empty, is longer than 4,095 bytes, is not valid UTF-8, starts with `/`, contains a NUL
   byte, contains a Rejected_Rune, has an empty component (including one produced by a trailing `/` or by `//`), has
   a component other than `.` and `..` that the Canonicalizer rejects as a single component, or has an empty
   Collapsed_Target (for example `.` or `./.`), THEN THE Symlink_Checker SHALL reject the symlink. A `.` component is
   not a reason to reject: the Symlink_Checker SHALL evaluate the Collapsed_Target, so `./bin/cli.js` is checked as
   `bin/cli.js`. The Symlink_Checker only validates; the target string a later component stores is unchanged.
2. IF the Canonicalizer returns a Path_Error for the link path, THEN THE Symlink_Checker SHALL reject the symlink.
3. WHEN the target has no `..` component and neither criterion 1 nor criterion 2 rejects the symlink, THE
   Symlink_Checker SHALL accept the symlink, whether or not the link path has an Outermost_Package_Output_Tree.
4. IF the target has at least one `..` component and the link path has no Outermost_Package_Output_Tree, THEN THE
   Symlink_Checker SHALL reject the symlink. This includes every case where the Permit lists no package-output names.
5. IF the target has at least one `..` component and Lexical_Resolution of the target against the link path's parent
   directory either climbs above the project root or produces a path that is neither the link path's
   Outermost_Package_Output_Tree nor a Component_Descendant of it, THEN THE Symlink_Checker SHALL reject the symlink.
   Paths are compared using Canonical_Form components. For example, with link path `node_modules/a/l`, the target
   `../b` is accepted, while `../../src/x` and `../../../x` are rejected.
6. THE Symlink_Checker SHALL treat a directory component as a package-output name only when that component's
   Canonical_Form equals the Canonical_Form of a package-output name listed in the Permit. Case-folded and NFC/NFD
   variants of a listed name (for example `Node_Modules`) are therefore treated as the same name. A component that
   only contains a listed name (for example `node_modules2` or `my_node_modules`) is not a package-output name.
7. FOR ALL link paths and targets the Symlink_Checker accepts, including targets with `.` components, the
   Lexical_Resolution of the target against the link path's parent directory SHALL lie inside the project root, and
   SHALL equal the Lexical_Resolution of the Collapsed_Target. When the target has a `..` component, that resolution
   SHALL equal the link path's Outermost_Package_Output_Tree or be a Component_Descendant of it (containment
   property). This property SHALL be checked by a `rapid` property run with at least 1,000 checks and by the
   `FuzzSymlinkTargetOK` fuzz target with seeds under `testdata/fuzz/`.
8. WHEN the Symlink_Checker rejects a symlink, THE Symlink_Checker SHALL return a non-nil error. WHEN the
   Symlink_Checker accepts a symlink, THE Symlink_Checker SHALL return a nil error.
9. THE Symlink_Checker SHALL decide using only the link path, the target and the Permit's package-output names,
   without reading the filesystem. Identical inputs SHALL always produce the identical accept or reject result,
   whether or not the target or the link path exists on disk.
10. IF the target has at least one `..` component and every candidate directory of the link path (its parent
    directory and every directory above it) ends in a component whose Canonical_Form equals no package-output name
    listed in the Permit, including a near-match component such as `node_modules2`, `my_node_modules` or a name that
    is not listed in the Permit, THEN THE Symlink_Checker SHALL treat the link path as having no
    Outermost_Package_Output_Tree and reject the symlink under criterion 4. For example, with only `node_modules`
    listed, link path `my_node_modules/a/l` with target `../b` is rejected.
11. IF the target has at least one `..` component and the link path has an Outermost_Package_Output_Tree, THEN THE
    Symlink_Checker SHALL apply criterion 5 against that Outermost_Package_Output_Tree only, and SHALL NOT use a
    candidate directory that ends in a near-match component as an Outermost_Package_Output_Tree. For example, with
    only `node_modules` listed, link path `my_node_modules/node_modules/a/l` with target `../../b` resolves to
    `my_node_modules/b`, which is outside the Outermost_Package_Output_Tree `my_node_modules/node_modules`, so the
    symlink is rejected.
12. IF the target has at least one `..` component and Lexical_Resolution leaves the Outermost_Package_Output_Tree,
    THEN THE Symlink_Checker SHALL reject the symlink even when the resolution is another directory inside the
    project. This includes pnpm workspace links such as link path `node_modules/@scope/pkg` with target
    `../../packages/pkg`, which this spec rejects.

### Requirement 12: MCP tool rules

**User Story:** As the host user, I want an agent to reach only the MCP tools I listed by exact name, so that a
look-alike name cannot reach a tool I did not approve.

#### Acceptance Criteria

1. WHEN the MCP_Rules receive a server name that equals, byte for byte, the name of an MCP server in the Permit, THE
   MCP_Rules SHALL report the server as defined and return that server's configuration, holding its URL, tool
   allowlist and optional Credential_Reference exactly as the Permit_Parser parsed them.
2. IF the MCP_Rules receive a server name that equals no MCP server name in the Permit byte for byte, THEN THE
   MCP_Rules SHALL report the server as undefined and return no configuration. This covers the empty string, a name
   that differs only in letter case, Unicode normalization form, leading or trailing whitespace or a trailing NUL
   byte, and every name looked up in a Permit that has no MCP servers, including the Zero_Permit.
3. WHEN the MCP_Rules receive a server name and a tool name, THE MCP_Rules SHALL report the tool as allowed only if
   all of these hold: the tool name is non-empty, the server is defined under criterion 1, and that same server's tool
   allowlist contains a string equal, byte for byte, to the tool name. In every other case, including a tool name
   allowlisted only on a different server, THE MCP_Rules SHALL report the tool as not allowed.
4. THE MCP_Rules SHALL compare server names and tool names byte for byte. They SHALL NOT apply case folding, Unicode
   normalization, whitespace trimming or prefix and suffix matching, and SHALL NOT treat `*`, `**` or `?` as
   wildcards. For example, `Search` does not match an allowlist entry `search`, the NFD form of `café` does not match
   its NFC form, `search ` does not match `search`, and the allowlist entry `*` matches only a tool named exactly `*`.
5. WHERE an MCP server entry has an empty or missing tool allowlist, THE MCP_Rules SHALL report every tool name on
   that server as not allowed, including the empty string and `*`.
6. FOR ALL Permits and all server and tool names of 0 to 65,536 bytes, including invalid UTF-8, NUL and control bytes,
   THE MCP_Rules SHALL return a result without panicking, SHALL report a tool as allowed only when criterion 3 holds,
   and SHALL return the same result each time they are called with the same Permit and inputs.
7. IF a caller modifies a configuration or tool allowlist returned by the MCP_Rules, THEN THE MCP_Rules SHALL keep
   returning, for the same Permit, the results the unmodified Permit gives under criteria 1 to 5.
8. THE Security_Rule_Register SHALL list the exact-match rule (criteria 3 and 4) and the empty-allowlist rule
   (criterion 5). Each entry SHALL name at least one Test_Suite test that fails under its recorded Mutation_Check:
   case-insensitive tool-name comparison, Unicode-normalized tool-name comparison, and an empty or missing allowlist
   allowing every tool.

### Requirement 13: Limits

**User Story:** As the host user, I want per-phase numeric limits in my permit, so that a session's resource use is
bounded by values I control.

#### Acceptance Criteria

1. WHEN Limits are requested for a valid Phase and the permit document that produced the Permit sets a limit for that
   Phase, THE Policy_Package SHALL return, for that limit, the exact value written in the document for that Phase.
   This includes a value equal to the Default_Permit's value and a value at either end of the range the design
   defines. A value set for one Phase SHALL NOT change the value returned for the other Phase.
2. WHEN Limits are requested for a valid Phase and the permit document that produced the Permit has no key for a limit
   in that Phase, THE Policy_Package SHALL return, for that limit, the value the Default_Permit defines for the same
   limit and Phase. A missing key is distinct from a key whose value is zero.
3. IF Limits are requested for a value that is not a valid Phase, including the zero value of the Phase type, THEN THE
   Policy_Package SHALL return an error for which `errors.Is(err, policy.ErrUnknownPhase)` is true and SHALL return
   the zero value of the Limits type.
4. THE Default_Permit SHALL define a value for every limit for both `pkg:install` and `agent:code`, and each value
   SHALL be within the range the design defines for that limit.
5. FOR ALL permit documents the Permit_Parser accepts, and for both valid Phases, every limit value the Policy_Package
   returns SHALL be within the range the design defines for that limit (range property; see Requirement 3, criterion
   14).
6. FOR ALL Permits and valid Phases, requesting Limits twice SHALL return equal values, and changing a returned Limits
   value SHALL NOT change the Limits returned by any later request on the same Permit (determinism and isolation
   property).

### Requirement 14: Narrowing with airlock.toml

**User Story:** As a project maintainer, I want a committable `airlock.toml` that selects a subset of the host user's
registries, agents and providers, so that a project can restrict itself but never grant itself more.

#### Acceptance Criteria

1. WHEN the Narrower receives a base Permit returned by the Permit_Parser and an Airlock_Toml that satisfies every
   constraint in this requirement, THE Narrower SHALL return a nil error and a Permit with these entries, for each of
   the registry, agent and provider categories: exactly the base entries the Airlock_Toml names if it lists that
   category, including an empty list, which selects no entries; or every base entry in that category if the
   Airlock_Toml does not list it.
2. IF the Airlock_Toml is longer than 65,536 bytes, THEN THE Narrower SHALL return an error and no Permit. An
   Airlock_Toml of exactly 65,536 bytes SHALL NOT be rejected for its size.
3. IF the Airlock_Toml contains a key that the `airlock.toml` schema does not define, at any nesting level, THEN THE
   Narrower SHALL return no Permit and an error that names the key by its Key_Path.
4. IF the Airlock_Toml is not valid UTF-8, is not valid TOML, or gives a defined key a value of a type the
   `airlock.toml` schema does not allow for that key, THEN THE Narrower SHALL return an error and no Permit.
5. IF the Airlock_Toml names a registry, agent or provider whose name is not byte-for-byte equal to the name of an
   entry of the same category in the base Permit, THEN THE Narrower SHALL return no Permit and an error that names the
   category and the entry. Names SHALL match exactly, with no case folding, Unicode normalization or whitespace
   trimming. An echoed name SHALL be cut to at most 128 bytes (criterion 15).
6. WHEN the Airlock_Toml contains no keys (zero bytes, or only whitespace, newlines and TOML comments), THE Narrower
   SHALL return a nil error and a Permit for which every Decider, Symlink_Checker, MCP_Rules, Limits and egress query
   gives the same result as for the base Permit.
7. FOR ALL base Permits and accepted Airlock_Toml inputs, the narrowed Permit's Connect_Hosts (general and per Phase),
   registries, Registry_Routes, providers, Provider_Routes, Agent_Names, MCP servers and each MCP server's tool
   allowlist SHALL each be a subset of the base Permit's corresponding set (no-widening property).
8. FOR ALL base Permits, accepted Airlock_Toml inputs, Phases, Ops and paths, including paths the Canonicalizer
   rejects, the narrowed Permit's Decider SHALL return `Allow` only where the base Permit's Decider returns `Allow`, and
   SHALL return `Canary` wherever the base returns `Canary` (no-widening property).
9. FOR ALL base Permits and accepted Airlock_Toml inputs, the narrowed Permit's Limits, per-Phase path rules,
   Canary_Patterns, package-output names, per-Phase Canary_Action, Connect_Hosts and MCP servers SHALL equal the base
   Permit's.
10. FOR ALL base Permits and accepted Airlock_Toml inputs, narrowing the narrowed Permit again with the same
    Airlock_Toml SHALL return a nil error and a Permit equal to the narrowed Permit (idempotence property).
11. WHEN the Narrower returns, with or without an error, THE Narrower SHALL leave the base Permit equal to a deep copy
    taken before the call. Later changes to the returned Permit SHALL NOT change the base Permit.
12. WHEN the Narrower returns an error for any reason in this requirement, THE Narrower SHALL return an error for
    which `errors.Is(err, policy.ErrInvalidAirlockToml)` is true.
13. IF the Airlock_Toml lists the same name more than once within one category, THEN THE Narrower SHALL return no
    Permit and an error that names the category and the repeated entry.
14. WHEN the Narrower leaves a registry or provider out of the narrowed Permit, THE Narrower SHALL also leave out
    every Registry_Route or Provider_Route of that entry, so that the hosts of those routes' upstream URLs are not
    reachable through the narrowed Permit's registry or provider routes. A Registry_Route or Provider_Route is in the
    narrowed Permit exactly when its owning entry is.
15. WHEN a Narrower error echoes a name taken from the Airlock_Toml, THE Narrower SHALL include at most the first 128
    bytes of that name, cut at a UTF-8 boundary. The Narrower does not sanitize terminal escapes; `cmd/airlock`
    passes the error text through `proto.Sanitize` before printing it.

### Requirement 15: Default permit and drift check

**User Story:** As the host user, I want a safe built-in permit, and a root `permit.toml` that is exactly that permit,
so that what I read in the repository is what airlock enforces by default.

#### Acceptance Criteria

1. WHEN the Permit_Parser receives the Default_Permit bytes embedded in the Policy_Package binary, THE Permit_Parser
   SHALL return a non-nil Permit and a nil error.
2. THE Root_Permit SHALL be byte-identical to the Default_Permit bytes embedded in the Policy_Package binary. Both
   SHALL have the same length, with no normalization of line endings, trailing whitespace or the final newline.
3. IF the Root_Permit is missing, cannot be read, or differs from the embedded Default_Permit bytes in any byte or in
   length, THEN THE Test_Suite SHALL fail rather than skip. The failure message SHALL give the zero-based offset of the
   first differing byte and the lengths of both files. When one file is a prefix of the other, the reported offset
   SHALL be the length of the shorter file.
4. THE Default_Permit SHALL list the Patterns `.env`, `**/.env` and `**/.env.*` among the Canary_Patterns of
   `pkg:install` and among the Canary_Patterns of `agent:code`. As a result, the Decider built from the
   Default_Permit's Permit SHALL return `Canary` for a `Read` of `.env`, `sub/.env`, `a/b/.env`, `.env.local` and
   `a/b/.env.production` in both Phases, and the Exact_Canary list of each Phase SHALL contain `.env`.
5. WHEN the Canary_Action for `pkg:install` is requested from the Permit parsed from the Default_Permit, THE
   Policy_Package SHALL report `kill`. This SHALL hold whether the Default_Permit sets that action explicitly or leaves
   it unset.
6. THE Default_Permit SHALL name no Banned_GitHub_Host as a Connect_Host, Provider_Route upstream host or MCP server
   URL host, and SHALL name `github.com` nowhere as a host. A GitHub_Archive_Host SHALL appear, if at all, only as the
   upstream host of a Registry_Route.
7. THE Default_Permit SHALL hold a Credential_Reference, and no other value, in every credential field.
8. WHEN the Canary_Action for `agent:code` is requested from the Permit parsed from the Default_Permit, THE
   Policy_Package SHALL report `alert`. This SHALL hold whether the Default_Permit sets that action explicitly or
   leaves it unset.
9. THE Default_Permit SHALL define a value for every Limits field, for both `pkg:install` and `agent:code`, and each
   value SHALL be inside the range the Permit_Parser accepts for that limit under Requirement 3, criterion 14.
10. WHEN the Secret_Scan_Script runs over the Default_Permit, THE Secret_Scan_Script SHALL report no finding. The
    Default_Permit SHALL contain no `airlock:allow-secret` marker.

### Requirement 16: Capfs root and path validation

**User Story:** As the airlock developer, I want every host file operation tied to one root directory descriptor, so
that later path changes on the host cannot redirect an operation.

#### Acceptance Criteria

1. WHEN the Capfs_Package opens a Capfs_Root for a host path that names an existing directory the process can open,
   THE Capfs_Package SHALL return a Capfs_Root holding exactly one open directory file descriptor for that directory,
   with close-on-exec set. The process's open descriptor count SHALL rise by exactly one. Symlinks inside the host
   path given to open the root (for example `/var` → `/private/var` under `t.TempDir()`) SHALL be resolved.
   Requirement 17 applies only to path arguments of Root_Operations.
2. IF the host path given to open a Capfs_Root does not exist, names something other than a directory, or cannot be
   opened, THEN THE Capfs_Package SHALL return a nil Capfs_Root and an error that wraps the `unix.Errno` with `%w`, so
   that `errors.Is(err, unix.ENOENT)`, `errors.Is(err, unix.ENOTDIR)` or `errors.Is(err, unix.EACCES)` is true. The
   process's open descriptor count SHALL be the same as before the call.
3. IF any path argument of a Root_Operation starts with `/` or has a component exactly equal to `..`, THEN THE
   Capfs_Root SHALL refuse the operation with an error for which `errors.Is(err, capfs.ErrEscapes)` is true. It SHALL
   make no system call on that path and leave the filesystem inside and outside the root unchanged. For a
   Root_Operation with two path arguments (such as rename), this applies when either argument meets the condition.
   Components such as `...` or `a..b` are not `..` components and do not meet this condition.
4. IF a path argument of a Root_Operation meets no condition in criterion 3 and has any of the defects below, THEN THE
   Capfs_Root SHALL refuse the operation with an error for which `errors.Is(err, capfs.ErrInvalidPath)` is true and
   leave the filesystem unchanged. A path argument that meets a condition in both criterion 3 and this criterion (for
   example `/a//b`) SHALL yield `capfs.ErrEscapes`. The defects are:
   - an empty component, including one produced by `//` or a trailing `/`;
   - a component exactly equal to `.`;
   - a NUL byte;
   - an empty path, for any Root_Operation other than those the design lists as acting on the root directory itself.
5. WHEN the root directory is renamed or moved within its filesystem after the Capfs_Root is opened, THE Capfs_Root
   SHALL keep operating on the moved directory. A file created through the Capfs_Root SHALL appear at the new location
   and nothing SHALL be created at the old path, even when a new directory has been created at the old path.
6. WHEN the process working directory changes after the Capfs_Root is opened, THE Capfs_Root SHALL keep operating on
   the same directory. A file created through the Capfs_Root with a relative path SHALL appear under the root and not
   under the new working directory.
7. IF a Root_Operation fails because a system call returns an error, THEN THE Capfs_Root SHALL return an error that
   wraps the `unix.Errno` with `%w`, so that `errors.Is(err, <that errno>)` is true. Examples are `unix.ENOENT` for a
   missing file and `unix.EEXIST` for an exclusive create of an existing name. For such an error,
   `errors.Is(err, capfs.ErrEscapes)` and `errors.Is(err, capfs.ErrInvalidPath)` SHALL be false.
8. WHILE at least 8 goroutines each call at least 1,000 Root_Operations on the same Capfs_Root under `go test -race`,
   THE race detector SHALL report no data race. Every call SHALL return either a result or an error.
9. IF a Root_Operation is called after `Close` on the Capfs_Root has returned, THEN THE Capfs_Root SHALL return an
   error for which `errors.Is(err, capfs.ErrClosed)` is true and make no system call. This SHALL hold when the former
   descriptor number has since been reused by another open directory, and that directory SHALL remain unchanged.
10. THE Capfs_Package SHALL use the values `0x20000000` for `O_NOFOLLOW_ANY` and `0x0800` for
    `AT_SYMLINK_NOFOLLOW_ANY`, and the Test_Suite SHALL assert both values.
11. WHEN `Close` is called on an open Capfs_Root, THE Capfs_Root SHALL close its directory file descriptor and return
    nil. The process's open descriptor count SHALL return to its value before the Capfs_Root was opened.
12. IF `Close` is called on a Capfs_Root that is already closed, THEN THE Capfs_Root SHALL return an error for which
    `errors.Is(err, capfs.ErrClosed)` is true and close no file descriptor.
13. WHILE Root_Operations run concurrently with `Close` on the same Capfs_Root, THE Capfs_Root SHALL either complete
    each operation on the root directory or return an error for which `errors.Is(err, capfs.ErrClosed)` is true. No
    operation SHALL act on a directory that was opened after `Close` and reuses the former descriptor number.

### Requirement 17: Capfs symlink refusal

**User Story:** As the host user, I want the host side to never follow a symlink inside my project, so that a planted
link cannot make airlock read or write a file outside the project.

#### Acceptance Criteria

1. IF any non-final component of any path argument of a Root_Operation is a symlink, THEN THE Capfs_Root SHALL refuse
   the operation with an error for which `errors.Is(err, capfs.ErrSymlink)` is true. This applies to both the source
   and destination arguments of a rename, whatever the symlink's target is: a directory inside the root, a directory
   outside the root, a regular file, or a path that does not exist. The refused operation SHALL create, change or
   remove no file or directory inside or outside the root.
2. IF the final component of a path passed to a Root_Operation that opens, reads, writes or lists the contents of a
   file or directory is a symlink, THEN THE Capfs_Root SHALL refuse the operation with an error for which
   `errors.Is(err, capfs.ErrSymlink)` is true. It SHALL return no open file or directory handle, read no byte from the
   target and write no byte to it.
3. IF a Root_Operation that creates a file or directory receives a path whose final component is an existing symlink,
   whether or not the symlink's target exists, THEN THE Capfs_Root SHALL refuse the operation with an error for which
   `errors.Is(err, capfs.ErrSymlink)` or `errors.Is(err, unix.EEXIST)` is true. It SHALL create nothing at the
   target's location, and SHALL leave unchanged the symlink's target string and the target's existence, content and
   mode.
4. WHEN the final component of a path passed to a stat, readlink, remove, rename, chmod or chtimes Root_Operation is a
   symlink, THE Capfs_Root SHALL act on the symlink itself and leave the target's existence, content, mode and
   modification time unchanged. Each operation SHALL behave as follows:
   - stat reports the entry as a symlink;
   - readlink returns the stored target string without resolving it;
   - remove deletes only the symlink;
   - rename moves the symlink, or replaces a symlink at the destination, without changing any target;
   - chmod and chtimes change only the symlink's own mode or times.
5. WHILE a Swap_Race runs against a directory component of a path argument, THE Capfs_Root SHALL either complete each
   Root_Operation on the real directory inside the root, or return an error for which
   `errors.Is(err, capfs.ErrSymlink)` is true or which wraps a `unix.Errno`.
6. THE Test_Suite SHALL include a table-driven case for each Root_Operation and each of its path arguments in which a
   middle component is a symlink to a directory holding an Outside_Sentinel. It SHALL also include a case in which the
   symlink points to a directory inside the root. Each case SHALL assert:
   - `errors.Is(err, capfs.ErrSymlink)` is true;
   - the Outside_Sentinel's content, size, mode and modification time equal their values before the case;
   - the directory holding the Outside_Sentinel has no new entry.
7. WHEN a Swap_Race test ends, THE Test_Suite SHALL assert exactly three things:
   - the Outside_Sentinel's content, size, mode, owner (uid and gid) and modification time, checked together in one
     assertion, equal their values before the test;
   - no byte sequence returned by any Root_Operation contains the Outside_Sentinel's unique content;
   - the directory holding the Outside_Sentinel has no new entry.
8. THE Test_Suite SHALL run the Swap_Race test under `-race` with at least one goroutine swapping the directory
   component. The test SHALL perform at least 10,000 Root_Operations in total and call every Root_Operation at least
   once.
9. IF one Root_Operation is changed to open or resolve its path without `O_NOFOLLOW_ANY` or
   `AT_SYMLINK_NOFOLLOW_ANY`, THEN at least one case required by criterion 6 SHALL fail. This SHALL be recorded as a
   Mutation_Check in the Security_Rule_Register.
10. WHEN a Root_Operation issues its final system call, THE Capfs_Root SHALL issue it on a parent directory
    descriptor and a single-component name. The parent descriptor SHALL have been opened from the root descriptor
    with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC`, one component at a time or as one multi-component open, and
    SHALL be closed before the Root_Operation returns (the root descriptor itself is used directly for a
    single-component path and is not closed). This applies in particular to `unlinkat`, `renameat`, `mkdirat`,
    `symlinkat` and `readlinkat`, which on macOS do not accept `AT_SYMLINK_NOFOLLOW_ANY` and would otherwise follow a
    symlink in a middle component. `fstatat`, `fchmodat` and the timestamp call SHALL also pass
    `AT_SYMLINK_NOFOLLOW_ANY`.

### Requirement 18: Capfs operation surface

**User Story:** As the airlock developer, I want capfs to offer no way to create hard links or device nodes and to
control its own open flags, so that callers cannot reintroduce confinement gaps.

#### Acceptance Criteria

1. THE Capfs_Package SHALL export no function, and no method on the Capfs_Root or on any other exported type, that
   creates a hard link, a character or block device node, a FIFO or a Unix-domain socket.
2. THE Capfs_Package non-test source files SHALL contain no call to the `link`, `linkat`, `mknod`, `mknodat`,
   `mkfifo`, `mkfifoat` or `bind` system calls or their `golang.org/x/sys/unix` wrappers.
3. THE Test_Suite SHALL include a surface test that compares the name and full signature of every exported function of
   the Capfs_Package, and of every exported method of the Capfs_Root and of each other exported Capfs_Package type,
   against a reviewed list kept in the Test_Suite. The test SHALL fail, naming each differing entry, when an exported
   name is added or removed or when an existing signature changes. The reviewed list SHALL be the surface given in the
   design, which includes `func (*Root) Truncate(path string, size int64) error`.
4. WHEN a Root_Operation opens any file descriptor, including the final file, each intermediate directory it walks and
   the root directory itself, THE Capfs_Root SHALL include `O_NOFOLLOW_ANY` and `O_CLOEXEC` in the open flags,
   whatever flags the caller passed.
5. WHEN a Root_Operation returns an open file descriptor to its caller, THE descriptor SHALL have `FD_CLOEXEC` set, as
   reported by `fcntl(F_GETFD)`.
6. IF a caller passes open flags that contain any bit other than `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`,
   `O_EXCL`, `O_TRUNC` and `O_APPEND`, or whose access mode (`flags & O_ACCMODE`) is not exactly one of `O_RDONLY`,
   `O_WRONLY` or `O_RDWR`, THEN THE Capfs_Root SHALL refuse the operation, before issuing any open system call, with
   an error for which `errors.Is(err, capfs.ErrFlags)` is true, and SHALL leave the target's existence, content, size
   and mode unchanged.
7. THE Test_Suite SHALL include a table-driven test of criterion 6 with at least these rejected inputs: `O_NONBLOCK`,
   `O_DIRECTORY`, `O_NOFOLLOW`, `O_SYMLINK`, `O_SHLOCK`, `O_EXLOCK`, `O_EVTONLY`, `O_CLOEXEC`, `O_NOFOLLOW_ANY` and
   the access mode `O_WRONLY|O_RDWR`, each combined with `O_CREAT|O_TRUNC` on both an existing and an absent file.
   Each case SHALL assert the error, that an absent file is still absent, and that an existing file's content and size
   are unchanged.

### Requirement 19: Bounded regular-file read

**User Story:** As the airlock developer, I want a capfs read that accepts only a small regular file, so that
`cmd/airlock` can load a project's `airlock.toml` through capfs with the size and file-type checks the steering
requires.

#### Acceptance Criteria

1. WHEN the Bounded_Read receives a valid path and a maximum size from 1 to 1,048,576 bytes, and the final component
   of the path is a regular file holding from 0 bytes up to and including the maximum, THE Capfs_Root SHALL return
   exactly the file's bytes and a nil error. A 0-byte file returns 0 bytes and a nil error.
2. IF the final component of the path is a symlink, THEN THE Capfs_Root SHALL return an error for which
   `errors.Is(err, capfs.ErrSymlink)` is true and zero bytes, and SHALL read no byte from the symlink's target.
3. IF the final component of the path is a directory, a FIFO, a socket, a character device or a block device, THEN
   THE Capfs_Root SHALL return an error for which `errors.Is(err, capfs.ErrNotRegular)` is true and zero bytes. For a
   FIFO with no writer, it SHALL return within 1 second.
4. IF the file holds more bytes than the maximum, THEN THE Capfs_Root SHALL return an error for which
   `errors.Is(err, capfs.ErrTooLarge)` is true and zero bytes. It SHALL read no more than the maximum plus one byte
   from the file, and this limit also holds when the file grows between the size check and the read. A file of
   exactly the maximum plus one byte is rejected.
5. IF the maximum size is less than 1 or greater than 1,048,576, THEN THE Capfs_Root SHALL return an error and zero
   bytes without opening any file.
6. THE Capfs_Root SHALL perform the file-type check, the size check and the byte read on one file descriptor, opened
   once with `O_NOFOLLOW_ANY`. WHILE another goroutine repeatedly swaps the final component among a regular file
   within the maximum, a symlink to an Outside_Sentinel, a directory and a file over the maximum, each call SHALL
   either return an error with zero bytes or return bytes equal to the full content of a regular file within the
   maximum. The Outside_Sentinel SHALL be neither read nor changed.
7. WHEN the Bounded_Read returns, on success or on any error path, THE Capfs_Root SHALL have closed every file
   descriptor it opened for that call. The test checks this by counting the process's open file descriptors before
   and after 1,000 calls that cover every criterion above.
8. WHEN the Bounded_Read returns, THE Capfs_Root SHALL return exactly one of two results: a nil error with the
   file's bytes, or a non-nil error with zero bytes. Criterion 7 applies to both results.

### Requirement 20: SelfTest

**User Story:** As the host user, I want airlock to prove at startup that the host kernel enforces confinement, so
that a serving command refuses to run on a system where it does not.

#### Acceptance Criteria

1. WHEN Self_Test runs, THE Self_Test SHALL create its fixture in a new, uniquely named directory under the host's
   temporary directory, outside any project directory. Inside that fixture directory, the directory used as the
   Capfs_Root and the directory holding the Outside_Sentinel SHALL be separate entries. Self_Test SHALL create, change
   or remove no path outside the fixture directory.
2. WHEN Self_Test runs, THE Self_Test SHALL open a Capfs_Root on the fixture's root directory and attempt to read a
   file through a path whose middle component is a symlink to the directory holding the Outside_Sentinel. The check
   SHALL pass only if all of these hold: the read returns a non-nil error, the read returns zero bytes, and the
   Outside_Sentinel's content, size, mode and modification time are the same after the read as before it.
3. WHEN Self_Test runs, THE Self_Test SHALL make at least 2,000 open-and-read attempts on a path through one directory
   component. While those attempts run, Self_Test SHALL repeatedly swap that component between a real directory
   inside the Capfs_Root and a symlink to the directory holding the Outside_Sentinel. The check SHALL pass only if all
   of these hold:
   - every attempt either returns a non-nil error or returns exactly the content of the file inside the real
     directory;
   - no attempt returns any byte of the Outside_Sentinel;
   - at least one swap from the real directory to the symlink completed while attempts were still running;
   - the Outside_Sentinel's content, size, mode and modification time are the same after the check as before it.
4. WHEN Self_Test returns, by success or by failure, THE Self_Test SHALL have stopped all swapping and removed the
   fixture directory and every entry in it.
5. WHEN the checks in criteria 2 and 3 both pass and the fixture has been removed, THE Self_Test SHALL return nil.
6. IF the check in criterion 2 or 3 fails, THEN THE Self_Test SHALL return a non-nil error for which
   `errors.Is(err, capfs.ErrSelfTest)` is true. The error SHALL name each failed check, either the middle-component
   symlink check or the swap race check.
7. WHEN Self_Test runs on an Apple Silicon macOS host under Go_Env, THE Self_Test SHALL return within 2 seconds of
   wall-clock time from call to return, including when the Test_Suite runs with `-race`.
8. THE Security_Rule_Register SHALL record a Mutation_Check that replaces `O_NOFOLLOW_ANY` with `O_NOFOLLOW` in the
   Capfs_Root's open call. The Mutation_Check SHALL confirm that Self_Test then returns an error for which
   `errors.Is(err, capfs.ErrSelfTest)` is true.
9. IF the fixture directory, the Outside_Sentinel, the symlink or the Capfs_Root cannot be created or opened, THEN THE
   Self_Test SHALL return an error that names fixture setup and for which `errors.Is(err, capfs.ErrSelfTest)` is true.
   In this case Self_Test SHALL NOT return nil.
10. IF removing the fixture directory or any entry in it fails, THEN THE Self_Test SHALL return an error that names
    fixture removal and for which `errors.Is(err, capfs.ErrSelfTest)` is true, even when the checks in criteria 2 and
    3 passed.

### Requirement 21: Property tests and fuzz targets

**User Story:** As the airlock developer, I want generated inputs to probe the security rules, so that edge cases I
did not think of are tested.

#### Acceptance Criteria

1. THE Test_Suite SHALL include one `rapid` property for each of the following, each generating Permits that the
   Permit_Parser accepts, including Permits whose Writable_Patterns include `.git`, `.git/**`, `**` or `.airlock`:
   - (a) for every generated Phase, Op and path for which the Decider returns `Deny`, every variant of the path that
     differs only in letter case or in Unicode normalization form (NFC or NFD) also gets `Deny`;
   - (b) the Decider returns `Deny` for every write-class Op on every path covered by `.git` (Requirement 8
     criterion 1);
   - (c) Decider determinism as stated in Requirement 10 criterion 8;
   - (d) Canonicalizer idempotence as stated in Requirement 5 criterion 10;
   - (e) Permit round trip as stated in Requirement 4 criterion 2;
   - (f) Narrower no-widening as stated in Requirement 14 criteria 7 and 8;
   - (g) Symlink_Checker containment as stated in Requirement 11 criterion 7.
2. WHEN `go test ./internal/policy -rapid.checks=1000` runs in Go_Env, THE Test_Suite SHALL run each property in
   criterion 1 for 1,000 checks and report no failing property.
3. THE Test_Suite SHALL define the fuzz targets `FuzzCanonical` (input: one path string), `FuzzDecideProtects`
   (inputs: a path string, an Op value, a Phase value and a `WithProtected` path string) and `FuzzSymlinkTargetOK`
   (inputs: a link path string and a target string). Each target SHALL have a seed corpus in Go's fuzz corpus file
   format under `internal/policy/testdata/fuzz/<target name>/`.
4. WHEN `FuzzCanonical` runs on any input, THE Test_Suite SHALL check that the Canonicalizer does not panic, that
   every accepted input satisfies Requirement 5 criteria 10 and 12, and that every rejected input returns an empty
   string and an error for which `errors.Is(err, policy.ErrBadPath)` is true.
5. WHEN `FuzzDecideProtects` runs on any input, THE Test_Suite SHALL evaluate the Decider against both the
   Default_Permit and a Permit whose Writable_Patterns include `**` for both Phases. It SHALL check that every
   write-class Op on a path whose Canonical_Form is covered by `.git` or by the `WithProtected` path returns `Deny`,
   that every Op on a Hidden_Path returns `Deny`, and that every path the Canonicalizer rejects returns `Deny`. IF the
   `WithProtected` path is rejected by the Canonicalizer, THEN the target SHALL instead check that building the
   Decider returns an error (Requirement 8 criterion 4).
6. WHEN `FuzzSymlinkTargetOK` runs on any input, THE Test_Suite SHALL check that the Symlink_Checker does not panic and
   that every accepted link path and target satisfies the containment property of Requirement 11 criterion 7.
7. THE seed corpora of `FuzzCanonical` and `FuzzDecideProtects` SHALL each include, as the path input, at least these
   values: `.GIT/config`; `.git` followed by U+200B; `.git` followed by U+FE0F; `.Git/hooks/pre-commit`; one path in
   NFC form containing U+00E9 and the same path in NFD form (U+0065 U+0301); a path containing U+212A KELVIN SIGN;
   `a/../.git`; `/etc`; `a//b`; a path with one 255-byte component; a path with one 256-byte component; a 4,097-byte
   path; and a byte string that is not valid UTF-8; a path containing U+0131 `ı`; and a path containing U+1FB3 `ᾳ`.
   THE seed corpus of `FuzzSymlinkTargetOK` SHALL include the same values as targets, plus at least one target with a
   `..` component that stays inside the link's Outermost_Package_Output_Tree, one that leaves it, and the targets
   `./bin/cli.js` and `.`.
8. WHEN `go test -fuzz=<target> -fuzztime=30s ./internal/policy` runs in Go_Env for each of the three fuzz targets,
   THE Test_Suite SHALL report no failure.
9. WHEN `go test ./internal/policy` runs in Go_Env without `-fuzz`, THE Test_Suite SHALL run every seed corpus entry of
   all three fuzz targets as a test case, and every entry SHALL pass.
10. IF a property in criterion 1 completes its run without generating at least one case that reaches the rule it
    checks (for (a) a path that gets `Deny`, for (b) a path covered by `.git`, for (f) a non-empty Airlock_Toml that
    the Narrower accepts, for (g) an accepted target with a `..` component), THEN THE Test_Suite SHALL fail that
    property.
11. IF a fuzz run finds a failing input, THEN THE Test_Suite SHALL add that input to the target's seed corpus under
    `internal/policy/testdata/fuzz/<target name>/` as soon as the input is found, whether or not the bug is fixed
    yet, and SHALL keep it there after the fix. Criterion 9 then replays the input on every `go test` run, so
    `go test ./internal/policy` keeps failing until the fix lands.

### Requirement 22: Mutation discipline

**User Story:** As the airlock developer, I want proof that each security test can fail, so that a passing suite
means the rules are enforced rather than that the tests are vacuous.

#### Acceptance Criteria

1. THE Security_Rule_Register SHALL account for every acceptance criterion of Requirements 3, 5, 7 to 12, 14 to 18,
   20, 24 and 25, either through at least one entry that covers it or through an exclusion line that gives the
   criterion number and a one-sentence reason why it states no security rule. Each entry SHALL give a unique identifier, the
   requirement and criterion numbers it covers, the names of one or more tests in the Test_Suite that catch the rule's
   removal, and one mutation. A mutation names one non-test source file of the Policy_Package or the Capfs_Package,
   the exact text it replaces, and the replacement text, and it removes or inverts the rule.
2. FOR EACH entry in the Security_Rule_Register, applying its recorded mutation and running its named tests in Go_Env
   SHALL make at least one named test report a test failure while the mutated packages build without error. The named
   tests run with `-race`, with the `rapid` check count of Requirement 21 criterion 2, and with fuzz targets running
   on their seed corpora only.
3. FOR EACH entry in the Security_Rule_Register, after its recorded mutation is reverted, every mutated source file
   SHALL be byte-identical to its content before the mutation, and every test in the Test_Suite SHALL pass in Go_Env
   with `-race`.
4. THE Module SHALL provide one Mutation_Command, documented in this spec's design, that runs a Mutation_Check for
   every entry in the Security_Rule_Register in turn. For each entry it SHALL run only that entry's named tests,
   selected with `-run '^(TestA|TestB)$'` built from the entry's test names with regular-expression metacharacters
   escaped, together with `-race` and `-rapid.checks=1000`. The Mutation_Command SHALL allow each Mutation_Check at
   most 300 seconds. It SHALL report, by identifier, every entry whose mutation caused no test failure, timed out or was
   invalid under criterion 8. It SHALL exit with status 0 only if every Mutation_Check observed at least one test
   failure, and with a non-zero status otherwise.
5. WHEN a Test_Suite test checks a denial or a canary outcome, THE Test_Suite SHALL compare the returned Verdict for
   equality with the specific expected Verdict (`Deny` or `Canary`) instead of checking only that it is not `Allow`.
   WHEN a Test_Suite test checks a refused operation or a rejected input, THE Test_Suite SHALL assert the specific
   sentinel error or `unix.Errno` with `errors.Is` instead of checking only for a non-nil error.
6. WHEN a Capfs_Package test checks a refused operation, THE Test_Suite SHALL also assert that the Outside_Sentinel or
   target file has the same existence, content bytes, mode and modification time as before the operation.
7. IF a `rapid` property or race test that relies on generated or concurrent inputs to reach a case records zero
   occurrences of that case during a run, THEN THE Test_Suite SHALL report that test as failed. Examples of such a
   case are a generated path covered by `.git`, a generated Hidden_Path, an accepted symlink target with a `..`
   component, and a Swap_Race in which no swap took place. For each fuzz target, the seed corpus SHALL contain at
   least one input that reaches each such case.
8. IF a recorded mutation's replaced text does not occur exactly once in its named source file, or the mutated
   packages fail to build, THEN THE Mutation_Command SHALL report that entry as invalid by identifier and count it as
   a mutation that caused no test failure. It SHALL also leave that source file byte-identical to its content before
   the attempt.
9. WHEN the Mutation_Command starts, THE Mutation_Command SHALL run the whole Test_Suite in Go_Env with `-race` before
   it applies any mutation. IF any test fails in that run, THEN THE Mutation_Command SHALL apply no mutation, report
   the failing tests and exit with a non-zero status.
10. WHEN the Mutation_Command exits for any reason, including a test failure, a timeout, an invalid mutation, or
    receipt of SIGINT or SIGTERM, THE Mutation_Command SHALL leave every Policy_Package and Capfs_Package source file
    byte-identical to its content when the command started.
11. WHEN the Mutation_Command exits for any reason, including a test failure, a timeout, an invalid mutation, receipt
    of SIGINT or SIGTERM, or an unexpected internal error of the Mutation_Command itself, THE Mutation_Command SHALL
    report the classified exit reason before it exits. It SHALL exit with status 0 only when criterion 4 allows it,
    and with a non-zero status otherwise.

### Requirement 23: Test hygiene and verification

**User Story:** As the airlock developer, I want the tests to run safely and in one command, so that they never touch
my real home directory and are cheap to run on every change.

#### Acceptance Criteria

1. WHEN `go test -race -count=1 ./internal/policy ./internal/capfs` runs in Go_Env, THE Test_Suite SHALL exit with
   status 0, report `ok` for both the Policy_Package and the Capfs_Package, and report zero tests as skipped. Every
   `rapid` property runs at its default check count, and every fuzz seed corpus entry runs as a regular test.
2. WHEN `go test -race -count=1 ./internal/policy ./internal/capfs` runs in Go_Env with all Module dependencies
   already in the Go module cache, THE Test_Suite SHALL exit within 120 seconds of wall-clock time, counting from
   command start to process exit and including compilation.
3. THE Test_Suite SHALL create every file, directory and symlink it writes, including every Outside_Sentinel, under a
   directory returned by `t.TempDir()` in the test that writes it. As a result, `git status --porcelain` run from the
   repository root prints identical output before and after a run of the command in criterion 1.
4. THE Test_Suite SHALL set `AIRLOCK_STATE`, `AIRLOCK_HOME` and `AIRLOCK_CACHE` to paths under a directory returned
   by `t.TempDir()` in every test that calls code reading any of these variables. The test sets them before that code
   runs, and they stay in effect only for that test.
5. WHEN the Secret_Scan_Script runs from the repository root, and every Module file this spec adds or changes is
   either modified since `HEAD` or untracked, THE Module SHALL cause the script to exit with status 0 and write
   nothing to stdout or stderr.
6. WHEN `python3 -B -m unittest discover -s scripts -p 'test_*.py'` runs from the repository root in Go_Env, with `go`
   and `git` on `PATH` and every Module file present in the working tree, THE Hook_Script_Tests SHALL exit with status
   0 and report zero failures and zero errors.
7. IF `HOME`, `AIRLOCK_STATE`, `AIRLOCK_HOME` and `AIRLOCK_CACHE` in the invoking environment are each set to a
   distinct path that does not exist, and `GOCACHE`, `GOMODCACHE` and `GOPATH` are set to existing directories outside
   those paths, THEN THE Test_Suite SHALL still meet criterion 1, and none of the four paths SHALL exist after the
   run.
8. THE Test_Suite SHALL NOT run `/usr/bin/security` or any other program that reads the macOS Keychain, and SHALL NOT
   resolve any Credential_Reference to a secret value.
9. IF a Module file contains a deliberately fake credential that matches a pattern in the Secret_Scan_Script, THEN THE
   Module SHALL carry `airlock:allow-secret` followed by a non-empty reason on the same line or on the line directly
   above it.
10. IF any of `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` is set, in the environment that invokes the
    Test_Suite, to a non-empty value naming a path that exists (including a dangling symlink), THEN THE Test_Suite
    SHALL, from `TestMain` in each of the Policy_Package and the Capfs_Package, exit with a non-zero status before
    running any test and write an error message that names the variable. A variable that is unset, empty or names a
    path that does not exist does not trigger this criterion, so the scenario of criterion 7 still meets criterion 1.
    `TestMain` SHALL NOT inspect `HOME`. Where this criterion applies, it takes precedence over criteria 1 and 2.

### Requirement 24: Permit read-only surface

**User Story:** As the developer of `journal`, `egress` and `cmd/airlock`, I want read-only access to every part of a
Permit those layers act on, so that they never parse `permit.toml` themselves and cannot change the policy by
accident.

#### Acceptance Criteria

1. WHEN the package-output names are requested from a Permit, THE Policy_Package SHALL return their Canonical_Forms
   in document order, each at most once.
2. WHEN the Connect_Hosts are requested for a valid Phase, THE Policy_Package SHALL return the general Connect_Hosts
   followed by that Phase's Connect_Hosts, in document order, each host at most once.
3. IF the Connect_Hosts are requested for a value that is not a valid Phase, including the zero Phase, THEN THE
   Policy_Package SHALL return an empty list and an error for which `errors.Is(err, policy.ErrUnknownPhase)` is true.
4. WHEN the Registry_Routes are requested from a Permit, THE Policy_Package SHALL return one value per Registry_Route,
   in document order, holding the owning registry's name, the route prefix, the upstream URL as written, the upstream
   host, and the Credential_Reference string or the empty string.
5. WHEN the Provider_Routes are requested from a Permit, THE Policy_Package SHALL return one value per provider, in
   document order, holding the provider's name, the route prefix, the upstream base URL as written, the upstream host,
   the auth header, the auth scheme (possibly empty) and the Credential_Reference string.
6. WHEN the MCP servers are requested from a Permit, THE Policy_Package SHALL return one configuration per MCP server
   in document order, each holding the name, URL, tool allowlist and Credential_Reference string or the empty string.
7. WHEN the Agent_Names are requested from a Permit, THE Policy_Package SHALL return them in document order.
8. WHEN any value in this requirement is requested from the Zero_Permit, THE Policy_Package SHALL return an empty
   list (and, for criterion 2, a nil error).
9. IF a caller modifies any list, value or nested slice returned under this requirement, THEN THE Policy_Package
   SHALL keep returning, for the same Permit, the values the unmodified Permit gives.
10. THE values returned under this requirement SHALL hold Credential_References only as their reference strings.
    THE Policy_Package SHALL NOT resolve a Credential_Reference, read a Keychain item or read an environment variable
    to produce them.
11. WHEN two Permits are Permit_Equal, THE Policy_Package SHALL return equal values for every request in this
    requirement on both.

### Requirement 25: Capfs truncate, remove and stat details

**User Story:** As the developer of `p9fs` and `journal`, I want capfs to truncate files, remove empty directories and
report inode details, so that `SetAttr` and `Rollback` can be built later without changing the reviewed capfs
surface.

#### Acceptance Criteria

1. WHEN `Truncate` receives a valid path whose final component is a regular file and a size of 0 or more, THE
   Capfs_Root SHALL set the file's size to that value and return nil.
2. THE Capfs_Root SHALL implement `Truncate` by opening the final component once from its parent directory
   descriptor with `O_WRONLY|O_NONBLOCK|O_NOFOLLOW_ANY|O_CLOEXEC`, checking with `fstat` on that descriptor that it
   is a regular file, then calling `ftruncate` on the same descriptor and closing it. `O_NONBLOCK` keeps a FIFO from
   blocking the open.
3. IF the final component of the `Truncate` path is a symlink, THEN THE Capfs_Root SHALL return an error for which
   `errors.Is(err, capfs.ErrSymlink)` is true and leave the symlink's target unchanged in existence, content, size,
   mode and modification time.
4. IF the final component of the `Truncate` path is a directory, a FIFO, a socket or a device, THEN THE Capfs_Root
   SHALL return an error for which `errors.Is(err, capfs.ErrNotRegular)` is true or which wraps the `unix.Errno` the
   open returned (for example `EISDIR` or `ENXIO`), SHALL change nothing, and SHALL return within 1 second.
5. IF `Truncate` receives a negative size, THEN THE Capfs_Root SHALL return an error for which
   `errors.Is(err, unix.EINVAL)` is true without opening any file.
6. WHEN `Remove` receives a valid path whose final component is not a directory (including a symlink), THE
   Capfs_Root SHALL remove that entry with `unlinkat(parentFd, name, 0)`.
7. WHEN `Remove` receives a valid path whose final component is an empty directory, THE Capfs_Root SHALL remove it
   with `unlinkat(parentFd, name, AT_REMOVEDIR)`.
8. IF `Remove` receives a path whose final component is a non-empty directory, THEN THE Capfs_Root SHALL return an
   error for which `errors.Is(err, unix.ENOTEMPTY)` is true and remove nothing.
9. WHEN `Stat` succeeds, THE Capfs_Root SHALL return a `FileInfo` whose `Sys()` value is a `*unix.Stat_t` filled
   from `fstatat` with `AT_SYMLINK_NOFOLLOW_ANY`, so that callers can read `Ino` and `Nlink`, and whose `Name`,
   `Size`, `Mode` and `ModTime` agree with that `Stat_t`. For the empty path the `Name` is `.`.
10. WHILE a Swap_Race runs against the final component or a directory component of a `Truncate` or `Remove` path,
    THE Capfs_Root SHALL change nothing outside the root and SHALL return either success on the real entry inside the
    root or an error under Requirement 17 criterion 5.

## Resolved Questions

The open questions raised with the first draft of these requirements are resolved. Each answer is recorded in the
design's "Decisions" section under the same number (D-1 to D-54), and the requirements above already state the
result. Decisions A to G in the design record choices made during implementation. The changes made to these
requirements when the decisions were final are:

- Module path `airlock`, no `toolchain` directive (Requirement 1 criterion 1; D-1, D-3).
- The Confinement_Check scans every line only in the Policy_Package; elsewhere only lines added since `HEAD`
  (Requirement 2 criterion 12; D-5).
- `github.com` is rejected in every host position and every `*.github.com` host is rejected except a
  GitHub_Archive_Host as a Registry_Route upstream (Requirement 3 criteria 11 and 12, Requirement 15 criterion 6;
  D-8, D-9).
- Registry, provider and agent entries have fixed shapes (Requirement 3 criteria 18 to 20), the read-only Permit
  surface is Requirement 24, and narrowing a registry or provider out removes its routes (Requirement 14 criteria 14
  and 15; D-39, D-40).
- The Default_Permit lists `.env`, `**/.env` and `**/.env.*` as canaries (Requirement 15 criterion 4; D-24). `.git`
  and `.airlock` stay root-anchored (D-23).
- Symlink targets collapse `.` components; pnpm workspace links that leave the Outermost_Package_Output_Tree stay
  rejected (Requirement 11 criteria 1, 7 and 12; D-30, D-31).
- Limits are `write_budget_bytes` and `session_seconds` only (glossary, Requirement 13; D-35).
- Case_Unstable_Runes and Ypogegrammeni_Runes are rejected, and Path_Error text never echoes the path (Requirement 5
  criteria 11, 12, 15, 16 and 17; Decisions A, B, D).
- The 10 ms matcher bound excludes canonicalization (Requirement 6 criterion 7; Decision F).
- capfs runs every final call on a no-follow parent descriptor (Requirement 17 criterion 10), adds `Truncate` to the
  reviewed surface (Requirement 18 criterion 3), and specifies `Truncate`, `Remove` and `Stat` (Requirement 25).
- The Mutation_Command is `scripts/kiro-mutation-check.py` and runs only each entry's named tests (Requirement 22
  criterion 4; D-48).

