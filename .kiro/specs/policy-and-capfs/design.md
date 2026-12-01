# Design Document

## Overview

This design covers build-order steps 1 and 2 from `.kiro/steering/structure.md`: the Go module at the
repository root, the pure policy package `internal/policy` (layer 0), and the single host file-access package
`internal/capfs` (layer 1). Both packages are the foundation every later component builds on, so the design
treats their security rules as load-bearing and makes each rule testable in isolation and killable by a
recorded mutation.

The two packages have opposite shapes:

- `internal/policy` is **pure and total**. It never touches the filesystem, the network, the clock, the
  environment or Keychain. Every exported function is a deterministic function of its arguments and the
  `Permit` it is evaluated against. This is what lets the whole policy surface be driven by `rapid` properties
  and fuzz targets. Its jobs: parse and print `permit.toml`, canonicalize guest-supplied paths for *matching
  only*, match patterns, decide `Deny`/`Allow`/`Canary` for a `(phase, op, path)` triple, validate symlink
  targets, answer MCP tool questions, return per-phase limits, expose a read-only view of the egress
  configuration and package-output names for later layers, and narrow a permit with a project
  `airlock.toml`.
- `internal/capfs` is the **only** code in the project that opens host files on project paths. It holds one
  open directory file descriptor for the project root and performs every operation with `*at` syscalls and
  `O_NOFOLLOW_ANY`, so no symlink in any path component is ever followed. It exposes a `SelfTest` that proves,
  on the running kernel, that a middle-component symlink and a symlink-swap race are both refused.

Both are verified by `go test -race ./internal/policy ./internal/capfs` together with `rapid` properties
(`-rapid.checks=1000`), fuzz seed corpora under `testdata/fuzz/`, the `permit.toml` drift check, and a
mutation-discipline command that confirms each security test can fail.

Scope boundaries restated from the requirements: no 9P server, journal, quota or audit package; no loading of
permits from disk or printing of notices (that is `cmd/airlock`); no runtime egress enforcement; no guest code.
Where a requirement hands a duty to a later component, the design says so.

### Research notes informing the design

- **go-toml/v2 strict decoding.** `github.com/pelletier/go-toml/v2` exposes `Decoder.DisallowUnknownFields()`,
  which returns a `*toml.StrictMissingError` naming the unknown keys with their key paths, and
  `toml.DecodeError` for syntax errors with position context. The steering rule mandates
  `DisallowUnknownFields` for every TOML parse. To satisfy Requirement 3 criteria 3 and 15 (error text must
  contain the offending `Key_Path`) and criterion 13 (error text must *not* contain a credential value), the
  parser wraps library errors: for `StrictMissingError` it extracts the key path; for `DecodeError` it uses
  the error's row/column but re-derives the key path from the document structure rather than echoing the raw
  line, so a secret on a bad line is not reproduced. See Decision D-14.
- **Unicode case folding and NFC.** `golang.org/x/text/cases` and `golang.org/x/text/unicode/norm` provide full
  case folding and NFC/NFD. Requirement 5 fixes the canonical transform as `NFC(toCasefold(NFD(c)))` per
  component with full case folding (status C and F mappings, T excluded). `x/text` v0.44.0 tables set the
  Unicode version (17.0.0); unassigned (Cn) runes are accepted (D-18).
- **x/text v0.44.0 Cherokee folding bug (Decision C).** `CaseFolding.txt` folds lowercase Cherokee
  (U+AB70..U+ABBF, U+13F8..U+13FD) to uppercase (U+13A0..U+13F5), and uppercase folds to itself. `cases.Fold` in
  x/text v0.44.0 also maps uppercase to lowercase, so its output swaps case on every call and never reaches a fixed
  point. `canonical.go` (`fixCherokee`) maps any lowercase Cherokee left after folding back to uppercase, which gives
  the `CaseFolding.txt` result. This was checked against Unicode 17 `CaseFolding.txt`. The transform also iterates to
  a fixed point (at most 4 rounds, failing closed if none is reached), so idempotence holds by construction even if a
  future table update reintroduces a similar bug.
- **Chained case mappings (Decisions A and B).** Two Unicode features break variant-invariance (Requirement 5
  criterion 11) even with correct folding. U+0131 `ı` folds to itself but its uppercase `I` folds to `i`
  (Case_Unstable_Rune). U+0345 COMBINING GREEK YPOGEGRAMMENI and the precomposed runes that decompose to it change
  their canonical form when uppercased and then lowercased: `ᾼ͂` (U+1FBC U+0342) canonicalizes to `ᾶι`, while its
  uppercase `ΑΙ͂` canonicalizes to `αῖ`. `Canonical` rejects both sets (Requirement 5 criteria 15 and 16). Each set is
  a precomputed `unicode.RangeTable` with an exhaustive test over every scalar value that recomputes it.
- **`O_NOFOLLOW_ANY` on macOS.** Apple's `openat`/`fstatat` accept `O_NOFOLLOW_ANY` (`0x20000000`) and
  `AT_SYMLINK_NOFOLLOW_ANY` (`0x0800`), which refuse a symlink in *any* path component, not just the last (as
  plain `O_NOFOLLOW` does). These constants are not exported by `golang.org/x/sys/unix` on all versions, so
  capfs defines its own untyped constants and the test suite asserts their numeric values (Requirement 16
  criterion 10). All opens go through `unix.Openat`/`unix.Fstatat` with raw flag integers.
- **`*at` calls without a no-follow-any flag.** macOS `unlinkat`, `renameat`, `mkdirat`, `symlinkat` and
  `readlinkat` do not accept `AT_SYMLINK_NOFOLLOW_ANY`. Given a multi-component path they would follow a symlink in
  a middle component. capfs therefore never passes a multi-component path to them. It first opens the parent
  directory with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC` and then calls the `*at` function on
  `(parentFd, baseName)`, where `baseName` has no `/`. See "Parent descriptor discipline" below.
- **Lock-free, deterministic policy.** Because `policy` is pure and returns copies, no mutex is needed; the
  determinism and `-race` requirements (Requirement 10 criteria 8 and 9) are met by never sharing mutable state
  across a `Decide` call.

## Architecture

### Package placement and layering

```mermaid
graph BT
  subgraph Layer0["Layer 0 — pure logic"]
    policy["internal/policy\nparse/print permit, Canonical, Decide,\nmatch, Symlink, MCP, Limits, Narrow"]
  end
  subgraph Layer1["Layer 1 — host file access"]
    capfs["internal/capfs\nRoot (one dir fd), *at + O_NOFOLLOW_ANY,\nBoundedRead, SelfTest"]
  end
  gomod["go.mod / go.sum (module root)\ngo 1.27.4 · go-toml/v2 · x/sys · x/text · rapid"]
  policy -. "imports nothing internal" .-> none0[" "]
  capfs -. "imports nothing internal" .-> none1[" "]
  style none0 fill:none,stroke:none
  style none1 fill:none,stroke:none
  gomod --- policy
  gomod --- capfs
```

Both packages sit at the bottom of the layering table and import **no** package whose path begins with the
module path. `policy` additionally imports none of `os`, `os/exec`, `net`, `net/http`, `syscall`, `unsafe`,
`io/ioutil`, `path/filepath`, or any `golang.org/x/sys/...` package (Requirement 2 criterion 4). `capfs` is the
only place `golang.org/x/sys/unix` and `*at` syscalls appear for project paths. The `scripts/kiro-layering-check.py`
table already lists both with empty allowed-import sets, satisfying Requirement 2 criterion 9; no change to that
script is required.

### `internal/policy` internal structure

The package is one Go package split across files by concern, all `package policy`:

| File | Contents |
| --- | --- |
| `permit.go` | `Permit`, `Limits`, `MCPServer`, `RegistryRoute`, `ProviderRoute` types; `Permit.Equal`; deep-copy helper |
| `parse.go` | `Parse` (bytes → `Permit`), strict TOML decode into a wire struct, validation, `ErrInvalidPermit` |
| `hosts.go` | host syntax, IP-literal rejection, the `github.com` rule, URL and route-prefix validation |
| `print.go` | `Print` (`Permit` → bytes), re-validates before emitting |
| `canonical.go` | `Canonical`, `Rejected_Rune` test, Cherokee fix, length checks, `ErrBadPath` |
| `case_unstable.go` | precomputed Case_Unstable_Rune table (U+0131) and, after task 3.10, the Ypogegrammeni_Rune table |
| `pattern.go` | pattern compile + `match`/`Covers`, bounded matcher |
| `phase.go` | `Phase`, `ParsePhase`, `ErrUnknownPhase`, `CanaryAction`, `CanaryContent`, `ExactCanaries` |
| `decide.go` | `Op`, `Verdict`, `Decide`, `Decider`, `WithProtected` |
| `symlink.go` | `CheckSymlink`, `.` collapsing, lexical resolution, package-output-tree logic |
| `egress.go` | read-only getters: `PackageOutputNames`, `ConnectHosts`, `RegistryRoutes`, `ProviderRoutes`, `MCPServers`, `Agents` |
| `mcp.go` | `MCPServer` lookup, `MCPToolAllowed` |
| `narrow.go` | `Narrow`, `airlock.toml` wire struct, `ErrInvalidAirlockToml` |
| `limits.go` | `LimitsFor`, ranges/defaults |
| `default-permit.toml` | embedded via a single `//go:embed` |
| `embed.go` | the one `//go:embed default-permit.toml` directive and `DefaultPermitBytes()` |

Tests, `rapid` properties and fuzz targets live in `*_test.go` beside the code; fuzz seed corpora under
`internal/policy/testdata/fuzz/<target>/`.

### `internal/capfs` internal structure

| File | Contents |
| --- | --- |
| `capfs.go` | `Root`, `Open`, `Close`, path validation (`ErrEscapes`, `ErrInvalidPath`), `walkParent`/`openDirAt`, `symlinkError` |
| `ops.go` | the Root_Operations: OpenFile/Stat/Readlink/ReadDir/Mkdir/Remove/Rename/Chmod/Chtimes/Symlink/Truncate |
| `read.go` | `BoundedRead` (`ErrNotRegular`, `ErrTooLarge`) |
| `flags.go` | open-flag validation (`ErrFlags`), constant `oNofollowAny`, `atSymlinkNofollowAny` |
| `selftest.go` | `SelfTest` (`ErrSelfTest`), temp fixture, middle-symlink + swap-race checks |
| `errors.go` | sentinel errors |

### Control flow for a single decision

```mermaid
flowchart TD
  A["Decide(phase, op, path)"] --> B{phase valid?}
  B -- no --> D[Deny]
  B -- yes --> C{op defined?}
  C -- no --> D
  C -- yes --> E["Canonical(path)"]
  E -- Path_Error --> D
  E -- canonical form --> F{Hidden_Path .airlock?}
  F -- yes --> D
  F -- no --> G{op Link or Mknod?}
  G -- yes --> D
  G -- no --> H{"write-class AND (Protected_Path or root)?"}
  H -- yes --> D
  H -- no --> I{Canary_Pattern covers?}
  I -- yes, read-class --> CAN[Canary]
  I -- yes, write-class --> D
  I -- no --> J{Deny_Pattern covers?}
  J -- yes --> D
  J -- no --> K{write-class AND Writable_Pattern covers?}
  K -- yes --> AL[Allow]
  K -- no --> L{read-class?}
  L -- yes --> AL
  L -- no --> D
```

This is the fixed precedence of Requirement 10 criterion 6, read top to bottom; the first rule that applies
wins. Every branch terminates in a `Verdict`, and the `switch`/`if` ladder ends in `Deny` (fail closed,
Requirement 10 criteria 2–5).

## Components and Interfaces

All identifiers below are proposals; sentinel names come from the requirements glossary (open question 54,
Decision D-54: keep the names as written).

### Go module (Requirement 1)

`go.mod` declares `module airlock`, `go 1.27.4`, no `toolchain` line (D-1, D-3), and exactly four direct
requirements: `github.com/pelletier/go-toml/v2 v2.4.3`, `golang.org/x/sys v0.50.0`, `golang.org/x/text v0.44.0`,
`pgregory.net/rapid v1.3.0`, with no `replace` or `retract`. `go.sum` is committed and passes `go mod verify`.
Completed task 1.1 wrote the placeholder `module github.com/airlock/airlock`; task 1.2 changes that one line. No code
hard-codes the module path: the purity tests read it from `go.mod`, and the layering check reads it from
`go list -m`.

### `internal/policy` exported surface

```go
package policy

// Permit and value types
type Permit struct { /* unexported fields; see Data Models */ }
func (p Permit) Equal(q Permit) bool            // Permit_Equal
type Limits struct { WriteBudgetBytes, SessionSeconds int64 }
type MCPServer struct { Name, URL string; Tools []string; Credential string } // Credential "" = none
type RegistryRoute struct {
    Registry   string // owning registry entry name
    Prefix     string // starts with "/pkg/", ends with "/"
    Upstream   string // https URL as written
    Host       string // host of Upstream
    Credential string // Credential_Reference or ""
}
type ProviderRoute struct {
    Provider   string
    Prefix     string // starts and ends with "/", not under /pkg/ or /mcp/
    Upstream   string // https base URL as written
    Host       string
    AuthHeader string // lowercase header name, e.g. "x-api-key" or "authorization"
    AuthScheme string // "" or e.g. "Bearer"
    Credential string // Credential_Reference, required
}

// Parsing and printing (Req 3, 4, 15)
var ErrInvalidPermit error
func Parse(doc []byte) (Permit, error)
func Print(p Permit) ([]byte, error)
func DefaultPermitBytes() []byte                 // the embedded default-permit.toml

// Canonicalization (Req 5)
var ErrBadPath error
func Canonical(path string) (string, error)

// Phases, canaries (Req 7, 15)
type Phase int                                   // zero value invalid
const ( PhaseInvalid Phase = iota; PkgInstall; AgentCode )
var ErrUnknownPhase error
func ParsePhase(s string) (Phase, error)
func (p Permit) CanaryAction(ph Phase) CanaryAction   // invalid phase → Kill
type CanaryAction int
const ( CanaryKill CanaryAction = iota; CanaryAlert )
func CanaryContent() []byte                       // fresh copy of "# placeholder\n"
func (p Permit) ExactCanaries(ph Phase) []string  // canonical, deduped, stable order

// Decisions (Req 8, 9, 10)
type Op int
const ( OpInvalid Op = iota; OpLookup; OpRead; OpReadlink; OpWrite; OpCreate;
        OpRemove; OpRename; OpSymlink; OpSetAttr; OpLink; OpMknod )
type Verdict int
const ( Deny Verdict = iota; Allow; Canary )      // zero value Deny
type Decider struct { /* immutable after build */ }
type Option func(*deciderConfig) error
func WithProtected(path string) Option
func (p Permit) Decider(opts ...Option) (*Decider, error) // ErrBadPath if a protected path is bad
func (d *Decider) Decide(ph Phase, op Op, path string) Verdict

// Symlink targets (Req 11)
func (p Permit) CheckSymlink(linkPath, target string) error  // nil = accept

// MCP (Req 12)
func (p Permit) MCPServer(name string) (MCPServer, bool)
func (p Permit) MCPToolAllowed(server, tool string) bool

// Read-only surface for journal, egress and cmd/airlock (Req 24); every result is a fresh deep copy
func (p Permit) PackageOutputNames() []string
func (p Permit) ConnectHosts(ph Phase) ([]string, error)     // general then per-phase, deduped; ErrUnknownPhase
func (p Permit) RegistryRoutes() []RegistryRoute
func (p Permit) ProviderRoutes() []ProviderRoute
func (p Permit) MCPServers() []MCPServer
func (p Permit) Agents() []string

// Limits (Req 13)
func (p Permit) LimitsFor(ph Phase) (Limits, error)          // ErrUnknownPhase on invalid phase

// Narrowing (Req 14)
var ErrInvalidAirlockToml error
func Narrow(base Permit, airlockToml []byte) (Permit, error)
```

Design points:

- **`Decider` built once, queried many times.** `Permit.Decider(opts...)` validates and compiles patterns and
  the `WithProtected` set up front (returning `ErrBadPath` for a bad protected path, Requirement 8 criterion 4)
  then `Decide` is a pure read of immutable data, safe for concurrent callers with no lock (Requirement 10
  criteria 8, 9). `Decide` itself never returns an error: a bad phase, op or path yields `Deny`.
- **Canary content isolation.** `CanaryContent()` returns a fresh 14-byte slice on every call so a caller
  mutating it cannot affect a later call (Requirement 7 criterion 8). The canonical bytes are a package
  constant string; the function copies it.
- **Returned slices are copies.** `ExactCanaries`, `MCPServer`/`MCPServers` (including each `Tools` slice),
  `LimitsFor`, and every Requirement 24 getter return freshly allocated values; mutating them does not change the
  `Permit` (Requirements 7.9, 12.7, 13.6, 24.9). Getters return Credential_Reference strings only and never resolve
  them (Requirement 24.10); resolution belongs to `egress` and `cmd/airlock`.
- **Routes own their hosts.** There is no separate host list for registries or providers: the host of each route
  is derived from its upstream URL and stored on the route. Dropping a registry or provider entry therefore drops its
  routes and their hosts in one step (D-39, Requirement 14.14). `ConnectHosts` is independent of registries and
  providers, and `Narrow` leaves it unchanged.

### `internal/capfs` exported surface

```go
package capfs

var ( ErrEscapes, ErrInvalidPath, ErrSymlink, ErrClosed,
      ErrFlags, ErrNotRegular, ErrTooLarge, ErrSelfTest error )

type Root struct { /* holds one dir fd + close state */ }

func Open(hostPath string) (*Root, error)   // resolves symlinks in hostPath; see D-41
func (r *Root) Close() error

// Root_Operations (each validates its path args first). This list is the reviewed golden surface of
// Requirement 18.3; the surface test holds exactly these signatures.
func (r *Root) OpenFile(path string, flags int, perm os.FileMode) (*os.File, error)
func (r *Root) BoundedRead(path string, max int64) ([]byte, error)   // Req 19
func (r *Root) Stat(path string) (os.FileInfo, error)                // lstat semantics; Sys() is *unix.Stat_t
func (r *Root) Readlink(path string) (string, error)
func (r *Root) ReadDir(path string) ([]os.DirEntry, error)
func (r *Root) Mkdir(path string, perm os.FileMode) error
func (r *Root) Remove(path string) error                             // file, symlink or empty directory
func (r *Root) Rename(oldPath, newPath string) error
func (r *Root) Chmod(path string, mode os.FileMode) error
func (r *Root) Chtimes(path string, atime, mtime time.Time) error
func (r *Root) Symlink(target, linkPath string) error
func (r *Root) Truncate(path string, size int64) error               // Req 25

func SelfTest() error                         // Req 20
```

Design points:

- **No hard links, no device nodes.** The surface deliberately omits any link/mknod/mkfifo/bind operation
  (Requirement 18 criteria 1–2). A surface test compares the exported API against a reviewed golden list and
  fails on any addition, removal or signature change (Requirement 18 criterion 3). A source-scan test asserts
  no non-test source calls `link`/`linkat`/`mknod`/`mknodat`/`mkfifo`/`mkfifoat`/`bind` or their `unix`
  wrappers (criterion 2).
- **Every open carries `O_NOFOLLOW_ANY | O_CLOEXEC`.** The flag validator (`flags.go`) rejects any caller flag
  outside `{O_RDONLY,O_WRONLY,O_RDWR,O_CREAT,O_EXCL,O_TRUNC,O_APPEND}` and any invalid access mode
  (`ErrFlags`, Requirement 18 criterion 6) before any syscall, then ORs in `O_NOFOLLOW_ANY` and `O_CLOEXEC`
  regardless of what the caller passed.
- **One descriptor per bounded read.** `BoundedRead` opens once with `O_NOFOLLOW_ANY`, `fstat`s the fd to check
  regular-file type and size, then reads at most `max+1` bytes from the same fd, so a swap between check and
  read cannot redirect it (Requirement 19 criteria 4, 6). It closes the fd on every path (criterion 7).
- **Close is idempotent-error.** A second `Close` returns `ErrClosed` (Decision D-44); operations after `Close`
  return `ErrClosed` without a syscall and never act on a reused descriptor number (Requirement 16 criteria 9,
  12, 13), enforced by an atomic state guard.
- **Root open.** `Open` resolves symlinks in the trusted host path with `filepath.EvalSymlinks`, then opens the
  resolved path with `O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC`. The resolved path holds no symlink, so
  `O_NOFOLLOW_ANY` only refuses one swapped in between the two steps (Requirement 18.4). Completed task 15.2 opens
  without `O_NOFOLLOW_ANY`; task 15.9 adds it.

### Parent descriptor discipline (Requirement 17.10)

Every Root_Operation ends in one system call on `(parentFd, baseName)`, where `baseName` is a single component:

1. `checkPaths` validates every path argument before any system call.
2. `walkParent(rootFd, path)` opens each non-final component in turn with
   `openat(cur, comp, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC)` and closes the previous intermediate
   descriptor. It returns the parent descriptor and the base name. For a single-component path the parent is the
   root descriptor itself, which is never closed by the operation. A symlink in a middle component fails the
   `openat` with `ELOOP` or `ENOTDIR`, which `symlinkError` maps to `ErrSymlink` with the errno still wrapped.
3. The final call runs on `(parentFd, baseName)`, and the operation closes `parentFd` before it returns.

Opening the parent with one multi-component `openat(rootFd, parentDir, O_RDONLY|O_DIRECTORY|O_NOFOLLOW_ANY|O_CLOEXEC)`
gives the same guarantee, because `O_NOFOLLOW_ANY` refuses a symlink in any component. The completed
component-by-component walk in `capfs.go` is used because it reports which component was the symlink. The two are
equivalent for confinement, and no rewrite is needed.

| Operation | Final call on `(parentFd, baseName)` |
| --- | --- |
| `OpenFile` | `openat(parentFd, name, flags\|O_NOFOLLOW_ANY\|O_CLOEXEC, mode)`; a final symlink fails with `ELOOP` → `ErrSymlink` |
| `BoundedRead` | `openat(..., O_RDONLY\|O_NONBLOCK\|O_NOFOLLOW_ANY\|O_CLOEXEC)`, then `fstat`/`read`/`close` on that fd |
| `Stat` | `fstatat(parentFd, name, &st, AT_SYMLINK_NOFOLLOW_ANY)`; `""` stats the root with `fstat(rootFd)`; `Sys()` is the `*unix.Stat_t` |
| `Readlink` | `readlinkat(parentFd, name)`; a non-symlink returns the wrapped `EINVAL` |
| `ReadDir` | `openat(..., O_RDONLY\|O_DIRECTORY\|O_NOFOLLOW_ANY\|O_CLOEXEC)`, then list that fd; `""` lists a dup of the root fd |
| `Mkdir` | `mkdirat(parentFd, name, perm & 0o777)` |
| `Remove` | `fstatat(..., AT_SYMLINK_NOFOLLOW_ANY)`; a directory → `unlinkat(parentFd, name, AT_REMOVEDIR)`, anything else (including a symlink) → `unlinkat(parentFd, name, 0)`. A type change between the two calls surfaces as the wrapped errno (`EPERM`, `ENOTDIR`, `ENOTEMPTY`) |
| `Rename` | both arguments walked independently; `renameat(oldParentFd, oldName, newParentFd, newName)`; a symlink at either name is moved or replaced, never followed |
| `Chmod` | `fchmodat(parentFd, name, mode & 0o777, AT_SYMLINK_NOFOLLOW_ANY)`; `""` uses `fchmod(rootFd)` |
| `Chtimes` | `utimensat(parentFd, name, ts, AT_SYMLINK_NOFOLLOW_ANY)`; `""` uses `futimens(rootFd)` |
| `Symlink` | `symlinkat(target, parentFd, name)`; the target string is stored as given (policy checks it earlier, in `p9fs`) |
| `Truncate` | `size < 0` → wrapped `EINVAL` before any open; `openat(..., O_WRONLY\|O_NONBLOCK\|O_NOFOLLOW_ANY\|O_CLOEXEC)`, `fstat` the fd, non-regular → `ErrNotRegular`, else `ftruncate(fd, size)`, then close |

`O_NONBLOCK` on the `Truncate` open is an addition to the user's `O_WRONLY|O_NOFOLLOW_ANY|O_CLOEXEC`: without it, an
`O_WRONLY` open of a FIFO with no reader blocks forever. With it the open fails with `ENXIO`, or succeeds and the
`fstat` check refuses the FIFO. A directory fails the open with `EISDIR`. Where `fchmodat` with
`AT_SYMLINK_NOFOLLOW_ANY` is not supported for a final symlink, the fallback is to open the entry with
`O_SYMLINK|O_NOFOLLOW_ANY|O_CLOEXEC` from the parent and `fchmod`/`futimes` that fd. Either way the parent was opened
under `O_NOFOLLOW_ANY`, so no middle component is followed.

### Confinement_Check scope (Requirement 2.12, D-5)

The Confinement_Check (`scripts/kiro-confinement-check.py`) is final as shipped by completed task 14. This spec
makes no further change to it or to `scripts/test_kiro_hooks.py`. Its behaviour, which Requirement 2 criterion 12
now states exactly:

- **`internal/policy/`: full-file scan.** Every line of every non-test `.go` file present in the working tree is
  checked, whether the file is untracked, changed, or committed and unchanged, and without needing git. The
  `airlock:allow-host-fs` marker never exempts a line here; any occurrence of it (code, comment or string) is a
  violation in itself, because `policy` must never touch host files.
- **Rest of `internal/` and `cmd/airlock/`: changed-lines scan.** Only lines added since `HEAD` are checked, and
  the marker on the line or the line above exempts a genuine out-of-project access. This is a review tripwire, as
  `.kiro/steering/security-invariants.md` describes it, not a proof.
- **Not scanned:** `internal/capfs/` (the one package allowed to call the host filesystem), `*_test.go`,
  `testdata/` under `internal/policy/`, and `cmd/airlock-init/` (the guest is a separate trust domain).

The Go-side guarantees for `capfs` (no `link`/`mknod` calls, the golden surface, `O_NOFOLLOW_ANY` on every open)
come from the capfs Test_Suite and the Security_Rule_Register, not from this hook.

## Data Models

### Permit (in-memory)

```go
type Permit struct {
    phases   map[Phase]phaseRules   // only PkgInstall, AgentCode ever keyed
    pkgOut   []string               // canonical package-output names, order preserved, deduped
    connect  []string               // general Connect_Hosts, both phases
    registries []registry           // order preserved; names unique
    providers  []ProviderRoute      // one route per provider; order preserved; names unique
    agents     []string             // Agent_Names; order preserved; unique
    mcp        []MCPServer          // order preserved; names unique
}

type phaseRules struct {
    writable     []pattern          // compiled Writable_Patterns
    deny         []pattern          // compiled Deny_Patterns
    canaries     []pattern          // compiled Canary_Patterns
    canaryAction *CanaryAction      // nil = unset → phase default (kill/alert)
    connect      []string           // per-phase Connect_Hosts
    limits       partialLimits      // only keys present in the document; missing → default
}

type registry struct {
    name       string
    credential string               // "" = none
    routes     []RegistryRoute      // at least one; each carries Registry == name
}
```

`Permit` fields are unexported; equality is `Permit.Equal`, which compares Limits, MCP tool allowlists and
credential references, element-by-element for lists and by key-set+value for maps (glossary `Permit_Equal`).
Decision D-15: **list order is preserved and significant** for round-trip fidelity (Requirement 4 criteria 2,
5 demand byte-stable reprinting), so `Equal` compares lists positionally rather than as sets.

### `permit.toml` wire schema

```toml
package_outputs = ["node_modules", "vendor"]

[egress]
connect_hosts = []                       # general Connect_Hosts (both phases)
agents = ["claude", "opencode"]          # Agent_Names

[[egress.registries]]
name = "packagist"
credential = "env:AIRLOCK_PACKAGIST"     # optional
  [[egress.registries.routes]]
  prefix = "/pkg/packagist/"
  upstream = "https://repo.packagist.org/"
  [[egress.registries.routes]]
  prefix = "/pkg/packagist-dist/"
  upstream = "https://codeload.github.com/"   # GitHub_Archive_Host: allowed only here

[[egress.providers]]
name = "anthropic"
prefix = "/provider/anthropic/"
upstream = "https://api.anthropic.com/"
auth_header = "x-api-key"
auth_scheme = ""                          # optional; e.g. "Bearer" with auth_header = "authorization"
credential = "keychain:airlock-anthropic" # required

[[mcp]]
name = "docs"
url = "https://mcp.example.com/"
tools = ["search"]
credential = "env:AIRLOCK_DOCS_MCP"       # optional

[phases."pkg:install"]
writable = ["node_modules/**", "vendor/**", "package.json", "pnpm-lock.yaml"]
deny = []
canaries = [".env", "**/.env", "**/.env.*"]
canary_action = "kill"
connect_hosts = []                        # per-phase Connect_Hosts
  [phases."pkg:install".limits]
  write_budget_bytes = 2147483648
  session_seconds = 1800
```

Host rules (`hosts.go`, Requirement 3 criteria 11 and 12, D-8, D-9). Every host position is checked with the same
syntax rules and IP-literal rejection. The GitHub rule then depends on the position:

| Host position | `github.com` | other `*.github.com` | `api.github.com`, `codeload.github.com` |
| --- | --- | --- | --- |
| Connect_Host (general or per phase) | reject | reject | reject |
| Provider_Route upstream | reject | reject | reject |
| MCP server URL | reject | reject | reject |
| Registry_Route upstream | reject | reject | **accept** |

The exception is safe because the `egress` component serves every Registry_Route as GET and HEAD only under
`/pkg/*`, with no CONNECT (steering, "Credentials and egress"). Composer needs these two hosts for Packagist dist
archives. The permit has no method field, so a GitHub_Archive_Host can never be reached by another method through a
Permit.

Route prefixes (Requirement 3 criteria 18 and 19) are unique across all registry and provider routes, so `egress`
can dispatch by longest prefix without ambiguity. Provider prefixes may not start with `/pkg/` or `/mcp/`;
`/mcp/<name>` is reserved for the MCP gateway.

### Pattern (compiled)

A `pattern` is a slice of components; each component is one of: a literal (byte-exact match), a wildcard
(segment with `*` runs, compiled to an anchored matcher that never crosses `/`), or the `**` doublestar
(matches zero or more whole components). Patterns are compiled from `Canonical_Form` at `Parse`/`Decider`-build
time; matching is purely lexical. Decision D-11: a Pattern component that the Canonicalizer accepts but that is
not already in Canonical_Form is **rejected at parse time** (fail closed), so stored patterns are always
canonical and matching needs no per-query normalization of the pattern side.

### Limits (D-35)

Limits hold exactly two fields per phase. VM sizing (`cpus`, `mem_mib`) is owned by
`~/.config/airlock/setup.toml`, outside this spec, so each setting has one owner. The table is the single source the
parser range-checks against (Requirement 3 criterion 14) and the default permit populates for both phases
(Requirement 13 criterion 4, Requirement 15 criterion 9).

| Field (TOML key) | Type | Min | Max | Unit | Default `pkg:install` | Default `agent:code` |
| --- | --- | --- | --- | --- | --- | --- |
| `write_budget_bytes` | integer | 0 | 17179869184 (16 GiB) | bytes written, enforced later by `quota` | 2147483648 (2 GiB) | 4294967296 (4 GiB) |
| `session_seconds` | integer | 1 | 86400 | wall-clock seconds, enforced later by `cmd/airlock` | 1800 | 7200 |

Both are integers, so Requirement 3 criterion 14's "TOML type other than integer" check is uniform. `policy` only
stores and range-checks them; enforcement belongs to `quota` and `cmd/airlock`. A missing key takes the default for
that phase and field. A present key of value 0 is distinct from a missing one (Requirement 13 criterion 2) and is
accepted only where 0 is within range: `write_budget_bytes` accepts it, `session_seconds` rejects it. Any other key
under `limits`, including `vm_memory_mib` or `vm_vcpus`, is an unknown key and is rejected with its Key_Path.

### Credential references

A `Credential_Reference` is `keychain:airlock-<name>` or `env:AIRLOCK_<NAME>`. Decision D-10: `<name>` for
Keychain is `[a-z0-9-]{1,64}` and `<NAME>` for env is `[A-Z0-9_]{1,64}`. The parser validates the grammar and,
on failure, returns an error that names the credential *field* but never the offending *value*, including
through the whole `errors.Unwrap` chain (Requirement 3 criterion 13).

### Wire structs for TOML

`Parse` and `Narrow` decode into dedicated wire structs (not `Permit`) with `DisallowUnknownFields`, then
validate and convert into `Permit`. This keeps strictness localized and lets validation produce
key-path-bearing errors. The wire structs mirror the documented `permit.toml` / `airlock.toml` schema exactly;
any field not in the struct triggers `StrictMissingError` → `ErrInvalidPermit` / `ErrInvalidAirlockToml` with
the key path (Requirements 3.3, 14.3).

The `airlock.toml` wire schema has exactly three optional top-level keys, each an array of strings:
`registries`, `providers` and `agents`. Absent means "keep every base entry"; present (even empty) means "exactly
these". A selected registry keeps all of its Registry_Routes; a dropped one loses all of them, and the same holds
for providers (D-39, Requirement 14.14). `connect_hosts`, MCP servers, limits and path rules cannot be named, so
`Narrow` never changes them.

### `default-permit.toml` and the drift check

`internal/policy/default-permit.toml` is embedded via a single `//go:embed` (Requirement 2 criterion 5). The
root `permit.toml` must be byte-identical (Requirement 15 criterion 2). The drift test reads the root
`permit.toml` through the test's own `os.ReadFile` (tests may touch the filesystem; the confinement rule binds
non-test sources only) and compares bytes, reporting the first differing offset and both lengths, failing (not
skipping) on any mismatch (Requirement 15 criterion 3).

Default content (Requirement 15, D-24, D-35):

- Canaries `.env`, `**/.env` and `**/.env.*` for both phases, so `.env` is an Exact_Canary (planted even when
  absent) and `sub/.env` and `a/.env.local` are also canaries. Canary actions are `kill` for `pkg:install` and
  `alert` for `agent:code`.
- Package outputs `node_modules` and `vendor`. `pkg:install` writable patterns cover the package-output trees and
  the manifests and lockfiles of the four package managers; `agent:code` writable patterns cover `**` (built-in
  protections still deny `.git`, `.airlock`, the root and protected paths).
- Registries `npm` (`/pkg/npm/` → `https://registry.npmjs.org/`), `pypi` (`/pkg/pypi/` → `https://pypi.org/` and
  `/pkg/pypi-files/` → `https://files.pythonhosted.org/`), and `packagist` (`/pkg/packagist/` →
  `https://repo.packagist.org/`, `/pkg/packagist-dist/` → `https://codeload.github.com/`, `/pkg/packagist-api/` →
  `https://api.github.com/`). The two GitHub_Archive_Hosts appear only here.
- Provider `anthropic` (`/provider/anthropic/` → `https://api.anthropic.com/`, `x-api-key`, no scheme,
  `keychain:airlock-anthropic`). Agents `claude` and `opencode`. No Connect_Hosts and no MCP servers.
- Both limits set for both phases to the table defaults. No `airlock:allow-secret` marker; credential fields hold
  only Credential_References.

The exact route list is the implementer's to finish in task 7.2 within these rules; the tests check the rules, not
the list.

## Decisions on open questions

Each decision records the open-question number from the requirements. All decisions are final; the user confirmed
the previously flagged ones (D-1, D-5, D-8, D-9, D-17, D-23, D-24, D-30, D-31, D-35, D-39, D-40, D-45, D-48).
Decisions A to G, at the end, were made during implementation.

- **D-1 (Q1) Module path.** `module airlock`. Task 1.2 replaces the placeholder line written by task 1.1; nothing
  else depends on the literal.
- **D-2 (Q2) Pinned modules.** Only the four modules these packages need; `vz` and `p9` are deferred to the
  `vm`/`p9fs` specs. Confirmed as intended.
- **D-3 (Q3) `toolchain`.** `go.mod` has no `toolchain` directive (Requirement 1 criterion 1).
- **D-4 (Q4) Test-file layering.** Enforced by the Go `Import_Purity_Test` (Requirement 2 criterion 8) for
  `policy`, plus a sibling test for `capfs`, since `go list` omits test imports. The Python layering check
  covers non-test imports only, as today.
- **D-5 (Q5) Confinement coverage.** Keep the scripts as shipped by task 14: full-file scan of `internal/policy/`
  with the marker itself a violation there; changed-lines scan elsewhere. Requirement 2.12 is narrowed to match. No
  further script or script-test change. See "Confinement_Check scope" above.
- **D-6 (Q6) Banned imports.** `os/signal`, `os/user`, `io/fs` and cgo are **not** needed by layer 0 and the
  Import_Purity_Test's banned list is the one in Requirement 2 criterion 4; `io/fs` is allowed (type-only, no
  host access), `os/signal`/`os/user`/cgo are not used. No widening of the banned list beyond criterion 4.
- **D-7 (Q7) Permit size cap.** 1 MiB for `permit.toml`, as written; `airlock.toml` stays 64 KiB.
- **D-8 (Q8) `github.com` in a user permit.** The parser rejects `github.com` in every host position, including
  the host user's own permit, and rejects every other `*.github.com` host except a GitHub_Archive_Host
  (`api.github.com`, `codeload.github.com`) used as a Registry_Route upstream. See the host-rules table.
- **D-9 (Q9) Other host checks.** The host syntax of Requirement 3 criterion 11 applies to Connect_Hosts and to
  registry, provider and MCP URL hosts. IP literals are rejected in every position. The GitHub rule applies per
  position as in the host-rules table.
- **D-10 (Q10) Credential grammar.** `[a-z0-9-]{1,64}` (Keychain), `[A-Z0-9_]{1,64}` (env). See Data Models.
- **D-11 (Q11) Non-canonical pattern components.** Rejected at parse time (fail closed); stored patterns are
  always canonical.
- **D-12 (Q12) Reserved package-output names.** `*`, `**`, `.git`, `.airlock` are rejected as package-output
  names (a package-output name must be a single canonical component with no wildcard; `.git`/`.airlock` are
  reserved).
- **D-13 (Q13) Empty/partial documents.** An empty document is valid and yields a Permit equal to the
  Zero_Permit's observable behaviour with defaults applied (canary actions default kill/alert, limits default,
  no path rules → reads allowed, writes denied). A document may omit a phase table or a canary action; defaults
  fill in.
- **D-14 (Q14) Secrets in decoder errors.** Yes: criteria 3, 5 and 15 errors re-derive the key path from
  structure and never echo the raw offending line/value. Credential values specifically are covered by
  criterion 13 across the unwrap chain.
- **D-15 (Q15) List order.** Order is significant and preserved; `Permit_Equal` compares lists positionally.
- **D-16 (Q16) Fallible printer.** Yes: `Print` returns `([]byte, error)` and returns `ErrInvalidPermit` for a
  Permit whose printed form the parser would reject (Requirement 4 criterion 7).
- **D-17 (Q17) APFS case folding.** A comparison test against a case-insensitive APFS volume lives in
  `internal/policy/apfs_manual_test.go` behind the opt-in build tag `apfsmanual`. The default
  `go test -race -count=1` never compiles it, so it has zero skips (Requirement 23 criterion 1). Run it with
  `go test -tags apfsmanual -run TestAPFSCaseFolding ./internal/policy`. Residual risk accepted by the user.
- **D-18 (Q18) Unassigned runes.** Cn (unassigned) runes are **accepted** (not added to Rejected_Rune), to
  avoid tying correctness to the `x/text` Unicode version. Rejected_Rune stays exactly Cc, Cf,
  Default_Ignorable and variation selectors; Case_Unstable_Runes and Ypogegrammeni_Runes are rejected separately
  (Decisions A and B).
- **D-19 (Q19) Backslash.** `\` is an ordinary character within a component, not rejected.
- **D-20 (Q20) Length limits.** The 4,096-byte path and 255-byte component caps apply to both input and
  canonical form (Requirement 5 criteria 8, 13).
- **D-21 (Q21) Matcher bounds.** Confirmed as the runtime bound of Requirement 6 criterion 7 (64 components, 16
  `**`, 16 `*`/component, 10 ms on an already-canonical path; Decision F). Patterns exceeding these structural
  bounds are also rejected at parse time so the stored pattern can never exceed them.
- **D-22 (Q22) Matching API.** Internal `match`/`Covers` take the already-canonical path; the public
  `Decide`/`CheckSymlink` canonicalize once and, on a Path_Error, fail closed (`Deny`/reject). No public
  `(bool, error)` matcher is exported in this spec.
- **D-23 (Q23) Nested `.git`/`.airlock`.** This spec keeps the built-in protections root-anchored, as Requirement 8
  states. Nested `.git` directories (submodules, vendored repos) are left to a later spec.
- **D-24 (Q24) Nested `.env`.** The default permit lists `.env`, `**/.env` and `**/.env.*` for both phases.
  `.env` stays an Exact_Canary, and `sub/.env` is also a canary (Requirement 15 criterion 4).
- **D-25 (Q25) Read default.** Reads are allowed by default unless a deny/canary/hidden rule applies
  (Requirement 10 criterion 6 rule g). Not changed to require an explicit readable pattern.
- **D-26 (Q26) Exact_Canary on invalid phase; CanaryContent type.** Invalid phase → empty list (Requirement 7
  criterion 11). `CanaryContent` returns a fresh `[]byte` copy of a string constant, satisfying criterion 8.
- **D-27 (Q27) `WithProtected` edges.** `WithProtected("")` is rejected (empty path → `ErrBadPath`) rather than
  making everything read-only; `*` in a `WithProtected` path is treated as a Pattern (fail closed, Requirement
  8 criterion 3).
- **D-28 (Q28) Rename paths.** `Decide` takes one path; checking both rename source and destination is the
  `p9fs` spec's job. Confirmed.
- **D-29 (Q29) Zero Op; concurrency load.** The zero `Op` is undefined → `Deny`. The load is 8 goroutines ×
  1,000 calls as written.
- **D-30 (Q30) `.` and empty components.** `Canonical` and capfs keep rejecting `.` and empty components in paths.
  `CheckSymlink` collapses `.` components in a relative target before checking it, so `./bin/cli.js` is checked as
  `bin/cli.js`. It still rejects an empty target, an empty Collapsed_Target (`.`, `./.`), a leading `/`, `//`, a
  trailing `/` (including `./`), NUL and Rejected_Runes, and any `..` that has no Outermost_Package_Output_Tree or
  leaves it.
- **D-31 (Q31) pnpm workspace links.** Links such as `node_modules/@scope/pkg -> ../../packages/pkg` leave the
  outermost package-output tree and stay rejected for now (Requirement 11 criterion 12). pnpm workspaces under
  airlock need a later decision.
- **D-32 (Q32) Symlink target limit.** 4,095-byte target cap confirmed; a `..` target resolving to exactly the
  outermost package-output tree is accepted (Requirement 11 criterion 7 example).
- **D-33 (Q33) MCP allowlist validation.** Empty tool names and duplicate tool names in an allowlist are parse
  errors; `*` is allowed only as a literal tool name (no wildcard semantics). The 65,536-byte bound is a test
  domain only.
- **D-34 (Q34) Package-output look-alikes without `..`.** A target with no `..` component is accepted
  regardless of look-alike ancestor names (Requirement 11 criterion 3); resemblance only matters for `..`
  targets, where only exact canonical-equal package-output names count (criterion 6). No edit-distance notion.
- **D-35 (Q35) Limits fields/ranges.** Exactly `write_budget_bytes` and `session_seconds` per phase (see the
  Limits table). VM sizing belongs to `setup.toml`. `airlock.toml` cannot change limits (Requirement 14 keeps them
  equal to base).
- **D-36 (Q36) Omitted limits.** `Print` writes every limit explicitly (so reprint is byte-stable and the
  round trip holds); the in-memory `partialLimits` remembers which keys were present only for `Equal`/reprint
  fidelity. `LimitsFor` on a Zero_Permit returns the defaults. (If the user prefers `Print` to omit
  defaulted keys, that breaks byte-stability guarantees and is not recommended.)
- **D-37 (Q37) Unknown entries in `airlock.toml`.** An `airlock.toml` naming a registry/agent/provider absent
  from the base is an error (Requirement 14 criterion 5), not a silent drop. Fail closed.
- **D-38 (Q38) Empty vs duplicate selections.** An empty list selects none (Requirement 14 criterion 1);
  duplicate names within a category are an error (criterion 13).
- **D-39 (Q39) Dependent hosts/routes.** Routes and their hosts belong to their registry or provider entry, so
  narrowing an entry out removes its routes and hosts from the narrowed Permit (Requirement 14 criterion 14).
  Connect_Hosts are not tied to any entry and are unchanged by narrowing.
- **D-40 (Q40) Echoed names.** `Narrow` cuts each echoed `airlock.toml` name to at most 128 bytes at a UTF-8
  boundary (Requirement 14 criterion 15). `cmd/airlock` applies `proto.Sanitize` before printing; `policy` does not
  import `proto` (layering).
- **D-41 (Q41) Root path symlinks.** `capfs.Open` resolves symlinks in the *host path used to open the root*
  (so `/var`→`/private/var` works) and confines only paths *below* the root. Confirmed (Requirement 16
  criterion 1).
- **D-42 (Q42) BoundedRead placement.** Kept in `capfs` this spec, so `cmd/airlock` can load `airlock.toml`
  through capfs with the size/type checks (Requirement 19). Confirmed.
- **D-43 (Q43) BoundedRead maximum.** 1 MiB ceiling on `max`; an out-of-range `max` is rejected, not clamped
  (Requirement 19 criterion 5).
- **D-44 (Q44) Root descriptor/Close.** Close-on-exec set on the root fd; a second `Close` returns `ErrClosed`
  (Requirement 16 criterion 12). The design lists which operations accept an empty path (the root itself):
  `Stat`, `ReadDir`, `Chmod`, `Chtimes` on `""` act on the root; `OpenFile`/`BoundedRead`/`Mkdir`/`Remove`/
  `Readlink`/`Symlink`/`Rename`/`Truncate` require a non-empty final name and return `ErrInvalidPath` on `""`.
- **D-45 (Q45) Swap-race errors.** Accepted errors during a swap race are `ErrSymlink` or a wrapped `unix.Errno`
  (Requirement 17 criterion 5). An exclusive create over a symlink may return either `ErrSymlink` or `unix.EEXIST`
  (Requirement 17 criterion 3). A rename onto an existing symlink replaces it (criterion 4) rather than being
  refused. Confirmed as proposed.
- **D-46 (Q46) Open flags/create mode.** Caller-passed `O_CLOEXEC` and `O_NOFOLLOW_ANY` are **rejected** by the
  flag validator (fail closed; capfs sets them itself). Requirement 18 criterion 2's call-ban gets its own
  Go source-scan test. Create mode bits beyond permission bits (setuid/setgid/sticky/file-type) are masked off
  by capfs before the syscall; this rule lives in `flags.go`.
- **D-47 (Q47) SelfTest failure modes.** A fixture-cleanup failure fails the self-test (Requirement 20
  criterion 10); the 2-second bound applies under `-race` (criterion 7). Confirmed.
- **D-48 (Q48) Mutation tooling/Register location.** The Security_Rule_Register is a Go table in
  `internal/policy/mutation_register_test.go` and `internal/capfs/mutation_register_test.go`, so it compiles and
  its test and source-text references are checked. The single Mutation_Command is the stdlib-only Python script
  `scripts/kiro-mutation-check.py`, documented in this design and the README. For each entry it runs only the named
  tests with `-run '^(TestA|TestB)$'`, `-race` and `-rapid.checks=1000`, so the full check stays fast. No Makefile
  target in this spec (the Makefile does not exist yet).
- **D-49 (Q49) Mutation_Check details.** The Register may exclude non-security criteria with a one-sentence
  reason (Requirement 22 criterion 1). A Mutation_Check timeout counts as "not caught". 300 s per check as
  written.
- **D-50 (Q50) NFC/NFD seed pair.** The explicit NFC/NFD seed pair sits under a `.git` path, `.git/café` in NFC
  and NFD forms, so it exercises both the canonicalizer and a protected path.
- **D-51 (Q51) Test time bounds/fuzz scope.** The `-rapid.checks=1000` run has no separate hard time bound
  beyond Requirement 23 criterion 2's 120 s whole-suite bound at default checks; `FuzzDecideProtects` also
  checks `Link`, `Mknod` and root writes (Requirement 21 criterion 5 already implies Link/Mknod/root).
- **D-52 (Q52) Skips/home isolation.** No capfs test skips on purpose (Requirement 23 criterion 1). Pinning
  `GOCACHE`/`GOMODCACHE`/`GOPATH` to existing dirs outside the fake HOME is the way criterion 7 verifies the
  tests read nothing from HOME.
- **D-53 (Q53) Pre-set variable abort scope.** `HOME` is excluded from the Requirement 23 criterion 10 abort;
  only `AIRLOCK_STATE`/`AIRLOCK_HOME`/`AIRLOCK_CACHE` naming an existing path triggers the abort. See the
  reconciliation note below.
- **D-54 (Q54) Sentinel names.** Keep the names exactly as the requirements glossary lists them.

### Decisions made during implementation

- **A. Case-unstable runes.** `Canonical` rejects any rune whose full upper, lower or title mapping canonicalizes
  differently from the rune itself (Requirement 5 criterion 15). For x/text v0.44.0 the set is exactly U+0131. It is
  the precomputed table `caseUnstable` in `internal/policy/case_unstable.go`; `TestCaseUnstableTable` recomputes it
  over every scalar value and prints the replacement table on any difference. Done in tasks 3.1 and 3.3.
- **B. Greek ypogegrammeni.** Chained mappings broke Requirement 5 criterion 11: `ᾼ͂` (U+1FBC U+0342) canonicalizes
  to `ᾶι`, but its uppercase `ΑΙ͂` canonicalizes to `αῖ`. `Canonical` rejects U+0345 and every rune whose NFD
  contains U+0345 (Requirement 5 criterion 16), via a second precomputed table `ypogegrammeni` in
  `case_unstable.go` with an exhaustive `TestYpogegrammeniTable`. `findBadRune` reports it as kind
  "ypogegrammeni rune". With A and B, criterion 11 holds for chains of mappings; a test chains up to 4 mappings and
  asserts invariance. Task 3.10 implements it; task 3.11 tests it.
- **C. Cherokee fold fix.** `fixCherokee` in `canonical.go` maps lowercase Cherokee left after `cases.Fold` back to
  uppercase, matching Unicode 17 `CaseFolding.txt`. See the research notes.
- **D. Path-free Canonical errors.** Path_Error text never contains the raw path or a component of it (other than
  a literal `.` or `..`); it uses rune values in `U+XXXX` form, byte offsets, component indexes and lengths
  (Requirement 5 criterion 17). Guest-chosen names therefore never reach an error string through `Canonical`.
- **E. Pattern errors.** `compilePattern` errors carry the pattern text, which comes from the trusted permit, and
  wrap `ErrBadPath` when the cause is a Canonicalizer rejection. `Parse` wraps every pattern error with
  `ErrInvalidPermit` (Requirement 3 criteria 8 and 17).
- **F. Matcher timing.** The 10 ms bound of Requirement 6 criterion 7 applies to `match`/`covers` on an
  already-canonical path. Under `-race`, `Canonical` of a 4 KiB path alone takes 6 to 8.5 ms, so the timing test
  canonicalizes before starting the timer.
- **G. Test environment.** `TestMain` in each package aborts with a non-zero exit, before any test, when
  `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an existing path (a dangling symlink counts, via
  `os.Lstat`). `HOME` is never inspected (Requirement 23 criterion 10).

### Reconciling Requirement 23.10 with 23.1

Requirement 23 criterion 1 requires `go test -race -count=1 ./internal/policy ./internal/capfs` to pass with
zero skips. Criterion 10 requires each package's `TestMain` to abort (non-zero exit, before any test) when
`AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an **existing** path. Criterion 7 requires the suite
to still pass when those three variables are set to **non-existent** paths.

These coexist because the abort trigger is "names an existing path", not "is set":

- Each package gets a `TestMain(m *testing.M)` that, before `m.Run()`, inspects the three variables. For each,
  if it is set to a non-empty value and `os.Lstat` of that value succeeds (including a dangling symlink, which
  `Lstat` resolves to a link entry and so counts as existing), it writes an error naming the variable to
  stderr and calls `os.Exit(1)` — no test runs, so this is an abort, not a skip. `HOME` is never inspected
  (D-53), because it is always set and excluded by criterion 10.
- If all three are unset, empty, or name a non-existent path, `TestMain` proceeds to `m.Run()`. The scenario of
  criterion 7 (three distinct non-existent paths) therefore runs the full suite normally and satisfies
  criterion 1. Individual tests that exercise code reading these variables set them to fresh `t.TempDir()`
  subpaths for the duration of that test only (criterion 4).
- Because the abort path exits before any test registers, it does not count as a skipped test and does not
  violate criterion 1; criterion 10's own text makes it take precedence over criteria 1 and 2 when it applies.

This is the one place the two criteria appear to conflict; the "existing path" vs "set" distinction resolves it
with no skips.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system —
essentially, a formal statement about what the system should do. Properties serve as the bridge between
human-readable specifications and machine-verifiable correctness guarantees.*

`internal/policy` is a set of pure, total functions (parsers, a printer, a canonicalizer, a matcher, a
decider, a symlink checker), which is exactly where property-based testing is strongest: round trips,
invariants, idempotence, and a model-based check against the fixed decision ladder. `internal/capfs` is
mostly I/O, so its confinement guarantees are expressed as a small number of properties over generated
path arguments, flag integers, file sizes and concurrent/swap workloads, backed by the example tables the
requirements mandate. Property reflection removed redundant properties (for example the two document round
trips of Requirement 4 criteria 2 and 3 collapse into Property 7, and the per-op canary variant invariant of
Requirement 9 criterion 6 is subsumed by the Decide variant-invariance of Property 18).

Each property is implemented by a single `rapid` property test running at least 100 iterations (1,000 under
`-rapid.checks=1000`), tagged `// Feature: policy-and-capfs, Property N: <text>`.

### Property 1: Canonical idempotence

*For any* input the Canonicalizer accepts, applying the Canonicalizer to its own output returns the same
output and a nil error.

**Validates: Requirements 5.10**

### Property 2: Canonical variant-invariance

*For any* input the Canonicalizer accepts, every variant produced by one or more chained applications of full
uppercase, full lowercase, full titlecase, NFC or NFD that the Canonicalizer also accepts produces the identical
Canonical_Form. The generator chains up to 4 mappings and includes Greek, Latin-with-diacritics, Cherokee and
Turkic dotted/dotless letters, so the case-unstable and ypogegrammeni rejections are exercised.

**Validates: Requirements 5.11, 5.15, 5.16**

### Property 3: Canonical output shape invariant

*For any* input the Canonicalizer accepts, the Canonical_Form contains no Rejected_Rune, no Case_Unstable_Rune, no
Ypogegrammeni_Rune, no `..` component, no `.` component, no empty component and no leading `/`, and is valid UTF-8
in NFC.

**Validates: Requirements 5.12**

### Property 4: Canonical totality and determinism

*For any* byte string of length 0 to 8,192 bytes, the Canonicalizer returns without panicking, yielding exactly
one of (nil error, a Canonical_Form) or (an `ErrBadPath`-wrapping Path_Error, the empty string), and repeated
calls with the same input return the same result.

**Validates: Requirements 5.14, 5.9**

### Property 5: Match and Covers relation under variants

*For any* Pattern and path, the Pattern Covers the path if and only if the Pattern matches the path's
Canonical_Form or the Canonical_Form of any leading run of its components, and the match and Covers results are
identical for every path variant differing only in letter case or Unicode normalization form that the
Canonicalizer accepts.

**Validates: Requirements 6.4, 6.5**

### Property 6: Parser determinism

*For any* byte document, two `Parse` calls return two Permit_Equal Permits or two errors with identical text.

**Validates: Requirements 3.2**

### Property 7: Permit round trip

*For any* Permit P obtained by parsing a Valid_Permit_Document, parsing the bytes that `Print(P)` returns
yields a Permit that is Permit_Equal to P (Parse ∘ Print ∘ Parse is the identity on parsed Permits).

**Validates: Requirements 4.2, 4.3**

### Property 8: Printer byte-stability

*For any* valid Permit, `Print` returns byte-identical output on every call, and `Print(P)` equals
`Print(Parse(Print(P)))`, so Permit_Equal Permits always print to the same bytes.

**Validates: Requirements 4.5**

### Property 9: Credential values never appear in parser errors

*For any* invalid Credential_Reference value placed in any credential field of an otherwise valid document, the
error `Parse` returns names the credential field, and neither its text nor the text of any error reachable
through `errors.Unwrap` contains the offending value.

**Validates: Requirements 3.13**

### Property 10: Schema errors name the Key_Path

*For any* otherwise valid document with an unknown key, or a known key given a value of the wrong TOML type,
spliced at any nesting level, `Parse` returns `ErrInvalidPermit`, returns no Permit, and the error text
contains the key's Key_Path.

**Validates: Requirements 3.3, 3.15**

### Property 11: Canary action defaults and invalid-phase fallback

*For any* Permit: requesting the Canary_Action for an invalid Phase (including the zero Phase) reports `kill`;
for a valid Phase with no action set it reports `kill` for `pkg:install` and `alert` for `agent:code`; for a
valid Phase with an action set it reports that action; and the value set for one Phase never changes the value
reported for the other.

**Validates: Requirements 7.3, 7.4, 7.5, 7.6**

### Property 12: Exact_Canary list is canonical, deduped, wildcard-free and stable

*For any* Permit and valid Phase, the Exact_Canary list contains only Canonical_Forms, contains no entry with a
`*` or `**` component, contains each entry at most once, and is identical in contents and order on repeated
requests; for an invalid Phase it is empty.

**Validates: Requirements 7.9, 7.10, 7.11**

### Property 13: Decide totality and fail-closed

*For any* Phase value, Op value and path string (including the empty string, invalid UTF-8 and paths over
4,096 bytes), `Decide` returns exactly one of `Deny`, `Allow` or `Canary` without panicking; it returns `Deny`
whenever the Phase is invalid, the Op is undefined, or the Canonicalizer rejects the path, and never matches an
uncanonicalized path against any Pattern.

**Validates: Requirements 10.1, 10.2, 10.3, 10.4, 10.5**

### Property 14: Decide follows the precedence ladder

*For any* Permit, valid Phase, defined Op and Canonicalizer-accepted path, `Decide` returns the Verdict of the
first applicable rule in the fixed order (a) Hidden_Path → Deny, (b) Link/Mknod → Deny, (c) write-class on
Protected_Path or root → Deny, (d) Canary_Pattern covers → Canary for read-class else Deny, (e) Deny_Pattern
covers → Deny, (f) write-class and Writable_Pattern covers → Allow, (g) read-class → Allow, (h) otherwise
Deny, matching an independent reference evaluation of the ladder.

**Validates: Requirements 10.6, 10.7, 10.11, 8.7, 9.3**

### Property 15: `.git` is never writable

*For any* Permit (including one whose Writable_Patterns include `.git`, `.git/**` or `**`), both Phases, every
write-class Op and every path whose Canonical_Form is Covered by `.git` (including case and normalization
variants such as `.GIT/config`), `Decide` returns `Deny`.

**Validates: Requirements 8.1, 15.4**

### Property 16: Built-in all-op protections hold against any permit

*For any* Permit, both Phases and the relevant paths: every Op on a path Covered by `.airlock` returns `Deny`;
`Decide` returns `Deny` for the `Link` Op and the `Mknod` Op on every path; every write-class Op on the project
root (the empty string) returns `Deny`; and every write-class Op on a path Covered by any `WithProtected` path
returns `Deny`, each holding for case and normalization variants.

**Validates: Requirements 8.2, 8.3, 8.5, 8.6**

### Property 17: Canary paths never yield Allow

*For any* Permit, valid Phase, Op and path that a Canary_Pattern of that Phase Covers and that is not a
Hidden_Path, `Decide` returns `Canary` when the Op is read-class and `Deny` for every other Op, and never
returns `Allow`.

**Validates: Requirements 9.1, 9.2, 9.4**

### Property 18: Decide verdict is invariant under case and normalization

*For any* Permit, Phase, Op and Canonicalizer-accepted path, `Decide` returns the same Verdict for every
variant of the path differing only in letter case or Unicode normalization form (NFC or NFD).

**Validates: Requirements 10.10, 9.6, 21.1**

### Property 19: Decide determinism and concurrency equivalence

*For any* Permit, Phase, Op and path, repeated `Decide` calls with the same arguments return the same Verdict
whatever other calls run between them, two Deciders built from Permit_Equal Permits with the same options agree
on every call, and 8 goroutines each making 1,000 calls return, for every call, the Verdict a sequential call
would return, with no data race under `-race`.

**Validates: Requirements 10.8, 10.9**

### Property 20: Symlink containment

*For any* link path and target the Symlink_Checker accepts, including targets with `.` components, the
Lexical_Resolution of the target against the link path's parent directory lies inside the project root and equals
the Lexical_Resolution of its Collapsed_Target, and when the target has a `..` component that resolution equals the
link path's Outermost_Package_Output_Tree or is a Component_Descendant of it; the accept/reject decision uses only
the link path, target and package-output names and is identical for identical inputs regardless of filesystem
state.

**Validates: Requirements 11.7, 11.1, 11.5, 11.9, 11.12**

### Property 21: MCP tool allow is exact-match only

*For any* Permit and any server and tool names of 0 to 65,536 bytes (including invalid UTF-8, NUL and control
bytes), `MCPToolAllowed` returns without panicking, returns true only when the tool name is non-empty, the
server name equals an MCP server name byte-for-byte, and that server's allowlist contains the tool name
byte-for-byte (no case folding, normalization, trimming or wildcards; an empty or missing allowlist allows
nothing), and returns the same result on repeated calls.

**Validates: Requirements 12.3, 12.4, 12.5, 12.6**

### Property 22: Limits are always within range

*For any* document the Permit_Parser accepts and both valid Phases, every limit value `LimitsFor` returns lies
within the inclusive range the design defines for that limit.

**Validates: Requirements 13.5, 13.1, 13.2**

### Property 23: Returned values are defensive copies

*For any* Permit, mutating a value returned by `CanaryContent`, `ExactCanaries`, `MCPServer`/its `Tools`,
`LimitsFor`, `PackageOutputNames`, `ConnectHosts`, `RegistryRoutes`, `ProviderRoutes`, `MCPServers` (and each
`Tools` slice) or `Agents` does not change the value returned by any later call on the same Permit, and
Permit_Equal Permits return equal values from every getter.

**Validates: Requirements 7.8, 12.7, 13.6, 24.9, 24.11**

### Property 24: Narrowing never widens

*For any* base Permit and any Airlock_Toml the Narrower accepts, the narrowed Permit's Connect_Hosts, registries,
Registry_Routes, providers, Provider_Routes, Agent_Names, MCP servers and each server's tool allowlist are each a
subset of the base's, the narrowed Decider returns `Allow` only where the base Decider returns `Allow` (over all
Phases, Ops and paths, including paths the Canonicalizer rejects), and returns `Canary` wherever the base
returns `Canary`.

**Validates: Requirements 14.7, 14.8**

### Property 25: Narrowing preserves non-selectable policy

*For any* base Permit and accepted Airlock_Toml, the narrowed Permit's Limits, per-Phase path rules,
Canary_Patterns, package-output names, per-Phase Canary_Action, Connect_Hosts and MCP servers equal the base
Permit's, and an empty Airlock_Toml yields a Permit for which every Decider, Symlink_Checker, MCP, Limits and
egress query gives the base result.

**Validates: Requirements 14.9, 14.6**

### Property 26: Narrowing is idempotent

*For any* base Permit and accepted Airlock_Toml, narrowing the narrowed Permit again with the same Airlock_Toml
returns a nil error and a Permit equal to the narrowed Permit.

**Validates: Requirements 14.10**

### Property 27: Narrowing does not mutate the base

*For any* base Permit and Airlock_Toml, the Narrower leaves the base Permit equal to a deep copy taken before
the call (whether it returns an error or not), and later changes to the returned Permit do not change the base.

**Validates: Requirements 14.11**

### Property 28: capfs path-argument classification

*For any* path argument of a Root_Operation, the operation is refused with `ErrEscapes` when the argument is
absolute or has a `..` component, with `ErrInvalidPath` when (not already `ErrEscapes`) it has an empty
component, a `.` component, a NUL byte or is empty where a name is required, and an argument matching both
conditions yields `ErrEscapes`; in every refused case no syscall is made on that path and the filesystem inside
and outside the root is unchanged.

**Validates: Requirements 16.3, 16.4**

### Property 29: capfs open-flag validation

*For any* integer flag set, `OpenFile` is refused before any open syscall with `ErrFlags` exactly when the
flags contain a bit outside `{O_RDONLY, O_WRONLY, O_RDWR, O_CREAT, O_EXCL, O_TRUNC, O_APPEND}` or an access
mode that is not exactly one of `O_RDONLY`, `O_WRONLY`, `O_RDWR`, and in every refused case the target's
existence, content, size and mode are unchanged.

**Validates: Requirements 18.6**

### Property 30: BoundedRead returns exactly the file's bytes within budget

*For any* regular file of size 0 to `max` and any `max` from 1 to 1,048,576, `BoundedRead` returns exactly the
file's bytes and a nil error; for a file larger than `max` it returns `ErrTooLarge` and zero bytes having read
no more than `max+1` bytes; it always returns exactly one of (file bytes, nil) or (zero bytes, non-nil error).

**Validates: Requirements 19.1, 19.4, 19.8**

### Property 31: capfs confinement holds under swap races and concurrency

*For any* interleaving produced by at least 8 concurrent callers making many Root_Operations, and for any
Swap_Race that repeatedly replaces a directory component or final component with a symlink to an
Outside_Sentinel and back, every Root_Operation either completes on the real path inside the root or returns an
error that `errors.Is` matches to `ErrSymlink` or a wrapped `unix.Errno`; no returned bytes contain the
Outside_Sentinel's content; the Outside_Sentinel's content, size, mode, owner and modification time are
unchanged; and `-race` reports no data race.

**Validates: Requirements 17.5, 17.7, 17.8, 16.8, 19.6, 25.10**

### Property 32: Narrowing removes a dropped entry's routes

*For any* base Permit and accepted Airlock_Toml, a Registry_Route or Provider_Route is in the narrowed Permit if and
only if its owning registry or provider is, and every route host in the narrowed Permit is the host of a route
whose owning entry the Airlock_Toml selected (or did not restrict).

**Validates: Requirements 14.1, 14.14**

### Property 33: GitHub host rule by position

*For any* generated host (including `github.com`, `api.github.com`, `codeload.github.com`, other `*.github.com`
hosts, look-alikes such as `github.com.evil.example` and `notgithub.com`, and ordinary hosts) placed in each host
position (general and per-phase Connect_Host, Registry_Route upstream, Provider_Route upstream, MCP URL) of an
otherwise valid document, `Parse` accepts the document if and only if the host-rules table allows that host in that
position, and on rejection returns `ErrInvalidPermit` with an error naming the field and the host.

**Validates: Requirements 3.11, 3.12, 15.6**

## Error Handling

### Sentinel errors and wrapping

Every failure path returns a sentinel comparable with `errors.Is`, and every error that wraps an OS error uses
`%w` so the underlying `unix.Errno` stays reachable (steering Go conventions; Requirements 16.2, 16.7).

| Package | Sentinel | Raised when |
| --- | --- | --- |
| policy | `ErrBadPath` | Canonicalizer rejects an input; a `WithProtected` path is bad (8.4) |
| policy | `ErrUnknownPhase` | `ParsePhase` of a non-phase string; `LimitsFor` on an invalid phase (7.2, 13.3) |
| policy | `ErrInvalidPermit` | any `Parse` rejection (3.17) and any `Print` rejection (4.7) |
| policy | `ErrInvalidAirlockToml` | any `Narrow` rejection (14.12) |
| capfs | `ErrEscapes` | path arg absolute or with a `..` component (16.3) |
| capfs | `ErrInvalidPath` | empty/`.`/NUL component, or empty where a name is required (16.4) |
| capfs | `ErrSymlink` | a symlink refused in a middle or final component (17) |
| capfs | `ErrFlags` | disallowed open flags or access mode (18.6) |
| capfs | `ErrNotRegular` | BoundedRead or Truncate final component is a non-regular, non-symlink type (19.3, 25.4) |
| capfs | `ErrTooLarge` | BoundedRead file exceeds `max` (19.4) |
| capfs | `ErrClosed` | operation after `Close`, or second `Close` (16.9, 16.12) |
| capfs | `ErrSelfTest` | any SelfTest check or fixture setup/removal failure (20.6, 20.9, 20.10) |

Design rules for error construction:

- **Fail closed.** The zero `Verdict` is `Deny`; `Decide` never returns an error and never panics — a bad
  phase/op/path becomes `Deny`. The zero `Op` is undefined → `Deny`. Every `switch` over phases, ops or
  verdicts has a `default` that denies (steering). An error from a security check is never discarded.
- **Precedence of path errors.** In capfs, `ErrEscapes` takes precedence over `ErrInvalidPath` for an argument
  that qualifies for both (e.g. `/a//b`), and both are checked before any syscall (16.3, 16.4). A syscall
  failure after validation wraps the real `unix.Errno` and is never `ErrEscapes`/`ErrInvalidPath` (16.7).
- **No secret leakage.** Parser and narrower errors name the offending *field*, *key path* or *entry name* but
  never echo a credential value (3.13) and never echo the raw TOML line that might hold a secret (D-14). Echoed
  `airlock.toml` names are capped at 128 bytes (D-40) and left for `cmd/airlock` to sanitize. `Canonical` errors
  never echo the path (Decision D, 5.17); pattern errors echo only the trusted pattern text (Decision E).
- **Resource safety on error.** `BoundedRead` closes every fd it opened on both success and every error path
  (19.7). `Open` leaves the process fd count unchanged on failure (16.2). `SelfTest` always removes its
  fixture, even on failure, and reports a removal failure as `ErrSelfTest` (20.4, 20.10).
- **TOML library error translation.** `*toml.StrictMissingError` → `ErrInvalidPermit`/`ErrInvalidAirlockToml`
  with the key path extracted; `toml.DecodeError` → the same sentinel with structural context but without the
  raw line; size and UTF-8 checks run before decoding so an oversize or non-UTF-8 document is rejected without
  handing untrusted bytes to the decoder.

## Testing Strategy

### Dual approach

- **Property tests (`pgregory.net/rapid` v1.3.0)** implement the 33 correctness properties, one `rapid`
  property each, minimum 100 iterations (1,000 under `-rapid.checks=1000`), tagged
  `// Feature: policy-and-capfs, Property N: <text>`. `rapid` is chosen because it is the pinned, project-wide
  property library (steering) and supports shrinking and stateful checks. Property-based testing is applied,
  not written from scratch.
- **Unit / table tests** cover the concrete examples, boundaries and error cases the requirements enumerate:
  the decision tables of Requirement 10, the symlink examples of Requirement 11, the flag table of Requirement
  18 criterion 7, the non-regular-type cases of Requirement 19, the capfs per-operation symlink table of
  Requirement 17 criterion 6, the fd-accounting checks, and the `permit.toml` drift check.
- **Fuzz targets** `FuzzCanonical`, `FuzzDecideProtects`, `FuzzSymlinkTargetOK` with seed corpora under
  `internal/policy/testdata/fuzz/<target>/` in Go's corpus format (Requirement 21). Seeds include the exact
  values of criterion 7 (`.GIT/config`; `.git`+U+200B; `.git`+U+FE0F; `.Git/hooks/pre-commit`; a NFC/NFD pair
  under a `.git` path per D-50; U+212A; `a/../.git`; `/etc`; `a//b`; 255- and 256-byte components; a 4,097-byte
  path; invalid UTF-8; U+0131 `ı`; U+1FB3 `ᾳ`; and in-/out-of-tree `..` symlink targets plus `./bin/cli.js` and
  `.`). A found failure is written to the corpus and
  kept, so `go test` replays it (criteria 9, 11).

### Generators

- **Permit generator** produces documents the parser accepts, exercising both phases, both canary actions,
  exact and wildcard canaries, package-output names, general and per-phase Connect_Hosts, registries with one or
  more routes (including GitHub_Archive_Host upstreams), providers, agents, MCP servers with empty and
  non-empty allowlists, both credential-reference forms, and all limits (Requirement 4 criterion 6). A separate
  generator produces Permits whose Writable_Patterns include `.git`, `.git/**`, `**` or `.airlock`, to attack
  the built-in protections (Requirement 21 criterion 1).
- **Path generator** mixes ASCII and non-ASCII with case and NFC/NFD variants, `.git`/`.airlock` prefixes,
  canary-shaped paths, `..`, empty components and lengths around the 255/4,096 limits, so the variant-invariance
  and protection properties actually reach their rules. Each property that depends on reaching a case asserts at
  least one occurrence and fails the run otherwise (Requirements 21.10, 22.7).
- **Symlink generator** produces link paths with and without package-output ancestors and targets with and
  without `..`, including the requirement's worked examples, so Property 20 reaches accepted `..` targets.

### Mutation discipline (Requirement 22)

- The **Security_Rule_Register** is a Go table in `internal/policy/mutation_register_test.go` and a capfs
  sibling (D-48, flagged): each entry has a unique id, the requirement/criterion numbers it covers, the test
  names that catch the rule's removal, and one mutation (source file, exact old text, replacement). Non-security
  criteria are accounted for by exclusion lines with a one-sentence reason (22.1).
- The **Mutation_Command** is a stdlib-only `scripts/kiro-mutation-check.py` (D-48, flagged), documented here
  and in the README. It first runs the whole suite with `-race`; if anything fails it applies no mutation and
  exits non-zero (22.9). Then for each entry it applies the recorded patch (verifying the old text occurs
  exactly once and the package still builds, else the entry is invalid and counts as not-caught, 22.8), runs
  only the entry's named tests with `go test -race -count=1 -run '^(TestA|TestB)$' -rapid.checks=1000` (names
  escaped with `re.escape`; fuzz targets run their seed corpora only), reverts, and restores byte-identical files
  (22.3, 22.10). Each check is capped at 300 s (22.4); a timeout counts as not-caught (D-49). It exits 0 only if
  every check observed a failure, and reports the classified reason on every exit, including SIGINT/SIGTERM
  (22.11). It reads both registers by running each package's `TestSecurityRuleRegisterExport` with
  `-register.out=<tmp file>`, so the Go table is the single source.
- Tests assert the **specific** Verdict (`Deny`/`Canary`, not just "not Allow") and the **specific** sentinel or
  `unix.Errno` via `errors.Is` (22.5). Every capfs refusal test also asserts the Outside_Sentinel/target is
  unchanged in existence, bytes, mode and mtime (22.6). `rapid`/race tests that must reach a case count
  occurrences and fail on zero (22.7).

### Import purity and surface tests

- `Import_Purity_Test` (and a capfs sibling) parses every non-test `.go` file in the package directory with
  `go/parser` regardless of build constraints, fails naming file and import when any banned import (Requirement
  2 criterion 4) appears, and fails if it finds zero files (criterion 8). A recorded mutation adds `_ "os"` to
  confirm it fails then passes on revert (criterion 10). The policy test also asserts the string
  `airlock:allow-host-fs` appears in no non-test policy source (criterion 7).
- The capfs **surface test** compares exported functions/methods/signatures against a reviewed golden list and
  fails on any addition, removal or signature change (18.3); a **source-scan test** asserts no non-test capfs
  source names `link`/`linkat`/`mknod`/`mknodat`/`mkfifo`/`mkfifoat`/`bind` or their `unix` wrappers (18.2).

### Hygiene and isolation (Requirement 23)

- Each package has a `TestMain` that aborts (non-zero, before any test) when `AIRLOCK_STATE`, `AIRLOCK_HOME` or
  `AIRLOCK_CACHE` names an existing path, and otherwise runs normally (reconciliation of 23.10 with 23.1 and
  23.7 above). Tests that read these variables set them to `t.TempDir()` subpaths for that test only (23.4).
- Every file/dir/symlink a test writes, including every Outside_Sentinel and the SelfTest fixture, is created
  under `t.TempDir()` (23.3), so `git status --porcelain` is identical before and after a run. No test runs
  `/usr/bin/security` or resolves a Credential_Reference (23.8). No test skips (23.1).
- Target command: `go test -race -count=1 ./internal/policy ./internal/capfs` passes under
  `DEVELOPER_DIR=/Library/Developer/CommandLineTools`, `ok` for both packages, zero skips, within 120 s with a
  warm module cache (23.1, 23.2). The hook-script suite
  `python3 -B -m unittest discover -s scripts -p 'test_*.py'` passes (23.6), including the confinement-check tests
  completed in task 14.
- Fake credentials in test fixtures carry `airlock:allow-secret <reason>`; the Secret_Scan_Script reports
  nothing over this spec's added/changed files (23.5, 23.9, 15.10).

### Why property-based testing fits here

`internal/policy` is pure input/output logic over a large input space (arbitrary byte documents, Unicode paths,
patterns, permits), with clear universal properties: a parse/print round trip, canonicalizer idempotence and
variant-invariance, a deterministic decision ladder, symlink containment, and narrowing that never widens.
These are the canonical PBT targets, so PBT is included. The I/O-bound parts of `internal/capfs` (opening the
root, SelfTest's kernel proof, the per-operation symlink table) are covered by example and table tests plus a
few concurrency/swap-race properties over generated workloads, since their behavior is dominated by syscalls
rather than input shape. Nothing here is IaC, UI, or simple CRUD, so no section is replaced by snapshot or
schema testing.
