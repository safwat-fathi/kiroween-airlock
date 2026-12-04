# Design Document

## Overview

This design covers build-order step 6 from `.kiro/steering/structure.md`: the host-side guest image pipeline under
`image/`, its pinned inputs under `image/pins/`, and the offline benchmark fixture under `testdata/bench/`. It turns
pinned, signature- and hash-checked Alpine Linux `aarch64` inputs into the four files a later component boots in a
VM (`Image`, a kernel module tree, `initramfs.gz`, `rootfs.img`), and stages the pinned `pnpm` release and the two
pinned AI agents. Every script is Python 3 standard library only or POSIX `sh`; there is no Docker, no helper VM, no
`chroot`, and the host never runs code from a downloaded package.

Everything here is **host-only build tooling**. It never runs inside the guest, never handles a credential, and
writes only below a git-ignored `Cache_Dir`. Its job is trust, not secrecy: every byte that ends up in the image has
to be traced back to a signature or a hash the developer reviewed (`image/pins/`), with no step that runs an
installer script, a build hook, or a file the mirror sent.

The pipeline has one structural idea that recurs at every layer: **verify fully in memory, then write once,
atomically, through one hardened primitive.** A download is never trusted by its name; it is hashed or
signature-checked from bytes already in hand before anything is written to `dl/`. An archive member is never trusted
by its path; every member of every tar (minirootfs, apk Data_Stream, kernel package) goes through the same
`extract_member` function, which is also reused — not re-implemented — for the host-tree overlay copy (`--store`,
`--extra`). A multi-step build is never left half-done; every artifact that other steps depend on (`kroot/`, `Image`,
`pnpm/`, `agent/`, `opencode/`, `rootfs.img`) is staged under a `.new` name and only swapped into place after every
earlier check has passed.

### Flags and open items carried forward from requirements.md

Requirements.md already made a decision for every flag (F1-F6) and gap (G1-G12) it raised; none of them are
re-opened here except where noted. The table below says exactly how this design embodies each one.

| Item | Requirements' decision | How this design implements it |
| --- | --- | --- |
| F1 | Offline suite mandatory, real `fsck.ext4` run conditional; step 6 is met only when the conditional run has happened | Testing Strategy keeps the `Offline_Suite_Command` and the `Conditional_Verification` runbook as two clearly separate things; the runbook ends with the same "not met otherwise" statement as Requirement 23.9 |
| F2 | Further `image/test_*.py` files are allowed | Nine test files total (Components and Interfaces lists them); `test_*.py` already matches the glob in `tech.md` |
| F3 | `pnpm`/`python3` resolved from `PATH` once, then run by absolute path; every other program by a string literal | The shell idiom in Components and Interfaces; `alpine.py`'s `CURL`/`OPENSSL` constants; `build-rootfs.py`'s `MKE2FS`/`FSCK_EXT4` constants |
| F4 | Confirm or replace `/usr/bin/tar` in `fetch-pnpm.sh` | Confirmed: `tar` is already in the requirements' own `Absolute_Programs` list (glossary), and `fetch-pnpm.sh` is a shell script, so routing extraction through a Python helper would add a cross-language hop for no safety gain. `fetch-pnpm.sh` runs `/usr/bin/tar -xzf` (no `-P`) exactly as Requirement 18.5 fixes |
| F5 | `npm` is only ever an apk package-name string, never a host command | `Default_Package_List` (DD-7) carries the string `"npm"`; no script ever spawns a program named `npm` |
| F6 | The Go mutation-check script doesn't cover Python; the Security_Rule_Register and Mutation_Run live in the Test_Suite | `test_mutations.py` (Testing Strategy); no change to `scripts/` |
| G1 | `--pkg NAME` / `--store DIR` / `--extra SRC DEST` meanings are fixed (most uncertain reading, but fixed) | Implemented exactly as Requirements 14 and 16 state; the uncertainty was about which reading to commit to, not about what to build once committed |
| G2 | Default_Package_List is a design decision; must provide node/npm/python3+pip/php+composer/CA bundle | Fixed as DD-7 below, using the exact 10-name list the requirements document's own observed-fact simulation already checked clean against the confinement rules |
| G3 | In-initramfs module layout is a flat `/modules/<module>.ko.gz` contract with `cmd/airlock-init` | Implemented in `build-initramfs.sh` exactly as Requirement 13.7 fixes; no change needed |
| G4 | `kroot/VERSION` holds the `V:` field plus one newline | Implemented in `fetch-kernel.py` per Requirement 11.6 |
| G5 | `--cache DIR` / `--pins FILE` exist for test isolation | Implemented on every script that needs them; `test_*.py` always passes a `Temp_Dir` |
| G6 | `bench.sh` takes the `airlock` binary path as its first argument; image selection is undecided until `cmd/airlock` exists | Implemented exactly as Requirement 20.10 fixes. **Still open, forward-looking**: when the `cmd/airlock` CLI spec exists, `bench.sh` will likely need a second argument or an environment variable to select which rootfs image to boot. Nothing in this design blocks that; it is out of scope here |
| G7 | Pin `pnpm-linux-arm64-musl.tar.gz` of `v${PNPM_VERSION}`; stage in `Cache_Dir/pnpm/` | Implemented in `fetch-pnpm.sh` per Requirement 18 |
| G8 | Numeric bounds (caps, timeouts, ranges, budgets) are fixed | Carried as named constants (Data Models, "Numeric constants") |
| G9 | Tie-break total order for resolution ties | Implemented in `build-rootfs.py`'s resolver exactly as Requirement 15.4 fixes, exercised by Property 14 |
| G10 | `--size-gb` means GiB (1,073,741,824 bytes) | Implemented in `build-rootfs.py`'s `Image_Size` computation |
| G11 | The extractor's symlink/collision rules must not trip on the chosen Default_Package_List | DD-7's package list is exactly the one the requirements' own simulation already validated against these rules; if a later change to the package list trips a rule, the build fails loudly (Property 9) rather than silently, by design |
| G12 | SHA-1 is fixed by the apk format for the index signature and `C:` field; SHA-256 only for `Datahash`, PINS and pnpm hashes | Implemented in `alpine.py` exactly as specified; no further action, this is an accepted format limitation, not a defect to design around |

### Design decisions (DD)

A few implementation choices follow from constraints that requirements.md states but doesn't spell out at the
file-and-function level. They're numbered here so the rest of the document can refer back to them.

- **DD-1 — `extract_member` (the Member_Extractor) lives in `image/alpine.py`.** The requirements glossary describes
  it as "the function `extract_member` in the Rootfs_Builder, and the code that the Kernel_Fetcher and the overlay
  copy share" — but Requirement 2.1 restricts every `Python_Script` and the `Test_Suite` to importing only
  `sys.stdlib_module_names` and the single sibling module `alpine`. Three different call sites
  (`fetch-kernel.py`, `build-rootfs.py`'s package extraction, and `build-rootfs.py`'s overlay copy) need the exact
  same hardened implementation, and the only module any of them may import is `alpine`. This design resolves the
  tension in favor of the hard import rule: `extract_member` and its small `Member` type are part of `alpine.py`'s
  exported surface, even though extraction-safety isn't an "Alpine trust" concern in the strict sense. This is the
  one place this design reads the glossary's prose loosely to satisfy a `SHALL` criterion to the letter.
- **DD-2 — the Test_Suite loads `fetch-kernel.py` and `build-rootfs.py` via `importlib`, not `import`.** Hyphens
  make `fetch-kernel.py` and `build-rootfs.py` invalid Python identifiers, so `import fetch-kernel` is a syntax
  error; these two files can only ever be run as scripts or loaded by file path. Every test that needs to call their
  internal functions (the resolver, the `Mke2fs_Argv` builder, the module-set check, …) uses
  `importlib.util.spec_from_file_location(name, path)` followed by `exec_module`. This keeps Requirement 2.1
  satisfied, because the only name a test file ever writes after `import` is a stdlib module (`importlib`) or
  `alpine`; the loaded script is addressed only as a runtime object, never as an import target.
- **DD-3 — `stage-agent.sh` and `stage-opencode.sh` are independent, near-duplicate scripts.** Requirement 2.2 bans
  `source` and `function` in a `Shell_Script`, which rules out a small sourced helper. A dispatch-by-environment-
  variable wrapper was considered and rejected: it would make `stage-opencode.sh` behave differently depending on an
  implicit contract with its sibling instead of being readable on its own. Each script is self-contained, at the
  cost of about 40 duplicated lines.
- **DD-4 — `build-initramfs.sh` never pipes `cpio` into `gzip`.** Requirement 13.9 requires detecting a `cpio`
  failure "even though `cpio` is the first command of a pipeline," and Requirement 2.2 bans `pipefail` (a
  bash-ism, not POSIX `sh`). Without `pipefail` there is no POSIX way to see the exit status of the first half of a
  pipe. The script instead runs `cpio -o -H newc` into an intermediate file, checks its exit status directly, then
  runs `gzip -9` on that file and checks its exit status, then renames the result. No pipe is used at all.
- **DD-5 — property tests use a small `random.Random`-based harness duplicated per file, not a PBT library.**
  Requirement 22.7 already specifies the mechanism: "a property test that draws its cases from `random.Random` with
  fixed seeds … and prints the seed and the failing case when it fails." Combined with Requirement 2.1 (stdlib +
  `alpine` only, and this helper isn't an Alpine-trust concern), the only compliant shape is a small
  `_for_all(seed, count, make_case, check)` function copied into every test file that needs it, rather than a
  shared test-helper module (not importable) or a third-party library such as Hypothesis (not stdlib, and not
  installable without violating the "no code downloaded from a package" rule for host tooling). This is a deliberate
  exception to the general guidance to always use a PBT library — the project's own stdlib-only constraint is the
  more specific rule here.
- **DD-6 — `SECURITY_RULES` lists stay next to their tests; `test_mutations.py` discovers them via `importlib`.**
  Requirement 22.8 asks each module that tests a security rule to define its own `SECURITY_RULES` register.
  `test_mutations.py` builds the full set by globbing `image/test_*.py` and loading each one the DD-2 way, then
  reading the module-level `SECURITY_RULES` list off the loaded object — again never importing a sibling test file
  by name.
- **DD-7 — the Default_Package_List is exactly `alpine-baselayout, busybox, musl, ca-certificates-bundle, nodejs,
  npm, python3, py3-pip, composer, git`.** This is the same 10-name closure the requirements document's own
  observed-fact note already simulated (56 resolved packages via `git`'s pull of `php85`, 4,004 extracted entries,
  zero confinement or collision violations). It satisfies Requirement 16.9 (`node`, `npm`, `python3`+`pip`,
  `php`+`composer`, a CA bundle with no post-install trigger) with a list that is already known not to trip
  Requirement 10's extractor rules (G11).
- **DD-8 — Python CLI parsing uses stdlib `argparse` throughout.** `argparse`'s own default behavior — usage and
  `prog: error: <message>` to stderr with exit status 2 on a bad argument, help to stdout with exit status 0 on
  `-h`/`--help` — already matches Requirement 1 criteria 9, 10 and 12 without any custom option parser.
- **DD-9 — shell CLI parsing is a hand-rolled `while`/`case` loop over `"$@"`.** POSIX `getopts` doesn't support the
  `--long VALUE` form these scripts need (`--cache DIR`, `--pins FILE`), so each shell script parses its own
  argument list with `case "$1" in --cache) CACHE_DIR=$2; shift 2 ;; …`. Duplicated per script for the same reason
  as DD-3.

## Architecture

### Pipeline data flow

```mermaid
graph LR
  PINS["pins/PINS"] --> ALP["alpine.py\n(Alpine_Module)"]
  KEYS["pins/alpine-keys/*.pub"] --> ALP
  ALP --> FK["fetch-kernel.py\n(Kernel_Fetcher)"]
  ALP --> BR["build-rootfs.py\n(Rootfs_Builder)"]
  FK --> KROOT["cache/kroot/"]
  FK --> IMG["cache/Image"]
  INIT["cache/init\n(cmd/airlock-init, out of scope)"] --> IB["build-initramfs.sh\n(Initramfs_Builder)"]
  KROOT --> IB
  IB --> IFS["cache/initramfs.gz"]
  BR --> RTREE["cache/rootfs/"]
  BR --> RIMG["cache/rootfs.img"]
  FP["fetch-pnpm.sh\n(Pnpm_Fetcher)"] --> PNPMDIR["cache/pnpm/"]
  SA["stage-agent.sh"] --> AGENTDIR["cache/agent/"]
  SO["stage-opencode.sh"] --> OCDIR["cache/opencode/"]
  PNPMDIR -. "--store" .-> BR
  AGENTDIR -. "--extra" .-> BR
  OCDIR -. "--extra" .-> BR
  BENCH["bench.sh\n(Bench_Script)"] -. "pnpm fetch + --store" .-> BR
  BENCH -. "airlock run (arg 1)" .-> AIRLOCK["cmd/airlock binary, out of scope"]
```

Every script in the top row (`fetch-kernel.py`, `build-rootfs.py`, `fetch-pnpm.sh`, `stage-agent.sh`,
`stage-opencode.sh`) can run independently and in any order; only `build-initramfs.sh` has a real dependency
(`init` + `kroot/`), and only `build-rootfs.py` optionally depends on the staged `pnpm`/agent trees through
`--store`/`--extra`. `bench.sh` is the only script that depends on a component outside this spec's scope
(`cmd/airlock`), per G6.

### The atomic-swap pattern

Four artifacts that a later step depends on are built this way; it is one idiom (duplicated, per DD-3/DD-9, in each
script that needs it), not four different ones:

```mermaid
sequenceDiagram
    participant S as Script
    participant D as dl/ or Cache_Dir
    S->>S: remove any stale .new / .old / .part this run (11.8, 18.7, 19.6)
    S->>D: write to <name>.part (or build <name>.new in full)
    S->>S: verify fully from bytes already written/read (hash or signature)
    alt verification fails
        S->>D: remove the .part / .new
        S->>S: raise / exit 1, existing final artifact untouched
    else verification succeeds
        S->>D: rename existing final name to .old (if present)
        S->>D: rename .new/.part to the final name
        S->>D: remove .old
        S->>S: exit 0
    end
```

`fetch-kernel.py` runs this for `kroot/`+`Image` together (Requirement 11.9); `build-rootfs.py` runs it for
`rootfs.img` (Requirement 17); `fetch-pnpm.sh` for `pnpm/` (Requirement 18.7); `stage-agent.sh`/`stage-opencode.sh`
for `agent/`/`opencode/` (Requirement 19.6). Because the final rename only ever happens after the last `.old` removal
of the *previous* run has had a chance to run again on the next invocation, a crash between the two renames
(Requirement 11.11) always leaves the pipeline able to finish on its next run: the first thing every script does is
clean up a stale `.old`/`.new`/`.part` from an interrupted earlier run, then re-derive everything from the pinned,
verified inputs.

### Member extraction and the confinement boundary

```mermaid
flowchart TD
  A["extract_member(dest_root, member)"] --> B["normalize member.name\n(strip ./, trailing /)"]
  B --> C{"absolute, '..', empty\ncomponent, NUL, or a\ncomponent > 255 bytes?"}
  C -- yes --> ERR[ExtractionError]
  C -- no --> D["walk each ancestor component\nopen with O_NOFOLLOW-equivalent"]
  D --> E{"any existing ancestor\nis a symlink?"}
  E -- yes --> ERR
  E -- no --> F{member.kind}
  F -- file --> G["remove existing entry without\nfollowing it; create exclusively;\nwrite exactly member.size bytes"]
  F -- dir --> H["create, or accept an existing\nreal directory"]
  F -- symlink --> I["create verbatim target,\nreplacing without following"]
  F -- link --> J["copy the named regular file\n(must exist, be regular, not be\nbelow a symlink) independently"]
  G --> K[done]
  H --> K
  I --> K
  J --> K
```

This one function is the destination-side safety boundary for every write this pipeline makes below a
`Destination_Root`: the minirootfs tar, every apk's `Data_Stream`, the kernel package's `boot/`/`lib/modules/`
members, and — fed from a host directory walk instead of a tar — the `--store`/`--extra` overlay copy. Property 9
is the property test that exercises it directly; every call site is an integration test that confirms it is wired
in, not a second copy of the safety logic.

## Components and Interfaces

### File layout

| File | Role | Network? | Imports beyond stdlib |
| --- | --- | --- | --- |
| `image/alpine.py` | Alpine_Module: PINS, download+cache, index signature verify+parse, apk verify, `extract_member`, `atomic_replace`, shared validators | yes | — |
| `image/fetch-kernel.py` | Kernel_Fetcher | no (via alpine) | `alpine` |
| `image/build-rootfs.py` | Rootfs_Builder: options, resolution, assembly, `mke2fs` | no (via alpine) | `alpine` |
| `image/build-initramfs.sh` | Initramfs_Builder | no | — |
| `image/fetch-pnpm.sh` | Pnpm_Fetcher | yes | — |
| `image/stage-agent.sh` | Agent_Stager (agent) | yes (via `pnpm`) | — |
| `image/stage-opencode.sh` | Agent_Stager (opencode) | yes (via `pnpm`) | — |
| `image/bench.sh` | Bench_Script | yes (`pnpm fetch` step only) | — |
| `image/test_alpine.py` | PINS grammar + round trip; download/cache; index signature verify incl. properties 2-5; index parsing incl. property 6; apk verify incl. properties 7-8 | no | `alpine` |
| `image/test_extract_member.py` | Property 9 (confinement) and the discrete member-handling edge cases | no | `alpine` |
| `image/test_fetch_kernel.py` | Kernel_Fetcher behavior; zboot unwrap incl. properties 11-12; property 10 (idempotence) | no | `alpine`, loads `fetch-kernel.py` (DD-2) |
| `image/test_build_rootfs.py` | Rootfs_Builder options; resolution incl. property 14; minirootfs incl. property 13; assembly incl. property 15; `Mke2fs_Argv`; overlay copy | no | `alpine`, loads `build-rootfs.py` (DD-2) |
| `image/test_build_initramfs.py` | Initramfs_Builder via `subprocess` against a synthetic Cache_Dir | no | — |
| `image/test_fetch_pnpm.py` | Pnpm_Fetcher via `subprocess` against a pre-seeded `dl/` and a synthetic PINS | no | — |
| `image/test_stage_agents.py` | Both Agent_Stagers via `subprocess` with a fake `pnpm` on `PATH`; Bench_Script's missing-binary check | no | — |
| `image/test_static.py` | Requirement 21.17's static checks: Pins_Dir, Key_Dir, Bench_Dir shape; shell lint; Python import/absolute-path scans | no | `alpine` (for the two pin directories it also checks) |
| `image/test_mutations.py` | The Mutation_Run (Requirement 22.11-22.13), discovering every `SECURITY_RULES` register via DD-6 | no | — |

`image/pins/agent/`, `image/pins/opencode/` and `testdata/bench/` hold only data files (`package.json`,
`pnpm-workspace.yaml`, `pnpm-lock.yaml`); no code lives there.

### `image/alpine.py` — exported surface

```python
# Constants (Requirement 2.4, F3, F4, G8)
CURL = "/usr/bin/curl"
OPENSSL = "/usr/bin/openssl"
MIRROR_BASE = "https://dl-cdn.alpinelinux.org/alpine"
DOWNLOAD_CAP = 536_870_912          # Download_Cap
DECOMPRESS_CAP = 536_870_912        # Decompress_Cap
CONNECT_TIMEOUT = 30
MAX_TIME = 900

class PinsError(Exception): ...
class VerificationError(Exception): ...
class ExtractionError(Exception): ...

# PINS (Requirement 3)
def read_pins(pins_path: str) -> dict[str, str]: ...

# Download + cache (Requirement 6)
def download(cache_dir: str, repository: str | None, file_name: str) -> bytes: ...
    # repository=None builds the "releases" URL (minirootfs); otherwise "main"/"community"

# Index (Requirements 7, 8)
@dataclass(frozen=True)
class IndexRecord:
    P: str; V: str; A: str; C: str
    D: tuple[str, ...] = (); p: tuple[str, ...] = ()
    k: int = 0; S: int | None = None

def verify_index(archive_bytes: bytes, key_dir: str) -> list[IndexRecord]: ...
def parse_index_text(text: str) -> list[IndexRecord]: ...   # used by verify_index and the Test_Suite's round trip

# Apk (Requirement 9)
@dataclass(frozen=True)
class VerifiedApk:
    data_stream_tar: bytes        # the exact decompressed bytes the hash checks ran over

def verify_apk(apk_bytes: bytes, record: IndexRecord) -> VerifiedApk: ...

# Member extraction (Requirement 10; DD-1)
@dataclass(frozen=True)
class Member:
    name: str
    kind: str                      # "file" | "dir" | "symlink" | "link"
    mode: int = 0o644
    linkname: str = ""             # symlink target, or the source member name for "link"
    size: int = 0
    reader: "Callable[[], bytes] | None" = None

def extract_member(dest_root: str, member: Member) -> None: ...

# Shared atomic-write idiom (used by fetch-kernel.py and build-rootfs.py)
@contextmanager
def atomic_replace(final_path: str, suffix: str = ".new"):
    """Yields a staging path; renames it onto final_path on clean exit, removes it on exception."""

# Validators shared by the URL builder and the index parser (Requirements 6.3, 8.4)
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
KEY_NAME_RE = re.compile(r"[A-Za-z0-9@_+-][A-Za-z0-9@._+-]*\.pub")
```

Design points:

- `download()` is the only function that runs `curl`; `verify_index()`/`verify_apk()` are the only ones that run
  `openssl`. Everything else — signature parsing, hashing, tar iteration — works on bytes already in memory
  (Requirement 6.10), which is what makes Properties 2-8 and 13 runnable with zero network access and zero real
  subprocess calls (the test suite monkeypatches `download()` and never calls the real `curl`/`openssl` paths for
  tamper/truncation cases; it does call the real `openssl` for the handful of fixed signature-verification scenarios
  that need a real RSA signature, generated at runtime per Requirement 21.1).
- `extract_member()` never calls `tarfile.TarFile.extractall()` or `.extract()`. `fetch-kernel.py` and
  `build-rootfs.py` open each verified tar with `tarfile.open(fileobj=BytesIO(...), mode="r:")` (the stream is
  already decompressed — gzip decompression with the cap check happens once, inside `verify_index`/`verify_apk`,
  before `tarfile` ever sees the bytes), iterate `tf.getmembers()`, convert each `TarInfo` to a `Member`, and call
  `extract_member()` themselves. The overlay copy (`--store`/`--extra`) builds `Member` values from a host directory
  walk (`os.scandir`, never following a symlink) instead of a tar, and calls the same function.
- `atomic_replace()` and `extract_member()` are not "Alpine trust" logic in the strict sense; they live here only
  because Requirement 2.1 makes `alpine.py` the one importable sibling module (DD-1).

### `image/fetch-kernel.py` — Kernel_Fetcher

CLI: `fetch-kernel.py [--cache DIR] [--pins FILE] [--help]` (DD-8, `argparse`).

Internal flow: `alpine.read_pins()` → `alpine.verify_index()` for `main` → select the one `P:linux-virt`,
`A:aarch64` record → `alpine.download()` + `alpine.verify_apk()` → filter members to `boot/vmlinuz*`,
`boot/config*`, `lib/modules/**` → `alpine.extract_member()` each into `Kernel_Staging` (`kroot.new/`) → check the
Module_Set is complete → write `Kernel_Version_File` → unwrap the one `boot/vmlinuz*` member (below) into
`Image.new` → atomic swap (kroot, then Image). `ModuleSetError`/`ZbootError` are defined locally in this file
(DD-2 — the Test_Suite reaches them off the loaded module object, never by importing this file).

**Zboot unwrap** (Requirement 12) is a small pure function in this file: `unwrap_zboot(data: bytes) -> bytes`,
reading the header fields at the fixed offsets in the table below, decompressing the payload (capped), and checking
the `ARM\x64` mark. It is called once by the Kernel_Fetcher's flow and exercised directly by Properties 11-12.

### `image/build-rootfs.py` — Rootfs_Builder

CLI: `build-rootfs.py [--pkg NAME]... [--store DIR] [--extra SRC DEST]... [--size-gb N] [--out PATH] [--cache DIR]
[--pins FILE] [--help]` (DD-8).

Internal flow, as four largely independent pure-logic pieces behind one `main()`:

1. **Options** (Requirement 14): validated with `argparse` custom `type=` callables (so a bad `--size-gb` or `--pkg`
   name fails during parsing, before anything else runs) plus post-parse checks for `--store`/`--extra` realness
   and `--out`'s parent directory.
2. **Resolution** (Requirement 15): `resolve(packages: list[str], main: list[IndexRecord], community:
   list[IndexRecord]) -> list[IndexRecord]` — a pure function from two index lists and a name list to the sorted
   Install_Order. Builds the `Provides_Map`, applies the tie-break order of G9, walks `D:` tokens to a fixed point.
   This is the function Property 14 drives directly.
3. **Assembly** (Requirement 16): removes/recreates `Rootfs_Tree`, extracts the minirootfs then each apk's
   `Data_Stream` in Install_Order through `alpine.extract_member()` (skipping dot-prefixed members), ensures the
   standard directories, applies the overlay copy, and defers directory-mode application to the very end.
4. **Image** (Requirement 17): `build_mke2fs_argv(tree: str, image: str) -> list[str]` is a standalone function
   (Requirement 17.5) that the design keeps free of any `subprocess` call, so the Test_Suite asserts its output
   without running `mke2fs`; `main()` calls it once and then actually runs `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs`
   with that argv.

`ResolutionError`/`AssemblyError` are defined locally in this file, reached by the Test_Suite the DD-2 way.

### Shell scripts — shared idiom

Every shell script opens with the same prologue shape (duplicated per DD-3/DD-9, since `source` is banned):

```sh
#!/bin/sh
set -eu
# 1. Resolve pnpm/python3 through PATH once, if this script needs them (F3).
PNPM=$(command -v pnpm) || { echo "$0: pnpm not found; run: brew install pnpm" >&2; exit 1; }
# 2. Lock PATH to the System_Path; name every Absolute_Program explicitly from here on.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
# 3. Hand-rolled long-option parsing (DD-9); unknown argument -> exit 2.
CACHE_DIR=""
while [ $# -gt 0 ]; do
    case "$1" in
        --cache) CACHE_DIR=$2; shift 2 ;;
        --help) usage; exit 0 ;;
        *) echo "$0: unknown argument: $1" >&2; exit 2 ;;
    esac
done
```

`build-initramfs.sh` additionally never pipes `cpio` into `gzip` (DD-4): it runs
`cpio -o -H newc < filelist > "$STAGE.cpio"`, checks `$?`, then `gzip -9 "$STAGE.cpio"`, checks `$?`, then renames.

`stage-agent.sh` and `stage-opencode.sh` differ only in their source directory (`image/pins/agent` vs.
`image/pins/opencode`) and destination name (`agent` vs. `opencode`); otherwise they run the identical
`$PNPM install --frozen-lockfile --ignore-scripts` step (DD-3).

## Data Models

### PINS grammar

```
pins       := line*
line       := "" | comment | entry
comment    := "#" any* "\n"
entry      := key "=" value "\n"
key        := "ALPINE_BRANCH" | "MINIROOTFS" | "MINIROOTFS_SHA256" | "PNPM_VERSION" | "PNPM_SHA256"
value      := [A-Za-z0-9._-]+
```

Each key appears exactly once; file is UTF-8, `\n`-terminated, at most 4,096 bytes. `read_pins()` returns
`{"ALPINE_BRANCH": "v3.24", "MINIROOTFS": "alpine-minirootfs-3.24.1-aarch64.tar.gz", "MINIROOTFS_SHA256": "<64
hex>", "PNPM_VERSION": "12.8.1", "PNPM_SHA256": "<64 hex>"}`. The Test_Suite's PINS printer (used only by Property 1)
is the inverse of this grammar and lives in `test_alpine.py`, never in `alpine.py`, since production code never
writes a PINS file.

### Index record and Provides_Map

`IndexRecord` fields map directly onto the apk index's `P`/`V`/`A`/`C`/`D`/`p`/`k`/`S` letters (Components and
Interfaces, above). The `Provides_Map` is `dict[str, list[IndexRecord]]`, keyed by `P` and by every `p:` token with
its version suffix (`=`, `<`, `>`, `~` and everything after) stripped; built fresh inside `resolve()` from the two
index lists, never cached across calls.

### `package.json` / `pnpm-workspace.yaml` / `pnpm-lock.yaml` shape

The same three-file shape is used in `image/pins/agent/`, `image/pins/opencode/` and `testdata/bench/`:

```json
{
  "private": true,
  "dependencies": { "<name>": "<exact-version>" }
}
```

```yaml
supportedArchitectures:
  os: [linux]
  cpu: [arm64]
  libc: [musl]
```

`pnpm-lock.yaml` is `pnpm`'s own `--lockfile-only --ignore-scripts` output over the two files above; every
resolution's `integrity` begins with `sha512-`. `testdata/bench/pnpm-lock.yaml` additionally holds 441-539 package
entries (Requirement 20.4). None of these three files is handwritten by this pipeline's code; they are committed
fixtures that `fetch-pnpm.sh`'s siblings (`stage-agent.sh`, `stage-opencode.sh`, `bench.sh`) feed to a real `pnpm
install`.

### Zboot header layout

| Offset | Field | Encoding |
| --- | --- | --- |
| 0-1 | magic | `MZ` |
| 4-7 | magic | `zimg` |
| 8-11 | payload offset | little-endian `u32` |
| 12-15 | payload size | little-endian `u32` |
| 24-55 | compression type | NUL-terminated ASCII, max 32 bytes (`gzip`) |
| 56-59 (of the **decompressed** payload) | kernel magic | `ARM\x64` |

### Initramfs staging tree

```
init                       mode 0755, byte-identical to Cache_Dir/init
modules/                   mode 0755
  netfs.ko.gz  9pnet.ko.gz  9pnet_fd.ko.gz  9p.ko.gz  vsock.ko.gz
  vmw_vsock_virtio_transport_common.ko.gz  vmw_vsock_virtio_transport.ko.gz
  crc16.ko.gz  mbcache.ko.gz  jbd2.ko.gz  ext4.ko.gz  virtio_blk.ko.gz   (each mode 0644)
proc/  sys/  dev/  workspace/                                            (each mode 0755, empty)
```

### Rootfs standard directories

`workspace`, `proc`, `sys`, `dev` (0755), `tmp` (1777, set explicitly regardless of umask), `root` (0700) — created
if missing, rejected if an existing non-directory occupies the name.

### `Mke2fs_Argv`

```
["-q", "-t", "ext4", "-F", "-d", <Rootfs_Tree>, "-E", "root_owner=0:0", "-L", "airlock-root", <image path>]
```

### `go.mod` cache placeholder

`Cache_Dir/go.mod`: exactly `module cache\n`.

### Numeric constants (G8)

| Name | Value |
| --- | --- |
| Download_Cap, Decompress_Cap | 536,870,912 bytes (512 MiB) |
| curl connect timeout, max time | 30 s, 900 s |
| `--size-gb` range, default | 1-64, 3 |
| Test_Suite time budget | 300 s |
| Mutation_Run child timeout | 120 s |
| Bench lockfile entry count | 441-539 (490 ± 10%) |

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system —
essentially, a formal statement about what the system should do. Properties serve as the bridge between
human-readable specifications and machine-verifiable correctness guarantees.*

### Eliminating redundant properties

The prework above found twelve acceptance criteria that literally begin "FOR ALL" (Requirements 3.10, 7.11, 7.12,
7.13, 8.7, 9.11, 9.12, 10.14, 12.8, 12.9, 14.11, 15.9); Requirement 22.7 makes a dedicated property test mandatory
for each of them. Three more acceptance criteria are phrased as a universal claim without the words "FOR ALL"
(7.4/7.5's Key_Name safety, 11.12/11.13's kernel-fetch idempotence, 16.10's rootfs-assembly idempotence) but are
exactly the same shape — a pure function's behavior that should hold for every input in a large space — so this
design adds them as properties too, beyond the mandatory twelve.

Before finalizing the list, several criteria were folded together or deliberately *not* promoted to a property, to
avoid two tests proving the same thing:

- **7.4 and 7.5 merge into one property (Property 2).** 7.5 ("accepted at the path the Key_Name spells, never
  outside Key_Dir") is the vacuity half of 7.4's validator; one property with two assertions (reject-or-confine)
  covers both.
- **10.15 and 16.8 do not get their own properties.** They say the Kernel_Fetcher and the Rootfs_Builder's overlay
  copy use the same confinement logic as the Rootfs_Builder's package extraction. Rather than writing the
  confinement property three times, Property 9 is parameterized over all three call sites: the test harness feeds
  the same generated member sequences through `extract_member()` directly, through a tar built from them, and
  through a synthetic host directory tree, and asserts the same outcome each time.
- **11.13 folds into Property 10 instead of standing alone.** "`Image` equals the unwrapped `kroot/boot/vmlinuz*`"
  is one extra assertion inside the same two-runs-same-input scenario Property 10 already builds; a separate
  property would just re-run the same fixture.
- **15.7 and 15.8 fold into Property 14.** Cycle termination and the `P`-sorted Install_Order are both direct
  consequences of, and are asserted inside, the permutation-invariance check.
- **6.3's and 8.4's "does this string match its regex" validators were *not* promoted to properties.** They are
  genuine pure functions with a large input space, but the risk they guard against (a malformed file name or index
  field reaching a URL or a file path) is already covered end-to-end by Property 2's Key_Name treatment and by the
  index/apk tamper and truncation properties, which exercise realistic malformed documents rather than isolated
  strings. Representative valid/invalid examples (edge-case tests) give most of the same confidence at a fraction of
  the cost; adding a fourteenth and fifteenth near-identical "regex acceptance" property would dilute the dozen
  mandatory ones without finding meaningfully different bugs.
- **Properties 10 and 15 (kernel-fetch and rootfs-assembly idempotence) stay separate**, even though both say "run
  it twice, get the same bytes." They exercise disjoint code: Property 10 is the single-apk, zboot-unwrap pipeline;
  Property 15 is the multi-package merge/collision/mode-deferral pipeline. A bug in one would not be caught by the
  other.
- **The tamper pairs (7.11 vs. 9.11) and the truncation trio (7.13, 9.12, 12.9) stay separate**, one per
  verification subsystem (index signature, apk hash chain, zboot header), because each checks a different function
  against a different byte layout.

Iteration counts follow Requirement 22.7's own rule (at least 200 cases by default, since most of these criteria
name no count) rather than the generic 100-iteration guidance, except where the requirement names a different
count: 500 for Property 9 (10.14's stated minimum) and 200 for Property 14 (15.9's stated minimum). The two
idempotence properties (10, 15) build a real Temp_Dir tree per iteration, which costs more per case than a pure byte
check; this design runs those two at 50 iterations each — enough to catch a non-determinism bug (an unsorted
directory walk, a timestamp leaking into a hash) while keeping the whole suite inside the 300 s budget.

### Property 1: PINS round trip

For any set of five pin values that each satisfy their own grammar (an Alpine branch, a minirootfs name and its
SHA-256, a pnpm version and its SHA-256), printing them to PINS text and parsing that text back SHALL return the
same five values, and parsing any text produced this way and printing the result again SHALL return the same text.

**Validates: Requirements 3.10**

### Property 2: Key_Name path safety

For any string offered as a Signature_Member's Key_Name, the Alpine_Module SHALL either reject it before opening any
file, or accept it and open only the file `Key_Dir/<name>`. In particular, no Key_Name containing `/`, `\`, a NUL
byte, a `..` component, a leading `.`, or more than 255 bytes SHALL ever cause a file outside Key_Dir to be opened —
even when a key matching the signature exists at the exact path the Key_Name spells.

**Validates: Requirements 7.4, 7.5**

### Property 3: Index content-stream tamper

For any single byte position inside the Index_Content_Stream of a validly signed synthetic Index_Archive,
complementing that byte and re-verifying SHALL raise a verification error.

**Validates: Requirements 7.11**

### Property 4: Index signature-stream tamper

For any single byte position inside the Index_Signature_Stream of a validly signed synthetic Index_Archive,
complementing that byte and re-verifying SHALL either raise a verification error or return exactly the same
records as the unmodified archive.

**Validates: Requirements 7.12**

### Property 5: Index truncation

For any prefix length from 0 up to one less than the length of a synthetic Index_Archive, verifying that prefix
SHALL raise a verification error.

**Validates: Requirements 7.13**

### Property 6: Index record round trip

For any list of Index_Records that a seeded generator produces, serializing the list to Index_Text and parsing it
back SHALL return the same records, and parsing any Index_Text produced this way and serializing the result again
SHALL return the same text.

**Validates: Requirements 8.7**

### Property 7: Apk tamper

For any single byte position inside the Control_Stream or the Data_Stream of a synthetic Apk_File that verifies
against its Index_Record, complementing that byte and re-verifying SHALL raise a verification error.

**Validates: Requirements 9.11**

### Property 8: Apk truncation

For any prefix length from 0 up to one less than the length of a synthetic Apk_File, verifying that prefix against
its Index_Record SHALL raise a verification error.

**Validates: Requirements 9.12**

### Property 9: Member-extraction confinement

For any sequence of up to 12 archive members built from the names `a`, `b`, `..`, `.`, the empty name and `link`,
the types file / directory / symlink (targets `/outside`, `../outside`, `a`, `link`) / hard-link, and any initial
destination tree that may already contain a symlink, extracting that sequence through the Member_Extractor into a
fresh Destination_Root SHALL leave a sentinel file outside the Destination_Root unchanged, SHALL create no path
outside the Destination_Root, and SHALL raise an extraction error for every member that would have written through
a symlink — regardless of whether the member sequence is fed in directly, packed into a tar for the Kernel_Fetcher
or the Rootfs_Builder's package extraction, or presented as a synthetic host directory tree for the Rootfs_Builder's
`--store`/`--extra` overlay copy.

**Validates: Requirements 10.3, 10.14, 10.15, 16.8**

### Property 10: Kernel-fetch idempotence

For any synthetic `linux-virt` Apk_File that passes verification, running the Kernel_Fetcher's fetch-and-swap
pipeline twice against the same mocked download SHALL produce byte-identical `Image` files and `kroot/` trees (same
relative paths, types, modes, symlink targets and file bytes) on both runs, and on each run `Image` SHALL equal the
unwrapped content of `kroot/boot/vmlinuz*`.

**Validates: Requirements 11.12, 11.13**

### Property 11: Zboot wrap/unwrap round trip

For any payload that a seeded generator produces with the `ARM\x64` mark at offset 56, wrapping that payload as an
EFI zboot image and then unwrapping it SHALL return exactly the original payload, including when arbitrary bytes
follow the wrapped payload in the file.

**Validates: Requirements 12.8**

### Property 12: Zboot truncation

For any prefix length of a wrapped payload, from 0 up to one less than its length, that cuts into the zboot header
or the wrapped payload, unwrapping that prefix SHALL fail and write nothing.

**Validates: Requirements 12.9**

### Property 13: Minirootfs tamper

For any single byte position of a synthetic Minirootfs_Archive, complementing that byte SHALL make the
Rootfs_Builder's digest check fail, while the unmodified archive SHALL pass the same check.

**Validates: Requirements 14.11**

### Property 14: Dependency-resolution permutation invariance

For any synthetic pair of `main`/`community` indexes that a seeded generator produces, including ones whose
dependency graph has a cycle, resolving a request against every ordering of the same records SHALL yield a Closure
that contains every requested name, is closed under every dependency token that resolves, contains no record twice,
and is identical — as a set, and as the `P`-sorted Install_Order — regardless of the order the records appeared in
the index files.

**Validates: Requirements 15.4, 15.7, 15.8, 15.9**

### Property 15: Rootfs-assembly idempotence

For any synthetic minirootfs archive, set of verified apks, and `--extra`/`--store` arguments that each pass their
own checks, running the Rootfs_Builder's tree-assembly pipeline twice against the same mocked inputs SHALL produce
Rootfs_Trees that are identical in relative paths, types, mode bits, symlink targets and file bytes.

**Validates: Requirements 16.10**

## Error Handling

### Exception hierarchy

`alpine.py` defines three exception classes (`PinsError`, `VerificationError`, `ExtractionError`); `fetch-kernel.py`
and `build-rootfs.py` each define one or two more locally for failures specific to their own flow
(`ModuleSetError`, `ZbootError` in the former; `ResolutionError`, `AssemblyError` in the latter) — local because,
per DD-1/DD-2, nothing outside `alpine.py` is importable, and nothing outside these two files needs to catch these
exceptions by name.

### The `main()` boundary

Every Python script's `main()` has the same shape:

```python
def main(argv):
    parser = build_parser()          # argparse; exits 2/0 on its own for bad args / --help (DD-8)
    args = parser.parse_args(argv)
    try:
        run(args)                    # all real work; raises on any failure
    except (PinsError, VerificationError, ExtractionError, OSError, subprocess.CalledProcessError) as e:
        print(f"{PROG}: {e}", file=sys.stderr)   # Requirement 1.10: one line, prog + colon, no traceback
        return 1
    return 0
```

No `except Exception` catch-all: an error type this list doesn't name is a bug in the pipeline, and Requirement
1.10 only promises a clean one-line message for failures "this document names" — everything else is allowed to
show a traceback, which is the signal that it's a bug rather than an expected failure mode.

### Cleanup-on-error discipline

Every write that other steps depend on goes through `atomic_replace()` (`alpine.py`) in Python, or the equivalent
`.new`-then-rename shell idiom (Architecture, "The atomic-swap pattern"). Both guarantee the same thing: on any
exception or non-zero exit raised between staging and the final rename, the staging path is removed and the
previous final artifact — if any — is left byte-identical. This is what makes Requirements 1.13, 11.10, 17.4, 18.4
and 19.5 hold without a dedicated cleanup branch at every call site.

### Secrets

This pipeline never handles a credential; its only "secret-shaped" inputs are the RSA key pairs the Test_Suite
generates for the index-signature tests (Requirement 21.1). Requirement 21.1 requires those to be generated at run
time into a Temp_Dir and never committed, which is also exactly what keeps `scripts/kiro-secret-scan.py` — which
only scans lines added to tracked files — silent: a private key that only ever exists in a `tempfile.TemporaryDirectory()`
is never a line in a file the scanner looks at.

### Fail-closed defaults

Consistent with `.kiro/steering/security-invariants.md`'s "fail closed" rule (written for the Go side, applied here
by the same logic): every `verify_*` function starts from "reject" and only returns data after every check in its
own requirement has passed; every multi-branch dispatch (Member_Extractor's `kind` switch, the digest-prefix choice
in Requirement 7.3) ends in an error for anything it doesn't explicitly recognize, never a silent no-op.

## Testing Strategy

### Offline suite

`Offline_Suite_Command` is `python3 -W ignore::ResourceWarning -m unittest discover -s image -p 'test_*.py'`, run
from Repo_Root, and must finish within 300 s with zero failures, errors or skips (Requirement 22.1-22.2). Every test
that touches the filesystem sets `HOME`, `AIRLOCK_STATE`, `AIRLOCK_HOME` and `AIRLOCK_CACHE` to paths below a
`tempfile.TemporaryDirectory()` (Requirement 22.4) via a small shared base class duplicated per test file (same
constraint as DD-5: a shared base class in a non-`alpine` module isn't importable). That base class's `setUp` also
monkeypatches `socket.socket.connect` (and `create_connection`) to raise, and patches `alpine.download` to raise,
so no test can reach the network even by accident (Requirement 22.3); a test that needs the real `download()` path
unpatches it only inside a `with` block that also patches `urllib`/`socket` at a lower level to serve canned bytes.

### Unit vs. property balance

Per file, the bulk of the ~200 discrete scenarios the prework identified (malformed PINS documents, every `IF`
branch across Requirements 1-23, every CLI validation path, every atomic-swap failure point) are ordinary
`unittest` example and edge-case tests — one assertion per scenario, no randomization, because the input that
matters is a specific named case, not a distribution. The fifteen properties above are the only tests built on the
`_for_all(seed, count, make_case, check)` harness (DD-5); each is tagged in a comment immediately above the test
method:

```python
# Feature: guest-image, Property 9: Member-extraction confinement
def test_extract_member_confinement(self):
    self._for_all(seed=0x9EED, count=500, make_case=_random_member_sequence, check=_assert_confined)
```

`_for_all` prints the seed and the exact failing case (the generated member sequence, byte position, or index pair)
to the test's failure message, satisfying Requirement 22.7's "prints the seed and the failing case when it fails."

### `SECURITY_RULES` and the Mutation_Run

Each test module that proves a security rule defines a module-level `SECURITY_RULES` list (DD-6); one entry's shape:

```python
SECURITY_RULES = [
    {
        "criteria": "7.4",
        "tests": ["test_key_name_path_traversal_rejected"],
        "file": "image/alpine.py",
        "old": 're.fullmatch(KEY_NAME_RE, name) and "/" not in name and ".." not in name.split("/")',
        "new": 're.fullmatch(KEY_NAME_RE, name)',   # drops the traversal check
    },
    ...
]
```

`test_mutations.py` globs every sibling `image/test_*.py`, loads each with `importlib` (DD-2/DD-6), concatenates
their `SECURITY_RULES`, and for each entry: copies `image/` (without `cache/`) to a `Temp_Dir`, first runs the
named tests against the **unmutated** copy and asserts they pass (the positive baseline, Requirement 22.11), then
applies the one-occurrence text substitution, reruns the same named tests in a child process with a 120 s limit and
its process group killed on expiry, and asserts at least one of them fails. An entry whose `old` text doesn't occur
exactly once, whose named tests don't exist, or whose child times out fails the Mutation_Run with a message naming
the entry (Requirement 22.12). The register together covers every criterion Requirement 22.9 lists; the real files
below `image/` are never touched (Requirement 22.13).

### Static checks (`test_static.py`)

Requirement 21.17's checks: PINS/Key_Dir/agent+opencode-pins/Bench_Dir shape (Requirements 3-5, 20); every shell
script passes `/bin/sh -n` and contains none of the banned constructs (Requirement 2.2); every Python script's
`ast`-parsed import list is a subset of `sys.stdlib_module_names | {"alpine"}` (Requirement 2.1); every
`subprocess`/`os.exec*` call's program argument is a string literal starting with `/` (Requirement 2.4); no script
source contains a Forbidden_Program name as a bare command word (Requirement 2.3).

### `scripts/kiro-*` guards

`scripts/kiro-secret-scan.py` and the Python-specific checks above together are this spec's version of what
`scripts/kiro-layering-check.py`, `scripts/kiro-confinement-check.py` and `sh scripts/kiro-go-check.sh` do for Go
code (Requirement 22.15). The three `scripts/kiro-*` checks themselves are out of scope to edit and, since this
feature adds no Go code, are expected to pass unchanged; Requirement 22.15 is a one-time confirmation run after the
feature lands, not something `image/test_*.py` invokes itself (`kiro-go-check.sh` needs a `go` toolchain and
`DEVELOPER_DIR`, which are not part of the `Host_Env` this spec's offline suite assumes).

### Conditional verification runbook

Everything in Requirement 23 needs the network, `pnpm`, Homebrew `e2fsprogs` or `go`, so none of it runs inside
`Offline_Suite_Command`. It is a manual checklist a developer runs by hand:

1. `python3 image/fetch-kernel.py` twice; compare `Image`'s SHA-256 and `kroot/`'s tree between the two runs
   (Requirement 23.1-23.2).
2. `sh image/build-initramfs.sh` against a real or placeholder `image/cache/init` (Requirement 23.3).
3. `python3 image/build-rootfs.py`, then `/opt/homebrew/opt/e2fsprogs/sbin/fsck.ext4 -fn image/cache/rootfs.img`
   (Requirement 23.4), then `dumpe2fs -h` and `debugfs -R 'stat /tmp'` (Requirement 23.5).
4. `go list ./...` and confirm no package's import path is below `image/cache` (Requirement 23.6).
5. Audit the pins against Alpine's and pnpm's published digests, and that every Key_Dir file matches the real
   `alpine-keys` apk (Requirement 23.7).
6. `sh image/fetch-pnpm.sh`, `sh image/stage-agent.sh`, `sh image/stage-opencode.sh`, then `git diff --exit-code
   image/pins` and the lockfile-regeneration check (Requirement 23.8).

Per Requirement 23.9 and F1, a verification record that skips any of these because the network, `pnpm` or `mke2fs`
was unavailable lists each omitted check as not run, and does not report `structure.md`'s step 6 check as met.
