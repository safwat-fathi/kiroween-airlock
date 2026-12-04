# Implementation Plan: guest-image

## Overview

This plan builds the host-side guest image pipeline from `requirements.md` and `design.md`: `image/alpine.py`,
`image/fetch-kernel.py`, `image/build-rootfs.py`, the shell scripts, the pinned inputs under `image/pins/`, the
benchmark fixture under `testdata/bench/`, and the offline test suite `image/test_*.py`.

The design fixes the languages: Python 3 (standard library only) and POSIX `sh`. No language question is needed.

Scope of the implementation: only `image/`, `testdata/bench/` and `.kiro/specs/guest-image/` (Requirement 1.2). The
root `Makefile`, `go.mod`, `go.sum`, `vz.entitlements`, every Go package, `scripts/` and `.kiro/steering/` stay
untouched.

Order of work:

1. Pinned data and static checks that need no pipeline code (task 1).
2. The three shell scripts that stand alone: initramfs, pnpm, agent staging (tasks 2 to 4).
3. The Alpine_Module, in four layers: core and download, index, apk, member extraction (tasks 5 to 8). A checkpoint
   closes this layer before anything builds on it (task 9).
4. The Kernel_Fetcher and the Rootfs_Builder (tasks 10 and 11), then the Bench_Script (task 12).
5. Cross-cutting tests: the confinement property over all call sites, script lints, and the mutation run (task 13).
6. A checkpoint with the full offline suite and the repository guard scripts (task 14).
7. Conditional verification that needs the network, `pnpm`, Homebrew e2fsprogs and `go` (task 15). It is separate
   from the offline suite and its sub-tasks are optional.

Tests are written with the code (`structure.md`, "Build order"). Each implementation sub-task is followed by the
sub-tasks that test it.

## Tasks

- [x] 1. Pinned inputs, lockfiles and fixtures
  - These sub-tasks create data files, not pipeline code. 1.1 to 1.5 need the network and `pnpm`. If the network or
    `pnpm` is unavailable, stop and ask the user. Use `pnpm` only for host Node work, never `npm` or `npx`.
  - [x] 1.1 Create `image/pins/PINS`
    - Define each Pin_Key exactly once and no other key: `ALPINE_BRANCH=v3.24`,
      `MINIROOTFS=alpine-minirootfs-3.24.1-aarch64.tar.gz`, `MINIROOTFS_SHA256`, `PNPM_VERSION=12.8.1`, `PNPM_SHA256`.
    - Take `MINIROOTFS_SHA256` from the `.sha256` file that Alpine publishes beside the minirootfs, and confirm it by
      hashing the downloaded file with `/usr/bin/openssl dgst -sha256`.
    - Take `PNPM_SHA256` by hashing `pnpm-linux-arm64-musl.tar.gz` of release `v12.8.1` with
      `/usr/bin/openssl dgst -sha256`, and cross-check it against the digest the pnpm project publishes.
    - File rules: at most 4,096 bytes, UTF-8, `\n` line ends, values match `[A-Za-z0-9._-]+`, hashes are 64
      lowercase hex digits. Comments start with `#`.
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 23.7_

  - [x] 1.2 Create `image/pins/alpine-keys/`
    - Download the `alpine-keys` apk of branch `v3.24` (main, aarch64) into a temporary directory outside the
      repository. Copy the two files under `usr/share/apk/keys/aarch64/` as regular files:
      `alpine-devel@lists.alpinelinux.org-58199dcc.rsa.pub` and `alpine-devel@lists.alpinelinux.org-616ae350.rsa.pub`.
    - Cross-check each key against the `alpine-keys` source in Alpine's aports repository.
    - Confirm each file with `/usr/bin/openssl rsa -pubin -noout -text` (exit 0, at least 2,048 bits). The directory
      holds no other entry, no symlink and no private key material.
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5_

  - [x] 1.3 Create `image/pins/agent/` (`package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`)
    - Assumption to confirm with the user: the `claude` agent is the npm package `@anthropic-ai/claude-code`. Pin its
      current exact version.
    - `package.json`: `"private": true`, one or more `dependencies` at exact versions (`[0-9]+.[0-9]+.[0-9]+` with an
      optional `-` suffix), and no `packageManager`, `devEngines` or `scripts` key.
    - `pnpm-workspace.yaml`: `supportedArchitectures` with `os: [linux]`, `cpu: [arm64]`, `libc: [musl]`.
    - `pnpm-lock.yaml`: generate with `pnpm install --lockfile-only --ignore-scripts` in a temporary copy of the other
      two files, then copy it back. Never leave a `node_modules` directory in `image/pins/`. If pnpm adds a
      `packageManager` key, remove it and regenerate.
    - Check that every resolution has an `integrity` starting with `sha512-` and none is of type `tarball`, `git` or
      `directory`.
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5_

  - [x] 1.4 Create `image/pins/opencode/` (`package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`)
    - Assumption to confirm with the user: the `opencode` agent is the npm package `opencode-ai`. Pin its current exact
      version.
    - Same file rules and generation steps as 1.3.
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5_

  - [x] 1.5 Create the benchmark fixture `testdata/bench/` (`package.json`, `pnpm-workspace.yaml`, `pnpm-lock.yaml`)
    - Choose a dependency set that resolves to about 490 package entries. Generate the lockfile as in 1.3, count the
      entries under `packages:`, and adjust the dependencies until the count is between 441 and 539.
    - `package.json` rules as in 1.3 (exact versions, no `scripts`, `packageManager` or `devEngines`). The workspace
      file carries the same `supportedArchitectures` block.
    - The directory holds exactly these three regular files.
    - _Requirements: 20.1, 20.2, 20.3, 20.4_

  - [x] 1.6 Write `image/test_static.py` (data checks)
    - Use `alpine.read_pins` for the PINS grammar. Everything else uses the standard library only.
    - PINS: grammar, exactly five keys once each, value patterns, branch/minirootfs consistency, 64-hex hashes.
    - The four pin literals (`MINIROOTFS`, `MINIROOTFS_SHA256`, `PNPM_VERSION`, `PNPM_SHA256`) appear in no file below
      `image/` except `PINS` and the `test_*.py` files.
    - Key_Dir: only regular `*.pub` files, file-name pattern and length, one PEM `BEGIN PUBLIC KEY` block, parsed by
      `/usr/bin/openssl rsa -pubin -noout -text` as RSA of at least 2,048 bits, no text `PRIVATE KEY`. Build that text
      without writing a full `BEGIN ... PRIVATE KEY` block as a literal, because `scripts/kiro-secret-scan.py` flags
      it. Otherwise add `airlock:allow-secret` with a reason.
    - `image/pins/agent/`, `image/pins/opencode/` and `testdata/bench/`: exact file set, JSON rules, workspace
      architectures, lockfile `integrity` and resolution types, and the 441 to 539 entry count for the bench lockfile.
    - Follow the Test_Suite discipline in the Notes (hermetic base class, no skips).
    - _Requirements: 3.1, 3.2, 3.3, 3.4, 3.5, 3.6, 3.11, 4.2, 4.3, 4.4, 4.5, 5.1, 5.2, 5.3, 5.5, 5.6, 20.1, 20.2, 20.3, 20.4, 21.17, 22.6_

- [x] 2. Initramfs_Builder (`image/build-initramfs.sh`)
  - [x] 2.1 Write `image/build-initramfs.sh`
    - Follow the shell idiom in the design: `#!/bin/sh`, hand-rolled `--cache DIR` / `--help` parsing (unknown argument
      exits 2 and changes nothing), `PATH` set to `/usr/bin:/bin:/usr/sbin:/sbin`, every program by absolute path
      (`/usr/bin/cpio`, `/usr/bin/gzip`, and the absolute paths of `find`, `sort`, `mktemp`, `mkdir`, `cp`, `chmod`, `rm`,
      `mv`). No bash-isms (no `[[`, `pipefail`, `$'`, `echo -e`, `==` in `[`).
    - Default Cache_Dir is `cache` beside the script's directory, taken from the script path.
    - Refuse with exit 1 and write nothing when: `Cache_Dir/init` is absent, a symlink, not a regular file or empty;
      `kroot` is absent, a symlink or has no `VERSION`; the count of real `kroot/lib/modules/*-virt` directories is not
      one (state the count); a module of the Module_Set has no, more than one, or a symlinked `<module>.ko.gz`
      (name the module).
    - Lay out the staging directory from `mktemp -d` below Cache_Dir (mode 0700), removed on success, failure, `INT`
      and `TERM`: `init` (0755), `modules/` (0755) with the twelve `<module>.ko.gz` (0644), and empty `proc`, `sys`,
      `dev`, `workspace` (0755).
    - Never pipe `cpio` into `gzip` (DD-4): run `cpio -o -H newc` into an intermediate file with names in ascending
      byte order, check its status, run `gzip -9`, check its status, then rename to `initramfs.gz`. On any failure
      remove `initramfs.gz.new` and leave an existing `initramfs.gz` unchanged. Leave no `.part`, `.new` or `.old` file
      or temp directory behind.
    - Read no file outside Cache_Dir, make no network access, name no module outside the twelve.
    - _Requirements: 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 1.12, 1.13, 2.2, 2.3, 2.6, 2.10, 13.1, 13.2, 13.3, 13.4, 13.5, 13.6, 13.7, 13.8, 13.9, 13.13_

  - [x] 2.2 Write `image/test_build_initramfs.py`
    - Run the script with `/bin/sh` in a subprocess against a synthetic Cache_Dir in a Temp_Dir (fake `init`, twelve
      fake module files, a `VERSION` file).
    - Positive control: the exact 18-name listing (`init`, `modules`, twelve `modules/<module>.ko.gz`, `proc`, `sys`,
      `dev`, `workspace`, with or without `./`, optional `.`), modes from `cpio -itv` (`-rwxr-xr-x`, `drwxr-xr-x`),
      byte-identical unpacked contents, and equal listings across two runs.
    - Rejections, each with exit 1, nothing written, and the previous `initramfs.gz` unchanged: symlinked `init`,
      empty or missing `init`, missing or symlinked `kroot`, missing `VERSION`, zero and two `*-virt` directories,
      missing module, duplicated module, symlinked module, and a failed output write.
    - `PATH` test: put fake `curl`, `openssl`, `tar`, `cpio`, `gzip`, `find`, `sort`, `mktemp`, `mkdir`, `cp`, `chmod`,
      `rm`, `mv` first on `PATH`; none runs and the listing is unchanged.
    - Option errors: unknown argument gives exit 2 and an unchanged Cache_Dir; `--help` gives exit 0; error lines start
      with the script name and a colon; no `.new` file or temp directory remains after success or failure.
    - Add `SECURITY_RULES` entries for requirement 13 criteria 2, 5 and 9.
    - _Requirements: 1.9, 1.10, 1.11, 1.12, 1.13, 2.10, 13.2, 13.3, 13.4, 13.5, 13.7, 13.9, 13.10, 13.11, 13.12, 13.14, 21.14, 22.6, 22.8_

- [x] 3. Pnpm_Fetcher (`image/fetch-pnpm.sh`)
  - [x] 3.1 Write `image/fetch-pnpm.sh`
    - Options: `--cache DIR`, `--pins FILE`, `--help`; any other argument exits 2 before any change or network access.
    - Parse `PINS` in POSIX `sh` with exactly the grammar of requirement 3 criteria 1 to 3, 5 and 6 (no quoting, no
      sourcing). A malformed file exits 1 and starts no download.
    - Create Cache_Dir, `dl/` and `go.mod` (`module cache` plus one newline), remove a stale `pnpm.new` and `pnpm.old`.
    - Download `https://github.com/pnpm/pnpm/releases/download/v<PNPM_VERSION>/pnpm-linux-arm64-musl.tar.gz` with
      `/usr/bin/curl` (`--fail --silent --show-error --location --proto =https --proto-redir =https
      --connect-timeout 30 --max-time 900`) into `dl/pnpm-v<PNPM_VERSION>-linux-arm64-musl.tar.gz.part`, and only when
      the final name is absent from `dl/`.
    - Hash with `/usr/bin/openssl dgst -sha256` on every run, including when the file is already in `dl/`. A mismatch
      removes the file, exits 1, names the file and unpacks nothing. A matching `.part` is renamed to its final name.
    - Unpack with `/usr/bin/tar -xzf` (no `-P`) into `pnpm.new/`. Accept only if `pnpm.new/pnpm` is a regular file with
      the owner execute bit and the tree holds no symlink, device, FIFO or socket (hard links are allowed). Otherwise
      remove `pnpm.new`, exit 1 and leave an existing `pnpm/` unchanged. Run no file from the tarball.
    - Swap in order: `pnpm` to `pnpm.old`, `pnpm.new` to `pnpm`, remove `pnpm.old`.
    - Shell rules: no bash-isms, `PATH` set to the System_Path, absolute program paths, error lines prefixed with the
      script name, no `.part`, `.new` or `.old` left behind.
    - _Requirements: 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 1.12, 1.13, 2.2, 2.3, 2.6, 2.8, 3.9, 14.7, 18.1, 18.2, 18.3, 18.4, 18.5, 18.6, 18.7, 18.8, 18.9_

  - [x] 3.2 Write `image/test_fetch_pnpm.py`
    - Run the script offline with a synthetic `PINS` file and a pre-seeded `dl/pnpm-v<version>-linux-arm64-musl.tar.gz`
      built with `tarfile` and `gzip`. Make no network access.
    - Positive control: a matching digest unpacks into `pnpm/`; a tarball with hard links is accepted; `go.mod` content
      is exact; no `.part`, `.new` or `.old` remains.
    - Rejections: digest mismatch gives exit 1, removes the file and unpacks nothing; a tarball with a symlink, device
      or FIFO is refused and an existing `pnpm/` stays unchanged; a `pnpm` file without the execute bit is refused.
    - PINS grammar: a table of valid and invalid PINS texts, shared in spirit with `test_alpine.py`, gives the same
      accept or reject result as requirement 3 criteria 1 to 3, 5 and 6.
    - Option errors give exit 2 with Cache_Dir unchanged; `--help` gives exit 0.
    - Add `SECURITY_RULES` entries for requirement 18 criteria 3, 4 and 6.
    - _Requirements: 3.9, 18.3, 18.4, 18.5, 18.6, 18.7, 18.9, 21.15, 22.6, 22.8_

- [x] 4. Agent_Stagers (`image/stage-agent.sh`, `image/stage-opencode.sh`)
  - [x] 4.1 Write `image/stage-agent.sh`
    - Resolve `pnpm` through `PATH` once at start, then set `PATH` to the System_Path and run `pnpm` only by that
      absolute path. If `pnpm` is not found, exit 1, print `brew install pnpm`, and create or change nothing in
      Cache_Dir.
    - Options: `--cache DIR`, `--help`; any other argument exits 2.
    - Create Cache_Dir, `dl/` and `go.mod`. Remove a stale `agent.new` and `agent.old`. Copy the three files of
      `image/pins/agent/` (located from the script path) into a fresh `agent.new/` and run, there,
      `pnpm install --frozen-lockfile --ignore-scripts` with no other install-changing option. Never run `npm` or `npx`.
    - On a non-zero `pnpm` status remove `agent.new`, exit 1 and leave an existing `agent/` unchanged. On success swap
      in order: `agent` to `agent.old`, `agent.new` to `agent`, remove `agent.old`.
    - Leave `image/pins/` byte-identical and create no `node_modules` there.
    - Self-contained script: no `source`, no `function` (DD-3).
    - _Requirements: 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 1.12, 1.13, 2.2, 2.5, 2.6, 2.7, 2.8, 14.7, 19.1, 19.2, 19.3, 19.4, 19.5, 19.6, 19.7, 19.8_

  - [x] 4.2 Write `image/stage-opencode.sh`
    - Same behaviour as 4.1 with source `image/pins/opencode/` and directories `opencode.new`, `opencode.old`,
      `opencode`. Keep the script self-contained (DD-3).
    - _Requirements: 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 1.12, 1.13, 2.2, 2.5, 2.6, 2.7, 2.8, 14.7, 19.1, 19.2, 19.3, 19.4, 19.5, 19.6, 19.7, 19.8_

  - [x] 4.3 Write `image/test_stage_agents.py` (stager tests)
    - Put a fake `pnpm` first on `PATH` that records its arguments and working directory. Run each script with `/bin/sh`
      in a subprocess against a Temp_Dir Cache_Dir.
    - Positive control: the recorded arguments are exactly `install`, `--frozen-lockfile`, `--ignore-scripts`; the
      three pin files were copied; the staged directory is swapped in; `image/pins/` is byte-identical (hash before and
      after) and holds no `node_modules`.
    - Rejections: a failing fake `pnpm` leaves an existing staged directory unchanged and removes `.new`; a missing
      `pnpm` gives exit 1 with Cache_Dir unchanged; stale `.new` and `.old` are removed at start; unknown arguments give
      exit 2 with nothing created.
    - Add `SECURITY_RULES` entries for requirement 19 criteria 2 and 3.
    - _Requirements: 19.2, 19.3, 19.4, 19.5, 19.6, 19.7, 21.16, 22.6, 22.8_

- [x] 5. Alpine_Module core: pins, helpers and download (`image/alpine.py`)
  - [x] 5.1 Write the core of `image/alpine.py`
    - Constants from the design (`CURL`, `OPENSSL`, `MIRROR_BASE`, caps, timeouts), exception classes `PinsError`,
      `VerificationError`, `ExtractionError`, and the validators `NAME_RE` and `KEY_NAME_RE`.
    - `read_pins(path)`: the strict PINS grammar of requirement 3 criteria 1 to 3, 5 and 6, returning the five values.
      An error names the line number and the key.
    - Shared helpers used by later scripts: `ensure_cache(cache_dir)` (creates Cache_Dir, `dl/` and `go.mod` with
      exactly `module cache` plus one newline), a default Cache_Dir derived from a script's file path, removal of a
      stale `.new`, `.old` or `.part` path without following symlinks, and `atomic_replace(final_path, suffix)` as in
      the design.
    - Importing the module starts no process, opens no network connection and writes no file.
    - _Requirements: 1.6, 1.7, 1.8, 1.13, 3.7, 3.8, 6.3, 6.9, 14.7_

  - [x] 5.2 Create `image/test_alpine.py` with the shared harness and the PINS and helper tests
    - Harness, written once at the top of the file and copied (not imported) into every other test file (DD-5): a base
      class that sets `HOME`, `AIRLOCK_STATE`, `AIRLOCK_HOME`, `AIRLOCK_CACHE` to Temp_Dir paths, replaces socket
      connection attempts with an error, and replaces `alpine.download` with a function that fails the test; the
      `_for_all(seed, count, make_case, check)` helper that prints the seed and the failing case; and builders that
      create RSA keys with `/usr/bin/openssl genrsa` and `rsa -pubout` at run time.
    - PINS tests: valid file returns the five values; each break of criteria 1 to 3, 5 and 6 (size, encoding, line
      ends, missing, duplicate and unknown key, bad value characters, bad patterns, branch and minirootfs mismatch,
      bad hash) raises an error naming line and key and starts no download.
    - Helper tests: `ensure_cache` and the `go.mod` content, `atomic_replace` on success and on exception, stale-path
      removal does not follow a symlink, and importing `alpine` in a fresh subprocess starts no process and writes
      nothing.
    - A test whose tool is missing fails with a message that names the tool. No `skip`, `skipIf`, `skipUnless`,
      `skipTest` or `expectedFailure`.
    - Add the `SECURITY_RULES` entry for requirement 3 criterion 8.
    - _Requirements: 3.7, 3.8, 6.9, 14.7, 21.1, 22.2, 22.3, 22.4, 22.6, 22.8_

  - [x] 5.3 Write property test for the PINS round trip
    - **Property 1: PINS round trip**
    - **Validates: Requirements 3.10**
    - Put the PINS printer in the test file. Generate valid value sets from a seeded `random.Random` (at least 200
      cases). Parsing the printed text returns the values, and printing the parsed values returns the text.
    - Tag the test `# Feature: guest-image, Property 1: PINS round trip`.

  - [x] 5.4 Add download and cache to `image/alpine.py`
    - `download(...)` is the only function that runs `/usr/bin/curl`, with an argument list and `--fail --silent
      --show-error --proto =https --proto-redir =https --connect-timeout 30 --max-time 900 --max-filesize 536870912`.
      The URL needs the pinned `ALPINE_BRANCH`, so pass the branch in explicitly (the design signature omits it).
      `repository=None` builds the `releases` URL. URLs come only from `MIRROR_BASE`, branch, repository or
      `releases`, `aarch64` and a validated file name (pattern `[A-Za-z0-9][A-Za-z0-9._+-]*`, at most 255 bytes).
    - Write to `Cache_Dir/dl/<name>.part`; rename to the final name only after verification passes. A non-zero curl
      status removes the `.part`, raises an error with the status and file name, and returns no data. Never read more
      than `DOWNLOAD_CAP` plus 1 byte into memory.
    - A file already in `dl/` is read once and goes through the same verification. Verification takes bytes
      (requirement 6.10): add a wrapper that applies a caller-supplied verify function, removes the file from `dl/` on
      failure, raises an error naming the file and the check, and makes no second download attempt in the run.
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.10, 14.8_

  - [x] 5.5 Write download and cache tests in `image/test_alpine.py`
    - Replace the curl call with a fake (patch the `subprocess` call in `alpine`) that writes bytes or returns a status.
      No real network.
    - Positive control: exact argv (every required flag, no shell string, URL from the builder), `.part` renamed only
      after verification, cache hit is re-verified.
    - Rejections: non-zero curl status (`.part` removed, status and name in the message), oversize file, verification
      failure on a fresh download and on a cached file (file removed, one curl call only), invalid file names and
      package names or versions from a record.
    - Add the `SECURITY_RULES` entry for requirement 6 criterion 7.
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.10, 22.6, 22.8_

- [x] 6. Alpine_Module index verification and parsing
  - [x] 6.1 Add index verification and parsing to `image/alpine.py`
    - A strict gzip-stream splitter: complete streams only, no trailing bytes, output capped at `DECOMPRESS_CAP`.
    - `verify_index(archive_bytes, key_dir, repository)`: exactly two streams; the first holds one regular member named
      like a Signature_Member, the second holds a regular member `APKINDEX`. Choose the digest from the prefix
      (`.SIGN.RSA.` gives SHA-1, `.SIGN.RSA256.` gives SHA-256, anything else is an error). Validate the Key_Name
      (pattern, at most 255 bytes, regular file directly inside Key_Dir, no `/`, `\`, NUL, `..`, leading `.`, absolute
      path) before any file is opened. An unknown key is an error naming the key.
    - Verify with `/usr/bin/openssl dgst -<digest> -verify <key> -signature <sigfile>`, Signed_Bytes on stdin. Accept only
      exit 0 and stdout exactly `Verified OK` plus a newline. Keep the signature in a 0600 file inside a fresh 0700
      directory and remove both on every path. Errors name the repository and never contain archive bytes.
    - `parse_index_text(text)` and `IndexRecord`: strict parsing, run only after the signature check. Reject non-UTF-8,
      lines without `X:`, duplicate field letters, missing `P`/`V`/`A`/`C` (name the record number), and values that
      break the patterns for `P`, `V`, `A`, `C`, `k`, `S`. Return `D` and `p` as token lists.
    - A loader that downloads `<MIRROR_BASE>/<branch>/<repository>/aarch64/APKINDEX.tar.gz`, verifies it, and returns
      the records.
    - _Requirements: 6.3, 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.9, 7.10, 8.1, 8.2, 8.3, 8.4, 8.5, 8.6_

  - [x] 6.2 Write index verification and parsing tests in `image/test_alpine.py`
    - Build synthetic signed Index_Archives in a Temp_Dir (two gzip streams, tar members, real openssl signature).
    - Positive control: a valid index verifies and returns its records; the same key under a valid name inside Key_Dir
      verifies (vacuity check).
    - Rejections: tampered content stream; unknown key; Key_Name forms `a/b.pub`, `../k.pub`, `/abs/k.pub`, `a\b.pub`,
      `.hidden.pub` with a matching key at the spelled path outside Key_Dir; digest choice (`.SIGN.RSA256.` with SHA-256
      accepted, SHA-1 under `.SIGN.RSA256.` rejected, `.SIGN.DSA.` and `.SIGN.RSA512.` rejected); one and three streams;
      trailing bytes; truncated and non-decompressing streams; output over the cap; openssl output other than exactly
      `Verified OK`; the temporary signature file and directory removed on success and error; the index text is not
      parsed when the signature fails; error text names the repository and holds no archive bytes.
    - Parsing: each IF branch of requirement 8 criteria 2 to 5, and the loader's URL.
    - Add `SECURITY_RULES` entries for requirement 7 criteria 1, 3, 4, 5, 7 and 9, and requirement 8 criterion 2.
    - _Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 7.9, 7.10, 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 21.2, 21.3, 21.4, 21.5, 21.8, 21.9, 22.6, 22.8_

  - [x] 6.3 Write property test for Key_Name path safety
    - **Property 2: Key_Name path safety**
    - **Validates: Requirements 7.4, 7.5**
    - Generate Key_Names (valid names, traversal forms, separators, NUL, leading dots, over-long names). Place a key
      that matches the signature at the path each name spells outside Key_Dir. Each name is rejected before any file
      outside Key_Dir is opened, or is accepted and opens only `Key_Dir/<name>`. Seeded, at least 200 cases.

  - [x] 6.4 Write property test for index content-stream tamper
    - **Property 3: Index content-stream tamper**
    - **Validates: Requirements 7.11**
    - For every byte position of the Index_Content_Stream of a small synthetic archive, complement the byte and expect a
      verification error and no records.

  - [x] 6.5 Write property test for index signature-stream tamper
    - **Property 4: Index signature-stream tamper**
    - **Validates: Requirements 7.12**
    - For every byte position of the Index_Signature_Stream, complement the byte and expect either a verification
      error or the same records as the unmodified archive.

  - [x] 6.6 Write property test for index truncation
    - **Property 5: Index truncation**
    - **Validates: Requirements 7.13**
    - For every prefix length from 0 to the archive length minus 1, expect a verification error.

  - [x] 6.7 Write property test for the index record round trip
    - **Property 6: Index record round trip**
    - **Validates: Requirements 8.7**
    - Put the Index_Text serializer in the test file. Generate record lists from a seeded `random.Random` (at least 200
      cases). Parsing the serialized text returns the records, and serializing the parsed records returns the text.

- [x] 7. Alpine_Module apk verification
  - [x] 7.1 Add apk verification to `image/alpine.py`
    - `verify_apk(apk_bytes, record)` returning `VerifiedApk` with the Data_Stream's decompressed tar.
    - Order of work: split the first two gzip streams (signature, control) with the cap. Check `Q1` plus base64 of the
      SHA-1 of the compressed Control_Stream against `record.C`. Read the Pkginfo from the control tar: exactly one
      `.PKGINFO` and exactly one `datahash = <64 lowercase hex>` line. Hash the compressed remainder with SHA-256 and
      compare with the Datahash. Only after both hashes match, inflate the remainder as one complete gzip stream with
      no trailing byte, within the cap, and keep that tar.
    - This order meets both "exactly three complete streams" and "do not decompress the Data_Stream before both checks
      pass" (requirements 9.1 and 9.6).
    - Never use the signature stream's content as trust. Errors name the package and the failed check and hold no file
      bytes. The returned tar is built from the same in-memory bytes that were hashed.
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6, 9.7, 9.8, 9.9, 9.10_

  - [x] 7.2 Write apk verification tests in `image/test_alpine.py`
    - Build synthetic Apk_Files (signature, control with `.PKGINFO`, data) and matching `IndexRecord`s.
    - Positive control: a valid apk verifies and returns the data tar.
    - Rejections: swapped Data_Stream (another valid gzip stream); control and data exchanged; no Pkginfo, Pkginfo
      without `datahash`, `datahash` of 63 digits, uppercase hex, two `datahash` lines, two Pkginfo members; one, two and
      four streams; bytes after the last stream; truncated or non-decompressing streams; over the cap; wrong `C:`.
    - Order check: a Data_Stream that is a decompression bomb with a wrong hash fails on the hash check, not on
      inflation.
    - A garbage but valid signature stream does not change the result. Editing the file on disk after the call does not
      change the returned tar. Errors name the package and the check and hold no file bytes.
    - Add `SECURITY_RULES` entries for requirement 9 criteria 1, 3, 4, 5 and 6.
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6, 9.7, 9.8, 9.9, 9.10, 21.2, 21.6, 21.7, 21.8, 22.6, 22.8_

  - [x] 7.3 Write property test for apk tamper
    - **Property 7: Apk tamper**
    - **Validates: Requirements 9.11**
    - For every byte position of the Control_Stream and the Data_Stream of a small synthetic Apk_File, complement the
      byte and expect a verification error.

  - [x] 7.4 Write property test for apk truncation
    - **Property 8: Apk truncation**
    - **Validates: Requirements 9.12**
    - For every prefix length from 0 to the apk length minus 1, expect a verification error.

- [x] 8. Member_Extractor (`extract_member` in `image/alpine.py`)
  - [x] 8.1 Add `Member`, `extract_member` and tar conversion to `image/alpine.py`
    - `extract_member(dest_root, member)` per the design: normalize the name (strip leading `./`, trailing `/`, skip
      empty and `.`); reject absolute names, `..`, empty components, NUL and components over 255 bytes; accept only
      file, directory, symlink and hard link members; error on every other type.
    - Walk components with a directory file descriptor and `O_NOFOLLOW`. Refuse any existing symlink ancestor (inside,
      outside or dangling, from this run or an earlier one). The Destination_Root must be a real directory. Create
      missing ancestors with mode 0755.
    - File: remove an existing file or symlink without following it, create with exclusive creation and no symlink
      following, write exactly the member's bytes, remove a partial file on short data, refuse an existing directory.
    - Directory: create or accept a real directory, refuse a symlink or non-directory. Symlink: keep the target text
      unchanged (including absolute and dangling), refuse an empty or NUL target and an existing directory. Hard link:
      normalize the link name, copy the named regular file independently with the member's mode (link count 1), refuse a
      missing, non-regular or below-symlink source.
    - Apply the low 12 mode bits. Do not change owner or group and write no extended attributes. Detect a Collision
      (NFC plus case folding) between different names in one directory and name both. Write archive-derived names in
      `ascii()` form in errors.
    - Read-only directories: a directory of mode 0555 must not block later members or a later archive. Record each
      directory's final mode and expose a function that applies the recorded modes in one pass after the last member
      (requirement 16 criterion 6). This is a small extension of the design's interface.
    - `members_from_tar(tar_bytes)`: turn each `TarInfo` into a `Member` without `extractall` or `extract`, so
      `fetch-kernel.py` and `build-rootfs.py` share one converter instead of duplicating it. Device, FIFO and other
      types raise `ExtractionError`.
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 10.7, 10.8, 10.9, 10.10, 10.11, 10.12, 10.13_

  - [x] 8.2 Create `image/test_extract_member.py` with the member extraction tests
    - Copy the harness from `test_alpine.py` (DD-5). Use a sentinel file outside the Destination_Root in every escape
      test and assert it is unchanged and that no path was created outside the root.
    - Positive control: a valid member sequence is written with the right bytes, modes and symlink targets.
    - Escape cases: symlink member with target `/outside` or `../outside` followed by a member below it; the same with
      a symlink that exists before extraction; a symlink to a directory inside the root; a dangling symlink.
    - Name cases: absolute name, `..`, empty component, NUL, over-long component. Type cases: device, FIFO. File cases:
      a leaf symlink to an outside file replaced by a regular file without writing through; short data; existing
      directory at the destination. Link cases: hard link to an absent file, to a directory, to a file below a symlink,
      link count 1. Collision cases: case and Unicode normalization. Modes: directory 0555 followed by a child, and a
      second archive into a read-only directory, with the final directory modes applied at the end.
    - `members_from_tar` conversion for each type, and error text uses `ascii()` for names.
    - Add `SECURITY_RULES` entries for requirement 10 criteria 1, 3, 5, 8, 9 and 12.
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.6, 10.7, 10.8, 10.9, 10.10, 10.11, 10.12, 10.13, 21.2, 21.10, 21.11, 22.6, 22.8_

- [x] 9. Checkpoint - Alpine_Module layer
  - Run `python3 -W ignore::ResourceWarning -m unittest discover -s image -p 'test_*.py'` from the repository root. Ensure
    all tests pass, ask the user if questions arise.

- [x] 10. Kernel_Fetcher (`image/fetch-kernel.py`)
  - [x] 10.1 Create `image/fetch-kernel.py` with the zboot unwrap
    - `unwrap_zboot(data)` and `ZbootError`: check `MZ` at 0 and `zimg` at 4 and at least 64 bytes; read little-endian
      payload offset (8) and size (12) and the NUL-terminated compression type at 24 (at most 32 bytes); require type
      exactly `gzip`; require size above 0, offset at least 64 and offset plus size within the file; inflate the payload
      as one complete gzip stream with no unused byte, up to `DECOMPRESS_CAP`; require the result to be at least 64
      bytes with `ARM\x64` at offsets 56 to 59; ignore bytes after the payload. Error text states why.
    - Keep the file loadable by `importlib` (its name has a hyphen, DD-2).
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 12.7_

  - [x] 10.2 Create `image/test_fetch_kernel.py` with the zboot example tests
    - Copy the harness (DD-5). Load `fetch-kernel.py` with `importlib.util.spec_from_file_location` (DD-2).
    - Put the Zboot_Image builder (wrap a payload) in the test file.
    - Positive control: a valid wrapped payload unwraps to the payload; trailing bytes after the payload are ignored.
    - Rejections: not `MZ`/`zimg`, shorter than 64 bytes, compression type other than `gzip` (message states the type
      found), zero size, offset below 64, offset plus size beyond the file, incomplete, damaged or over-cap gzip, a
      payload without the `ARM\x64` mark, a payload under 64 bytes.
    - Add `SECURITY_RULES` entries for requirement 12 criteria 3 and 6.
    - _Requirements: 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 12.7, 21.13, 22.6, 22.8_

  - [x] 10.3 Write property test for the zboot wrap and unwrap round trip
    - **Property 11: Zboot wrap/unwrap round trip**
    - **Validates: Requirements 12.8**
    - Seeded payloads with `ARM\x64` at offset 56 (at least 200 cases), with and without arbitrary bytes after the
      wrapped payload. Unwrapping returns the payload.

  - [x] 10.4 Write property test for zboot truncation
    - **Property 12: Zboot truncation**
    - **Validates: Requirements 12.9**
    - For every prefix length of a wrapped payload from 0 to its length minus 1 that cuts into the header or the
      payload, unwrapping fails and nothing is written.

  - [x] 10.5 Complete `image/fetch-kernel.py` (CLI, fetch, extract, swap)
    - CLI with `argparse` (DD-8): `--cache DIR`, `--pins FILE`, `--help`; bad arguments exit 2 with Cache_Dir unchanged
      and no network access. Failures exit 1 with one line that starts with `fetch-kernel.py:` and no traceback. Call
      the shared functions through the `alpine` module (for example `alpine.download`) so tests can patch them.
    - Create Cache_Dir, `dl/` and `go.mod`. Remove stale `kroot.new`, `kroot.old` and `Image.new` without following
      symlinks.
    - Read the pins, load the verified `main` index, select the single `P:linux-virt` and `A:aarch64` record (exit 1 if
      none or several), download and verify the apk, and extract nothing from an unverified file.
    - Extract only `boot/vmlinuz*`, `boot/config*` and members whose first two components are `lib/modules`, through
      `alpine.extract_member` into `kroot.new/`. The symlink member `lib/modules/<release>/vmlinuz` is created, never
      followed.
    - Check exactly one `lib/modules/*-virt` directory and each Module_Set module exactly once as a regular
      `<module>.ko.gz` (exit 1 naming the module or the count). Write `VERSION` (the record's `V:` plus `\n`) as the last
      file in staging. Unwrap the single `boot/vmlinuz*` into `Image.new` (mode 0644).
    - Swap in order: `kroot` to `kroot.old`, `kroot.new` to `kroot`, `Image.new` to `Image`, remove `kroot.old`. If any
      step before the swap fails, remove staging and `Image.new` and leave an existing `kroot/` and `Image` identical.
      The next run after an interruption between the renames rebuilds a complete `kroot/` and matching `Image`.
    - `Image` equals the unwrapped `kroot/boot/vmlinuz*` of the same run.
    - _Requirements: 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 1.12, 1.13, 11.1, 11.2, 11.3, 11.4, 11.5, 11.6, 11.7, 11.8, 11.9, 11.10, 11.11, 11.12, 11.13, 14.7_

  - [x] 10.6 Write Kernel_Fetcher flow tests in `image/test_fetch_kernel.py`
    - Patch `alpine` functions to serve a synthetic verified `linux-virt` apk (kernel `vmlinuz-virt` wrapped as zboot,
      `config`, twelve `.ko.gz` modules under one `lib/modules/<release>-virt`, the `vmlinuz` symlink member,
      `System.map`, `dtbs-virt/` and `usr/` members). No network.
    - Positive control: member selection skips `System.map-*`, `dtbs-virt/` and `usr/`; the `vmlinuz` symlink is created
      with target `/boot/vmlinuz-virt`; `VERSION` holds the `V:` value plus a newline and is written last; `Image` equals
      the unwrapped kernel; the swap leaves no `.new` or `.old`.
    - Rejections, each with exit 1 and previous `kroot/` and `Image` byte-identical: zero or two `linux-virt` records,
      missing module, duplicated module, two `*-virt` directories, a damaged zboot, an apk that fails verification.
    - Recovery and cleanup: stale `kroot.new`, `kroot.old`, `Image.new` removed at start; a state left between the two
      renames is repaired by the next run. Option errors give exit 2 with nothing created; `go.mod` content is exact.
    - Add `SECURITY_RULES` entries for requirement 11 criteria 3 and 10.
    - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 11.6, 11.7, 11.8, 11.9, 11.10, 11.11, 14.7, 21.13, 22.6, 22.8_

  - [x] 10.7 Write property test for kernel-fetch idempotence
    - **Property 10: Kernel-fetch idempotence**
    - **Validates: Requirements 11.12, 11.13**
    - For 50 seeded synthetic `linux-virt` apks that verify, run the fetch and swap twice against the same mocked
      download. `Image` and the `kroot/` tree (paths, types, modes, symlink targets, file bytes) are identical across
      runs, and in each run `Image` equals the unwrapped `kroot/boot/vmlinuz*`.

- [x] 11. Rootfs_Builder (`image/build-rootfs.py`)
  - [x] 11.1 Create `image/build-rootfs.py` with options, toolchain check and minirootfs check
    - `argparse` (DD-8) with custom `type=` callables. Options: `--pkg NAME` (repeatable, pattern
      `[A-Za-z0-9][A-Za-z0-9._+:-]*`), `--store DIR`, `--extra SRC DEST` (repeatable), `--size-gb N` (integer 1 to 64,
      default 3), `--out PATH`, `--cache DIR`, `--pins FILE`, `--help`.
    - Exit 2, with Cache_Dir unchanged and no network access, for: any other argument; `--store` or an `--extra` source
      that is missing, not a real file or directory, or a symlink; an `--extra` destination that is not absolute, holds
      `.`, `..` or empty components, is `/`, or is `/proc`, `/sys`, `/dev`, `/workspace` or below them; an `--out` that
      is an existing directory or whose parent is missing. The default `--out` is `Cache_Dir/rootfs.img`.
    - After option checks, require `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs` to be an executable regular file before any
      download (exit 1 and tell the user to run `brew install e2fsprogs`). Then create Cache_Dir, `dl/` and `go.mod`.
    - Define the constants `MKE2FS`, `FSCK_EXT4`, the `Default_Package_List` (exactly `alpine-baselayout`, `busybox`,
      `musl`, `ca-certificates-bundle`, `nodejs`, `npm`, `python3`, `py3-pip`, `composer`, `git`, as strings for the
      resolver only, per DD-7) and the local exceptions `ResolutionError` and `AssemblyError`.
    - Obtain the minirootfs from `Cache_Dir/dl/<MINIROOTFS>` through `alpine.download` with a verify function. Read it
      once on every run, hash those bytes, compare with `MINIROOTFS_SHA256`. A mismatch removes the file from `dl/`,
      exits 1, extracts nothing and creates no image.
    - Errors end the run with exit 1 and one line that starts with `build-rootfs.py:`.
    - _Requirements: 1.5, 1.6, 1.7, 1.8, 1.9, 1.10, 1.11, 1.12, 1.13, 14.1, 14.2, 14.3, 14.4, 14.5, 14.6, 14.7, 14.8, 14.9, 14.10, 16.9_

  - [x] 11.2 Create `image/test_build_rootfs.py` with option and minirootfs tests
    - Copy the harness (DD-5). Load `build-rootfs.py` with `importlib` (DD-2).
    - Every option error gives exit 2 with Cache_Dir untouched and no network (table-driven: unknown argument, bad
      `--size-gb` values 0, 65 and non-numeric, bad `--pkg` names, `--store` and `--extra` missing or symlinked, each bad
      `--extra` destination, `--out` as a directory or with a missing parent). `--help` gives exit 0. A missing mke2fs
      (patch the `MKE2FS` constant) gives exit 1, mentions `brew install e2fsprogs` and downloads nothing.
    - `go.mod` content is exact. A minirootfs with a wrong digest is removed from `dl/`, exit 1, nothing extracted, no
      image. The file is read once per run, including on a cache hit.
    - Add the `SECURITY_RULES` entry for requirement 14 criterion 10.
    - _Requirements: 14.1, 14.2, 14.3, 14.4, 14.5, 14.6, 14.7, 14.8, 14.9, 14.10, 21.12, 22.6, 22.8_

  - [x] 11.3 Write property test for minirootfs tamper
    - **Property 13: Minirootfs tamper**
    - **Validates: Requirements 14.11**
    - For every byte position of a small synthetic Minirootfs_Archive, complement the byte and expect the digest check to
      fail. The unmodified archive passes.

  - [x] 11.4 Add dependency resolution to `image/build-rootfs.py`
    - `resolve(packages, main, community)` as a pure function. Load both verified indexes through the Alpine_Module and
      use no other source.
    - Start from `Default_Package_List` then the `--pkg` names in order, duplicates removed. Build the Provides_Map from
      each `P` and each `p:` token with the version part removed (cut at the first of `=`, `<`, `>`, `~`).
    - Choose among several suppliers by this total order: `main` before `community`; `P` equal to the token before a
      provider; larger `k`; smaller `P` in byte order. If the first two candidates have the same `P` and repository,
      raise `ResolutionError` naming the token (exit 1).
    - Add dependencies from `D:` with the same stripping, skip tokens starting with `!`, evaluate no version
      comparison, terminate on cycles, include each record once, and return the Install_Order sorted by `P` in byte
      order. A missing token raises `ResolutionError` naming the token and the package that needs it.
    - _Requirements: 15.1, 15.2, 15.3, 15.4, 15.5, 15.6, 15.7, 15.8_

  - [x] 11.5 Write resolver tests in `image/test_build_rootfs.py`
    - Positive control: a small index resolves to the expected sorted Install_Order with dependencies included once.
    - Cases: `main` over `community`; token equal to `P` over a provider; higher `k`; byte-order tie; two records with
      the same `P` in `community` (ambiguity error names the token, exit 1); missing requested name and missing
      dependency (message names both); `!` tokens skipped; version suffixes stripped; a dependency cycle terminates;
      `--pkg` duplicates removed and order kept.
    - Add the `SECURITY_RULES` entry for requirement 15 criterion 4.
    - _Requirements: 15.1, 15.2, 15.3, 15.4, 15.5, 15.6, 15.7, 15.8, 21.12, 22.6, 22.8_

  - [x] 11.6 Write property test for dependency-resolution permutation invariance
    - **Property 14: Dependency-resolution permutation invariance**
    - **Validates: Requirements 15.4, 15.7, 15.8, 15.9**
    - At least 200 seeded synthetic index pairs, including cyclic ones. Shuffle the records of each index. The Closure
      holds every requested name, is closed under `D:` tokens that resolve, holds no record twice, and is identical (as
      a set and as the sorted Install_Order) for every ordering.

  - [x] 11.7 Add tree assembly to `image/build-rootfs.py`
    - Remove an existing `Cache_Dir/rootfs` without following symlinks and create it empty. If `Cache_Dir/rootfs` is a
      symlink, exit 1 and remove nothing.
    - Extract the minirootfs first, then each apk's Data_Stream in Install_Order (download, `alpine.verify_apk`), all
      through `alpine.members_from_tar` and `alpine.extract_member` with the Rootfs_Tree as Destination_Root. Skip every
      member whose first component starts with `.`. Execute no extracted file, script, trigger or hook.
    - A later package replaces an earlier non-directory at the same path. The same path as a directory in one package
      and a non-directory in another exits 1.
    - Ensure `workspace`, `proc`, `sys`, `dev`, `tmp` and `root` exist (0755, `root` 0700, missing ones created, an
      existing non-directory exits 1). Set `tmp` to exactly 1777 with an explicit `chmod`, whatever the umask.
    - Structure assembly as ordered phases: extract archives, standard directories, overlay copies (a no-op until task
      11.8 adds them), then one pass that applies the recorded directory modes (so `var/empty` 0555 does not block later
      members). On error create no image and leave an existing image at `--out` unchanged.
    - The result is the same for the same pins, mirror content and options: iterate in a fixed order.
    - _Requirements: 16.1, 16.2, 16.3, 16.4, 16.5, 16.6, 16.9, 16.10, 16.11_

  - [x] 11.8 Add the overlay copy to `image/build-rootfs.py`
    - Copy `--store DIR` to `/opt/pnpm-store` (the Store_Guest_Path) and each `--extra SRC DEST` to `DEST`, after all
      packages and before the final directory-mode pass.
    - Walk the Overlay_Source with `os.scandir` in sorted order without following symlinks, build `Member` values, and
      call `alpine.extract_member`, so requirement 10 criteria 3, 4, 5, 7 and 12 apply to the overlay too.
    - Copy regular files and directories with their low 12 mode bits. Copy a symlink as a symlink only if its target is
      relative and, resolved lexically from the link's directory, stays inside the Overlay_Source. Copy a file with
      several links as an independent file. Any other entry (absolute or escaping symlink, device, FIFO, socket) exits 1.
      Read no file outside the Overlay_Source.
    - _Requirements: 10.15, 16.7, 16.8_

  - [x] 11.9 Add image creation and the full run to `image/build-rootfs.py`
    - `build_mke2fs_argv(tree, image)` takes only those two arguments, runs nothing, and returns the list that follows
      the program path: `-q -t ext4 -F -d <tree> -E root_owner=0:0 -L airlock-root <image>`.
    - Create a sparse `<out>.new` of exactly `size_gb * 1073741824` bytes with mode 0644, run
      `/opt/homebrew/opt/e2fsprogs/sbin/mke2fs` with that list (no shell), and on status 0 rename it to `--out`. A
      symlink at `--out` is replaced, never written through. On a non-zero status (including a tree that does not fit)
      remove `<out>.new`, leave an existing `--out` unchanged, and exit 1 with the status in the message.
    - Run no `mount`, `hdiutil`, `diskutil` or `sudo`, and no privilege is needed.
    - Wire the whole run in `main()`: options, toolchain check, cache, minirootfs, both indexes (key directory
      `image/pins/alpine-keys` located from the script path, default pins `image/pins/PINS`), resolution, apk
      download and verification, assembly, overlay, image.
    - _Requirements: 15.1, 16.11, 17.1, 17.2, 17.3, 17.4, 17.5, 17.6, 17.7_

  - [x] 11.10 Write assembly tests in `image/test_build_rootfs.py`
    - Patch `alpine` download and index functions to serve a synthetic minirootfs and verified apks. No network, no real
      `mke2fs` (patch the runner).
    - Positive control: a full run assembles the expected tree; later package replaces earlier file; the tree is built
      from minirootfs then apks in sorted order.
    - Cases: dot-prefixed members (`.PKGINFO`, `.post-install`) skipped and no install script runs (a marker script
      member must not execute); a symlink at `Cache_Dir/rootfs` gives exit 1 and removes nothing; directory versus
      non-directory conflict gives exit 1; `tmp` is 1777 under process umask 077; `root` is 0700; an existing
      non-directory named `tmp` gives exit 1; a read-only `var/empty` (0555) plus a later archive member works and the
      final mode is 0555; `Default_Package_List` holds the ten names; an assembly error creates no image and leaves an
      existing image unchanged.
    - Add `SECURITY_RULES` entries for requirement 16 criteria 3 and 5.
    - _Requirements: 16.1, 16.2, 16.3, 16.4, 16.5, 16.6, 16.9, 16.11, 21.12, 22.6, 22.8_

  - [x] 11.11 Write property test for rootfs-assembly idempotence
    - **Property 15: Rootfs-assembly idempotence**
    - **Validates: Requirements 16.10**
    - For 50 seeded synthetic minirootfs archives, verified apk sets and `--extra`/`--store` arguments, run the assembly
      twice against the same mocked inputs. The two trees are identical in relative paths, types, mode bits, symlink
      targets and file bytes.

  - [x] 11.12 Write overlay and image tests in `image/test_build_rootfs.py`
    - Overlay: files, directories and modes (including the low 12 bits); `--store` lands at `/opt/pnpm-store`; `--extra`
      lands at its destination for a file and a directory; a relative symlink inside the source is copied as a symlink;
      absolute and escaping symlinks, FIFO and socket entries exit 1; a file with two links is copied as an independent
      file; nothing outside the source is read; a destination that goes through a symlink in the tree is refused (the
      extractor rules apply).
    - Image: `build_mke2fs_argv` equals the Mke2fs_Argv exactly and uses the tree and image paths given; with the
      runner patched, status 0 renames `<out>.new` to `--out`; a non-zero status removes `<out>.new`, leaves an existing
      file unchanged and exits 1 with the status in the message; a symlink at `--out` is replaced, not written through;
      the sparse file has exactly the requested size; the module source holds no `mount`, `hdiutil`, `diskutil` or
      `sudo` command.
    - Add the `SECURITY_RULES` entry for requirement 17 criterion 4.
    - _Requirements: 10.15, 16.7, 16.8, 17.1, 17.2, 17.3, 17.4, 17.5, 17.6, 17.7, 21.12, 22.6, 22.8_

- [x] 12. Bench_Script (`image/bench.sh`)
  - [x] 12.1 Write `image/bench.sh`
    - The first argument is the absolute path of the `airlock` binary and the script selects no image on its own. If the
      binary is missing or not executable, exit 1 with a reason before any fetch or build.
    - Resolve `pnpm` and `python3` through `PATH` once, then set `PATH` to the System_Path and run both by their
      absolute paths. Options: `--cache DIR`, `--help`; any other unknown argument exits 2.
    - Copy the three fixture files from `testdata/bench/` into a work directory below Cache_Dir. Run `pnpm fetch` there
      into `Cache_Dir/bench-store/` (the only step with network access). Build the image with
      `python3 image/build-rootfs.py --store <Bench_Store> --out <Cache_Dir>/bench-rootfs.img`. Then time
      `pnpm install --frozen-lockfile --ignore-scripts --offline --store-dir /opt/pnpm-store` through the `airlock`
      binary.
    - Print one line `bench: install <seconds>s` with the elapsed wall-clock time. Exit 0 if the install exited 0, else 1.
      Leave `testdata/bench/` byte-identical and write only below Cache_Dir. Run no `npm` or `npx`.
    - _Requirements: 1.5, 1.6, 1.7, 1.9, 1.10, 1.12, 2.5, 2.6, 2.7, 2.8, 2.9, 20.5, 20.6, 20.7, 20.8, 20.9, 20.10_

  - [x] 12.2 Add Bench_Script tests to `image/test_stage_agents.py`
    - A missing path and a non-executable file for the `airlock` binary end with exit 1 before any fetch or build: a fake
      `pnpm` and fake `python3` first on `PATH` record that neither ran, and Cache_Dir holds no new file.
    - `--help` gives exit 0 and an unknown option gives exit 2 with nothing created. The script source runs no `npm` or
      `npx`.
    - _Requirements: 20.8, 20.9, 20.10, 21.16, 22.6_

- [x] 13. Cross-cutting tests, lints and mutation run
  - [x] 13.1 Write property test for member-extraction confinement
    - **Property 9: Member-extraction confinement**
    - **Validates: Requirements 10.3, 10.14, 10.15, 16.8**
    - In `image/test_extract_member.py`: at least 500 seeded sequences of up to 12 members built from the names `a`, `b`,
      `..`, `.`, the empty name and `link`, the types file, directory, symlink (targets `/outside`, `../outside`, `a`,
      `link`) and hard link, with an initial tree that may hold a symlink.
    - Feed each sequence through three call sites: `alpine.extract_member` directly; a tar built from the sequence and
      converted by `alpine.members_from_tar` as `fetch-kernel.py` and `build-rootfs.py` do (load both scripts with
      `importlib`); and a host directory tree through the `build-rootfs.py` overlay copy (only the sequences a host tree
      can represent).
    - Each run leaves a sentinel file outside the root unchanged, creates no path outside the root, and raises an error
      for every member that would have written through a symlink.

  - [x] 13.2 Extend `image/test_static.py` with script and test lints
    - Presence of every file in requirement 1 criterion 1. `.gitignore` already holds `image/cache/` and `*.img`.
    - Shell scripts: first line `#!/bin/sh`, `/bin/sh -n` passes, none of `[[`, `<(`, `>(`, `pipefail`, `declare `,
      `source `, `function `, `echo -e`, `$'`, `==` inside `[`; `PATH` is set to the System_Path after `pnpm` and
      `python3` are resolved; every other program is named by absolute path.
    - Python scripts: imports only from `sys.stdlib_module_names` and `alpine` (also for the tests); every spawned
      program in a non-test script is a string literal starting with `/`; no `eval`, `exec` of a computed string,
      `shell=True`, `os.system`, `pickle`, no `sh -c` string with interpolated archive or network values.
    - No Forbidden_Program is run as a command in any pipeline script (the string `npm` inside `Default_Package_List`
      is allowed). Only `alpine.py`, `fetch-pnpm.sh`, both stagers and `bench.sh` mention network access. Test files
      contain none of `unittest.skip`, `skipIf`, `skipUnless`, `skipTest`, `expectedFailure`.
    - _Requirements: 1.1, 1.4, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 2.7, 2.8, 2.9, 21.17, 22.2, 22.6_

  - [x] 13.3 Create `image/test_mutations.py` (rule register and mutation run)
    - Discover every `image/test_*.py` with `importlib` (DD-2, DD-6) and collect each module's `SECURITY_RULES`.
    - Coverage check: the combined register has an entry for each criterion listed in requirement 22 criterion 9.
    - For each entry: copy `image/` without `cache/` to a Temp_Dir, run the named tests against the unmutated copy in a
      child process and require them to pass, apply the one-occurrence text substitution, rerun the same tests in a new
      child process (own process group, 120 second limit, group killed on expiry) and require at least one to fail.
    - Fail with a message naming the entry when the old text does not occur exactly once, a named test does not exist,
      or the child times out. The real files below `image/` stay byte-identical.
    - Keep the named tests narrow so the whole suite stays within 300 seconds.
    - _Requirements: 22.8, 22.9, 22.10, 22.11, 22.12, 22.13_

- [x] 14. Checkpoint - Offline suite and repository guards
  - Run `python3 -W ignore::ResourceWarning -m unittest discover -s image -p 'test_*.py'` from the repository root: zero
    failures, errors and skips, within 300 seconds. After the run, `git status` shows no new path below `image/` or
    `testdata/` other than `__pycache__`, and no change outside `image/`, `testdata/bench/` and `.kiro/specs/guest-image/`.
  - Run `python3 scripts/kiro-secret-scan.py`, `python3 scripts/kiro-layering-check.py`,
    `python3 scripts/kiro-confinement-check.py` and, with `DEVELOPER_DIR=/Library/Developer/CommandLineTools`,
    `sh scripts/kiro-go-check.sh`. Each exits 0 and prints nothing.
  - Ensure all tests pass, ask the user if questions arise.
  - _Requirements: 1.2, 1.3, 22.1, 22.2, 22.5, 22.14, 22.15_

- [ ] 15. Conditional verification (network, pnpm, e2fsprogs, go)
  - These sub-tasks are separate from the offline suite and are optional. Each real run needs the network, `pnpm`,
    Homebrew e2fsprogs or `go`. Do not run them inside `Offline_Suite_Command`. Run them from the repository root.
  - [ ]* 15.1 Verify the kernel fetch and the initramfs
    - Run `python3 image/fetch-kernel.py` twice. Show exit 0, `image/cache/Image` with `ARM\x64` at bytes 56 to 59,
      `kroot/VERSION` equal to the `V:` value of the current `linux-virt` record plus a newline, exactly one
      `kroot/lib/modules/*-virt` directory with the twelve Module_Files, and identical `Image` SHA-256 and `kroot/` tree
      (paths, types, modes, symlink targets, file digests) across the two runs.
    - If `image/cache/init` is absent, create a placeholder regular file there, then run `sh image/build-initramfs.sh`.
      Show exit 0 and the 18-name listing.
    - _Requirements: 23.1, 23.2, 23.3_

  - [ ]* 15.2 Verify the rootfs image
    - Run `python3 image/build-rootfs.py`. Show exit 0, `image/cache/rootfs.img` of exactly 3,221,225,472 bytes, and exit
      0 from `/opt/homebrew/opt/e2fsprogs/sbin/fsck.ext4 -fn image/cache/rootfs.img`.
    - With `dumpe2fs -h` show the label `airlock-root`. With `debugfs -R 'stat /tmp'` show mode 1777, and show that
      `/workspace`, `/proc`, `/sys`, `/dev` and `/root` exist.
    - _Requirements: 23.4, 23.5_

  - [ ]* 15.3 Audit the pins and stage pnpm and the agents
    - Show `MINIROOTFS_SHA256` equals the digest in Alpine's `.sha256` file, `PNPM_SHA256` equals the digest the pnpm
      project publishes for `pnpm-linux-arm64-musl.tar.gz` of the pinned release, and each file of
      `image/pins/alpine-keys/` is byte-identical to the same-named file in the pinned branch's `alpine-keys` apk.
    - Run `sh image/fetch-pnpm.sh`, `sh image/stage-agent.sh` and `sh image/stage-opencode.sh`. Show exit 0 for each and
      that `git diff --exit-code image/pins` reports no change.
    - Run `pnpm install --lockfile-only --ignore-scripts` on a copy of each pin directory and show the copy's
      `pnpm-lock.yaml` is byte-identical to the committed one.
    - _Requirements: 4.6, 5.7, 23.7, 23.8_

  - [ ]* 15.4 Check `go list` and record the results
    - With `DEVELOPER_DIR=/Library/Developer/CommandLineTools`, run `go list ./...` after the steps above and show that
      no package path lies below `image/cache`.
    - Write `.kiro/specs/guest-image/verification-record.md`: one line per check of tasks 15.1 to 15.4 as passed, failed
      or not run, with the reason for each omitted check. The record must not state that the step 6 check of
      `structure.md` is met unless every check ran and passed.
    - _Requirements: 23.6, 23.9_

## Notes

- The offline test sub-tasks are not marked optional. The requirements make them mandatory (Requirements 21 and 22),
  and every `FOR ALL` criterion needs its property test (Requirement 22.7). Only the conditional verification
  sub-tasks (15.1 to 15.4) carry `*`.
- Per the design, property tests use a small `random.Random` harness with fixed seeds, copied into each test file
  (DD-5). No test file imports another test file. Test files load `fetch-kernel.py` and `build-rootfs.py` through
  `importlib` (DD-2).
- Each security rule has an entry in the `SECURITY_RULES` register of the test module that tests it. The entry names the
  tests that must fail when the rule is removed, the file to mutate, an old text that occurs exactly once, and the
  replacement. Task 13.3 runs them all.
- Additions beyond the interface sketched in `design.md`, all inside `alpine.py` and forced by Requirements 2.1 and
  10.10: a `branch` argument on the download function, a `repository` argument on `verify_index`, a repository index
  loader, `ensure_cache` and stale-path helpers, `members_from_tar`, and a recorded-directory-mode pass for
  `extract_member`. Mention them in the final report of the implementing session.
- Edits to one file happen in different waves. A test sub-task that finds a defect fixes the code under test in the same
  sub-task. Some test sub-tasks share a wave with the next edit of `alpine.py` or `build-rootfs.py`, so re-read the file
  before editing it.
- `scripts/kiro-secret-scan.py` flags any added line that holds a full `BEGIN ... PRIVATE KEY` block. Tests create RSA
  keys at run time in a Temp_Dir and never commit one. A deliberate fake line carries `airlock:allow-secret` and a
  reason.
- Host Node work uses `pnpm` only. No task runs `npm` or `npx` on the host.
- Go checks use `DEVELOPER_DIR=/Library/Developer/CommandLineTools`.
- The step 6 check in `structure.md` is met only after the conditional verification (task 15) has run and passed
  (Requirement 23.9).
- Requirements 16.5 and 16.6 overlap for `tmp`: 16.5 sets its mode to exactly 1777, while 16.6 gives each directory the
  mode of the last archive member that names it. The builder applies the recorded modes first and then sets `tmp` to
  1777, so 16.5 wins when an archive names `tmp` with another mode.
- Requirement 16.4 says a directory against a non-directory at one path ends the build. The Member_Extractor also refuses
  a symlink replaced by a directory, and a non-directory replaced by a symlink is allowed; both follow from
  Requirement 10, and the builder adds no rule of its own.
- Requirement 14.5 checks the parent directory of `--out` only when `--out` is given; the default path lies in
  Cache_Dir, which does not exist before the run.
- Requirement 20.5 does not fix how the `airlock` binary is told to run a command. `bench.sh` calls
  `airlock run pnpm install --frozen-lockfile --ignore-scripts --offline --store-dir /opt/pnpm-store` and passes
  `--cache` to the builder so that the image lands below the same Cache_Dir. Adjust both when `cmd/airlock` exists (G6).
- Out of scope: the root `Makefile` targets, `go.mod`, every Go package, `cmd/airlock-init`, and `scripts/`.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2", "1.3", "1.4", "1.5", "2.1", "3.1", "4.1", "4.2", "5.1"] },
    { "id": 1, "tasks": ["1.6", "2.2", "3.2", "4.3", "5.2", "5.4"] },
    { "id": 2, "tasks": ["5.3", "6.1"] },
    { "id": 3, "tasks": ["5.5", "7.1"] },
    { "id": 4, "tasks": ["6.2", "8.1"] },
    { "id": 5, "tasks": ["6.3", "8.2"] },
    { "id": 6, "tasks": ["6.4"] },
    { "id": 7, "tasks": ["6.5"] },
    { "id": 8, "tasks": ["6.6"] },
    { "id": 9, "tasks": ["6.7"] },
    { "id": 10, "tasks": ["7.2"] },
    { "id": 11, "tasks": ["7.3"] },
    { "id": 12, "tasks": ["7.4"] },
    { "id": 13, "tasks": ["9"] },
    { "id": 14, "tasks": ["10.1", "11.1"] },
    { "id": 15, "tasks": ["10.2", "10.5", "11.2", "11.4"] },
    { "id": 16, "tasks": ["10.3", "11.3", "11.7"] },
    { "id": 17, "tasks": ["10.4", "11.5", "11.8"] },
    { "id": 18, "tasks": ["10.6", "11.6", "11.9"] },
    { "id": 19, "tasks": ["10.7", "11.10", "12.1"] },
    { "id": 20, "tasks": ["11.11", "12.2", "13.1", "13.2"] },
    { "id": 21, "tasks": ["11.12"] },
    { "id": 22, "tasks": ["13.3"] },
    { "id": 23, "tasks": ["14"] },
    { "id": 24, "tasks": ["15.1", "15.2", "15.3"] },
    { "id": 25, "tasks": ["15.4"] }
  ]
}
```
