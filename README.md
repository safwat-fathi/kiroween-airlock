# airlock

A capability-confined microVM sandbox for running package installs and AI coding agents against untrusted local
repositories on Apple Silicon macOS, without giving them ambient host authority.

> **Status: live 9P mode implemented.** All host/guest Go packages (`policy`, `capfs`, `quota`, `audit`, `journal`,
> `p9fs`, `proto`, `vm`, `egress`, `cmd/airlock`, `cmd/airlock-init`), the guest image pipeline (`image/`), `Makefile`,
> `vz.entitlements`, and `LICENSE` are implemented. Optional `internal/gate` (`--clone` / `apply`) is deferred. See
> [Project status](#project-status).

## Overview

Running `pnpm install`, `composer install`, `pip install`, `claude` or `opencode` directly on your machine, or in a
container with the project mounted, gives them far more than they need. A malicious `postinstall` script, Composer
plugin, `setup.py`, or a prompt-injected agent can read `.env` files and cloud keys, plant `.git/hooks/pre-commit` so
code runs natively on your host at the next commit, backdoor `src/`, or open raw outbound connections.

`airlock` runs those tools inside a disposable Alpine Linux arm64 microVM that has **no network device**. The only
things the VM can reach are services the host `airlock` process deliberately offers over `virtio-vsock`, each one
checked against a policy the host user controls.

Supported tools: `npm`, `pnpm`, `composer`, `pip`, `claude`, `opencode`.

### Hackathon category: Resurrection

Kiroween category: **Resurrection**. airlock brings back ideas from Plan 9 and applies them to a current problem,
supply-chain attacks and untrusted AI agents.

| Plan 9 idea                                  | How airlock revives it                                                                                      |
| -------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| 9P: resources served as a file protocol      | The project is served to the guest over 9P2000.L, and every operation passes through a policy engine         |
| Factotum: an agent that holds your secrets   | A host credential broker keeps real keys on the Mac. The guest only ever holds a placeholder                |
| Per-process, minimal view of the system      | Each session sees only what its phase allows: hidden paths do not exist, and secrets are replaced by decoys |

No Plan 9 kernel, image or code is used. Everything is Go, on the macOS host and in the Linux guest.

## Architecture

```
macOS host: one `airlock` process per session (Go, signed)
├─ policy    permit.toml → Decide(phase, op, path) → Deny | Allow | Canary
├─ capfs     openat() on a root fd with O_NOFOLLOW_ANY; the only host file access
├─ p9fs      9P2000.L server over capfs, gated by policy, audited, journaled
├─ audit     append-only hash-chained log          journal   undo log → diff / rollback
├─ egress    credential broker, package cache, MCP gateway
└─ vm        Virtualization.framework VM, no NIC, vsock only
              │  virtio-vsock: 1024 9P · 1026 control · 1027 egress
Alpine arm64 microVM (PID 1 = airlock-init, a static Go binary)
├─ mounts /workspace over 9P (stock Linux v9fs client)
├─ loopback bridge 127.0.0.1:8080 → vsock 1027
└─ runs the command in a chroot of the rootfs
```

**1. Policy filesystem (9P2000.L).** The host serves `/workspace` with `p9fs`. Every walk, open, read, write, rename
and readlink is checked against phase-aware rules, in one of two phases: `pkg:install` or `agent:code`. All host file
access goes through `capfs`, which uses one root directory fd and `O_NOFOLLOW_ANY`, so no symlink is ever followed.
Hard links are refused. Decisions are written to a hash-chained audit log, and changes are recorded in an undo journal
that backs `airlock diff` and `airlock rollback`.

**2. Canary decoys.** Files such as `.env` and `**/.env.*` return a synthetic placeholder instead of the real
contents. Reading one trips an alarm. In `pkg:install` the VM is killed (exit 137). In `agent:code` the read is
audited and the tool carries on with the decoy.

**3. Credential broker and egress proxy (Factotum-style).** The guest talks to `127.0.0.1:8080`, which is bridged
over vsock to the host. The host swaps in real API keys from macOS Keychain or `AIRLOCK_*` environment variables for
allowlisted HTTPS upstreams, serves GET-only cached package registry routes, and brokers a fixed set of tools from
allowlisted remote MCP servers. Real keys never enter the VM.

**Two workspace modes.**
- **Live 9P (default):** writes go to the project under live policy, audit and journaling.
- **`--clone` then `apply`:** a policy-scrubbed copy goes onto the VM's disk, changes come back as untrusted data,
  and you review them with `airlock diff` before `airlock apply` writes them through the same policy engine.

`airlock setup` builds the guest image and writes your config. A committable `airlock.toml` in a project can only
narrow what that project may use, never widen it.

### Non-goals

Intel or Linux hosts. A "run the app" phase. Data sent to places a phase is allowed to reach, such as an agent's own
model provider. Malicious code that waits out the install and runs later outside the sandbox. With `--clone`, canary
detection and per-file rules while the command runs (they apply at `apply`).

## Project status

| Area                                                              | State                             |
| ----------------------------------------------------------------- | --------------------------------- |
| Steering files in `.kiro/steering/` (product, tech, structure, security) | **Done**                   |
| `scripts/kiro-*` hook scripts and `scripts/test_kiro_hooks.py` (Go check, layering, confinement tripwire, secret scan, pnpm guard, scoped tests) | **Done** |
| Six Kiro hooks in `.kiro/hooks/` (`go-on-save.json`, `repo-guards.json`, `on-stop.json`) | **Done** |
| Kiro specs (`.kiro/specs/`): `policy-and-capfs`, `quota-audit-journal`, `proto`, `egress`, `guest-image` | **Done** (`guest-image` 69/74; live CDN checks optional) |
| Go packages: `policy`, `capfs`, `quota`, `audit`, `journal`, `p9fs`, `proto`, `vm`, `egress` | **Done** |
| `internal/gate` (`--clone` / `apply` mode)                        | **Deferred**                      |
| `cmd/airlock` (host CLI) and `cmd/airlock-init` (guest PID 1)     | **Done**                          |
| Guest image pipeline (`image/`), `Makefile`, `vz.entitlements`    | **Done**                          |
| `LICENSE` (MIT)                                                   | **Done**                          |

## Prerequisites

- Apple Silicon Mac (arm64) running macOS. Other hosts are out of scope.
- Command Line Tools. Builds use `DEVELOPER_DIR=/Library/Developer/CommandLineTools` because Xcode's linker cannot
  parse the macOS 27 SDK `.tbd` files.
- Go 1.27.4, `e2fsprogs` (for `mke2fs`) and `pnpm`:
  ```sh
  brew install go e2fsprogs pnpm
  ```
- Also used, and shipped with macOS: `python3`, `curl`, `cpio`, `gzip`, `codesign`, `openssl`.
- Optional, for agents: provider keys stored in macOS Keychain, for example
  `security add-generic-password -s airlock-anthropic -a "$USER" -w`.

Node tooling in this repo uses `pnpm` only, never `npm` or `npx`.

## Build and run

```sh
make airlock      # build bin/airlock and sign it with vz.entitlements
make test         # go vet, go test -race, image tests, and hook script tests
./bin/airlock setup                                   # build the guest image, write config
airlock run --phase pkg:install -- pnpm install --frozen-lockfile
airlock run -- claude                                 # claude and opencode default to agent:code
airlock diff                                          # what the session changed
airlock rollback                                      # undo it
```

Virtualization.framework refuses unsigned binaries, so the binary must be re-signed after every build and every copy:

```sh
codesign --force --entitlements vz.entitlements -s - <binary>
```

Hook checks and tests:

```sh
sh scripts/kiro-go-check.sh                                 # gofmt and go vet
python3 -B -m unittest discover -s scripts -p 'test_*.py'   # tests for the hook scripts
```

## How this repo uses Kiro CLI

Kiro drives the build. The design lives in files Kiro reads on every session, so the rules do not depend on any one
chat.

- **`.kiro/steering/`** holds the standing rules. Four files exist:
  - `product.md`: problem, threat model, non-goals, architecture. Always loaded.
  - `tech.md`: stack, macOS build and signing rules, pnpm-only rule, commands. Always loaded.
  - `structure.md`: bottom-up Go package layering, build order, and the `image/` pipeline layout. Always loaded.
  - `security-invariants.md`: trust boundaries, `O_NOFOLLOW_ANY`, canaries, sanitization, fail-closed testing. Loaded
    only when Kiro works on files under `internal/**/*.go` or `cmd/**/*.go`.
- **`.kiro/specs/`** holds the Kiro specs (`policy-and-capfs`, `quota-audit-journal`, `proto`, `egress`, `guest-image`)
  that generated layers 0–4 and the `image/` pipeline following `structure.md`; the remaining live-9P wiring (`p9fs`,
  `vm`, `airlock-init`, `cmd/airlock`) was built against those specs after Kiro credit limits were reached.
- **`.kiro/hooks/`** holds six hooks in three files. Each runs a script from `scripts/` and prints nothing when
  there is nothing to report. Findings go back to the agent on stderr.
  - `go-on-save.json`, after a `.go` file is saved: `gofmt` and `go vet` for the macOS and Linux guest builds; the
    package layering rules from `structure.md`; and a tripwire for host filesystem calls outside `internal/capfs`.
  - `repo-guards.json`: a scan for credentials in new lines after any save, and a block on `npm` and `npx` before a
    shell command runs (the pnpm-only rule).
  - `on-stop.json`: `go test -race` on the packages changed since the last commit, after each agent turn.

  The scripts and Kiro hooks are validated by `scripts/test_kiro_hooks.py`.

## Security rules this project holds itself to

Fail closed on unknown phases, paths and journal errors. Never load policy, guest assets or session state from the
untrusted project directory. Sanitize all guest-derived output before printing it. Every security rule gets a test that
fails if the rule is removed. The full list is in `.kiro/steering/security-invariants.md`.

## Mutation check

`scripts/kiro-mutation-check.py` shows that the security tests can fail. For every entry in the Security_Rule_Register
it applies one mutation that removes or inverts a security rule, runs only that entry's named tests, requires at least
one of them to fail, and restores the file. Run it from the repository root (stdlib-only Python, `go` on `PATH`):

```sh
python3 scripts/kiro-mutation-check.py   # DEVELOPER_DIR defaults to /Library/Developer/CommandLineTools
```

It first runs `go test -race -count=1 ./internal/policy ./internal/capfs` (about 2 minutes) and applies nothing if that
fails. Each of the about 183 entries then gets at most 300 seconds, and the whole run takes about 14 minutes. The script
edits the `.go` files of those two packages in place and verifies every one byte for byte on each exit path, including
SIGINT and SIGTERM. After a SIGKILL or crash, the next start restores a file that matches the recorded mutation and
refuses to touch any other changed file.

It prints one line per entry, then `exit reason:` and the ids of every `UNCAUGHT`, `TIMEOUT` and `INVALID` entry. Exit
status by reason:
- `completed`: 0 if every entry was `CAUGHT`, 1 otherwise.
- `baseline-suite-failed` and `register-load-failed`: 1. No mutation was applied.
- `interrupted`: 128 plus the signal number.
- `internal-error`: 2. A file that could not be restored also gives 2.

**Registers.** They are Go tables, so they compile and `go test` checks their references:
`internal/policy/mutation_register_test.go` (`secregEntries`, `secregExclusions`) and
`internal/capfs/mutation_register_test.go` (`regEntries()`, `regExclusions()`). The script exports each one with
`-run '^TestSecurityRuleRegisterExport$' -register.out=<file>`. For each entry it then runs only the named tests, with
the names escaped by `re.escape` (fuzz targets run on their seed corpus):

```sh
go test -v -race -count=1 -run '^(TestA|TestB)$' ./internal/policy -rapid.checks=1000 -rapid.nofailfile
```

**Adding an entry.** Append it to the table of the package it protects, with a unique `ID`, the `Criteria` it covers,
the `Tests` that catch it, the `File` (a non-test `.go` file of that package), the `Old` text (it must occur exactly
once in `File`) and the `New` text. Check that the mutated package builds, that the named tests fail on the mutant and
that they pass on the original. Then run `go test ./internal/<pkg> -run SecurityRuleRegister` and the command above. A
criterion that states no security rule gets an exclusion line instead, with its number and a one-sentence reason. The
design is decision D-48 in `.kiro/specs/policy-and-capfs/design.md`.

## License

An open-source license will be added as `LICENSE` at the repo root. Until that file exists, no license is granted.
