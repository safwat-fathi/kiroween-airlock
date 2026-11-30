# airlock

A capability-confined microVM sandbox for running package installs and AI coding agents against untrusted local
repositories on Apple Silicon macOS, without giving them ambient host authority.

> **Status: design and scaffolding only.** There is no Go code, `go.mod` or `Makefile` in this repo yet. Everything
> below describes the planned system unless it is marked as implemented. See [Project status](#project-status).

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
| `scripts/kiro-go-check.sh` (gofmt and `go vet` check)             | **Done.** Tested in throwaway modules. It does nothing in this repo until a `go.mod` exists |
| Kiro hook that runs the script on `.go` saves (`.kiro/hooks/`)    | **Not created yet**               |
| Per-component specs (`.kiro/specs/`)                              | **Not started**                   |
| Go packages: `policy`, `capfs`, `quota`, `audit`, `journal`, `p9fs`, `proto`, `vm`, `egress`, `gate` | **Not started** |
| `cmd/airlock` (host CLI) and `cmd/airlock-init` (guest PID 1)     | **Not started**                   |
| Guest image pipeline (`image/`), `Makefile`, `vz.entitlements`    | **Not started**                   |
| `LICENSE`                                                         | **Not added yet**                 |

Nothing in the next section works yet.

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

## Planned build and run

These are the intended commands. They are **not implemented yet**, and none has been run.

```sh
make airlock      # build bin/airlock and sign it with vz.entitlements
make test         # go vet, go test -race, and the image tests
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

The one command that works today runs the Go check on its own:

```sh
sh scripts/kiro-go-check.sh   # silent and exit 0 until go.mod exists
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
- **`.kiro/specs/`** is where each component gets a requirements, design and tasks spec before it is built, following
  the build order in `structure.md` (starting with `policy`). **None exist yet.**
- **`.kiro/hooks/`** will hold a `PostFileSave` hook that runs `scripts/kiro-go-check.sh` whenever a `.go` file is
  saved. The script reports `gofmt` drift and `go vet` findings for both the macOS build and the Linux guest build,
  and Kiro passes any findings back to the agent. **The hook file is not created yet.**

## Security rules this project holds itself to

Fail closed on unknown phases, paths and journal errors. Never load policy, guest assets or session state from the
untrusted project directory. Sanitize all guest-derived output before printing it. Every security rule gets a test that
fails if the rule is removed. The full list is in `.kiro/steering/security-invariants.md`.

## License

An open-source license will be added as `LICENSE` at the repo root. Until that file exists, no license is granted.
