---
inclusion: always
---

# Product: airlock

`airlock` runs package installs (`npm`, `pnpm`, `composer`, `pip`) and AI coding agents (`claude`, `opencode`)
against an untrusted local repository inside a disposable Alpine Linux arm64 microVM on Apple Silicon macOS. The VM
has no network device. Everything it can reach is brokered by the host `airlock` process over `virtio-vsock`.

These four steering files are the project's standing rules. Detailed component designs go in
`.kiro/specs/<component>/` as each component is built. If a spec and these files disagree, stop and ask.

## Problem

Running `pnpm install` or `claude` directly, or under `docker run -v $(pwd):/workspace`, grants ambient authority. A
malicious `postinstall`, Composer plugin, `setup.py`, or a prompt-injected agent can:

- read `.env`, SSH keys, cloud credentials and host environment variables, then send them out;
- plant `.git/hooks/pre-commit`, editor or CI config so code runs natively on the host later;
- backdoor `src/` or tamper with manifests and lockfiles;
- open raw outbound connections.

airlock removes these paths by construction rather than trying to detect malice.

## Threat model

Untrusted (attacker-controlled):
- The project directory and everything in it: file names, symlinks, a `permit.toml`, `airlock.toml`, `.airlock`.
- Every process in the guest and everything it sends: 9P requests, control frames, stdout/stderr, console output,
  clone-mode results, proxy requests, MCP calls.
- Responses from package registries and MCP servers.

Trusted:
- The host user, `~/.config/airlock/` and an explicit `--permit`.
- The signed `airlock` binary, guest assets in `$AIRLOCK_HOME` or `~/.local/share/airlock`, and `image/pins/`.
- macOS Keychain and explicit `AIRLOCK_*` environment variables, the only secret sources.

Attacks airlock defeats: secret reads, host code execution through planted files, writes outside the phase's
allowlist, egress beyond the allowlist, terminal escape injection, and tampering with audit or undo state.

## Non-goals

- Hosts other than Apple Silicon macOS.
- Phases other than `pkg:install` and `agent:code`. There is no "run the app" phase.
- Data sent to a destination the phase may legitimately reach: registries (GET-only `/pkg/*`), the agent's own model
  provider, arguments to an allowlisted MCP tool.
- Malicious code that waits out the install and runs later outside airlock.
- With `--clone`: no canary detection and no per-file rules while the command runs. Rules apply at `airlock apply`.

## Architecture: three Plan 9-inspired ideas

No Plan 9 code is used. Everything is Go on the macOS host and in the Linux guest.

1. **Policy filesystem (9P2000.L).** `internal/p9fs` serves `/workspace` on vsock port 1024. The guest mounts it with
   the stock Linux `v9fs` client (`trans=fd`). Every walk, open, read, write, rename and readlink is checked against
   phase-aware rules from `internal/policy`. All host file access goes through `internal/capfs` (one root fd, `*at`
   syscalls, `O_NOFOLLOW_ANY`). Hard links and `mknod` are refused. Decisions go to a hash-chained audit log
   (`internal/audit`). Changes go to an undo journal (`internal/journal`) behind `airlock diff` and `airlock rollback`.
2. **Canaries.** Paths such as `.env` and `**/.env.*` serve a synthetic decoy (`# placeholder\n`), never the real file.
   Opening one triggers `kill` (stop the VM, exit 137; default for `pkg:install`) or `alert` (audit, notify, keep
   serving the decoy; default for `agent:code`).
3. **Factotum credential broker and egress proxy.** The guest talks to `127.0.0.1:8080`, bridged to vsock port 1027.
   `internal/egress` injects real credentials into allowlisted HTTPS upstreams, serves GET-only cached registry routes
   under `/pkg/*`, and exposes allowlisted tools of remote MCP servers under `/mcp/<name>`. The guest only ever holds
   `airlock-placeholder-not-a-real-key`.

## Workspace modes and workflow

- **Live 9P (default):** writes land on the project under live policy, audit and journaling. Review with
  `airlock diff`, undo with `airlock rollback`.
- **Clone (`run --clone`, then `apply`):** a policy-scrubbed copy (hidden files left out, canaries replaced by decoys)
  goes onto the VM's ext4 disk. Changes come back as an untrusted tar, are staged on the host, previewed with
  `airlock diff`, and applied with `airlock apply` through the same `p9fs` policy engine.
- **`airlock setup`:** builds the guest image, writes `~/.config/airlock/setup.toml` and `permit.toml`, and optionally
  stores provider keys in Keychain.
- **`airlock init` / `<project>/airlock.toml`:** committable per-project narrowing of registries, agents and
  providers. It can never add hosts, routes, MCP servers or write permissions.
