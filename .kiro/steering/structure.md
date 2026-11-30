---
inclusion: always
---

# Repository structure

## Package layering (bottom to top)

A package imports only packages in lower layers. No cycles. Build and test in the order given under "Build order".

| Layer | Package            | Role                                                                                              | Internal imports                                       |
| ----- | ------------------ | ------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| 0     | `internal/policy`  | Pure logic: permit parsing, `Canonical`, `Decide`, `Narrow`, symlink rules, embedded default permit | none                                                   |
| 1     | `internal/capfs`   | The only host file access: root fd, `*at` syscalls, `O_NOFOLLOW_ANY`, `SelfTest`                 | none                                                   |
| 1     | `internal/quota`   | Lock-free atomic byte budget                                                                      | none                                                   |
| 1     | `internal/audit`   | Append-only hash-chained JSONL log, streaming `Verify`                                            | none                                                   |
| 2     | `internal/journal` | Write-ahead undo log, `Diff`, `Rollback`, `Summary`                                               | `capfs`, `quota`, `policy`                             |
| 3     | `internal/p9fs`    | 9P2000.L server, policy-gated and journaled; audit only through the `Emit` callback               | `policy`, `capfs`, `journal`, `quota`                  |
| 4     | `internal/proto`   | Vsock ports, frames, streams, `Sanitize`, `SanitizeReview`, `OneLine`, `TermFilter`               | none                                                   |
| 4     | `internal/vm`      | `Machine` interface; `vz_darwin.go` backend with no NIC                                           | none                                                   |
| 4     | `internal/egress`  | Proxy, Factotum, MCP gateway, package cache, `SafeDial`                                           | `policy`                                               |
| 5     | `internal/gate`    | Clone mode, host side: snapshot, stage, judge, apply through `p9fs`                               | `policy`, `capfs`, `quota`, `journal`, `p9fs`, `proto` |
| 6     | `cmd/airlock`      | Host CLI; the only place that wires packages together (including `audit` into `p9fs`)             | any `internal/*`                                       |
| 6     | `cmd/airlock-init` | Guest PID 1 (Linux)                                                                               | `proto` only                                           |

Rules:
- `internal/proto` is the only package shared by host and guest. Guest code never imports host packages.
- `p9fs` does not import `audit`. It emits events and `cmd/airlock` appends them.
- `cmd/airlock` builds VMs through a `newMachine` variable so session logic is tested against a fake `vm.Machine`.
- Platform files: `_darwin.go` for Virtualization.framework, `//go:build linux` for guest-only code. Pure guest
  helpers (`helpers.go`, `seed.go`, `clone.go`) carry no build tag so they are unit-tested on macOS.
- `scripts/kiro-layering-check.py` keeps its own copy of the table above. When a package is added or its allowed
  imports change, update both in the same change.

## Build order

Each step ends with a check that must pass before the next starts. Tests are written with the code.

1. `policy`: `go test -race ./internal/policy`, including rapid properties, fuzz seeds and the root `permit.toml` drift check.
2. `capfs`: a symlink in a middle component is refused, and a swap race is refused.
3. `quota`, `audit`, `journal`: an over-budget take fails without spending. A tampered or deleted audit record is
   detected and a torn tail is tolerated. Rollback restores kinds, modes and contents, is idempotent, and works from a fresh `Open`.
4. `p9fs`: a real p9 client over `net.Pipe`; the concurrent-fid test under `-race`; a seeded chaos test in which nothing
   escapes the root, `.git` is unchanged, no link count exceeds 1, and every created symlink is relative and inside the project.
5. `proto`: frame round trip, oversize and truncated frames, `TermFilter` invariant under chunking.
6. Guest image: the `image/test_*.py` suites pass and `fsck.ext4` is clean.
7. `vm` + `airlock-init`: `go build ./...`; guest `/sys/class/net` lists only `lo`; a guest write to `/workspace` shows on the host.
8. `cmd/airlock` core: session logic against a fake `vm.Machine` (exit codes 137/124/125, canary kill, TTL, lost VM); core `make e2e` sections.
9. `egress`: `-race` tests; a real ~490-package `pnpm install` through the proxy; a non-allowlisted host is refused,
   a registry `CONNECT` is refused, and a direct guest `connect()` fails with `ENETUNREACH`.
10. Agent phase and MCP: a fake key gets HTTP 401; the real key never appears in guest env, audit or journal; the MCP gateway passes against a mock server.
11. Attack fixtures and the full e2e suite.
12. Clone mode: a hostile result stages nothing; apply then rollback restores the tree; a round trip through the guest code works with no VM.

## Planned layout

```
cmd/airlock/            host CLI: run, diff, rollback, apply, verify, state, clean, policy check, setup, init; dev tools
cmd/airlock-init/       guest PID 1; other.go is the !linux stub
internal/<package>/     see the table above
image/                  guest image pipeline (host-only)
  alpine.py             Alpine index signature and apk hash verification
  fetch-kernel.py       linux-virt apk → raw arm64 Image + matching modules
  build-initramfs.sh    /init + 12 kernel modules → initramfs.gz
  build-rootfs.py       minirootfs + verified apks → ext4 via mke2fs -d
  fetch-pnpm.sh  stage-agent.sh  stage-opencode.sh  bench.sh
  test_alpine.py  test_build_rootfs.py
  pins/                 PINS, alpine-keys/*.pub, agent/ and opencode/ (package.json, pnpm-workspace.yaml, pnpm-lock.yaml)
  cache/                git-ignored output: init, Image, initramfs.gz, rootfs.img, dl/
scripts/                e2e and attack harnesses; Kiro hook scripts (kiro-*.sh, kiro-*.py, kiro_changed.py) and test_kiro_hooks.py
.kiro/                  steering/ (standing rules), hooks/ (go-on-save, repo-guards, on-stop), specs/ (per component, as built)
testdata/attacks/       malicious pnpm, pip, composer fixtures
testdata/bench/         offline benchmark fixture
examples/               example permits
docs/spikes.md          measurements behind design decisions
permit.toml             reference permit, byte-identical to internal/policy/default-permit.toml (a test enforces it)
vz.entitlements  Makefile  go.mod  README.md
```

## Image pipeline

`image/pins/` (hashes, keys) → `alpine.py` verifies every download before use → `fetch-kernel.py` (kernel and
modules from the same apk; unwrap EFI zboot to a raw `Image`) → `make init` → `build-initramfs.sh` →
`build-rootfs.py` → `make install` copies assets to `~/.local/share/airlock`. Outputs stay in `image/cache/`, which
also holds a `go.mod` so `go ./...` skips extracted trees.

## Placement rules

- New host file access on project paths goes into `capfs`, nowhere else.
- Session state, caches and assets never live in the repo or a project directory.
