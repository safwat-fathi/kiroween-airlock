---
inclusion: always
---

# Tech stack and build rules

## Stack

| Area            | Choice                                                                 | Pin                          |
| --------------- | ---------------------------------------------------------------------- | ---------------------------- |
| Host language   | Go                                                                     | `go 1.27.4`                  |
| VM              | `github.com/Code-Hex/vz/v3` (cgo, Virtualization.framework)            | v3.8.0                       |
| 9P server       | `github.com/hugelgupf/p9`                                              | v0.5.1                       |
| Config          | `github.com/pelletier/go-toml/v2`, always with `DisallowUnknownFields` | v2.4.3                       |
| Syscalls        | `golang.org/x/sys/unix`                                                | v0.50.0                      |
| Unicode         | `golang.org/x/text` (NFC, case folding)                                | v0.44.0                      |
| Property tests  | `pgregory.net/rapid`                                                   | v1.3.0                       |
| Guest PID 1     | Go, `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`, static                    |                              |
| Guest OS        | Alpine v3.24 aarch64 minirootfs + `linux-virt` kernel                  | `image/pins/PINS`            |
| Rootfs          | ext4 via Homebrew `mke2fs -d`                                          | no Docker, no helper VM      |
| Image scripts   | Python 3 (stdlib only) and POSIX `sh`                                  |                              |

Do not add a Go module or tool without asking. Prefer the standard library.

## macOS build rules

- Build, test and vet with `DEVELOPER_DIR=/Library/Developer/CommandLineTools`. Xcode's `ld` cannot parse the macOS
  27 SDK `.tbd` files. The Makefile sets `export DEVELOPER_DIR ?= /Library/Developer/CommandLineTools`. Set it
  yourself when running `go` outside `make`.
- Virtualization.framework refuses unsigned binaries. Re-sign `airlock` after every build and every copy (copying
  invalidates the signature):
  `codesign --force --entitlements vz.entitlements -s - <binary>`
- `vz.entitlements` grants only `com.apple.security.virtualization`. Never add entitlements.
- The guest init is cross-compiled and not signed:
  `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o image/cache/init ./cmd/airlock-init`
- `cmd/airlock-init/other.go` (`//go:build !linux`) keeps `go build ./...` working on macOS.

## Node tooling: pnpm only

Use `pnpm` for every host-side Node task: staging agents, generating lockfiles, fixtures. Never run or suggest `npm`
or `npx` on the host. Use `pnpm dlx` where `npx` would be used. Agent and fixture installs use
`--frozen-lockfile --ignore-scripts`. (The guest image ships `npm` only because airlock sandboxes npm installs.)
A `PreToolUse` hook blocks shell commands that run `npm` or `npx`. To run them inside the sandbox, use
`airlock run -- npm ...`.

## Commands

| Task                         | Command                                                                                      |
| ---------------------------- | -------------------------------------------------------------------------------------------- |
| Host CLI, signed             | `make airlock`                                                                               |
| Guest init                   | `make init`                                                                                  |
| All unit, race, image tests  | `make test` = `go vet ./... && go test ./... -race && python3 -W ignore::ResourceWarning -m unittest discover -s image -p 'test_*.py'` |
| One package                  | `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race ./internal/policy`          |
| Property tests               | `go test ./internal/policy -rapid.checks=1000`                                               |
| Fuzz                         | `go test -fuzz=FuzzCanonical ./internal/policy`                                              |
| Vet guest code as Linux      | `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./cmd/airlock-init ./internal/proto`           |
| Format check                 | `gofmt -l cmd internal` prints nothing                                                       |
| Go check (same as the hook)  | `sh scripts/kiro-go-check.sh`                                                                |
| Other hook checks, by hand   | `python3 scripts/kiro-layering-check.py`, `python3 scripts/kiro-confinement-check.py`, `python3 scripts/kiro-secret-scan.py`, `sh scripts/kiro-scoped-tests.sh` (run from the project root) |
| Hook script tests            | `python3 -B -m unittest discover -s scripts -p 'test_*.py'` (needs `go` and `git`)           |
| Guest image                  | `make rootfs`, then `make initramfs`                                                         |
| Install                      | `make install` (re-signs the copied binary)                                                  |
| End to end in real VMs       | `make e2e` (`SKIP_NET=1` skips network sections)                                             |
| Attack fixtures              | `make attack`                                                                                |

Until the Makefile exists, run the underlying commands with `DEVELOPER_DIR` set.

## Host tooling

`brew install go e2fsprogs pnpm`. Also used, shipped with macOS: `python3`, `curl`, `cpio`, `gzip`, `codesign`,
`openssl`. Go code runs host programs by absolute path (`/usr/bin/security`, `/usr/bin/diff`, `/bin/cp`, `/bin/sh`,
`/usr/bin/make`), never through `PATH`.

## Go conventions

- `gofmt`-formatted, `go vet` clean, tests pass under `-race`.
- Wrap errors with `%w`. Compare sentinel errors (`ErrEscapes`, `ErrFull`) with `errors.Is`.
- Tests live next to the code. Use table-driven decision tests, `rapid` properties, and fuzz seeds under `testdata/fuzz/`.

## Design constraints

- Never configure a VM network device. The guest has only `lo`. It brings `lo` up and runs the `127.0.0.1:8080`
  bridge to vsock 1027.
- Mount 9P with `cache=loose`. A 490-package install takes 4.8 s, against 8-9 s with `cache=none`.
- fsync only what must survive a crash. Journal `modify`/`remove` records and every non-`allow` audit event are
  fsynced at once. `allow` events and `create`/`rename` records are lazy. One fsync per record made the same install
  take 108 s.
- Kernel and modules come from the same `linux-virt` apk (vermagic must match). Unwrap the EFI zboot `vmlinuz` to a
  raw arm64 `Image`; Virtualization.framework boots nothing else.
- Acknowledge 9P `Lock` unconditionally. SQLite and pytest-cov fail without it, and only one guest uses a project.
- Deny hard links. pnpm falls back to copying; accept the cost.
- After mounting the rootfs, the guest chowns `/tmp`, `/var/tmp` and `/root` to 0:0.
- If snapshot restore is ever added, reuse the machine identifier. Restore fails with `VZError 12` otherwise.
