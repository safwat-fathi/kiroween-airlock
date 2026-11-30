---
inclusion: fileMatch
fileMatchPattern: ["internal/**/*.go", "cmd/**/*.go"]
---

# Security invariants

Every change under `internal/` and `cmd/` must keep these rules. If a change would weaken one, stop and ask.

## Core invariants

1. The host user chooses the policy.
2. Real secrets never enter the guest.
3. `.git/` and the permit file are never writable. `.airlock/` is never visible. A canary never yields real data.
4. The phase is evaluated on every operation, including reads and writes on already-open fids, never cached at open.
5. No symlink is followed host-side. Hard links and `mknod` are denied.
6. Guest-derived output is sanitized before it reaches the host terminal.
7. Fail closed.
8. A passing test must be able to fail.

## Trust boundaries

- The project directory is untrusted. Never load these from it:
  - policy: only `--permit`, `~/.config/airlock/permit.toml` or the embedded default. A project `permit.toml` is
    ignored with a notice. A permit file inside the project is added with `WithProtected`.
  - guest assets: only `$AIRLOCK_HOME`, `~/.local/share/airlock` or `<real exe dir>/../image/cache`. Never the cwd.
  - session state: only `~/.local/state/airlock/<hash>/` (or `$AIRLOCK_STATE`). Dirs 0700, files 0600.
- `airlock.toml` may only narrow. Parse it strictly: `DisallowUnknownFields`, at most 64 KiB, `Lstat` must show a
  regular file (never a symlink).
- Everything the guest sends is untrusted input: 9P names, offsets and flags; frames (enforce `MaxFrame` and exact
  lengths); clone results; proxy requests; MCP JSON.
- The guest environment is built from scratch. Nothing is inherited from the host. `--env` names pass
  `CheckGuestEnvName`.
- Host programs run by absolute path, never through `PATH`.

## Filesystem confinement

- All project file access goes through `capfs`. Outside it, never call `os.Open`, `os.Stat`, `os.ReadFile`,
  `filepath.EvalSymlinks` or similar on project paths.
- Use `O_NOFOLLOW_ANY` (`0x20000000`) and `AT_SYMLINK_NOFOLLOW_ANY` (`0x0800`). Never rely on plain `O_NOFOLLOW` for
  confinement: it guards only the last component.
- `capfs.SelfTest` runs before any serving command. If it fails, refuse to serve.
- `policy.Canonical` is for matching only, never for filesystem access. It rejects a leading `/`, any `..`, and
  control, Cf, default-ignorable and variation-selector runes, then applies NFC and case folding.
- Symlink targets must be relative. `..` is allowed only inside a package-output tree and must stay inside the
  outermost one. A rename re-checks the whole subtree and re-validates link targets (`renameTreeSafe`).
- `Link` and `Mknod` return `EPERM`.
- A save hook flags new `os.*`, `filepath.EvalSymlinks/Walk/WalkDir` and bare `O_NOFOLLOW` uses outside
  `internal/capfs`. If a path is genuinely outside the project (config, state, assets, cache), mark that line
  `// airlock:allow-host-fs <reason>`. Never mark a path under the project directory.

## Canaries

- A canary read serves `CanaryContent` and never opens the real file. Writes and `SetAttr` on a canary return `EACCES`.
- Exact canaries are planted even when absent, with synthetic QID and attributes, so the real file's existence and size
  do not leak.
- `kill`: set `Halted` (p9fs and proxy deny everything) before stopping the VM; exit 137. `alert`: audit, notify, keep
  serving the decoy. An unknown phase gets `kill`.

## Credentials and egress

- Secrets come only from `keychain:airlock-<x>` or `env:AIRLOCK_<X>`. Never log, audit or journal them, and never put
  them in the guest environment. Redact them as `[REDACTED]` in upstream error bodies.
- The guest holds only `airlock-placeholder-not-a-real-key`. Strip guest-supplied credential headers before injecting.
- Every upstream dial goes through `SafeDial`, which checks the resolved IP on every attempt.
- `/pkg/*` allows GET and HEAD only. Registries get no CONNECT or plain HTTP while the package proxy is on.
  Never allowlist `github.com`.
- MCP: only messages the gateway built leave the host. Tool names match the allowlist exactly. Arguments are never logged.
- A save hook scans new lines for API keys, tokens and private keys. A deliberate fake in a test fixture is marked
  `airlock:allow-secret <reason>`. A real key is removed and rotated.

## Output sanitization

- Non-tty guest output, all stderr and every host-printed guest-derived string go through `proto.Sanitize`. That
  includes canary notices, rollback errors, console tails, file names and error text embedding guest paths.
- `airlock diff` and review text go through `proto.SanitizeReview`. Guest-chosen names in one-line output go through
  `proto.OneLine`.
- Tty output passes through one `proto.TermFilter` per run. Write `TermReset` and restore termios on every exit path.

## Fail closed

- The zero `Verdict` is `Deny`. Deny on: unknown phase, `Canonical` error, unknown TOML key, journal pre-image
  failure (`EIO`), an uninspectable subtree in a rename check.
- A failed audit `Append` halts the session.
- Every `switch` over phases, ops or verdicts has a `default` that denies.
- Never discard an error from a security check (`_ =` on one is a bug).

## Clone mode

- A clone result is untrusted. Any violation (bad name or type, duplicate, over 200,000 entries, over budget, cut
  stream) stages nothing.
- Remove or modify only what was sent with its real content, and only if the host still matches it. This is the only
  thing that protects hidden files left out of the copy.
- Every stream ends with an explicit empty end frame, because a tar cut at a block boundary reads as complete.
- The guest powers off only after the host hangs up.
- `apply` goes through an in-process `p9fs.Server`, so policy, journal and audit are the live session's code.

## Testing discipline

- Every security rule has a test that fails when the rule is deleted or inverted. When adding a rule, name the test
  that catches its removal and confirm it by breaking the rule temporarily.
- Use decision tables; `rapid` properties (case and NFC variants of a denied path stay denied, `.git` is never
  writable, `Decide` is deterministic, `Canonical` is idempotent); fuzz targets (`FuzzCanonical`,
  `FuzzDecideProtects`, `FuzzSymlinkTargetOK`); a real p9 client over `net.Pipe`; `-race`.
- A denial test asserts the error, the audit event and that the host file is unchanged.
- Tests use `t.TempDir()` and set `AIRLOCK_STATE`, `AIRLOCK_HOME` and `AIRLOCK_CACHE` to temp paths. They never
  touch the real home, Keychain or state directory.
- Attack fixtures include a vacuity check: the unprotected run must succeed at the attack.
