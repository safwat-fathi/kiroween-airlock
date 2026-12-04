# Design Document

## Overview

This design covers build-order step 3 from `.kiro/steering/structure.md`: `internal/quota` and `internal/audit`
(layer 1) and `internal/journal` (layer 2). They sit directly above `internal/policy` and `internal/capfs`, which
exist and are not changed by this spec.

- `internal/quota` is one type, `Budget`, that hands out bytes with a compare-and-swap loop. A nil `*Budget` is
  unlimited. It holds no mutex.
- `internal/audit` is an append-only JSONL log. Each record carries the hash of the record before it, so an edit, a
  deletion or a reorder breaks the chain. `Verify` reads the file once, keeps one line in memory, and tolerates a
  torn final line.
- `internal/journal` is the write-ahead undo log for project files. Hooks save a pre-image before the guest changes
  or removes an entry. `Rollback` replays the log newest to oldest through `capfs`. `Diff` reports the net change,
  and reuses the same log to find what each path held at session start.

The three statements that `structure.md` gives for step 3 become these checks: an over-budget `Take` fails without
spending; a tampered or deleted audit record is detected and a torn tail is tolerated; rollback restores kinds, modes
and contents, is idempotent, and works from a fresh `Open`. Verification is `go test -race ./internal/quota
./internal/audit ./internal/journal` with `rapid` properties and fuzz seeds, the layering, confinement and
secret-scan hook scripts, and `scripts/kiro-mutation-check.py` run with the three packages named.

Everything the requirements hand to a later component stays with that component: the 9P server calling the hooks
and mapping journal errors to `EIO` (`p9fs`), choosing the Session_Dir and the audit path, feeding the budget and
excluding a second process from the Session_Dir (`cmd/airlock`), and sanitizing text before it reaches a terminal
(`proto`).

### Research notes informing the design

These were checked on this machine (macOS, Go 1.27.4) or read from the code in this repository.

- **`os.File.Sync` is `F_FULLFSYNC` on darwin.** `internal/poll/fd_fsync_darwin.go` calls `fcntl(F_FULLFSYNC)`.
  Each fsync therefore waits for the drive, which is why `tech.md` limits fsync to `modify`/`remove` records and
  non-`allow` audit events. The design counts fsyncs per operation and keeps them to the numbers in the
  requirements.
- **`O_CREAT|O_EXCL` refuses any existing entry, a dangling symlink included.** Python `os.open` on a symlink to
  `/nonexistent/target` with those flags returned `EEXIST` and created nothing at the target. `audit.Create` relies
  on this one call and does no check before it (Requirement 4 criteria 3, 5, 7).
- **`/usr/bin/diff` is Apple diff, based on FreeBSD diff.** `diff -u -L old -L new a b` prints `--- old` and
  `+++ new` headers and so needs no path in the header. For binary input it prints `Binary files old and new
  differ`, which names the labels and not the files. It exits 0 (same), 1 (differ) or 2 (error). Comparing against
  an empty file prints `@@ -0,0 +1,N @@`. The journal passes labels it chose and the two temporary files it
  created, so no project path reaches the tool (Requirement 20).
- **`capfs` has no non-blocking read.** `Root.OpenFile` allows only `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`,
  `O_EXCL`, `O_TRUNC` and `O_APPEND`. `BoundedRead` is non-blocking but stops at 1 MiB. The journal therefore
  examines the type with `Stat` first, as Requirement 13 criterion 2 says, and accepts the residual race that
  "Error Handling" describes.
- **`capfs.Root.Stat` returns `*unix.Stat_t` in `Sys()`.** The journal uses `Mode`, `Size` and `Ino`. `Ino` is used
  only to confirm that the descriptor it opened is the entry it examined (see "Pre-image copy").
- **`encoding/json` is deterministic for a struct.** Field order is declaration order, and `time.Time` encodes as
  RFC 3339 with nanoseconds. Invalid UTF-8 in a string becomes U+FFFD, which is why the round-trip requirements
  speak only of valid UTF-8. The log writer and the verifier call one encoder function, so they cannot disagree.
- **`rapid` v1.3.0** gives `rapid.Check`, `rapid.Custom`, and `(*rapid.T).Repeat` for state machines. All
  properties below use it, as the policy and capfs packages do. No property-testing code is written from scratch.

## Architecture

### Package placement and layering

```mermaid
graph BT
  subgraph L0["Layer 0"]
    policy["internal/policy (existing)\nPermit.PackageOutputNames, Canonical"]
  end
  subgraph L1["Layer 1"]
    capfs["internal/capfs (existing)\nRoot: OpenFile Stat Readlink Mkdir\nRemove Rename Chmod Symlink"]
    quota["internal/quota (new)\nBudget.Take, lock-free"]
    audit["internal/audit (new)\nhash-chained JSONL, Verify"]
  end
  subgraph L2["Layer 2"]
    journal["internal/journal (new)\nundo log, Rollback, Diff"]
  end
  journal --> capfs
  journal --> quota
  journal --> policy
  audit -. "imports nothing internal" .-> none1[" "]
  quota -. "imports nothing internal" .-> none2[" "]
  style none1 fill:none,stroke:none
  style none2 fill:none,stroke:none
```

`scripts/kiro-layering-check.py` already lists the three packages with exactly these allowed imports, so the script
and `structure.md` need no edit (Requirement 1 criterion 7). `go.mod` and `go.sum` do not change (criterion 5): the
three packages use the standard library, `golang.org/x/sys/unix` (journal only) and `pgregory.net/rapid` (tests).

### File layout

| Package | File | Build constraint | Contents |
| --- | --- | --- | --- |
| quota | `quota.go` | none | `Budget`, `New`, `Take`, `Remaining`, `ErrFull` |
| audit | `audit.go` | none | `Record`, `Log`, `Create`, `Append`, `SetLimit`, `Close`, sentinels, `Genesis`, `LineCap` |
| audit | `encode.go` | none | `encodeBody`, `encodeLine`, `chainHash`: the single encoder |
| audit | `verify.go` | none | `Verify`, `verifyReader`, `ErrCorrupt` |
| journal | `journal.go` | `darwin` | `Journal`, `Open`, `Close`, sentinels, locking, failure latch |
| journal | `undo.go` | none | `undoRecord`, encode and strict decode, per-kind schema (no capfs import) |
| journal | `hooks.go` | `darwin` | `BeforeModify`, `BeforeRemove`, `BeforeRename`, `Created`, `Renamed`, pre-image copy |
| journal | `state.go` | none | `stateTree`: the in-memory Entry_State trie |
| journal | `rollback.go` | `darwin` | `Rollback`, per-kind restore, permission override, `Retire` |
| journal | `diff.go` | `darwin` | `Diff`, original-state resolver, classification, rename merge |
| journal | `difftool.go` | `darwin` | `/usr/bin/diff` runner, temporary files, caps |
| journal | `summary.go` | none | `Summarize` over a list of items, `packageOutputTree` |

Files that import `internal/capfs` carry `//go:build darwin`, as the `capfs` files do (Requirement 1 criterion 6).
`undo.go`, `state.go` and `summary.go` import no `capfs` and carry no constraint, so their tables, round trips and
fuzz targets run on any host. `quota` and `audit` carry no constraint.

### Control flow

```mermaid
sequenceDiagram
  participant G as p9fs handler
  participant J as journal
  participant C as capfs.Root
  participant S as Session_Dir
  Note over G,S: Entry exists and will change (BeforeModify, BeforeRemove, BeforeRename)
  G->>J: BeforeModify(path)
  J->>C: Stat(path)
  J->>J: budget.Take(size)
  J->>C: OpenFile(path, O_RDONLY)
  J->>S: write pre/NNNNNN, fsync
  J->>S: append modify record to undo.jsonl, fsync
  J-->>G: nil
  G->>C: the real operation
  Note over G,S: Entry now exists (Created, Renamed)
  G->>J: Created(path)
  J->>C: Stat(path)
  J->>S: append create record, no fsync
  J-->>G: nil
```

```mermaid
flowchart TD
  A["Rollback"] --> B{"undo.jsonl missing or empty?"}
  B -- yes --> Z["return nil, change nothing"]
  B -- no --> C["strict-decode every line"]
  C -- "a line fails to decode" --> E["return error, change nothing"]
  C --> D["for each record, newest to oldest: undo through capfs"]
  D --> F{"any step failed?"}
  F -- yes --> G["keep undo.jsonl byte-identical\nreturn errors.Join of step errors"]
  F -- no --> H["fsync restored files, then rename undo.jsonl to rolled-back.jsonl"]
  H --> I["return nil"]
```

### Locking model

One `sync.Mutex` in `Journal` covers the undo-log file, the next pre-image number, the state trie, the failure latch
and the closed flag. The hooks hold it from their first read of the state until the record is written. That holds
every concurrent call for the same entry until the running call has finished its pre-image and its record
(Requirement 13 criterion 12), and it gives the undo log one total order, which `Rollback` needs. It does not hold
the lock across a Diff_Tool run: `Diff` copies the log under the lock and then works from the copy.
`Rollback` holds the lock from the read of the log to the Retire, so no record can be appended between the two.

`quota.Budget` takes no lock and the `Journal` lock is never held while calling into anything that waits for another
`Journal` method, so there is no lock-order question.

The cost of one mutex is that a pre-image copy of a large file delays every other hook. The copy is bounded by the
Pre_Image_Budget, and only the guest that asked for the modification waits (one guest uses a project). Decision D-12
records the alternative, a per-entry lock table, and why it is not chosen.

## Components and Interfaces

### `internal/quota`

```go
package quota

// ErrFull reports a Take larger than the bytes that remain. Callers compare with errors.Is.
var ErrFull = errors.New("quota: budget exhausted")

// Budget hands out a fixed number of bytes. A nil *Budget is unlimited. The zero Budget{} is exhausted.
type Budget struct{ remaining atomic.Int64 }

// New returns a budget of limit bytes, or nil (unlimited) when limit <= 0.
func New(limit int64) *Budget

// Take removes n bytes, or fails and spends nothing.
func (b *Budget) Take(n int64) error

// Remaining reports the bytes left. limited is false for a nil Budget, whose n is 0.
func (b *Budget) Remaining() (n int64, limited bool)
```

`Take` is the only logic in the package:

```go
func (b *Budget) Take(n int64) error {
	if n < 0 {
		return errNegative // fresh error, not ErrFull, for every receiver including nil
	}
	if b == nil {
		return nil
	}
	for {
		cur := b.remaining.Load()
		if n > cur {
			return ErrFull // the bare sentinel: no allocation on the hot path of a guest that keeps writing
		}
		if b.remaining.CompareAndSwap(cur, cur-n) {
			return nil
		}
	}
}
```

The negative check runs before the nil check, so `Take(-1)` fails on every receiver (Requirement 2 criterion 6).
`n <= cur <= limit` rules out underflow. No other file in the package imports `sync`, and a test parses the source and
fails on any `sync.Mutex`, `sync.RWMutex` or `sync.Once` (Requirement 3 criterion 1).

`New` returns nil for `limit <= 0`, so "unlimited" has one representation and `journal.Open` needs no second branch.
The zero `Budget{}` has `remaining == 0`, so it grants only `Take(0)`. That is the representation of "no bytes"
that the wiring step uses for `write_budget_bytes = 0` (Decision D-4).

### `internal/audit`

```go
package audit

const (
	Genesis = "airlock-audit-v1"
	LineCap = 1 << 20 // bytes, the terminating '\n' included
)

// Decision values. Only an exact "allow" skips the fsync (Requirement 7).
const (
	DecisionAllow        = "allow"
	DecisionDeny         = "deny"
	DecisionCanary       = "canary"
	DecisionHidden       = "hidden"
	DecisionJournalError = "journal-error"
)

var (
	ErrFull    = errors.New("audit: log size limit reached")
	ErrClosed  = errors.New("audit: log is closed")
	ErrCorrupt = errors.New("audit: log is corrupt") // wrapped by every Verify defect
)

type Record struct {
	Seq      uint64    `json:"seq"`
	Time     time.Time `json:"time"`
	Phase    string    `json:"phase"`
	Op       string    `json:"op"`
	Path     string    `json:"path"`
	Decision string    `json:"decision"`
	Detail   string    `json:"detail"`
	Prev     string    `json:"prev"`
	Hash     string    `json:"hash"`
}

type Log struct { /* mutex, file, seq, prev, size, limit, failed, closed */ }

func Create(path string) (*Log, error)
func (l *Log) SetLimit(n int64)
func (l *Log) Append(r Record) error
func (l *Log) Close() error

func Verify(path string) (records int, tornTail bool, err error)
```

`ErrCorrupt` is an addition to the requirements. A caller that runs `airlock verify` needs to tell a damaged chain
from an unreadable file, and the testing rules ask every test to assert a specific error.

**The six caller fields.** `Time`, `Phase`, `Op`, `Path`, `Decision` and `Detail` are confirmed as the caller
fields, with these refinements (Decision D-2): `Phase` is the string `policy.Phase` prints, because `audit` imports
no module package; `Path` is the subject of the event, a project-relative path for file operations and a host or
route for egress operations, and for a rename the target goes in `Detail`; `Append` stores `Time.UTC()`; every field
is always present, with no `omitempty`. `Seq`, `Prev` and `Hash` belong to the log, and `Append` overwrites them.

**One encoder.** `encode.go` holds the only code that turns a record into bytes:

```go
// recordBody is Record without Hash, with the same field order and tags.
func encodeBody(r Record) ([]byte, error) // json.Encoder, SetEscapeHTML(false), trailing '\n' trimmed
func encodeLine(r Record) ([]byte, error) // json.Encoder over Record, SetEscapeHTML(false), ends in '\n'
func chainHash(prev string, body []byte) string // lower-case hex SHA-256 of prev || body
```

`Append` and `Verify` both call these. The line is the body with `,"hash":"<64 hex>"` inserted before the closing
brace, because `Hash` is the last field of `Record`. A test asserts that equality for generated records, so a field
added in the middle of one struct and not the other fails at once.

**`Create`.** One call decides everything:

```go
// airlock:allow-host-fs the audit path is chosen by cmd/airlock under the session state directory
f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
```

A failure returns a nil `*Log`, wraps the operating-system error with `%w`, and leaves no descriptor open. `*os.File`
is held behind a three-method interface (`Write`, `Sync`, `Close`) so tests can count calls and inject failures; the
interface is unexported and `Create` is the only exported way to build a `Log`.

**`Append`.** In this order, under the log mutex:

1. `closed` returns `ErrClosed`. `failed != nil` returns an error wrapping the first failure. Neither writes.
2. `limit > 0 && size >= limit` returns `ErrFull`: no write, no fsync, no state change (Requirement 8 criterion 4).
3. Set `Seq = seq+1`, `Prev = prev` (or `Genesis` for the first record), `Time = Time.UTC()`. Encode the body, hash
   it, set `Hash`, encode the line. An encoding failure returns the error with no state change. A line longer than
   `LineCap` returns an error with no state change (Requirement 5 criterion 8).
4. One `Write(line)`. On error or short count: set `failed`, return the error wrapped with `%w`. Nothing else is
   written after this point (Requirement 6 criterion 2).
5. On success advance `seq`, `prev`, `size`.
6. If `Decision != DecisionAllow`, `Sync()`. On error set `failed` and return the error wrapped with `%w`.

Step 6 tests inequality with the one constant, so every value that is not exactly `allow`, including the empty string
and `Allow`, is fsynced (Requirement 7 criterion 3). A full log therefore refuses with `ErrFull` before any fsync. A
write that crosses the limit is still written whole (criterion 3), so `size < limit + LineCap` at all times.

**`Close`.** Sets `closed`, then `Sync`, then closes the descriptor even when `Sync` failed, and returns
`errors.Join` of the two errors, so `errors.Is` still finds the fsync error (Requirement 6 criterion 4). A second
`Close` returns `ErrClosed` and closes nothing.

**`Verify`.** `Verify(path)` opens the file read-only, calls `verifyReader(io.Reader)` and closes it. The reader
function is separate so the fuzz target and the memory test feed it bytes without a file.

```go
func verifyReader(r io.Reader, st *verifyStats) (records int, tornTail bool, err error)
```

It reads with `bufio.Reader.ReadSlice('\n')` into one reusable line buffer and never holds more than that line and
the 64 KiB read buffer. For each line:

1. If `len(line) > LineCap` (counting the `\n` when present), return a `line too long` defect at once and stop
   reading that line.
2. If the line has no terminating `\n`, it is the Torn_Tail. It is neither decoded nor counted. It must still be at
   most `LineCap` bytes. The loop ends.
3. Otherwise strip the `\n`, `json.Unmarshal` into a `Record` (error: `malformed JSON`), encode the record with
   `encodeLine`, and compare with the bytes read (mismatch: `non-canonical encoding`). That one comparison rejects an
   unknown field, a duplicate key, a different key order, added white space, a different number or time format, and
   a `null` or non-object value that decoded to the zero record.
4. Check `Seq` (first record 1, then previous plus one, and never past `math.MaxUint64`), then `Prev` (`Genesis`,
   then the previous `Hash`), then `Hash == chainHash(Prev, encodeBody(rec))`.

Every defect is `fmt.Errorf("audit: verify: line %d: %w: %s", n, ErrCorrupt, kind)` where `kind` is one of seven
fixed strings. No field content and no raw bytes enter the message (Requirement 9 criterion 12). Open and read
errors wrap the operating-system error with `%w` and do not wrap `ErrCorrupt`.

`verifyStats` records the largest number of line and buffer bytes held, so a test can show it is bounded by
`LineCap` plus the read buffer for a log of a million tiny records (Requirement 10 criterion 5).

### `internal/journal`

```go
package journal

var (
	ErrClosed          = errors.New("journal: closed")
	ErrUnsupportedType = errors.New("journal: entry is not a regular file, directory or symlink")
	ErrPreImage        = errors.New("journal: pre-image missing or wrong size")
	ErrUndoLog         = errors.New("journal: undo log cannot be used") // decode failure at Open or Rollback
)

type Journal struct { /* see "Journal state" */ }

func Open(root *capfs.Root, sessionDir string, permit policy.Permit, budget *quota.Budget) (*Journal, error)

func (j *Journal) BeforeModify(path string) error
func (j *Journal) BeforeRemove(path string) error
func (j *Journal) BeforeRename(src, dst string) error
func (j *Journal) Created(path string) error
func (j *Journal) Renamed(src, dst string) error

func (j *Journal) Rollback() error
func (j *Journal) Diff(opts DiffOptions) ([]Entry, error)
func (j *Journal) Close() error
```

`ErrPreImage` and `ErrUndoLog` name conditions the requirements describe without a sentinel (Requirement 17
criterion 11, Requirement 11 criterion 5). `ErrUnsupportedType` names Requirement 13 criterion 4. Every other error
wraps its cause with `%w`, so `errors.Is(err, capfs.ErrSymlink)`, `capfs.ErrEscapes` and `quota.ErrFull` stay true
(Requirement 16 criterion 6, Requirement 13 criterion 6).

#### Journal state

```go
type Journal struct {
	mu       sync.Mutex
	root     *capfs.Root       // borrowed: Close never closes it
	dir      string            // Session_Dir
	permit   policy.Permit
	budget   *quota.Budget
	undo     *os.File          // undo.jsonl, O_APPEND
	nextPre  uint64
	state    stateTree
	failed   error             // first undo-log write or fsync failure
	closed   bool
}
```

`state` is the Entry_State of Requirement 15, kept as a trie keyed by path component. Each node holds
`none | saved | created` and its children. A trie makes `Renamed` a detach and an attach, `BeforeRemove` a drop of one
subtree, and neither scans every tracked path. An install that creates tens of thousands of files and then renames a
few thousand directories stays linear. State only ever lets the journal skip a save, so losing it (a restart, a
dropped subtree) costs an extra pre-image and never a missing one.

#### `Open`

1. Validate `sessionDir` with `Lstat` (marked `airlock:allow-host-fs`): a missing directory is created with
   `MkdirAll(…, 0o700)`; an existing one must be a directory and not a symlink and must grant nothing to group or
   other, else return an error and change nothing. Do the same for `pre/`. (Requirement 11 criteria 1 to 3.)
2. Remove any `diff-*` regular files in the Session_Dir (criterion 8).
3. Open `undo.jsonl` with `O_RDWR|O_CREATE|O_APPEND`, mode `0600`. Read it with the strict decoder. A complete line
   that fails to decode returns `ErrUndoLog` with the file untouched. If only the final line lacks its `\n`, truncate
   the file to the end of the last complete line (criteria 4 and 5). A file that ends in `\n` is never truncated
   (criterion 11).
4. `nextPre` is one more than the largest of the numbers in `pre/` names of six or more digits and the `pre` fields
   of decoded records. Other names in `pre/` are ignored and not deleted (criterion 6).
5. Start with an empty state trie (criterion 9). Return the `Journal`. The `Capfs_Root` is never closed by the
   journal (criterion 10).

A `nil` `*Root` is a programming error and `Open` returns an error for it before touching the disk.

#### Hooks

All five hooks start with `lock; if closed → ErrClosed; if failed != nil → return failed error` (the latch of
Requirement 16 criterion 8). Paths are passed to `capfs` unchanged, so `capfs` rejects absolute, `..`, empty and
NUL paths with its own sentinels, wrapped.

**`BeforeModify(path)`**

1. If the state of `path` is `saved` or `created`, return nil without any take, copy or record (Requirement 13
   criterion 9).
2. `fi := Stat(path)`. A missing entry returns an error wrapping `fs.ErrNotExist` and creates nothing (criterion 5).
   Switch on `fi.Mode().Type()`: regular, directory, symlink, and `default` returns `ErrUnsupportedType`. The
   `default` branch creates no pre-image and appends no record (criterion 4).
3. Directory: record `{kind:"modify", type:"dir", mode}`. Symlink: `Readlink`, then
   `{kind:"modify", type:"symlink", target}`. Both are followed by an fsync of the undo log.
4. Regular file: see "Pre-image copy". The record is `{kind:"modify", type:"file", mode, size, pre}`.
5. After the record is durable, set the state of `path` to `saved` (criterion 11).

**`BeforeRemove(path)`**: as `BeforeModify` with kind `remove`, except that step 1 is replaced by: state `created`
returns nil with no record (Requirement 14 criterion 2), a missing entry returns nil with no record (criterion 3),
and state `saved` does not skip the save, because the removal needs a record that recreates the entry (criterion 1).
After a nil return the state of `path` and of every entry below it is dropped (criterion 4).

**`BeforeRename(src, dst)`** is `BeforeRemove(dst)`. `src` is ignored, including when it equals `dst`
(criterion 5).

**`Created(path)`**: `Stat` (missing: error wrapping `fs.ErrNotExist`, no record), type to `file|dir|symlink` (other:
`ErrUnsupportedType`), one `Write` of a `create` record, no fsync, state `created` (Requirement 15 criteria 1, 2).

**`Renamed(src, dst)`**: one `Write` of a `rename` record, no fsync, then in the state trie: detach the subtree at
`src`, discard the subtree at `dst`, attach the detached subtree at `dst` (criteria 3, 4). Nothing is stat-ed: the
rename has already happened and the record is only a path pair.

`Write` goes straight to the `*os.File` with no user-space buffer, so a reader on any other descriptor sees the
record when the call returns (criterion 6). A write or fsync failure sets `failed`, and the error wraps the cause
(Requirement 16 criteria 2 and 8). Every fsync of `undo.jsonl` is counted by a test through the same unexported
interface that `audit` uses for its file.

#### Pre-image copy

For a regular file with `Stat` size `s`, in this order (Requirement 13 criteria 1, 6, 7, 8, 10):

1. `budget.Take(s)`. An error returns, wrapping `quota.ErrFull`, before any byte is read, and creates no file.
2. `OpenFile(path, O_RDONLY, 0)`. Then `f.Stat()` on the descriptor: the type must still be regular and `Dev`/`Ino`
   must equal those from step 2 of the hook. A mismatch closes the file and returns an error. This catches a swap
   that happens after `Stat` and before the open completes, except for the blocking-open case in "Error Handling".
3. Create `pre/NNNNNN` with `O_WRONLY|O_CREATE|O_EXCL`, mode `0600`, where `NNNNNN` is `nextPre` formatted `%06d`.
   An existing file is an error and is left unchanged (Requirement 11 criterion 7). `nextPre` advances after the
   create succeeds.
4. `io.Copy` from `io.LimitReader(f, s+1)`. More than `s` bytes copied returns an error: the file grew after
   `Stat`. Fewer than `s` is allowed, because the file shrank, and the record then holds the count actually copied.
5. `fstat` the source again for the permission bits (the low nine). Fsync the pre-image, close it.
6. Append the record, fsync the undo log.

Any failure from step 3 on closes both files and removes the partial pre-image. The budget is not refunded because
`Budget` has no refund operation (Decision D-6). The project entry is never written by any hook (Requirement 16
criterion 7).

`Take(s)` happens before the copy so a file bigger than the budget fails with no read at all. The record holds the
bytes copied, which is at most what was taken, so the sum of all pre-image sizes never exceeds the limit
(Requirement 13 criterion 13).

#### Rollback

`Rollback` holds the journal lock throughout. It reads `undo.jsonl` through a separate read descriptor, decodes every
complete line with the strict decoder (a torn final line is ignored, because the hook that wrote it returned an
error and the operation never ran), and undoes the records from the last to the first. A line that fails to decode
returns `ErrUndoLog` and changes nothing. A missing or empty log returns nil and changes nothing (Requirement 18
criterion 5).

Project changes use only `OpenFile`, `Mkdir`, `Chmod`, `Remove`, `Rename`, `Symlink`, plus `Stat` and `Readlink` to
look first (Requirement 17 criterion 1). A step that finds the entry absent treats `ENOENT` and `ENOTDIR` as absent.
`ErrSymlink` is always a failure of that step.

| Record | Undo step |
| --- | --- |
| `modify`/`remove`, file | Open the pre-image, check it exists and has the recorded size (else `ErrPreImage`, nothing restored). If the path holds a non-file, `Remove` it (never recursive). If it holds a file without owner-write, apply the permission override. Create it with `O_CREATE\|O_EXCL`, mode `0600`, or open it `O_WRONLY\|O_TRUNC`. Copy the bytes, fsync, then `Chmod` to the recorded bits. |
| `modify`/`remove`, dir | `Stat`. Absent: `Mkdir(path, 0o700)`. A non-directory: `Remove`, then `Mkdir`. Then `Chmod` to the recorded bits, so the umask cannot narrow them. |
| `modify`/`remove`, symlink | `Stat`. Absent: `Symlink`. A symlink with the recorded target: nothing. Any other entry: `Remove` (never recursive), then `Symlink`. |
| `create` | `Remove(path)`. Absent counts as success. A non-empty directory fails the step (`ENOTEMPTY`). |
| `rename` | `Stat(from)` and `Stat(to)`. `Rename(to, from)` only when `from` is absent and `to` exists, else nothing. |

The permission bits written are always `mode & 0o777`. Nothing outside the root changes, because every path goes
through `capfs`, which rejects an absolute, `..`, empty or NUL path with a wrapped sentinel (criterion 10).

**Permission override (Decision D-1).** When the entry to restore is a regular file whose bits lack `0o200`, the step
records the bits it found, `prev`, calls `Chmod(path, prev|0o200)`, restores the bytes, and finishes with
`Chmod(path, recorded)`. If any step after the override fails, the step makes one best-effort call
`Chmod(path, prev)` so the entry is left as it was found, and joins any error from that call into the step error.
If the revert also fails, the entry keeps `prev|0o200`, which differs from the original by the owner-write bit
only, and the error text says so. The undo log is kept in every failing case, so a repeated `Rollback` runs the same
override again and ends with the recorded bits. The parent directory is never overridden: an unwritable directory is
the injection that Requirement 18 criterion 8 uses to make one step fail.

**Step errors.** Each failing step contributes `fmt.Errorf("journal: rollback: undo.jsonl line %d (%s %s): %w", n,
kind, kindArg, cause)`. `Rollback` keeps going with older records and returns `errors.Join` of the step errors. Path
text in these errors is guest-chosen, so `cmd/airlock` passes the message through `proto.Sanitize`.

**Retire.** When no step failed: fsync done per restored file, then `os.Rename(undo.jsonl, rolled-back.jsonl)`, which
replaces an earlier `rolled-back.jsonl`. The journal then closes its old descriptor, creates a new empty
`undo.jsonl` (`O_EXCL`, `0600`), clears the state trie (an old `created` or `saved` flag would make a later hook skip
a save that the new log needs), and clears the failure latch, because the new log is a new file. `pre/` is not
touched and `nextPre` keeps counting (Requirement 18 criterion 4). When any step failed, none of this happens: the log
is byte-identical, `rolled-back.jsonl` is not created or changed, and the state trie is still cleared, because the
tree changed.

#### Diff

```go
type DiffOptions struct{ Summarize bool }

type Kind string // "added" "modified" "removed" "renamed" "mode-changed" "type-changed" "not-compared"

// Entry is one result of Diff: an Item or a Summary. The interface is sealed.
type Entry interface{ sortPath() string }

type Item struct {
	Kind      Kind
	Path      string // current path
	Orig      string // original path; equal to Path unless a rename moved the entry or the item is added
	Text      string // unified diff, a one-line description, or the reason for not-compared
	Truncated bool   // Text was cut at the cap
}

type Summary struct {
	Tree                             string
	Added, Removed, Renamed, Other int
}
```

`Path` and `Orig` are separate fields and no field joins them (Requirement 20 criteria 11, 13, 14). `Text` never has
a path in its headers, because the labels are `old` and `new` (criterion 15).

**What Diff computes.** `Diff` answers one question exactly: which paths hold something now that differs from what
they held when the session started? It never needs a complete copy of the original tree. For a path that a record
names, the record holds the original state. For a path that only renames touched, the original state is whatever is
now at the path it moved to. The algorithm has seven steps.

1. **Snapshot.** Take the lock, read `undo.jsonl`, release the lock. Decode strictly and drop a torn final line. An
   empty log returns `nil, nil` (Requirement 19 criterion 11). From here `Diff` never holds the lock, so a slow
   comparison does not stop the guest.
2. **Index.** `points[path]` lists the indices of `modify`, `remove` and `create` records by recorded path.
   `renames` lists the indices of `rename` records.
3. **Candidates.** For every path `p` that record `i` names (for `rename`, both `from` and `to`) add `p`, `back(p, i)`
   and `fwd(p, i)`. `back` applies the renames before `i` in reverse: a path equal to or under `to` becomes the same
   path under `from`. `fwd` applies the renames after `i` in order: a path equal to or under `from` becomes the same
   path under `to`. Together they name the entry at its session-start place, at the place the record named it, and
   at its place now. Without renames the three are one path. A path under a renamed directory that has no record of
   its own is not a candidate (Requirement 19 criterion 8).
4. **Original state** `orig(x)`, scanning the records oldest first with a running path `q = x`:
   - a `rename` with `q` equal to or under `to`: the answer is absent (nothing was there before the rename);
   - a `rename` with `q` equal to or under `from`: `q` becomes `to + q[len(from):]` and the scan goes on;
   - a `modify` or `remove` whose path is `q`: the answer is the state in the record;
   - a `create` whose path is `q`: the answer is absent;
   - after the last record: the current state at `q`.
   Because the oldest matching record decides, `orig` is the state before the first change. With an index the scan
   visits only the renames and the first matching point record between them, so it costs O(R log n) for R renames.
5. **Current state** `cur(x)` is `Stat` (and `Readlink` for a symlink, `Mode` for a directory) through the Capfs_Root.
   `ENOENT` and `ENOTDIR` mean absent. An error with `capfs.ErrSymlink`, or any other error, makes the item for `x`
   `not-compared` with the error joined into the result (Requirement 20 criterion 10).
6. **Differences.** `x` differs when `orig(x)` and `cur(x)` differ in presence, type, permission bits, symlink
   target, or file bytes. Bytes are compared only when both sides are regular files of equal size, by streaming. A
   side over 16 MiB gives a `not-compared` item and no comparison (criterion 6). The kind follows from the two
   states: absent then present is `added`; present then absent is `removed`; different types is `type-changed`;
   same type and only the bits differ is `mode-changed`; anything else is `modified`.
7. **Rename merge.** For a `removed` item at `x` let `y` be `x` with every rename applied in order. If `y != x` and
   the item at `y` is `added`, replace both with one item whose `Orig` is `x` and `Path` is `y`. Its kind is
   `renamed` when `orig(x)` equals `cur(y)` in type, bits and content, and otherwise the kind that step 6 gives for
   that pair. This is the only place a rename changes what `Diff` reports, and it only joins two differences that
   already exist.

An entry that was created then removed, modified then restored, or removed then recreated identically has equal
original and current states and produces nothing (Requirement 19 criterion 9). Renaming `A` to `B` and back
produces nothing, because `orig(A)` follows the renames and lands on `A`. When `R` is renamed over `P`, the pre-image
of `P` makes `P` a `modified` item and `R` a `removed` item. Both are true of the path-by-path comparison, and
`Diff` does not call this a rename because `P` was not absent before.

Steps 4 to 6 are why requirement 19 criterion 12 holds: the item list is empty exactly when every candidate path
has equal original and current state. A path that is not a candidate cannot differ, because a change to it needs a
record that names it or a rename that moves a named ancestor, and a moved directory differs at its own root.

**Text.** Text is made last, so Summarize_Mode skips it for entries inside a Package_Output_Tree. A file diff writes
the original bytes (the pre-image, or the current file for an unchanged side) and the current bytes into two
`diff-*` files created in the Session_Dir with `O_EXCL` and `0600`, and runs the tool. A directory or symlink gets a
one-line description. `type-changed` and `mode-changed` state both values in octal or both type names. Any other item
whose bits differ also states both bit values on its first line (criterion 6).

**The Diff_Tool runner** (`difftool.go`):

```go
const diffPath = "/usr/bin/diff"            // a var in tests only, to inject a failing tool
cmd := exec.CommandContext(ctx, diffPath, "-u", "-L", "old", "-L", "new", fileA, fileB)
cmd.Env = []string{"LC_ALL=C"}              // no PATH, no other variable
cmd.Dir = sessionDir                         // stdin is nil: the null device
cmd.Stdout = &capped{max: 1 << 20}           // keeps the first MiB, then cancels the context
```

Exit 0 or 1 is a comparison. A start failure or exit 2 or more gives a `not-compared` item and an error joined into
the result, and the error text carries the exit status and not the tool's stderr (stderr goes to the null device).
A timeout of 60 seconds kills the process and gives a `not-compared` item. When output passes 1 MiB the writer
cancels the context, the process is killed, and the item keeps the first 1 MiB with `Truncated = true`. Both
temporary files are removed by a `defer` before the function returns, whether the run succeeded or not
(criterion 4). `Diff` writes nothing else, so the log, `pre/` and the project are unchanged (criterion 12).

**Caps (Decision D-8).** 16 MiB per side, 1 MiB of text per item and 60 s per run are kept. One addition: the whole
`Diff` call spends at most 300 s in the tool. After that every remaining item that needs a tool run becomes
`not-compared` with the reason `diff time budget used`. Without it a guest could create a few hundred files that each
make the tool run the full minute, and `airlock diff` would run for hours.

#### Summarize

`Diff` with `Summarize: true` groups items by tree. For an item path, `Canonical` is applied to the whole path; an
error leaves the item individual (Requirement 21 criterion 9). The canonical components are compared with
`permit.PackageOutputNames()`, and the shortest leading run whose last component matches is the tree. `Node_Modules`
matches `node_modules` and `node_modules2` does not (criterion 2). The tree path is the same number of components of
the original path. A path inside nested trees takes the outermost, because the shortest run is found first
(criterion 3). An item whose path is the tree directory itself belongs to that tree's summary (criterion 4).

Each tree with at least one item gets one `Summary` with the counts of `added`, `removed`, `renamed`, and all other
kinds (criterion 5). A tree where every entry nets to nothing has no items, so no summary (criterion 10). Summaries
and the remaining items are sorted together by tree path or `Path`, in ascending byte order, and an equal key is
broken by kind (criterion 6). Without the option every changed entry is its own item (criterion 8).

The tree is found from `Item.Path`, the current path. An item that was renamed out of a tree and into a place that is
not in one is individual. That is a judgment call recorded in Decision D-9.

### Confinement and hook scripts

| Script | What the design does for it |
| --- | --- |
| `kiro-layering-check.py` | Already lists the three packages with the allowed imports. No edit. |
| `kiro-confinement-check.py` | The scope is the changed-lines scan for `internal/audit` and `internal/journal`. Each `os.*` call that touches the audit path, the Session_Dir or a path inside it carries `// airlock:allow-host-fs <reason>` on the same line or the line above, whether or not the script's pattern would flag it (`os.CreateTemp` and `os.MkdirAll` are marked even though the pattern misses them). No project path is ever passed to `os`, `syscall` or `unix`. No `filepath.EvalSymlinks`, `Walk`, `WalkDir` or bare `O_NOFOLLOW`. |
| `kiro-secret-scan.py` | A test fixture with a fake credential carries `airlock:allow-secret <reason>`. The audit and journal tests use none, except one that proves a secret-looking `Detail` is stored verbatim (the caller decides what to pass in). |
| `kiro-go-check.sh` | `gofmt`, `go vet` and `go build ./...` stay clean on macOS. `undo.go`, `state.go` and `summary.go` also build with `GOOS=linux` in a test of the build constraints. |
| `kiro-mutation-check.py` | Run with `--package internal/quota --package internal/audit --package internal/journal`. The default package list in the script is not changed (out of scope). |

The journal runs one host program, `/usr/bin/diff`, by absolute path. A source test asserts that the string
`os/exec` appears in one file only (`difftool.go`) and that `exec.Command` is called with `diffPath` and nothing
else (Requirement 22 criterion 5).

## Data Models

### Audit line

One JSON object per line, keys in this order, all nine always present, `<`, `>` and `&` not escaped:

```json
{"seq":2,"time":"2026-03-01T10:15:04.123456789Z","phase":"pkg:install","op":"open","path":".env","decision":"canary","detail":"kill","prev":"<64 hex>","hash":"<64 hex>"}
```

| Key | Type | Set by | Notes |
| --- | --- | --- | --- |
| `seq` | uint64 | `Append` | 1 for the first record, then +1. Any caller value is overwritten. |
| `time` | RFC 3339, UTC | caller, normalized by `Append` | `Time.UTC()`, nanosecond precision. |
| `phase` | string | caller | `pkg:install`, `agent:code`, or another phase string. |
| `op` | string | caller | The operation name. The `p9fs` and `egress` specs define the vocabulary. |
| `path` | string | caller | Subject of the event: a project path, a host, or a route. |
| `decision` | string | caller | `allow`, `deny`, `canary`, `hidden`, `journal-error`, or any other string, which is fsynced. |
| `detail` | string | caller | Free text. For a rename, the target path. |
| `prev` | string | `Append` | `Genesis` for the first record, else the previous `hash`. |
| `hash` | string | `Append` | `hex(SHA-256(prev ‖ body))`, where `body` is the line without `hash` and without `\n`. |

`body` is the JSON of the first eight keys, so `line = body[:len(body)-1] + ",\"hash\":\"" + hash + "\"}\n"`.

### Undo record

One JSON object per line in `undo.jsonl`. Keys are lower case. A record holds only the keys its kind and type allow,
and the decoder rejects a record with a missing required key, a key the format does not define, or a defined key that
the kind or type does not allow.

| Key | JSON type | Meaning |
| --- | --- | --- |
| `kind` | string | `modify`, `remove`, `create` or `rename` |
| `path` | string | The entry's path at the time of the record, relative to the root. Not empty. |
| `type` | string | The entry type: `file`, `dir` or `symlink`. (`kind` is the record; `type` is the entry.) |
| `mode` | number | Permission bits, the low nine, as a decimal integer. 0 is valid. |
| `size` | number | Bytes copied into the pre-image. 0 is valid. |
| `pre` | number | The pre-image number. At least 1. The file is `pre/` plus the number as `%06d`. |
| `target` | string | Symlink target as `Readlink` returned it. Not empty. |
| `from`, `to` | string | Source and target path of a rename. Not empty. |

| Record | Required keys | Allowed keys |
| --- | --- | --- |
| `modify` or `remove`, `type:"file"` | `kind path type mode size pre` | those |
| `modify` or `remove`, `type:"dir"` | `kind path type mode` | those |
| `modify` or `remove`, `type:"symlink"` | `kind path type target` | those |
| `create` | `kind path type` | those |
| `rename` | `kind from to` | those |

`mode`, `size` and `pre` decode into pointer fields, so a missing key and a zero value stay different. The encoder
refuses a string that is not valid UTF-8 and returns an error: a lossy U+FFFD in a path would make `Rollback` act on
a different path and miss the real one (Decision D-3). Examples:

```json
{"kind":"modify","path":"src/a.txt","type":"file","mode":420,"size":1234,"pre":7}
{"kind":"remove","path":"docs","type":"dir","mode":493}
{"kind":"modify","path":"bin/cli","type":"symlink","target":"../lib/cli.js"}
{"kind":"create","path":"node_modules/x/index.js","type":"file"}
{"kind":"rename","from":"node_modules/.staging/x","to":"node_modules/x"}
```

### Session_Dir

```
<Session_Dir>/            0700, outside the project, chosen by cmd/airlock
  undo.jsonl              0600  one undoRecord per line, append only
  rolled-back.jsonl       0600  the last retired log, replaced by the next Retire
  pre/                    0700
    000001  000002  ...   0600  raw bytes of a regular file before it changed
  diff-*                  0600  Diff_Temp_Files, removed before Diff returns and at Open
```

### Entry state trie

```go
type entryState uint8 // stateNone (zero), stateSaved, stateCreated

type stateNode struct {
	st   entryState
	kids map[string]*stateNode // keyed by one path component
}
```

Operations: `get(path)`, `set(path, st)`, `drop(path)` (the node and everything below), and `move(src, dst)` (detach
`src`, drop `dst`, attach). A path is split on `/` after `capfs` has accepted it, so no component is empty. The
trie holds exact byte paths. See Decision D-13 for what that means on a case-insensitive volume.

### Diff working types

```go
type fsState struct {
	kind   stateKind // absent, file, dir, symlink, other, unreadable
	mode   uint32    // low nine bits
	size   int64
	pre    uint64    // pre-image number when the state comes from a record; 0 when read from the project
	target string
	err    error     // set when kind == unreadable
}
```

`orig(x)` and `cur(x)` both return an `fsState`. A state that came from a record reads its bytes from `pre/`, and one
read from the project reads them through `Root.OpenFile`.

## Decisions

Each decision names the requirement it settles. D-1, D-2, D-4 and D-8 are the four that the requirements left open.

- **D-1 Permission override that a failed restore leaves behind (Requirement 17 criteria 8 and 14).** After any
  failure that follows the override, the step makes one best-effort `Chmod(path, prev)` and joins that call's error
  into the step error. If the revert fails, the entry keeps `prev|0o200` and the error says so. The undo log is kept,
  so a repeated `Rollback` ends with the recorded bits. *Why:* leaving the entry as found is the least surprising
  result of a failed step, and the step error is the only report the user sees. The worst leftover is one added
  owner-write bit on a host-user-owned project file, which the repeated `Rollback` removes. Setting the final bits
  before the bytes would shorten that window but would make a restored read-only file unwritable halfway, so the bits
  go last (criterion 14).
- **D-2 Audit fields (Requirement 5).** `Time`, `Phase`, `Op`, `Path`, `Decision`, `Detail` are confirmed. `Seq` is
  `uint64`. `Time` is stored in UTC. All nine keys are always present. `Path` is the event's subject, and a rename puts
  its target in `Detail`. No session id, pid or actor field is added: one log serves one session and one writer.
  `Phase` is a string because `audit` imports nothing from the module. *Why UTC:* the verifier compares the bytes it
  would write with the bytes it read, and a zone-dependent encoding would make that comparison fragile.
- **D-3 Undo record fields (Requirement 12).** The names are `kind path type mode size pre target from to`.
  `kind` is the record and `type` is the entry, which is the only pair a reader can confuse, so the table above
  states both. Modes are decimal integers because a pointer-typed number decodes without ambiguity and nobody edits
  the log by hand. A key that the kind does not allow is rejected, which is stricter than Requirement 11 criterion 5
  asks and costs nothing. No version key: a new format gets a new file name, and an unknown key already fails
  closed. *Invalid UTF-8:* the undo encoder returns an error instead of replacing bytes, and the hook fails. For
  Requirement 12 criterion 6, the test asserts that every line that is written has exactly one `\n`, and that a record
  with invalid UTF-8 produces no line.
- **D-4 `quota.New(0)` against `write_budget_bytes = 0` (Requirement 2, out-of-scope note).** `policy` accepts 0 for
  `write_budget_bytes` and describes the key as the bytes the guest may write, so a permit author who writes 0
  means no bytes. `quota.New(0)` is unlimited by requirement. `cmd/airlock` must therefore not pass the limit to
  `quota.New` unchecked. The wiring is:

  ```go
  func writeBudget(l policy.Limits) *quota.Budget {
      if l.WriteBudgetBytes == 0 {
          return new(quota.Budget) // grants nothing: Take(0) succeeds, Take(n>0) fails with ErrFull
      }
      return quota.New(l.WriteBudgetBytes) // > 0 here: policy range-checks 0..16 GiB
  }
  ```

  A negative value cannot arrive, because `policy` rejects it. The zero `Budget{}` needs no new API. `cmd/airlock`
  tests `writeBudget` with 0, 1 and the 2 GiB default. This spec tests the zero `Budget` directly (Requirement 2).
  If the owner of the permit format wants 0 to mean unlimited instead, that is a one-line change in `writeBudget` and
  the permit comment, and it should be made there, not in `quota`. The same rule applies to the Pre_Image_Budget.
- **D-5 `New` returns nil for `limit <= 0` and `audit` gains `ErrCorrupt`.** One representation of unlimited, no
  second branch in callers. `ErrCorrupt` lets `airlock verify` tell a damaged chain from an unreadable file.
- **D-6 No refund.** `Budget` has no refund, so bytes taken for a pre-image that fails later stay spent. A failed
  session wastes budget, and the budget is per session.
- **D-7 Rollback housekeeping.** A torn final undo line is ignored by `Rollback` and `Diff`. Restored files are
  fsynced before Retire so a power loss cannot leave a retired log and unflushed data. After any `Rollback` the state
  trie is cleared. A successful Retire also clears the failure latch.
- **D-8 Diff caps (Requirement 20).** Confirmed: 16 MiB per compared side, 1 MiB of text per item, 60 s per run.
  *16 MiB:* a diff of a larger text file is not readable in a terminal, and the tool holds both files in memory.
  *1 MiB:* roughly 20,000 lines of unified diff, more than anyone reads, and the review path sanitizes the text.
  *60 s:* one run of the tool on 16 MiB takes seconds in practice, so 60 s only ever fires on a pathological input.
  *One change:* an overall 300 s limit on time spent in the tool per `Diff` call, because the per-run limits alone
  allow a guest to make `airlock diff` run for hours with a few hundred hostile files. The output cap also kills the
  process as soon as it is passed, which bounds time as well as memory.
- **D-9 Summaries use the current path.** The tree of an item is found from `Item.Path`. A rename out of a tree into
  an ordinary directory is one individual item. A rename between trees follows the destination.
- **D-10 Diff compares paths, not entry histories.** `Diff` could follow each entry's identity through renames, but a
  rename-over followed by a new file at the old name then reports differences for a tree that is identical, and
  Requirement 19 criterion 12 forbids that. Comparing the original and current state at each candidate path cannot
  do that, and the rename merge in step 7 adds only presentation.
- **D-11 Two processes on one Session_Dir.** `Open` does not lock the directory. `cmd/airlock` must hold an exclusive
  lock on a file in the state directory for the life of a session and take it before running `airlock rollback` or
  `airlock diff` on a session that may still be live. The journal states this in its package comment.
- **D-12 One mutex, not a lock per entry.** A per-entry lock table would let hooks for different entries run
  together while one copies a large file. It needs a table, reference counts and a second lock for the log order.
  Install workloads create files (no copy, one write call under the lock) and rarely modify old ones. If a measured
  workload shows contention, the table can be added behind the same method set.
- **D-13 Paths are exact bytes (case-insensitive APFS).** The default APFS volume ignores case, so `File.txt` and
  `file.txt` can be one file. The state trie and the records treat them as two paths. Rollback stays correct because
  it undoes newest first, so the older record, which holds the true original, is applied last. The cost is an extra
  pre-image when a guest uses both spellings. `Diff` may then show the second spelling's baseline as the modified
  bytes. Normalizing here would need the on-disk spelling, which only `p9fs` can supply, so this is left to it.
- **D-14 Session_Dir strictness.** `Open` refuses a Session_Dir or `pre/` that grants any permission to group or
  other, instead of tightening it, because tightening a directory the journal did not create changes something it
  does not own.

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a
system-essentially, a formal statement about what the system should do. Properties serve as the bridge between
human-readable specifications and machine-verifiable correctness guarantees.*

The prework above classified every acceptance criterion. Criteria that state the same rule from different angles
(for example, the per-kind Rollback rules of Requirement 17 and the single big rollback round trip of criterion 12)
are consolidated into one property so each property earns its iteration budget; the table below cites every
criterion a property covers.

### Property 1: Budget matches a sequential running sum

For all limits from 1 to 1,000,000 and any sequence of `Take` calls with `n` from 0 to 2,000,000 applied to a
`Budget` created with that limit, a call is granted exactly when `n` is not greater than the limit minus the sum of
the sizes already granted, and a granted call reduces `Remaining` by exactly `n`.

**Validates: Requirements 2.1, 2.2, 2.4, 2.5, 2.7**

### Property 2: Unlimited budgets never refuse a non-negative take

For any nil `*Budget`, and for any `Budget` created with a limit of 0 or less, `Take(n)` returns nil for every `n`
from 0 to `math.MaxInt64`, whether called sequentially or by many goroutines at once.

**Validates: Requirements 2.2, 2.3, 3.4**

### Property 3: A negative take always fails without spending

For any `Budget`, including a nil one, an unlimited one and a limited one with any `Remaining`, `Take(n)` for any
`n` less than 0 returns a non-nil error for which `errors.Is(err, quota.ErrFull)` is false, and `Remaining` is
unchanged.

**Validates: Requirements 2.6**

### Property 4: Concurrent takes on a limited budget never exceed the limit

For any limit L from 1 to 1,000 and any number of goroutines from 1 to L+5 that each call `Take(1)` concurrently on
a `Budget` created with that limit, the number of calls that return nil is exactly min(goroutines, L), and the sum
of all granted sizes never exceeds L at any point observable through `Remaining`.

**Validates: Requirements 3.2, 3.3**

### Property 5: Create is exclusive

For any path at which an entry of any type already exists — a regular file, a directory, a symlink to an existing
target, or a symlink to a missing target — `audit.Create` returns a nil `*Log` and an error for which
`errors.Is(err, fs.ErrExist)` is true, leaves that entry byte-for-byte and type unchanged, and creates nothing at a
symlink's target. For any number of goroutines that call `Create` concurrently with the same not-yet-existing path,
exactly one receives a non-nil `*Log` and every other receives that same `fs.ErrExist`-wrapping error.

**Validates: Requirements 4.3, 4.6, 4.7**

### Property 6: Append builds a correct hash chain

For any sequence of records appended to a fresh `Log`, whether appended from one goroutine or concurrently from
many, the file holds one whole Line per record with `Seq` values 1..N in file order with no gap and no duplicate,
the first record's `Prev` equals `Genesis`, every later record's `Prev` equals the `Hash` of the record immediately
before it in file order, and every record's `Hash` equals the lowercase hex SHA-256 of its `Prev` followed by its
Record_Body.

**Validates: Requirements 5.1, 5.3, 5.4, 6.1**

### Property 7: An audit line always has exactly one trailing newline

For any Record, including one whose string fields contain `\n`, `\r`, NUL, `"`, `\` or bytes that are not valid
UTF-8, the Line that `Append` writes for it contains exactly one `\n` byte, and that byte is the last byte of the
Line.

**Validates: Requirements 5.6**

### Property 8: Audit append round trip

For any Record whose string fields are valid UTF-8, decoding the Line that `Append` wrote for it returns a Record
equal to the appended Record in every caller-supplied field (`Time` compared with `Time.Equal`), with `Seq`, `Prev`
and `Hash` as `Append` assigned them.

**Validates: Requirements 5.7**

### Property 9: Fsync happens exactly for a non-allow decision

For any Record whose `Decision` field is exactly the string `"allow"`, `Append` performs no `Sync` call. For any
Record whose `Decision` field is any other string, including `"deny"`, `"canary"`, `"hidden"`, `"journal-error"`
and the empty string, `Append` performs a `Sync` call before returning.

**Validates: Requirements 7.1, 7.2, 7.3**

### Property 10: The size limit is enforced exactly at the boundary

For any Log_Limit from 1 to 100,000 bytes and any sequence of Records appended until `Append` first returns
`ErrFull`: every `Append` call made while `Log_Size` was less than the limit wrote its Record in full even when
the write carried `Log_Size` past the limit; every `Append` call made while `Log_Size` was at or above the limit
returned `ErrFull` with no write, no `Sync` call and no change to the file, `Seq` or `Prev`; and once `Append`
first returns `ErrFull`, `Verify` on the resulting file reports no Torn_Tail, a count equal to the number of
`Append` calls that returned nil, and a final `Log_Size` less than the limit plus `LineCap`.

**Validates: Requirements 8.3, 8.4, 8.5**

### Property 11: Verify accepts every log Append produces

For any sequence of Records appended to a fresh `Log` through `Append` with no injected failure, `Verify` on the
resulting file returns a count equal to the number of appended Records, `tornTail` false, and a nil error, and
leaves the file's bytes, size and mode unchanged.

**Validates: Requirements 9.1, 9.4**

### Property 12: Verify detects every tamper to a valid log

For any valid log of 1 to 50 Records produced by `Append`: replacing any single byte of any complete Line except
the terminating `\n` of the last Line makes `Verify` return an error; for a log of 2 to 50 Records, deleting any
one complete Line other than the last, swapping any two distinct complete Lines, or duplicating one complete Line
immediately after itself, makes `Verify` return an error; and rendering any one Record's Line with a different key
order, added white space, an added or duplicated field, or a different number or time format, while keeping it
valid JSON that decodes to the same Record, also makes `Verify` return an error.

**Validates: Requirements 9.6, 9.8, 9.9, 9.10, 9.13, 9.14, 9.15**

### Property 13: Verify error text never carries log content

For any corrupted log built by injecting field content — including values that look like secrets — into one
Record before corrupting its chain, the error `Verify` returns states only a 1-based line number and a fixed
defect kind, and its text contains none of the injected field content and no raw line bytes from the file.

**Validates: Requirements 9.12**

### Property 14: Verify handles every truncation of a valid log exactly

For any valid log of 0 to 50 Records and every byte offset from 0 to the file's length, truncating the file to
that offset and calling `Verify` on the result returns a nil error, a count equal to the number of complete Lines
in the retained bytes, and a `tornTail` that is true exactly when the retained bytes do not end at a line
boundary; a Torn_Tail is neither counted nor decoded, and a Torn_Tail longer than `LineCap` makes `Verify` return
an error instead.

**Validates: Requirements 10.1, 10.3, 10.4, 10.6, 10.8, 10.9**

### Property 15: Verify memory use does not grow with the log

For logs of greatly different record counts built from the same repeated Record, the largest number of line and
read-buffer bytes `Verify` holds at once does not grow with the number of records in the log.

**Validates: Requirements 10.5**

### Property 16: Undo record round trip and framing

For any `undoRecord` whose strings are valid UTF-8, decoding the line the Journal writes for it returns an equal
record. For any `undoRecord`, including one whose paths contain `\n`, `\r`, NUL, `"`, `\` or bytes that are not
valid UTF-8, the line the Journal writes contains exactly one `\n` byte and that byte is the last byte, or, when
the record cannot be rendered as valid UTF-8, the Journal returns an error and writes no line.

**Validates: Requirements 12.5, 12.6**

### Property 17: Undo record schema is exact per kind and type

For any of the five (kind, type) combinations the format defines, encoding and then decoding a record holding
exactly the keys that combination requires succeeds and returns an equal record; decoding any line that adds one
key the format does not define for that (kind, type), or that omits one required key, returns an error.

**Validates: Requirements 12.2, 12.3, 12.7**

### Property 18: Pre-image names never depend on guest-chosen text

For any two `BeforeModify` calls for regular files at different, arbitrarily adversarial paths with the same
content and size, made with the journal's next pre-image number held equal before each call, the Pre_Image file
names the two calls create depend only on that number and not on either path.

**Validates: Requirements 12.4**

### Property 19: A tracked entry is saved at most once

For any entry and any sequence of `BeforeModify` and `BeforeRemove` calls for it, once one of them has returned
nil having set the entry's Entry_State to `saved`, every later `BeforeModify` or `BeforeRemove` call for that
entry returns nil without taking budget, creating a Pre_Image or appending a record; the same holds once a call
has set the Entry_State to `created` through `BeforeRemove`.

**Validates: Requirements 13.9, 14.2**

### Property 20: BeforeModify spends exactly what it copies, and only when the budget allows it

For any sequence of 1 to 20 regular files of 0 to 4,096 bytes each saved through `BeforeModify` under a
Pre_Image_Budget created with a limit from 1 to 16,384: `BeforeModify` succeeds for a file exactly when its size
is not greater than the budget's `Remaining` at that moment, a successful call's Pre_Image holds exactly the bytes
present when the copy ran and its record's byte count matches, and the sum of every Pre_Image's size never exceeds
the limit. A file whose size exceeds `Remaining` fails before any byte is read, creating no Pre_Image and
appending no record; a file that grows between `Stat` and the copy makes `BeforeModify` fail, remove the partial
Pre_Image and append no record.

**Validates: Requirements 13.6, 13.7, 13.13**

### Property 21: Special files are always refused

For any entry whose type is a FIFO, a socket or a device, `BeforeModify` and `BeforeRemove` return an error for
which `errors.Is(err, journal.ErrUnsupportedType)` is true, create no Pre_Image and append no record.

**Validates: Requirements 13.4**

### Property 22: BeforeRename is BeforeRemove of the target

For any source path and any target path, including a source equal to the target, calling `BeforeRename(src, dst)`
has the same observable effect on the Pre_Image_Dir, the Undo_Log and the Entry_State trie as calling
`BeforeRemove(dst)` alone, for every starting Entry_State and entry type of `dst`.

**Validates: Requirements 14.5**

### Property 23: Entry_State follows the entry through remove and rename

For any state trie and any sequence of `BeforeRemove` and `Renamed` calls: after a `BeforeRemove(path)` that
returns nil, the Entry_State of `path` and of every path below it is none; after a `Renamed(src, dst)`, the
Entry_State of `dst` and of every path below it equals what `src` and the matching path below it held immediately
before the call, and no Entry_State that `dst` or a path below it held before the call survives.

**Validates: Requirements 14.4, 15.4**

### Property 24: Renaming over a saved entry resets its stale-state cost

For any entry B with Entry_State `saved` and any entry A, renaming A over B through `BeforeRename` and `Renamed`
makes the next `BeforeModify` for B take bytes from the Pre_Image_Budget exactly when A's Entry_State immediately
before the rename was none.

**Validates: Requirements 15.7**

### Property 25: Created and Renamed never fsync

For any sequence of `Created` and `Renamed` calls, including a sequence of 1,000 calls, the Undo_Log's `Sync` is
never called during any of them, and after each call the appended line is immediately visible through a
separately opened read descriptor on the same file.

**Validates: Requirements 15.1, 15.3, 15.5**

### Property 26: A failed undo-log write latches every later mutation

For any Journal on which an append to the Undo_Log or an Fsync of it has failed, every later call to
`BeforeModify`, `BeforeRemove`, `BeforeRename`, `Created` or `Renamed`, for any path, returns a non-nil error and
changes neither the Undo_Log nor the Pre_Image_Dir, while `Diff` and `Rollback` continue to run on the same
latched Journal.

**Validates: Requirements 16.3, 16.7, 16.8**

### Property 27: Capfs sentinels survive the Journal's wrapping

For any Journal call whose failure originates from a `capfs.ErrSymlink` or `capfs.ErrEscapes` returned by the
Capfs_Root, the error the Journal method returns still satisfies `errors.Is` for that same sentinel.

**Validates: Requirements 16.6**

### Property 28: Rollback restores the exact original tree

For any sequence of 0 to 40 operations over a generated tree — create, write or truncate a file, create a
directory or symlink, change permission bits, remove an entry, rename an entry, or rename one entry over another
— each run through the Capfs_Root with its matching journal hook, calling `Rollback` afterward restores the tree
to the same kinds, names, permission bits, file bytes and symlink targets it had before the first operation, with
no extra entry, and removes no entry recursively.

**Validates: Requirements 17.2, 17.3, 17.4, 17.5, 17.6, 17.9, 17.12, 15.8**

### Property 29: Rollback restores permission bits exactly, overriding only to write

For any sequence of Property 28 and any process umask, every file and directory `Rollback` restores ends with
exactly its recorded permission bits (the low nine). When the entry it must restore starts without owner-write
permission, `Rollback` first grants owner-write with `Chmod`, restores the entry's bytes, and only then sets the
recorded bits.

**Validates: Requirements 17.7, 17.8, 17.14**

### Property 30: A fresh Journal on the same Session_Dir rolls back the same way

For any sequence of Property 28, closing the Journal after the operations and opening a fresh Journal on the same
Session_Dir and Capfs_Root restores the same tree that the original Journal would have restored.

**Validates: Requirements 17.13**

### Property 31: Rollback is idempotent across an interrupted attempt

For any sequence of Property 28 and any single step chosen to fail by injection (for example, making that step's
target directory temporarily unwritable): the first `Rollback` returns a non-nil error that joins one error per
failed step with its line number, and leaves the Undo_Log byte-identical; once the injected failure is removed, a
later `Rollback` restores the same tree Property 28 states and returns nil; and calling `Rollback` again after any
successful `Rollback` returns nil and leaves the tree unchanged.

**Validates: Requirements 18.1, 18.3, 18.6, 18.7, 18.8**

### Property 32: Retire happens exactly when every step succeeds

For any `Rollback` call: if every step succeeds, the Undo_Log is renamed to the Rolled_Back_Log, replacing any
file already there, and `Diff` reports no item until a new record is appended; if any step fails, no
Rolled_Back_Log is created or changed and the Undo_Log stays exactly as it was.

**Validates: Requirements 18.2, 18.3, 18.9**

### Property 33: Diff reports a change exactly when the tree differs from the baseline

For any sequence of Property 28, `Diff` returns no item for a path exactly when that path's current state equals
its state immediately before the first operation, covering a path created and then removed, modified and then
restored, or removed and then recreated identically; for every path where the two states differ, `Diff` returns
exactly one item, in ascending byte order of its current path, and no item for a path neither a record nor a
rename of a named ancestor concerns.

**Validates: Requirements 19.1, 19.9, 19.12**

### Property 34: Diff classifies each difference by its state pair

For any pair of baseline and current states for one path: both regular files with different bytes yields
`modified` with unified-diff text; absent baseline and present current yields `added`; present baseline and
absent current yields `removed`; different types yields `type-changed` naming both; equal type and content with
different permission bits yields `mode-changed` stating both values in octal; a current symlink reports its
target from `Readlink` without the Journal reading the target's bytes; and a current FIFO, socket or device
reports its type without the Journal opening it.

**Validates: Requirements 19.2, 19.3, 19.4, 19.5, 19.6, 19.10**

### Property 35: Renamed-but-unchanged entries report once, at both paths

For any sequence of Property 28 in which a directory or file is renamed and is otherwise unchanged, `Diff`
returns exactly one item for it, of kind `renamed`, whose original-path field and current-path field name the
path before and after the rename; no item is returned for an entry below a renamed directory that has no
Undo_Record of its own.

**Validates: Requirements 19.7, 19.8**

### Property 36: Diff never changes what it reads

For any sequence of Property 28 and any `DiffOptions`, calling `Diff` leaves the Undo_Log, the Pre_Image_Dir and
the project tree byte-for-byte identical to their state immediately before the call.

**Validates: Requirements 20.12**

### Property 37: Every Diff_Item names both paths, and the diff text never does

For any item `Diff` returns, its current-path field and original-path field are both set to non-empty strings
(equal to each other unless a rename moved the entry or the entry is new), held in two separate struct fields that
are never combined into one; the `Text` field's diff header lines are always the fixed labels `old` and `new` and
never contain either path.

**Validates: Requirements 20.11, 20.13, 20.15**

### Property 38: The diff tool is invoked with no guest-controlled data and always cleaned up

For any two paths, arbitrarily adversarial, that the tool is invoked to compare, the argument list passed to
`/usr/bin/diff` is always `-u -L old -L new <tempA> <tempB>` where `<tempA>` and `<tempB>` are Session_Dir
temporary file paths the Journal created, and never contains either input path or any byte drawn from the
project; the two temporary files are removed before the comparison returns, whether it ends in a successful run,
a size cap, a timeout, a start failure or a non-0/1 exit status.

**Validates: Requirements 20.2, 20.4**

### Property 39: Summarize groups by the outermost package-output tree and preserves counts

For any Permit's Package_Output_Names and any set of Diff_Items: every item whose path's canonical form has a
package-output name as some leading component's exact canonical form is replaced by one Summary_Line for the
shortest (outermost) such leading run, carrying the counts of `added`, `removed`, `renamed` and all other kinds
among exactly the items assigned to it; a tree all of whose items would count as none (because the underlying
entries are all Net_Zero) produces no Summary_Line; every item and Summary_Line together are ordered by ascending
byte order of path; and with Summarize_Mode off, every item is returned individually.

**Validates: Requirements 21.1, 21.2, 21.3, 21.4, 21.5, 21.6, 21.10**

## Error Handling

### Sentinel errors and wrapping

| Package | Sentinel | Raised when |
| --- | --- | --- |
| quota | `ErrFull` | `Take` would spend more than `Remaining` (2.5); never for `Take(n<0)` (2.6) |
| audit | `fs.ErrExist` (wrapped) | `Create` finds an entry already at the path (4.3) |
| audit | `ErrFull` | `Append` while `Log_Size >= Log_Limit` (8.4) |
| audit | `ErrClosed` | `Append` or a second `Close` on a closed `Log` (6.5, 6.6) |
| audit | `ErrCorrupt` | any `Verify` defect (9.5–9.11, 10.2, 10.3) |
| journal | `fs.ErrNotExist` (wrapped) | `BeforeModify`/`BeforeRemove` of a missing entry (13.5), `Created` of a missing entry (15.2) |
| journal | `ErrUnsupportedType` | a hook meets a FIFO, socket or device (13.4) |
| journal | `quota.ErrFull` (wrapped) | the Pre_Image_Budget refuses a take (13.6) |
| journal | `ErrPreImage` | `Rollback` finds a named Pre_Image missing or the wrong size (17.11) |
| journal | `ErrUndoLog` | `Open` or `Rollback` finds a line that will not strictly decode (11.5, 18.1's per-line case) |
| journal | `ErrClosed` | any method on a closed `Journal` (16.5) |
| journal | `capfs.ErrSymlink` / `capfs.ErrEscapes` (wrapped) | a hook or `Rollback` step is refused by the Capfs_Root (16.6, 17.10) |

Every error that wraps an OS error, a `capfs` error or a `quota` error uses `%w`, so `errors.Is` keeps working
through the Journal's own wrapping (Requirement 16 criterion 6; steering Go conventions).

### Design rules for error construction

- **Fail closed.** A log write or fsync failure latches the `Journal` and the `Log`: every later mutating call
  returns an error without touching state (Requirements 6.6, 16.8). `Rollback` on a latched `Journal` still runs
  (Requirement 16.3), because a latch that also blocked `Rollback` would make a damaged log unrecoverable.
- **Partial work is never left behind.** Every hook and every `Rollback` step that creates a Pre_Image or opens a
  temporary file removes it on any later failure in the same call (Requirements 13.7, 13.8, 14.6, 20.4). A test
  that forces each numbered failure point confirms the removal, matching the capfs convention of asserting the
  unchanged state alongside the error.
- **No secret or path leakage in diagnostics.** `Verify`'s error states a line number and a defect kind only
  (Requirement 9.12). `Rollback`'s joined per-step error states a line number, the record kind and the operation
  that failed, wrapping the cause; the path itself is guest-chosen, so `cmd/airlock` is the one that calls
  `proto.Sanitize` before printing it, matching how `policy` leaves path echoing to its callers. Audit `Detail` and
  `Path` fields are stored exactly as the caller passed them: the Journal and `cmd/airlock` decide what a caller
  passes in, not `audit`.
- **Precedence inside one call.** Inside a hook, the closed check and the failure latch are checked before the
  state-skip check (Requirement 16's criteria sit above the per-type logic of Requirement 13), so a closed or
  latched `Journal` never reaches a real filesystem operation.
- **Resource safety on every exit.** `Create`, `Append` and every hook close every descriptor they opened, on
  success and on every error path. `Close` on `audit.Log` and `journal.Journal` always closes the descriptor even
  when the preceding `Sync` failed (Requirements 6.4, 16.4), joining the two errors with `errors.Join` so neither
  is lost.
- **The two "no sentinel exists" cases get a new one.** `ErrPreImage` and `ErrUndoLog` name conditions
  Requirement 17.11 and Requirement 11.5/18.1 describe only in prose. Both are additions beyond the requirements'
  glossary, confirmed as Decision D-5.

## Testing Strategy

### Dual approach

- **Property tests (`pgregory.net/rapid` v1.3.0)** implement the 39 correctness properties above, one `rapid`
  property per test, each run with a minimum of 100 iterations in CI and `-rapid.checks=1000` for the dedicated
  property run (steering: `go test ./internal/quota -rapid.checks=1000`, extended here to `./internal/audit` and
  `./internal/journal`). Each test is tagged `// Feature: quota-audit-journal, Property N: <text>` immediately
  above the test function, matching the capfs/policy convention. `rapid` is the project's pinned property library;
  no property machinery is written from scratch. Properties 28 through 35 share one generator-driven operation
  sequence (see "Generators" below), so a single `rapid.T.Repeat` state machine drives most of the Journal's
  Testing_Strategy weight.
- **Unit / table tests** cover the concrete, non-universal scenarios the prework marked `example` or `edge-case`:
  the `Create` flag/mode assertions, the `Close`-twice and `Append`-after-`Close` scenarios, the `SetLimit`
  boundary values, the `Open` directory-mode table, the size-cap and timeout behavior of the diff-tool runner, and
  the worked `node_modules`/`vendor`/`.venv` summarize example from Requirement 21.7.
- **Fuzz targets** `FuzzAuditVerify` (Requirement 10.7) seeded from valid logs, truncations, and the mutation
  shapes of Property 12, under `internal/audit/testdata/fuzz/FuzzAuditVerify/`; and `FuzzUndoDecode`
  (Requirement 12.8) seeded from every undoRecord shape in the schema table, under
  `internal/journal/testdata/fuzz/FuzzUndoDecode/`. Both assert only "returns an error or a result, never panics,"
  matching the capfs/policy fuzz convention; a found failure is committed to the corpus.

### Generators

- **Budget generator**: limits and `Take` sequences drawn as in Property 1, with sizes biased toward 0, 1,
  `Remaining`, `Remaining+1` and `math.MaxInt64`/`math.MinInt64`, so the boundaries of Requirement 2 are reached
  on every run, not only in the statistical middle (matching the capfs path-argument generator's bias toward its
  own boundaries).
- **Record generator**: arbitrary `Phase`, `Op`, `Path`, `Decision` and `Detail` strings, weighted toward the five
  named decisions, empty strings, strings with `\n`/`\r`/NUL/`"`/`\`, and strings that are not valid UTF-8 (used
  only by properties that do not assert a round trip), so Properties 7 and 9 exercise exactly the adversarial
  shapes the requirements name.
- **Operation-sequence generator** (`journal`, shared by Properties 24 and 28 through 35): a `rapid.T.Repeat` state
  machine over a small named set of entries in a generated starting tree (files with random byte content up to a
  few KiB, directories, symlinks with in-tree and `..`-using-but-contained targets). Each step is one of: write,
  truncate, chmod, create, remove, rename, or rename-over, run first through the matching journal hook and then
  through the Capfs_Root, mirroring how `p9fs` will call them. The generator also tracks the model tree in memory
  so the property can compare it against both the live Capfs_Root (for Property 33's baseline) and the
  post-`Rollback` tree (for Property 28), the same two-models pattern the capfs chaos test uses for its root.
- **Corruption generator** (`audit`, Property 12): takes a valid log built by the Record generator and applies one
  of the five corruption kinds (byte flip, line delete, line swap, line duplicate, non-canonical re-render) at a
  `rapid`-chosen line index, so the property reaches corruption at the first line, the last complete line and an
  interior line with roughly equal weight.
- **Permit generator** (`journal`, Property 39): reuses `internal/policy`'s existing permit generator (unexported
  helpers in its test files are not importable, so this spec's test builds a small local generator of 1 to 5
  package-output names, including names that are prefixes or suffixes of each other, e.g. `vendor` and
  `vendor2`) crossed with a Diff_Item set whose paths are placed inside, outside, and nested across those trees.

### Mutation discipline (Requirement 23)

- Each of the three packages gets its own `Security_Rule_Register` in a `mutation_register_test.go`, in the exact
  shape `internal/capfs/mutation_register_test.go` already defines: unique lower-case-hyphen ids, the criteria
  each entry covers, the catching test names, and one (file, old text, new text) mutation that still builds. Every
  `IF`-led criterion in this document's register table is covered by an entry or a one-sentence exclusion.
  Candidate entries include: the fsync-skip check of Property 9 (`Decision != "allow"` inverted to `==`), the
  `O_EXCL` flag of `Create` and of a Pre_Image, the never-recursive-remove rule of Property 28, the permission
  override of Property 29, the latch check of Property 26, the Diff_Tool argument list of Property 38, and the
  byte-for-byte comparison of Property 12's canonical-rendering check.
- `scripts/kiro-mutation-check.py --package internal/quota --package internal/audit --package internal/journal`
  is the Mutation_Command for this spec (Requirement 23.8); the script's own default package list is unchanged,
  since changing it is explicitly out of scope.
- Every denial-style test asserts the specific sentinel via `errors.Is`, not just a non-nil error, and asserts the
  audit/journal/project state is unchanged except as the criterion states (Requirement 23.5), following the same
  discipline the capfs and policy Test_Suites already use.

### Hygiene and isolation

- Each of the three packages gets a `TestMain` identical in behavior to `internal/capfs/main_test.go`: it aborts
  before any test runs if `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an existing path (Requirement
  23.3), and every test that touches files sets those three variables to `t.TempDir()` subpaths for itself only
  (Requirement 23.4).
- Every file, pre-image, undo log and audit log a test writes lives under `t.TempDir()`. No test resolves a real
  Keychain item, reads the real home directory or state directory, or calls `/usr/bin/security` (Requirement
  23.10).
- Target command: `go test -race -count=1 ./internal/quota ./internal/audit ./internal/journal` passes under
  `DEVELOPER_DIR=/Library/Developer/CommandLineTools`, together with the unchanged `go test -race -count=1
  ./internal/policy ./internal/capfs` (Requirement 23.1, 23.2). `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet
  ./internal/audit ./internal/quota ./internal/journal` is not required by the requirements (the journal's
  `darwin`-tagged files are host-only), but `undo.go`, `state.go` and `summary.go` are vetted on `linux` too,
  since nothing in them needs `capfs`.

### Why property-based testing fits here

`quota` is a pure function of its calls; `audit`'s encode/hash/verify chain is a textbook round-trip-and-tamper
target; and `journal`'s hooks, `Rollback` and `Diff` are three views of one state machine (apply an operation
through a hook, then either reverse every operation or compare against the first state) with a large, naturally
generated input space (arbitrary trees, arbitrary operation sequences, arbitrary byte content, hostile path
strings). These are exactly the invariants, round trips and model-based checks PBT is for. Nothing here is IaC,
UI or simple CRUD, so no section is replaced by snapshot or schema testing. The parts that are not covered by a
property — fixed syscall flags, directory-mode tables, the diff-tool's exact argument list, size/time caps right
at their boundary — are deliberately left to table and example tests, matching the prework's `example`/`edge-case`
classifications.
