# Implementation Plan: quota-audit-journal

## Overview

This plan builds step 3 of the build order in `.kiro/steering/structure.md`: `internal/quota` (layer 1), then
`internal/audit` (layer 1), then `internal/journal` (layer 2), in that order, and ends with a full verification run.
Each task adds code and its tests together, so every rule is checked as soon as it exists. The mutation-register
entries required by Requirement 23.7 are written at the end of each package, once the tests they name exist. All code
is Go. `internal/policy`, `internal/capfs`, `go.mod`, `go.sum` and the hook scripts are not changed.

Conventions for every task:

- Run every `go` command with `DEVELOPER_DIR=/Library/Developer/CommandLineTools` set.
- Add no Go module. The three packages use the standard library, `golang.org/x/sys/unix` (journal only) and
  `pgregory.net/rapid` (tests). `go.mod` and `go.sum` stay byte-identical (Requirement 1.5).
- Do not modify files of `internal/policy`, `internal/capfs` or `scripts/` (Requirements 23.2 and the out-of-scope
  note on the mutation script's default package list).
- Build tags: `quota` and `audit` files carry none. In `journal`, every file that imports `internal/capfs` carries
  `//go:build darwin`, and so does every test file that uses `Journal`, `capfs` or any symbol from a tagged file.
  `undo.go`, `state.go`, `summary.go` and their tests carry no tag, so `GOOS=linux go vet` works on them.
- Every `os` file call on the audit log path, the Session_Dir or a path inside it carries
  `// airlock:allow-host-fs <reason>` on the same line or the line above, including calls the Confinement_Check
  pattern misses (`os.CreateTemp`, `os.Truncate`). No project path is ever passed to `os`, `syscall` or `unix`. No
  `filepath.EvalSymlinks`, `filepath.Walk`, `filepath.WalkDir` or bare `O_NOFOLLOW`.
- Errors that wrap a cause use `%w`. Tests assert the exact sentinel with `errors.Is`, and every test of an `IF`
  criterion also asserts that the audit file, the Undo_Log, the Pre_Image_Dir and the project tree are unchanged
  except as the criterion states (Requirement 23.5).
- Each package gets a `TestMain` that exits non-zero when `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an
  existing path, as `internal/capfs/main_test.go` does, and an `isolateEnv(t)` helper that every file-touching test
  calls. Tests write only under `t.TempDir()`. Inside a `rapid` property body, make each check's fixture a fresh
  subdirectory of the outer `t.TempDir()` with `os.MkdirTemp`, because `rapid.T` has no `TempDir`.
- Each `rapid` property is one test function tagged `// Feature: quota-audit-journal, Property N: <text>` directly
  above it. A property that depends on reaching a case counts occurrences across the run and fails on zero. Tests
  must not call `t.Parallel`, because `isolateEnv` uses `t.Setenv` and some tests change the process umask.
- Journal tests use a real `*capfs.Root` opened on a `t.TempDir()` directory and never a fake (Requirement 22.6).
  Fixture building and tree snapshots in tests may use `os` directly.
- A test that could block on a FIFO runs the call in a goroutine and fails after 2 seconds, so a mutant that opens
  the FIFO fails the test and does not hang it (Requirement 23.6).
- Names in generated trees use a small lower-case ASCII alphabet, because APFS is case-insensitive (Decision D-13).

## Tasks

- [x] 1. `internal/quota`: the lock-free byte budget
  - [x] 1.1 Implement `internal/quota/quota.go`
    - `ErrFull` (the bare sentinel returned by value on an over-budget take) and an unexported `errNegative` that does
      not wrap `ErrFull`
    - `type Budget struct{ remaining atomic.Int64 }`; `New(limit)` returns nil for `limit <= 0`, else a Budget holding
      exactly `limit`; `Remaining() (n int64, limited bool)` (nil gives `0, false`)
    - `Take(n)`: `n < 0` returns `errNegative` first, for every receiver including nil; a nil Budget then returns nil;
      otherwise a compare-and-swap loop that returns `ErrFull` when `n > cur` and spends nothing
    - Doc comment states that a nil `*Budget` is unlimited, that the zero `Budget{}` is exhausted and grants only
      `Take(0)` (Decision D-4), and that there is no refund (Decision D-6)
    - Import only `errors` and `sync/atomic`; no build constraint; no mutex
    - _Requirements: 1.1, 1.4, 1.6, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 3.1, 3.4_
  - [x] 1.2 Create the quota test scaffolding in `internal/quota/main_test.go` and `internal/quota/purity_test.go`
    - `TestMain` and `isolateEnv` as described in the conventions
    - Purity test: parse every `.go` file in the directory with `go/parser`, tests included, build constraints
      ignored. Fail on any import that begins with the module path (read from `go.mod` at test time); fail on zero
      files; fail when a non-test file imports anything outside the standard library; fail when a non-test file
      carries a `//go:build` line; fail on any import of `sync` (blank and renamed imports count) or any use of
      `sync.Mutex`, `sync.RWMutex` or `sync.Once` in a non-test file
    - _Requirements: 1.1, 1.4, 1.6, 3.1, 23.3_
  - [x] 1.3 Write quota unit tests in `internal/quota/quota_test.go`
    - `New`: limits 1, `math.MaxInt64` (Remaining equals the limit), 0, -1 and `math.MinInt64` (nil, unlimited)
    - `Take`: `n == Remaining` (Remaining becomes 0), `n == 0` on a limited and an exhausted Budget, `n` equal to
      `math.MaxInt64` on nil and on `New(0)`, and the zero `Budget{}` granting only `Take(0)`
    - `Take(Remaining+1)` returns an error with `errors.Is(err, ErrFull)` and leaves Remaining unchanged
    - `Take(-1)` and `Take(math.MinInt64)` on nil, on an unlimited Budget and on a limited Budget return a non-nil
      error with `errors.Is(err, ErrFull)` false and leave Remaining unchanged
    - `Remaining` of nil is `0, false`
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6, 3.4, 23.5_
  - [x] 1.4 Write property test for the sequential model in `internal/quota/prop_sequential_test.go`
    - **Property 1: Budget matches a sequential running sum** (limits 1 to 1,000,000; sizes 0 to 2,000,000 biased
      toward 0, 1, `Remaining`, `Remaining+1`; compare each result and each `Remaining` with a running-sum model)
    - **Validates: Requirements 2.1, 2.2, 2.4, 2.5, 2.7**
  - [x] 1.5 Write property test for unlimited budgets in `internal/quota/prop_unlimited_test.go`
    - **Property 2: Unlimited budgets never refuse a non-negative take** (nil and `New(<=0)`; sizes 0 to
      `math.MaxInt64`; sequential, then 1 to 16 goroutines at once under `-race`)
    - **Validates: Requirements 2.2, 2.3, 3.4**
  - [x] 1.6 Write property test for negative takes in `internal/quota/prop_negative_test.go`
    - **Property 3: A negative take always fails without spending** (nil, unlimited and limited receivers; `n` from
      `math.MinInt64` to -1)
    - **Validates: Requirements 2.6**
  - [x] 1.7 Write property test for concurrent takes in `internal/quota/prop_concurrent_test.go`
    - **Property 4: Concurrent takes on a limited budget never exceed the limit** (limit 1 to 1,000; 1 to `L+5`
      goroutines each calling `Take(1)`, started together behind a barrier; exactly `min(goroutines, L)` successes and
      every other call `ErrFull`; `Remaining` never negative)
    - **Validates: Requirements 3.2, 3.3**
  - [x] 1.8 Write the quota Security_Rule_Register in `internal/quota/mutation_register_test.go`
    - Same structure, JSON export format and two tests as `internal/capfs/mutation_register_test.go`:
      `TestSecurityRuleRegister` (ids unique, every named test exists in this package's `_test.go` files, each old text
      occurs exactly once in its non-test file, the criteria below are all accounted for) and
      `TestSecurityRuleRegisterExport` (writes JSON to `-register.out`, does nothing when the flag is empty). The
      package string is `internal/quota`. The required set is exactly Requirement 23.7 for this package
    - Entries, each with one mutation that still builds: 2.5 (the over-budget check loosened, so an over-budget take
      spends or succeeds); 2.6 (the negative check loosened or moved below the nil check); 3.1 (add a blank import of
      `sync` next to `sync/atomic`, caught by the purity test); 3.2 (replace the compare-and-swap with a load and a
      store, caught by Property 4 under `-race`). Name the focused unit test first and the property second
    - _Requirements: 2.5, 2.6, 3.1, 3.2, 23.6, 23.7_

- [x] 2. Checkpoint: build-order step 3, part 1 (`quota`) passes
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/quota` and
    `go test ./internal/quota -rapid.checks=1000`; `gofmt -l internal` prints nothing; `go vet ./internal/quota`;
    `python3 scripts/kiro-layering-check.py` is silent
  - An over-budget `Take` fails without spending

- [x] 3. `internal/audit`: encoder, log creation, append, close
  - [x] 3.1 Implement the single encoder in `internal/audit/encode.go`
    - `Genesis = "airlock-audit-v1"`, `LineCap = 1 << 20`, the five `Decision*` constants, and `Record` with the nine
      fields, tags and field order of the design (`seq time phase op path decision detail prev hash`), no `omitempty`
    - `encodeBody(Record)` (the Record without `Hash`, via `json.Encoder` with `SetEscapeHTML(false)`, trailing `\n`
      trimmed), `encodeLine(Record)` (Hash included, ends in exactly one `\n`) and `chainHash(prev, body)` (lower-case
      hex SHA-256 of `prev` followed by `body`). `Append` and `Verify` both call only these three functions
    - Imports only the standard library; no build constraint
    - _Requirements: 1.2, 1.4, 1.6, 5.4, 5.6, 5.7, 5.8_
  - [x] 3.2 Implement the log in `internal/audit/audit.go`
    - `ErrFull`, `ErrClosed`; an unexported `logFile` interface (`Write`, `Sync`, `Close`) and an unexported
      `newLog(logFile, size)` so tests can count calls and inject failures. `Create` is the only exported constructor
    - `Create(path)`: one `os.OpenFile(path, O_WRONLY|O_CREATE|O_EXCL|O_APPEND, 0o600)` with the
      `airlock:allow-host-fs` marker, no `Stat` or `Lstat` before it. On failure return a nil `*Log` and an error
      wrapping the OS error with `%w`, and hold no descriptor
    - `Append`, under one mutex, in the design's order: closed then failed checks; `ErrFull` when
      `limit > 0 && size >= limit` with no write, no sync and no state change; assign `Seq`, `Prev` (`Genesis` for the
      first) and `Time.UTC()`; encode, hash, encode again; an encoding error or a line over `LineCap` returns an error
      with no write and no state change; one `Write`; a write error latches `failed` and wraps the cause; advance
      `seq`, `prev`, `size`; `Sync` exactly when `Decision != DecisionAllow`, and a sync error latches `failed`
    - `SetLimit(n)` sets the limit for `n > 0` and removes it for `n <= 0`
    - `Close`: mark closed, `Sync`, close the descriptor even when `Sync` failed, return `errors.Join` of the two; a
      second `Close` returns `ErrClosed` and closes nothing
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.7, 5.1, 5.2, 5.3, 5.5, 5.8, 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 7.1, 7.2, 7.3, 8.1, 8.2, 8.3, 8.4, 22.2_
  - [x] 3.3 Create the audit test scaffolding in `internal/audit/main_test.go`, `internal/audit/purity_test.go` and `internal/audit/gen_records_test.go`
    - `TestMain` and `isolateEnv`
    - Purity test as in task 1.2 for the audit package (no module imports in any file, standard library only in
      non-test files, no build constraint, no `filepath.EvalSymlinks`, `filepath.Walk`, `filepath.WalkDir` or bare
      `O_NOFOLLOW`, and every `os.` file call in a non-test file has the marker on its line or the line above)
    - `memFile`: a `logFile` fake that records every write, counts `Sync` and `Close` calls, and fails the Nth
      write, sync or close on request
    - Record generator weighted toward the five named decisions, `Allow` and `ALLOW` and the empty string, and strings
      with `\n`, `\r`, NUL, `"`, `\` and (behind a flag) bytes that are not valid UTF-8; and a helper that builds a
      valid log file under a given directory through `Create` and `Append`
    - _Requirements: 1.2, 1.4, 1.6, 22.2, 22.3, 23.3, 23.10_
  - [x] 3.4 Write encoder unit tests in `internal/audit/encode_test.go`
    - For fixed and generated records, the line equals the body with `,"hash":"<64 hex>"}` in place of the closing
      brace, followed by one `\n` (so a field added to one struct and not the other fails); `Hash` is lower-case hex of
      SHA-256 over `Prev` followed by the body; `<`, `>` and `&` are not escaped; all nine keys are always present
    - _Requirements: 5.4, 5.6, 5.7_
  - [x] 3.5 Write `Create` tests in `internal/audit/create_test.go`
    - Flags and mode: the new file is a regular file of size 0 with mode `0600` under umask 022 and under umask 077
      (restore the umask on every path)
    - An existing regular file, directory, symlink to an existing file and symlink to a missing target each give a
      nil Log and `errors.Is(err, fs.ErrExist)`; the entry is unchanged in type, bytes and mode, and nothing is
      created at a dangling symlink's target
    - A missing parent directory gives a nil Log, an error wrapping `fs.ErrNotExist`, and no leaked descriptor (count
      `/dev/fd` entries before and after)
    - Source check: parse `Create` with `go/ast` and fail if it calls `os.Stat` or `os.Lstat`, or calls `os.OpenFile`
      more than once (the decision is in the single open call)
    - _Requirements: 4.1, 4.2, 4.3, 4.4, 4.5, 4.7, 23.5_
  - [x] 3.6 Write append, close, limit and fsync tests in `internal/audit/append_test.go`
    - `Seq` 1 then +1 and a caller-set `Seq` ignored; first `Prev` is `Genesis`, later `Prev` is the previous `Hash`
    - One `Write` call per `Append` (via `memFile`); a line of exactly `LineCap` bytes is written, one byte more is
      refused with no write and the next record gets the `Seq` and `Prev` the refused one would have had
    - A write failure and a sync failure each return an error wrapping the cause, and every later `Append` returns an
      error with no write; `Close` syncs and closes, a failed sync still closes the descriptor and the error wraps the
      sync error, a second `Close` and an `Append` after `Close` return `ErrClosed` and write nothing
    - Fsync table over `allow`, `Allow`, `ALLOW`, ` allow`, the empty string, `deny`, `canary`, `hidden`,
      `journal-error` and `other`: only exact `allow` skips the sync; 1,000 `allow` appends make no sync call
    - `SetLimit` with 1, a large value, 0, -1 and `math.MinInt64`; a record that crosses the limit is written whole;
      at `size >= limit` `Append` returns `ErrFull` with no write, no sync, and unchanged file, `Seq` and `Prev`
    - A `Detail` holding a key-shaped string is stored verbatim; the fixture carries
      `airlock:allow-secret fake fixture proving audit stores caller text unchanged`
    - _Requirements: 5.1, 5.2, 5.3, 5.5, 5.8, 6.2, 6.3, 6.4, 6.5, 6.6, 7.1, 7.2, 7.3, 7.4, 8.1, 8.2, 8.3, 8.4, 23.5, 23.9_
  - [x] 3.7 Write property test for exclusive creation in `internal/audit/prop_create_exclusive_test.go`
    - **Property 5: Create is exclusive** (entry kinds: regular file, directory, symlink to an existing target, symlink
      to a missing target; then 2 to 16 goroutines creating one new path behind a barrier, exactly one non-nil Log)
    - **Validates: Requirements 4.3, 4.6, 4.7**
  - [x] 3.8 Write property test for the hash chain in `internal/audit/prop_chain_test.go`
    - **Property 6: Append builds a correct hash chain** (single goroutine and 2 to 8 concurrent goroutines; the
      checker re-parses the file and recomputes every hash itself and does not call `Verify`)
    - **Validates: Requirements 5.1, 5.3, 5.4, 6.1**
  - [x] 3.9 Write property test for line framing in `internal/audit/prop_newline_test.go`
    - **Property 7: An audit line always has exactly one trailing newline** (includes invalid UTF-8 fields)
    - **Validates: Requirements 5.6**
  - [x] 3.10 Write property test for the append round trip in `internal/audit/prop_roundtrip_test.go`
    - **Property 8: Audit append round trip** (valid UTF-8 fields; `Time` compared with `Time.Equal`)
    - **Validates: Requirements 5.7**
  - [x] 3.11 Write property test for the fsync rule in `internal/audit/prop_fsync_test.go`
    - **Property 9: Fsync happens exactly for a non-allow decision** (decision strings drawn from the named values,
      near-misses of `allow`, and arbitrary strings; counted through `memFile`)
    - **Validates: Requirements 7.1, 7.2, 7.3**

- [x] 4. `internal/audit`: `Verify`, torn tails and the size limit
  - [x] 4.1 Implement `internal/audit/verify.go`
    - `ErrCorrupt`; `Verify(path)` opens the file read-only (marker on the `os.Open`), calls `verifyReader`, closes
      it, and never writes. Open and read errors wrap the OS error with `%w` and do not wrap `ErrCorrupt`
    - `verifyReader(io.Reader, *verifyStats)`: `bufio.Reader.ReadSlice('\n')` into one reusable buffer, so it holds at
      most the line being checked, one line of look-ahead and the read buffer. A line longer than `LineCap` is a defect
      at once and reading of that line stops. A final line with no `\n` is the Torn_Tail: it is not decoded and not
      counted, and it must be at most `LineCap` bytes. Each complete line is decoded into a `Record` (error:
      malformed JSON), re-encoded with `encodeLine` and compared byte for byte (error: non-canonical encoding), then
      checked for `Seq` (1, then +1, never past `math.MaxUint64`), `Prev` (`Genesis`, then the previous `Hash`) and
      `Hash`. Returns `(records, tornTail, err)`
    - Every defect is `fmt.Errorf("audit: verify: line %d: %w: %s", n, ErrCorrupt, kind)` with `kind` one of a fixed
      set of strings. No field content and no raw bytes enter any message
    - `verifyStats` records the largest number of line and buffer bytes held, for the memory test
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6, 9.7, 9.8, 9.9, 9.10, 9.11, 9.12, 10.1, 10.2, 10.3, 10.5, 10.6, 10.8, 10.9, 22.2_
  - [x] 4.2 Write the corruption generator in `internal/audit/gen_corrupt_test.go`
    - Builds a valid log of 1 to 50 records through `Create` and `Append`, returns the file bytes split into lines,
      and applies one corruption chosen by `rapid`: byte flip at any position except the last line's `\n`, delete a
      complete line other than the last, swap two distinct lines, repeat a line immediately after itself, or re-render
      one line non-canonically (different key order, added white space, an added or duplicated field, a different
      number or time format) while keeping it valid JSON that decodes to the same Record
    - The corrupted line index is drawn so the first line, the last complete line and interior lines are all reached
    - _Requirements: 9.13, 9.14, 9.15, 23.4_
  - [x] 4.3 Write `Verify` unit tests in `internal/audit/verify_test.go`
    - A valid log gives `(n, false, nil)`; an empty file gives `(0, false, nil)`; a missing file and an unreadable
      file give an error wrapping the OS error and not `ErrCorrupt`; the file's bytes, size and mode are unchanged
    - One row per defect, each asserting `errors.Is(err, ErrCorrupt)`: invalid JSON, a JSON value that is not an
      object (`[]`, `null`, `1`, `"x"`), bytes after the object, an unknown field, a duplicate key, a different key
      order, added white space, `seq` written as `1.0` or `1e0`, a first `Seq` other than 1, a first `Prev` other than
      `Genesis`, a `Seq` gap, a `Prev` that is not the previous `Hash`, a wrong `Hash`
    - A line over `LineCap` is a defect and reading stops: feed a reader that counts bytes and fail if it is read past
      `LineCap` plus one read buffer; a Torn_Tail over `LineCap` is an error; a complete defective line before a
      Torn_Tail is an error
    - The error text states the 1-based line number and a fixed kind and contains none of a distinctive marker placed
      in a record field
    - A final line with no `\n` after valid lines gives the count of complete lines, `tornTail` true, nil error, and
      the tail is neither counted nor decoded (including a tail that is garbage)
    - _Requirements: 9.1, 9.2, 9.3, 9.4, 9.5, 9.6, 9.7, 9.8, 9.9, 9.10, 9.11, 9.12, 10.1, 10.2, 10.3, 10.8, 10.9, 23.5_
  - [x] 4.4 Write property test for the size limit in `internal/audit/prop_limit_test.go`
    - **Property 10: The size limit is enforced exactly at the boundary** (limits 1 to 100,000; append until the first
      `ErrFull`; check each call against the size just before it; then `Verify` gives no torn tail, a count equal to the
      successful appends, and `size < limit + LineCap`; fails if no run reached `ErrFull`)
    - **Validates: Requirements 8.3, 8.4, 8.5**
  - [x] 4.5 Write property test for accepting valid logs in `internal/audit/prop_verify_accepts_test.go`
    - **Property 11: Verify accepts every log Append produces** (also compares the file's bytes, size and mode before
      and after)
    - **Validates: Requirements 9.1, 9.4**
  - [x] 4.6 Write property test for tamper detection in `internal/audit/prop_verify_tamper_test.go`
    - **Property 12: Verify detects every tamper to a valid log** (uses the task 4.2 generator; every corruption kind
      makes `Verify` return an error; fails if any kind was never generated)
    - **Validates: Requirements 9.6, 9.8, 9.9, 9.10, 9.13, 9.14, 9.15**
  - [x] 4.7 Write property test for error text in `internal/audit/prop_verify_errtext_test.go`
    - **Property 13: Verify error text never carries log content** (inject secret-looking field content into one
      record, then break the chain; the error names a line number and fixed kind and contains none of the content or
      raw line bytes)
    - **Validates: Requirements 9.12**
  - [x] 4.8 Write property test for truncation in `internal/audit/prop_verify_truncate_test.go`
    - **Property 14: Verify handles every truncation of a valid log exactly** (0 to 50 records; every offset from 0 to
      the file size; also a tail longer than `LineCap`)
    - **Validates: Requirements 10.1, 10.3, 10.4, 10.6, 10.8, 10.9**
  - [x] 4.9 Write property test for bounded memory in `internal/audit/prop_verify_memory_test.go`
    - **Property 15: Verify memory use does not grow with the log** (the same record repeated from 1 to 1,000,000
      times through `verifyReader` over a generating reader, so no file is needed; `verifyStats` peak is the same for
      every count and at most `LineCap` plus the read buffer)
    - **Validates: Requirements 10.5**
  - [x] 4.10 Write `FuzzAuditVerify` in `internal/audit/fuzz_verify_test.go` with its seed corpus
    - Feeds bytes to `verifyReader`. Checks no panic; the count never exceeds the number of `\n` bytes; `tornTail` is
      true only when the input does not end in `\n`; a nil error on an input implies the same result when the input is
      verified again
    - Seeds in Go corpus format under `internal/audit/testdata/fuzz/FuzzAuditVerify/`: an empty input, one valid
      line, a valid log of three records, each truncation shape, one seed per defect kind of task 4.3, and a line of
      `LineCap+1` bytes
    - _Requirements: 10.7_
  - [x] 4.11 Write the audit Security_Rule_Register in `internal/audit/mutation_register_test.go`
    - Same structure and two tests as task 1.8; package string `internal/audit`. The required set is exactly
      Requirement 23.7 for this package: 4.1, 4.3, 5.2, 5.3, 5.4, 5.8, 6.2, 7.1, 7.2, 7.3, 8.4, 9.5 to 9.11, 10.1, 10.8
    - One entry per criterion, each with a mutation that still builds, for example: 4.1 (mode `0o600` to `0o644`);
      4.3 (drop `os.O_EXCL`); 5.2 (first `Prev` not `Genesis`); 5.3 (`Prev` not the previous `Hash`); 5.4 (hash
      computed without `Prev`); 5.8 (line cap check moved one byte); 6.2 (the `failed` check removed); 7.1 (always
      sync); 7.2 and 7.3 (sync only for `deny`); 8.4 (`size >= limit` to `size > limit`); 9.5 (decode error ignored);
      9.6 (canonical comparison removed); 9.7 (first `Seq` and `Prev` check removed); 9.8, 9.9, 9.10 (the `Seq`, `Prev`
      and `Hash` checks removed one by one); 9.11 (the line cap check removed); 10.1 (checks skipped for lines before
      a Torn_Tail); 10.8 (the Torn_Tail counted). Name the focused unit test first and a property second, so each
      entry finishes inside the mutation script's 300 s limit
    - _Requirements: 4.1, 4.3, 5.2, 5.3, 5.4, 5.8, 6.2, 7.1, 7.2, 7.3, 8.4, 9.5, 9.6, 9.7, 9.8, 9.9, 9.10, 9.11, 10.1, 10.8, 23.6, 23.7_

- [x] 5. Checkpoint: build-order step 3, part 2 (`audit`) passes
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/quota ./internal/audit` and
    `go test ./internal/audit -rapid.checks=1000`; `go test -fuzz=FuzzAuditVerify -fuzztime=30s ./internal/audit`
  - `gofmt -l internal` prints nothing; `python3 scripts/kiro-layering-check.py` and
    `python3 scripts/kiro-confinement-check.py` are silent
  - A tampered or deleted record is detected and a torn tail is tolerated

- [x] 6. `internal/journal`: undo-record format and the entry-state trie
  - [x] 6.1 Implement the undo record in `internal/journal/undo.go`
    - Kinds `modify`, `remove`, `create`, `rename`; entry types `file`, `dir`, `symlink`. `undoRecord` with `Kind`,
      `Path`, `Type`, `Mode *uint32`, `Size *uint64`, `Pre *uint64`, `Target`, `From`, `To` and the lower-case JSON
      keys of the design, so a missing key and a zero value stay different and a negative number fails to decode
    - `encodeUndo(rec)` validates the record against the per-kind and per-type table of the design (required keys,
      allowed keys), returns an error for a string that is not valid UTF-8 (Decision D-3) and writes nothing, and
      otherwise returns one JSON object followed by exactly one `\n`
    - `decodeUndo(line)` is strict: `DisallowUnknownFields`, no bytes after the object, unknown `kind` or `type`, a
      missing required key, a key the (kind, type) does not allow, an empty `path`, `target`, `from` or `to`, and
      `pre` below 1 are all errors wrapping an unexported decode error that callers map to `ErrUndoLog`
    - `preName(n uint64) string` returns the number as `%06d` and is the only way a Pre_Image name is built, so no part
      of a name comes from guest text
    - No import of `internal/capfs`; no build constraint
    - _Requirements: 1.3, 1.4, 11.5, 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 12.7_
  - [x] 6.2 Implement the entry-state trie in `internal/journal/state.go`
    - `entryState` (`stateNone` zero, `stateSaved`, `stateCreated`), `stateNode{st, kids map[string]*stateNode}` and
      `stateTree` with `get(path)`, `set(path, st)`, `drop(path)` (the node and everything below) and
      `move(src, dst)` (detach `src`, drop `dst`, attach the detached subtree at `dst`; a no-op when `src` has no
      node, but `dst` is still dropped). Paths are split on `/`
    - No import of `internal/capfs`; no build constraint
    - _Requirements: 11.9, 14.4, 15.4_
  - [x] 6.3 Create the journal test scaffolding in `internal/journal/main_test.go` and `internal/journal/purity_test.go`
    - `TestMain` and `isolateEnv` (no build tag; neither uses a darwin symbol)
    - Purity test over every `.go` file with `go/parser`: non-test files import, from the module, only
      `internal/capfs`, `internal/quota` and `internal/policy`, and otherwise only the standard library and
      `golang.org/x/sys/unix`; no `.go` file imports a module package outside the three; fail on zero files
    - Build constraints: every file that imports `internal/capfs` has `//go:build darwin`; `undo.go`, `state.go` and
      `summary.go` have none
    - Confinement: no non-test call of a `syscall.` or `unix.` function (types and constants are allowed); no
      `filepath.EvalSymlinks`, `Walk`, `WalkDir` or bare `O_NOFOLLOW`; every non-test `os.` file call has the marker
      on its line or the line above; `os/exec` is imported by `difftool.go` only, and `exec.Command` or
      `exec.CommandContext` there is called with the `diffToolPath` variable whose default is exactly
      `/usr/bin/diff`
    - _Requirements: 1.3, 1.4, 1.6, 22.1, 22.2, 22.3, 22.5, 22.6, 23.3_
  - [x] 6.4 Write undo-record unit tests in `internal/journal/undo_test.go`
    - One row per example in the design's data model; each (kind, type) with and without each required key; each
      disallowed key; unknown kind and type; trailing bytes; empty strings; `pre` of 0; a negative `size` or `mode`
    - Paths holding `\n`, `\r`, NUL, `"` and `\` encode to a line with one `\n`, last; a path with invalid UTF-8
      makes `encodeUndo` return an error and write nothing
    - `preName` returns `000001` for 1 and `1234567` for 1234567 and takes no string argument
    - _Requirements: 11.5, 12.2, 12.3, 12.4, 12.6, 12.7, 23.5_
  - [x] 6.5 Write property test for undo-record round trips in `internal/journal/prop_undo_roundtrip_test.go`
    - **Property 16: Undo record round trip and framing** (valid-record generator for all five shapes; a second
      branch with hostile and invalid UTF-8 strings that checks either one trailing `\n` or an error with no line)
    - **Validates: Requirements 12.5, 12.6**
  - [x] 6.6 Write property test for the undo-record schema in `internal/journal/prop_undo_schema_test.go`
    - **Property 17: Undo record schema is exact per kind and type** (adding one undefined key or omitting one
      required key always fails to decode)
    - **Validates: Requirements 12.2, 12.3, 12.7**
  - [x] 6.7 Write `FuzzUndoDecode` in `internal/journal/fuzz_undo_test.go` with its seed corpus
    - Checks no panic; every accepted input re-encodes to a line that decodes to an equal record
    - Seeds under `internal/journal/testdata/fuzz/FuzzUndoDecode/`: one valid line per row of the schema table, plus
      an unknown key, a missing key, a duplicate key, trailing bytes, an empty object, `null` and a 1 MiB line
    - _Requirements: 12.8_
  - [x] 6.8 Write entry-state trie unit tests in `internal/journal/state_test.go`
    - `get`, `set` and `drop` on nested paths; `drop` removes the node and every descendant and nothing else; `move`
      of a subtree, of a missing source, onto an existing target and onto itself; sibling names that share a prefix
    - _Requirements: 11.9, 14.4, 15.4_

- [x] 7. `internal/journal`: `Open`, the failure latch and the five hooks
  - [x] 7.1 Implement `Journal`, `Open` and `Close` in `internal/journal/journal.go` (`//go:build darwin`)
    - Sentinels `ErrClosed`, `ErrUnsupportedType`, `ErrPreImage`, `ErrUndoLog`; the `Journal` struct of the design with
      one mutex over the undo file, `nextPre`, the state trie, the failure latch and the closed flag; an unexported
      `undoFile` interface (`Write`, `Sync`, `Close`) so tests can count calls and inject failures
    - `Open(root, sessionDir, permit, budget)`: a nil root is an error before any disk access. Validate the
      Session_Dir and `pre/` with `Lstat` before creating or changing anything: a missing Session_Dir is created
      with `MkdirAll(…, 0o700)`; an existing one that is not a plain directory (a symlink counts as not) or that
      grants any permission to group or other is an error and nothing is created or changed; the same for `pre/`
    - Remove `diff-*` regular files left in the Session_Dir; open `undo.jsonl` with `O_RDWR|O_CREATE|O_APPEND` and
      mode `0o600`; decode every complete line strictly (a failure returns `ErrUndoLog` with the file byte-identical);
      when only the final line lacks `\n`, truncate to the end of the last complete line; never truncate a file that
      ends in `\n`; set `nextPre` to one more than the largest six-or-more-digit name in `pre/` or `pre` in a record;
      leave other names in `pre/` alone; start with an empty state trie; never close the Capfs_Root
    - One helper `appendUndo(rec, fsync bool)` that encodes, makes a single `Write` and optionally `Sync`s; any write
      or sync error latches `failed` (wrapping the cause) and every later mutating call returns it
    - `Close`: sync the undo log, close the descriptor, return nil; a second `Close` returns `ErrClosed`; every other
      method on a closed Journal returns an error wrapping `ErrClosed` and changes nothing
    - Package comment states that `Open` takes no lock on the Session_Dir and `cmd/airlock` must exclude a second
      process (Decision D-11)
    - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 11.6, 11.7, 11.8, 11.9, 11.10, 11.11, 12.1, 16.1, 16.2, 16.4, 16.5, 16.8, 22.2_
  - [x] 7.2 Implement the hooks in `internal/journal/hooks.go` (`//go:build darwin`)
    - Every hook starts with lock, closed check, failure-latch check, in that order. Paths go to `capfs` unchanged so
      `capfs` rejects absolute, `..`, empty and NUL paths with its own sentinels, wrapped with `%w`
    - `BeforeModify`: state `saved` or `created` returns nil with no take, copy or record; `Stat` first (a missing
      entry returns an error wrapping `fs.ErrNotExist`; a FIFO, socket or device returns `ErrUnsupportedType` with no
      open, no Pre_Image and no record); a directory records `modify` with the mode bits, a symlink records `modify`
      with `Readlink`'s target, each followed by an fsync of the undo log; a regular file follows the pre-image copy
      below; after a durable record set the state to `saved`
    - `BeforeRemove`: as `BeforeModify` with kind `remove`, except state `created` returns nil with no record, a
      missing entry returns nil with no record, and state `saved` still saves. After a nil return drop the entry's
      state and the state of everything below it. `BeforeRename(src, dst)` is `BeforeRemove(dst)` and ignores `src`
    - `Created(path)`: `Stat` (missing: error wrapping `fs.ErrNotExist`, no record; other types: `ErrUnsupportedType`),
      one `Write` of a `create` record with the type, no fsync, state `created`. `Renamed(src, dst)`: one `Write` of
      a `rename` record, no fsync, then `stateTree.move(src, dst)`
    - Pre-image copy for a regular file of `Stat` size `s`: `budget.Take(s)` first (an error wrapping `quota.ErrFull`
      returns before any byte is read and creates no file); open with `O_RDONLY` and compare `Dev` and `Ino` of the
      opened descriptor with the `Stat` result; create `pre/` plus `preName(nextPre)` with `O_EXCL` and `0o600`
      (an existing file is an error and is left unchanged; `nextPre` advances only after the create succeeds); copy
      through `io.LimitReader(f, s+1)` and fail, remove the partial Pre_Image and append no record when more than `s`
      bytes arrive; read the permission bits (low nine) from the open descriptor after the copy; fsync and close the
      Pre_Image; append the record with the bytes copied and the bits; fsync the undo log. Any failure from the create
      onward closes both files and removes the partial Pre_Image. The budget is not refunded (Decision D-6)
    - Test seams, nil in production: an unexported `testFault func(step string) error` called at the steps `open`,
      `create-pre`, `copy`, `fsync-pre`, `write-record`, `fsync-undo`; an unexported `testAfterStat func(path string)`
      called between `Stat` and the open; and an unexported `syncFile func(*os.File) error` (default
      `(*os.File).Sync`) through which every Pre_Image fsync goes
    - No hook changes any byte of the project tree
    - _Requirements: 12.1, 12.4, 13.1, 13.2, 13.3, 13.4, 13.5, 13.6, 13.7, 13.8, 13.9, 13.10, 13.11, 13.12, 14.1, 14.2, 14.3, 14.4, 14.5, 14.6, 15.1, 15.2, 15.3, 15.4, 15.5, 15.6, 16.1, 16.2, 16.6, 16.7, 16.8_
  - [x] 7.3 Write the journal test helpers in `internal/journal/helpers_test.go` (`//go:build darwin`)
    - `newRoot(t)` opens a real `*capfs.Root` on a `t.TempDir()` subdirectory; `newJournal(t, opts)` builds a Journal
      on a separate Session_Dir under `t.TempDir()` with a given Permit (default permit from
      `policy.Parse(policy.DefaultPermitBytes())`) and Budget
    - Fixture builders for a regular file, directory, symlink, FIFO and Unix socket; `snapshotTree(dir)` returning
      kinds, names, permission bits, file bytes and symlink targets; `snapshotSession(dir)` returning the undo log
      bytes and the `pre/` listing with sizes
    - `countingUndo`: an `undoFile` wrapper that counts `Write` and `Sync` calls, can fail the Nth, and optionally
      replaces the real `Sync` with a no-op counter; `noSync(t)` swaps the `syncFile` seam for a counting no-op and
      restores it at cleanup. The stateful properties (P24, P28 to P36) use both no-op seams so 1,000 checks are not
      spent in `F_FULLFSYNC`; unit tests keep the real fsync
    - A `readUndo(t, j)` helper that opens `undo.jsonl` through a separate descriptor and decodes it
    - _Requirements: 22.6, 23.3, 23.10_
  - [x] 7.4 Write `Open` and `Close` tests in `internal/journal/open_test.go` (`//go:build darwin`)
    - Missing Session_Dir and missing parents created `0700`; `pre/` `0700`; `undo.jsonl` `0600`
    - Session_Dir and `pre/` table: a regular file, a symlink to a directory, modes `0755`, `0750`, `0701`, `0770`;
      each returns an error and creates or changes nothing (compare a before and after snapshot)
    - Undo log decoding: invalid JSON, unknown field, unknown kind and a missing required key each return
      `ErrUndoLog` with the file byte-identical; a torn final line after valid lines is truncated to the last complete
      line and the next record starts on a fresh line; a log ending in `\n` is not truncated; a nil root is an error
    - `nextPre` numbering over `pre/` names `000007`, `1234567`, `12345`, `abc`, `.DS_Store` and records with `pre` 9:
      the next Pre_Image is number 1234568; other names are not deleted; `diff-*` regular files are removed and other
      names are left; a Pre_Image file that already exists at the next number makes the next save fail with that file
      unchanged
    - A fresh `Open` on an existing Session_Dir starts with no state: the first `BeforeModify` saves again
    - After `Close`, the Capfs_Root still works; a second `Close` and every other method return `ErrClosed` and change
      nothing
    - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 11.6, 11.7, 11.8, 11.9, 11.10, 11.11, 16.4, 16.5, 23.5_
  - [x] 7.5 Write hook unit tests in `internal/journal/hooks_test.go` (`//go:build darwin`)
    - Order for a regular file: take, copy, pre-image fsync, record write, undo fsync (the `countingUndo` write hook
      checks that the Pre_Image already holds all its bytes; `Remaining` drops by the size); each record is one `Write`
    - Directory and symlink saves; FIFO and Unix socket refused with `ErrUnsupportedType` in under 2 seconds with no
      Pre_Image and no record; a missing entry returns `fs.ErrNotExist`; a file with mode `000` and a budget too small
      returns `quota.ErrFull` and not a permission error, which shows no byte was read
    - A file that grows between `Stat` and the copy (via `testAfterStat`) fails, removes the partial Pre_Image and
      appends no record; a swap of the entry for another between `Stat` and the open fails on the `Dev`/`Ino` check;
      faults injected at each `testFault` step return an error wrapping the cause, remove any partial Pre_Image,
      append no record and leave the project unchanged
    - `BeforeModify` twice for one entry takes, copies and records once; the record holds the bytes copied and the low
      nine mode bits (for example `0640`); two goroutines calling `BeforeModify` for one entry produce one Pre_Image
      and one record under `-race`
    - `BeforeRemove` of a file, directory and symlink saves and records `remove`, also when the state is `saved`; for a
      `created` entry and for an absent path it returns nil with nothing created; after it the state of the entry and
      of everything below it is dropped; `BeforeRename(src, dst)` equals `BeforeRemove(dst)` including `src == dst`
    - `Created` records `create` with the type, one write, no fsync, state `created`; absent path gives
      `fs.ErrNotExist` and no record; `Renamed` records one `rename` and moves state
    - A write failure and a sync failure of the undo log each return an error wrapping the cause; the capfs
      sentinels `ErrSymlink` (a symlink in a middle component) and `ErrEscapes` (`..`) stay visible through
      `errors.Is`; hooks never change a project byte (compare snapshots)
    - _Requirements: 12.1, 13.1, 13.2, 13.3, 13.4, 13.5, 13.6, 13.7, 13.8, 13.9, 13.10, 13.11, 13.12, 14.1, 14.3, 14.4, 14.5, 14.6, 15.1, 15.2, 15.3, 16.2, 16.5, 16.6, 16.7, 23.5_
  - [x] 7.6 Write property test for pre-image names in `internal/journal/prop_prename_test.go` (`//go:build darwin`)
    - **Property 18: Pre-image names never depend on guest-chosen text** (adversarial but root-contained names: long,
      Unicode, spaces, a leading `-`, `\n`; assert `pre/` holds exactly the `%06d` name for the number)
    - **Validates: Requirements 12.4**
  - [x] 7.7 Write property test for save-once in `internal/journal/prop_saveonce_test.go` (`//go:build darwin`)
    - **Property 19: A tracked entry is saved at most once** (scoped to Requirements 13.9 and 14.2: a later
      `BeforeModify` for an entry whose state is `saved` or `created` takes, copies and records nothing, and a
      `BeforeRemove` for a `created` entry does the same. A `BeforeRemove` for a `saved` entry is not part of this
      property, because Requirement 14.1 requires it to save again; assert that it does)
    - **Validates: Requirements 13.9, 14.2**
  - [x] 7.8 Write property test for budget conservation in `internal/journal/prop_budget_test.go` (`//go:build darwin`)
    - **Property 20: BeforeModify spends exactly what it copies, and only when the budget allows it** (1 to 20 files of
      0 to 4,096 bytes; budget 1 to 16,384; includes a file that grows after `Stat` through `testAfterStat`)
    - **Validates: Requirements 13.6, 13.7, 13.13**
  - [x] 7.9 Write property test for special files in `internal/journal/prop_special_test.go` (`//go:build darwin`)
    - **Property 21: Special files are always refused** (FIFO and Unix socket at generated paths, with the 2 second
      guard; `BeforeModify` and `BeforeRemove`)
    - **Validates: Requirements 13.4**
  - [x] 7.10 Write property test for `BeforeRename` in `internal/journal/prop_beforerename_test.go` (`//go:build darwin`)
    - **Property 22: BeforeRename is BeforeRemove of the target** (two Journals on twin trees; compare the undo log,
      `pre/` listing and state trie after each call; includes `src == dst`)
    - **Validates: Requirements 14.5**
  - [x] 7.11 Write property test for state through remove and rename in `internal/journal/prop_state_follow_test.go` (`//go:build darwin`)
    - **Property 23: Entry_State follows the entry through remove and rename**
    - **Validates: Requirements 14.4, 15.4**
  - [x] 7.12 Write property test for stale state in `internal/journal/prop_stale_state_test.go` (`//go:build darwin`)
    - **Property 24: Renaming over a saved entry resets its stale-state cost** (observe the next `BeforeModify` of B
      through `Remaining`)
    - **Validates: Requirements 15.7**
  - [x] 7.13 Write property test for lazy records in `internal/journal/prop_lazy_records_test.go` (`//go:build darwin`)
    - **Property 25: Created and Renamed never fsync** (sequences up to 1,000 calls; after each call the line is
      readable through a separately opened descriptor)
    - **Validates: Requirements 15.1, 15.3, 15.5**
  - [x] 7.14 Write property test for capfs sentinels in `internal/journal/prop_capfs_errors_test.go` (`//go:build darwin`)
    - **Property 27: Capfs sentinels survive the Journal's wrapping** (a symlink in a middle component and a `..`
      path, through every hook)
    - **Validates: Requirements 16.6**

- [x] 8. Checkpoint: `Open` and the hooks pass
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/journal`; `gofmt -l internal`
    prints nothing; `go vet ./internal/journal`; the layering and confinement scripts are silent

- [x] 9. `internal/journal`: `Rollback`
  - [x] 9.1 Implement `Rollback` in `internal/journal/rollback.go` (`//go:build darwin`)
    - Hold the Journal lock throughout. Read `undo.jsonl` through a separate read descriptor (marker on the `os` call),
      decode every complete line strictly (a bad line returns `ErrUndoLog` and changes nothing; a torn final line is
      ignored); a missing or empty log returns nil and changes nothing
    - Undo the records from newest to oldest. Project changes use only `OpenFile`, `Mkdir`, `Chmod`, `Remove`,
      `Rename` and `Symlink`, plus `Stat` and `Readlink` to look first. `ENOENT` and `ENOTDIR` mean absent;
      `capfs.ErrSymlink`, `ErrEscapes` and `ErrInvalidPath` always fail the step
    - Per record, as the design's table: regular file (check the Pre_Image exists and has the recorded size, else
      `ErrPreImage` and nothing restored; remove a non-file at the path without recursion; apply the permission
      override when the current bits lack owner-write; create with `O_EXCL` or open with `O_TRUNC`; copy; fsync; then
      `Chmod` to the recorded bits); directory (`Mkdir` if absent then `Chmod`, so the umask cannot narrow the mode);
      symlink (replace a different entry without recursion); `create` (non-recursive `Remove`, absent is success);
      `rename` (rename back only when the source is absent and the target exists, otherwise change nothing)
    - Permission override: record the bits found, `Chmod(prev|0o200)`, restore the bytes, then `Chmod` to the recorded
      bits. After any failure that follows the override make one best-effort `Chmod(prev)` and join its error into the
      step error (Decision D-1). The parent directory is never overridden. Always write `mode & 0o777`
    - A step error reads `journal: rollback: undo.jsonl line N (kind arg): cause`, wrapping the cause with `%w`. Keep
      going with older records and return `errors.Join` of the step errors
    - When every step succeeded: fsync restored files, `os.Rename` `undo.jsonl` to `rolled-back.jsonl` (replacing an
      earlier one), close the old descriptor, create a new empty `undo.jsonl` (`O_EXCL`, `0o600`), clear the state
      trie, clear the failure latch, leave `pre/` alone and keep `nextPre` counting. When any step failed leave
      `undo.jsonl` byte-identical, do not create or change `rolled-back.jsonl`, and still clear the state trie
    - `Rollback` runs on a latched Journal
    - _Requirements: 16.3, 17.1, 17.2, 17.3, 17.4, 17.5, 17.6, 17.7, 17.8, 17.9, 17.10, 17.11, 17.14, 18.1, 18.2, 18.3, 18.4, 18.5, 18.6, 18.9, 22.1, 22.2_
  - [x] 9.2 Write the operation-sequence generator in `internal/journal/gen_ops_test.go` (`//go:build darwin`)
    - A `rapid` state-machine generator over a small generated starting tree (files of 0 to a few KiB, directories,
      symlinks with in-tree and `..`-using-but-contained targets, some files without owner-write) with an in-memory
      model of the live tree. Steps: create file, mkdir, create symlink, write, truncate, chmod, remove (a file,
      symlink or empty directory only), rename, rename-over. The generator only picks steps valid in the live model,
      and chmod may remove owner-write but writes skip files without it
    - Each step runs as `p9fs` will call it: the matching `BeforeModify`, `BeforeRemove` or `BeforeRename` first,
      then the `capfs.Root` operation, then `Created` or `Renamed`
    - Returns the step log, the pre-run `snapshotTree`, and counters of reached cases: a restore that needed the
      permission override, a rename of a directory with children, and the shape "modify P, rename R over P, modify P
      again". Property tests fail when a counter they depend on is zero
    - Calls `noSync(t)` and the undo no-op sync (task 7.3) so the stateful properties do not spend 1,000 checks in
      `F_FULLFSYNC`
    - _Requirements: 15.8, 17.12, 23.4_
  - [x] 9.3 Write rollback unit tests in `internal/journal/rollback_test.go` (`//go:build darwin`)
    - One directed test per record kind and entry type: file bytes and mode restored; a type replacement removes the
      other entry without recursion; a directory restored with `Mkdir` then `Chmod` under umask 077 and umask 022 ends
      with exactly the recorded bits; a symlink restored with its target; `create` removed, and absent is success;
      a `create` of a directory that now holds an unknown child fails the step with `ENOTEMPTY` and the child stays;
      `rename` undone only when the source is absent and the target exists, and otherwise nothing changes
    - The shape of Requirement 15.8 (modify P, rename R over P, modify P again) restores P and R to their original
      bytes
    - Failures: a hand-written `undo.jsonl` with an absolute path, a `..` path, an empty path and a NUL path each fail
      their step with an error wrapping the capfs sentinel and change nothing outside the root; a missing or wrong-size
      Pre_Image fails with `ErrPreImage` and restores nothing; a read-only file and a read-only restored directory are
      restored with the recorded bits
    - Joined errors state the line number of each failed record; a failed `Rollback` leaves `undo.jsonl`
      byte-identical and creates no `rolled-back.jsonl`; a successful one renames the log, replaces an earlier
      `rolled-back.jsonl`, leaves every Pre_Image, continues the numbering, and the next record goes to a new log; a
      missing or empty log returns nil; a second `Rollback` returns nil and changes nothing
    - _Requirements: 15.8, 17.2, 17.3, 17.4, 17.5, 17.6, 17.7, 17.8, 17.9, 17.10, 17.11, 18.1, 18.2, 18.3, 18.4, 18.5, 18.6, 18.9, 23.5_
  - [x] 9.4 Write property test for the rollback round trip in `internal/journal/prop_rollback_test.go` (`//go:build darwin`)
    - **Property 28: Rollback restores the exact original tree** (0 to 40 steps from the task 9.2 generator; compare
      kinds, names, permission bits, bytes and symlink targets with the pre-run snapshot; no extra entry; fails if the
      "modify P, rename R over P, modify P again" shape was never generated)
    - **Validates: Requirements 17.2, 17.3, 17.4, 17.5, 17.6, 17.9, 17.12, 15.8**
  - [x] 9.5 Write property test for permission restore in `internal/journal/prop_rollback_perms_test.go` (`//go:build darwin`)
    - **Property 29: Rollback restores permission bits exactly, overriding only to write** (umask drawn from 0, 022, 027,
      077 and restored after each check; fails if no restore ever needed the override)
    - **Validates: Requirements 17.7, 17.8, 17.14**
  - [x] 9.6 Write property test for a fresh Journal in `internal/journal/prop_rollback_fresh_test.go` (`//go:build darwin`)
    - **Property 30: A fresh Journal on the same Session_Dir rolls back the same way** (close the Journal, `Open` a new
      one on the same Session_Dir and Capfs_Root, roll back)
    - **Validates: Requirements 17.13**
  - [x] 9.7 Write property test for idempotence in `internal/journal/prop_rollback_idempotent_test.go` (`//go:build darwin`)
    - **Property 31: Rollback is idempotent across an interrupted attempt** (make the parent directory of one step
      unwritable with `chmod 0500` on the host, then restore it; the first `Rollback` returns a joined error with line
      numbers and leaves `undo.jsonl` byte-identical; the second returns nil and the tree equals the pre-run snapshot;
      a third returns nil and changes nothing; fails if no run injected a failure that affected a step)
    - **Validates: Requirements 18.1, 18.3, 18.6, 18.7, 18.8**
  - [x] 9.8 Write property test for Retire in `internal/journal/prop_retire_test.go` (`//go:build darwin`)
    - **Property 32: Retire happens exactly when every step succeeds** (compare the directory listing and bytes of
      `undo.jsonl` and `rolled-back.jsonl` for success and for an injected failure, with and without an earlier
      `rolled-back.jsonl`; after a Retire the next hook writes its record to a new, empty `undo.jsonl`. The "no
      `Diff` item after a Retire" half of Requirement 18.9 needs `Diff` and is tested in task 11.7)
    - **Validates: Requirements 18.2, 18.3, 18.9**

- [x] 10. Checkpoint: build-order step 3 statement on rollback
  - Ensure all tests pass, ask the user if questions arise.
  - `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/journal` and
    `go test -timeout 30m -rapid.checks=1000 ./internal/journal`
  - Rollback restores kinds, modes and contents, is idempotent, and works from a fresh `Open`
  - `gofmt -l internal` prints nothing; the layering and confinement scripts are silent

- [x] 11. `internal/journal`: `Diff` and `Summarize`
  - [x] 11.1 Implement the result types and `Summarize` in `internal/journal/summary.go`
    - `Kind` (`added`, `modified`, `removed`, `renamed`, `mode-changed`, `type-changed`, `not-compared`), `Entry`
      (a sealed interface with an unexported `sortPath()`), `Item{Kind, Path, Orig, Text, Truncated}` and
      `Summary{Tree, Added, Removed, Renamed, Other}`. `Path` and `Orig` are separate fields and no field joins them
    - `Summarize(items, permit)`: for each item, apply `policy.Canonical` to the whole path (an error leaves the item
      individual); compare the canonical components with `permit.PackageOutputNames()`; the shortest leading run whose
      last component matches is the tree (so the outermost tree wins and `node_modules2` does not match
      `node_modules`); the tree path is the same number of components of the original path; an item at the tree
      directory itself belongs to that tree. One `Summary` per tree with at least one item, counting `added`,
      `removed`, `renamed` and all other kinds; sort summaries and remaining items together by tree path or `Path` in
      ascending byte order, ties broken by kind. A tree is found from the current path (Decision D-9)
    - Imports `internal/policy` only from the module; no build constraint
    - _Requirements: 1.3, 1.6, 21.1, 21.2, 21.3, 21.4, 21.5, 21.6, 21.7, 21.8, 21.9, 21.10_
  - [x] 11.2 Write `Summarize` unit tests in `internal/journal/summary_test.go`
    - The worked example of Requirement 21.7 with names `node_modules`, `vendor` and `.venv`: summaries for
      `node_modules`, `a/vendor` and `b/.venv`, other changes individual
    - `Node_Modules` matches and `node_modules2` and `my_node_modules` do not; nested trees use the outermost; an item
      at the tree directory counts in that tree's summary with no separate item; a path that `Canonical` rejects stays
      individual; a tree with no items gives no summary; Summarize off returns every item
    - _Requirements: 21.2, 21.3, 21.4, 21.7, 21.8, 21.9, 21.10_
  - [x] 11.3 Write property test for summarizing in `internal/journal/prop_summarize_test.go`
    - **Property 39: Summarize groups by the outermost package-output tree and preserves counts** (a local generator
      of 1 to 5 package-output names including prefix and suffix look-alikes such as `vendor` and `vendor2`, crossed
      with items inside, outside and nested across those trees; counts add up to the number of grouped items)
    - **Validates: Requirements 21.1, 21.2, 21.3, 21.4, 21.5, 21.6, 21.10**
  - [x] 11.4 Implement the diff-tool runner in `internal/journal/difftool.go` (`//go:build darwin`)
    - The only file that imports `os/exec`. `var diffToolPath = "/usr/bin/diff"` (the single package variable tests may
      replace), run with `exec.CommandContext(ctx, diffToolPath, "-u", "-L", "old", "-L", "new", fileA, fileB)`, where
      the two files are `diff-*` files created in the Session_Dir with `O_EXCL` and `0o600` (markers on the `os` calls)
    - `cmd.Env = []string{"LC_ALL=C"}`, `cmd.Dir` the Session_Dir, no stdin (the null device), stderr to the null
      device. The output writer keeps the first 1,048,576 bytes, then cancels the context and sets `Truncated`
    - Exit 0 or 1 is a comparison; a start failure or exit 2 or more is `not-compared` plus an error carrying the exit
      status and not the tool's stderr; 60 seconds per run kills the process (`not-compared`); sides over 16,777,216
      bytes are not compared (`not-compared` with the reason, reading at most 16,777,217 bytes of a side)
    - A `defer` removes both temporary files before the function returns, on success and on every error path. A total
      of 300 seconds per `Diff` call is spent in the tool; after that, items that need a run become `not-compared` with
      the reason `diff time budget used` (Decision D-8)
    - _Requirements: 20.1, 20.2, 20.3, 20.4, 20.5, 20.6, 20.7, 20.8, 20.9, 22.5_
  - [x] 11.5 Implement `Diff` in `internal/journal/diff.go` (`//go:build darwin`)
    - `DiffOptions{Summarize bool}`; `(*Journal).Diff(opts) ([]Entry, error)`. Take the lock, copy and strictly decode
      the log (a torn final line dropped), release the lock; an empty or missing log returns `nil, nil`. Diff never holds
      the lock while comparing and writes nothing but its own temporary files
    - The seven steps of the design: index `modify`, `remove` and `create` records by path and keep the `rename`
      records; candidates are every recorded path plus `back(p, i)` and `fwd(p, i)`; `orig(x)` scans the records oldest
      first following renames, with absent for a `create` and for a path that a rename moved something onto; `cur(x)`
      uses `Stat`, `Readlink` and `Mode` through the Capfs_Root without following a symlink and without opening a
      FIFO, socket or device; compare presence, type, permission bits, symlink target and (equal-size regular files
      only) bytes by streaming; merge a `removed` item at `x` with an `added` item at the renamed path `y` into one
      item with `Orig = x` and `Path = y`, kind `renamed` when type, bits and content match
    - A `capfs.ErrSymlink` or other error reading the current state gives a `not-compared` item and joins the error
      into the result. A start failure or exit status 2 or more of the tool does the same. Items are in ascending byte
      order of the current path. Text is built last, so Summarize mode skips it for entries inside a tree
    - Text rules: a regular file `modified` item is the unified diff with the labels `old` and `new` and no path;
      `added` regular file is the diff against empty content; a directory states that it is a directory; a symlink
      states its target; `type-changed` states both types; `mode-changed` states old and new bits in octal; any other
      item whose bits differ states both values on its first line
    - Item `Orig` equals `Path` unless a rename moved the entry (Requirement 20.13); both are always non-empty
    - `Diff` runs on a latched Journal
    - _Requirements: 16.1, 16.3, 19.1, 19.2, 19.3, 19.4, 19.5, 19.6, 19.7, 19.8, 19.9, 19.10, 19.11, 20.3, 20.4, 20.6, 20.10, 20.11, 20.12, 20.13, 20.14, 20.15, 21.1, 21.8, 22.1_
  - [x] 11.6 Write diff-tool runner tests in `internal/journal/difftool_test.go` (`//go:build darwin`)
    - The default value of `diffToolPath` is exactly `/usr/bin/diff`; against the real tool the argument list seen by a
      recording stand-in script is `-u -L old -L new <tempA> <tempB>` with both files inside the Session_Dir and no
      project path; the environment is exactly `LC_ALL=C`; stdin is the null device
    - Exit 0 and 1 are comparisons; a stand-in that exits 2, a stand-in that cannot start (missing path) each give a
      `not-compared` item and a joined error; a stand-in that prints more than 1 MiB gives the first 1 MiB with
      `Truncated`; a stand-in that sleeps past a shortened timeout is killed and gives `not-compared`; a side over
      16 MiB is not compared and the tool is never run; the `diff time budget used` path after the shortened total
    - After every case the Session_Dir holds no `diff-*` file
    - _Requirements: 20.1, 20.2, 20.4, 20.5, 20.6, 20.7, 20.8, 20.9, 23.5_
  - [x] 11.7 Write `Diff` unit tests in `internal/journal/diff_test.go` (`//go:build darwin`)
    - One directed test per kind: `modified` (unified text, labels `old` and `new`, no path in the header), `added`
      (file, directory, symlink), `removed`, `type-changed` (file to directory, file to symlink, file to FIFO with a
      2 second guard so the FIFO is never opened), `mode-changed` with octal values, `renamed` for a file and for a
      directory with children (one item, no item for unchanged children), a renamed ancestor with a modified child
      reading the child at its new path with both paths set
    - Net-zero cases return nothing: created then removed, modified then restored to the same bytes and bits, removed
      then recreated identically, renamed away and back; renaming R over P gives `modified` for P and `removed` for R
    - A symlink current state reports the `Readlink` target and never reads the target's bytes (a symlink to a FIFO
      and to a 20 MiB file); a middle-component symlink swapped in after the records gives `not-compared` and a joined
      error wrapping `capfs.ErrSymlink`; a side over 16 MiB gives `not-compared`; a missing or empty log gives no item
      and a nil error; `Diff` leaves the Undo_Log, `pre/` and the project tree byte-identical (snapshots)
    - With no rename record `Orig == Path` for every item; the two fields are separate and neither is empty
    - After a successful `Rollback` (Retire) `Diff` returns no item until the next hook appends a record to the new
      Undo_Log
    - _Requirements: 18.9, 19.2, 19.3, 19.4, 19.5, 19.6, 19.7, 19.8, 19.9, 19.10, 19.11, 20.3, 20.6, 20.10, 20.12, 20.13, 20.14, 20.15, 23.5_
  - [x] 11.8 Write property test for diff exactness in `internal/journal/prop_diff_exact_test.go` (`//go:build darwin`)
    - **Property 33: Diff reports a change exactly when the tree differs from the baseline** (compare the set of paths
      in `Diff` with a path-by-path comparison of the pre-run snapshot and the current tree, using only the task 9.2
      generator; items are in ascending byte order of the current path)
    - **Validates: Requirements 19.1, 19.9, 19.12**
  - [x] 11.9 Write property test for classification in `internal/journal/prop_diff_classify_test.go` (`//go:build darwin`)
    - **Property 34: Diff classifies each difference by its state pair** (generated pairs of baseline and current
      states set up through hooks and host-side changes)
    - **Validates: Requirements 19.2, 19.3, 19.4, 19.5, 19.6, 19.10**
  - [x] 11.10 Write property test for renames in `internal/journal/prop_diff_rename_test.go` (`//go:build darwin`)
    - **Property 35: Renamed-but-unchanged entries report once, at both paths** (fails if no directory with children
      was renamed)
    - **Validates: Requirements 19.7, 19.8**
  - [x] 11.11 Write property test for read-only behavior in `internal/journal/prop_diff_readonly_test.go` (`//go:build darwin`)
    - **Property 36: Diff never changes what it reads** (both `DiffOptions` values; bytes of the Undo_Log, the `pre/`
      listing and the project tree compared before and after)
    - **Validates: Requirements 20.12**
  - [x] 11.12 Write property test for item paths in `internal/journal/prop_diff_paths_test.go` (`//go:build darwin`)
    - **Property 37: Every Diff_Item names both paths, and the diff text never does** (both fields non-empty; equal
      when the sequence has no rename record; the header lines of `Text` are the fixed `old` and `new` labels)
    - **Validates: Requirements 20.11, 20.13, 20.15**
  - [x] 11.13 Write property test for the tool invocation in `internal/journal/prop_difftool_args_test.go` (`//go:build darwin`)
    - **Property 38: The diff tool is invoked with no guest-controlled data and always cleaned up** (a recording
      stand-in set through `diffToolPath` for success, size cap, timeout, start failure and exit 2; adversarial
      project paths; the arguments are always `-u -L old -L new` plus two Session_Dir files, which are gone when the
      run returns)
    - **Validates: Requirements 20.2, 20.4**
  - [x] 11.14 Write property test for the failure latch in `internal/journal/prop_latch_test.go` (`//go:build darwin`)
    - **Property 26: A failed undo-log write latches every later mutation** (after an injected write or sync failure,
      every later `BeforeModify`, `BeforeRemove`, `BeforeRename`, `Created` and `Renamed` for any path returns an error
      and changes neither the Undo_Log nor `pre/`; `Diff` and `Rollback` still run on the same Journal and `Rollback`
      clears the latch after a successful Retire)
    - **Validates: Requirements 16.3, 16.7, 16.8**

- [x] 12. `internal/journal`: Security_Rule_Register
  - [x] 12.1 Write the register scaffolding and the open and hook entries in `internal/journal/mutation_register_test.go`
    - Same structure and two tests as task 1.8; package string `internal/journal`. The register file carries no build
      tag. The required set is exactly Requirement 23.7 for this package: 11.3, 11.5, 11.7, 13.1, 13.2, 13.6, 13.7,
      14.2, 15.4, 16.8, 17.3, 17.6, 17.9, 17.10, 17.11, 18.2, 18.3, 19.10, 20.1, 20.2, 20.10. This task writes the
      entries for 11.3, 11.5, 11.7, 13.1, 13.2, 13.6, 13.7, 14.2, 15.4 and 16.8
    - Each entry has a mutation that still builds and a focused unit test named first, a property second, for example:
      11.3 (the group/other permission check removed); 11.5 (a decode failure at `Open` ignored); 11.7 (drop `O_EXCL` on
      the Pre_Image); 13.1 (the undo-log fsync after the record removed, or the Pre_Image fsync removed); 13.2 (the
      `Stat` type check removed so a FIFO is opened; the named test has the 2 second guard); 13.6 (the take moved after
      the open, so the mode-`000` test fails with a permission error); 13.7 (the `s+1` limit removed); 14.2 (the
      `created` special case in `BeforeRemove` removed); 15.4 (`move` no longer drops the target's state); 16.8 (the
      failure-latch check removed from the hooks)
    - _Requirements: 11.3, 11.5, 11.7, 13.1, 13.2, 13.6, 13.7, 14.2, 15.4, 16.8, 23.6, 23.7_
  - [x] 12.2 Add the rollback and diff entries to `internal/journal/mutation_register_test.go`
    - Entries for 17.3 (the `Chmod` after `Mkdir` removed, caught by the umask 077 directory test); 17.6 (the rename
      undone without the source-absent and target-exists guard); 17.9 (a multi-line mutation that removes children with
      `ReadDir` and `Remove` before removing the entry; caught by the `create`-of-a-directory-with-an-unknown-child
      test); 17.10 (the helper that treats `ENOENT` as absent also treats `capfs.ErrEscapes` and `ErrInvalidPath` as
      absent); 17.11 (the Pre_Image size comparison removed); 18.2 (the Retire rename replaced by a removal of the
      log); 18.3 (the Retire guard turned always-true); 19.10 (the `Stat` type check for a FIFO or the no-read rule for
      a symlink target removed, with the 2 second guard); 20.1 (the default `diffToolPath` changed to `diff`); 20.2 (the
      labels replaced by the temporary file paths); 20.10 (the `capfs.ErrSymlink` case in the current-state read
      swallowed)
    - Every named catching test fails and does not hang when its mutation is applied; run
      `python3 scripts/kiro-mutation-check.py --package internal/journal` and fix any entry reported UNCAUGHT, TIMEOUT
      or INVALID
    - _Requirements: 17.3, 17.6, 17.9, 17.10, 17.11, 18.2, 18.3, 19.10, 20.1, 20.2, 20.10, 23.6, 23.7, 23.8_

- [x] 13. Checkpoint: build-order step 3 (`quota`, `audit`, `journal`) passes
  - Ensure all tests pass, ask the user if questions arise.
  - With `DEVELOPER_DIR=/Library/Developer/CommandLineTools`:
    `go test -race -count=1 -timeout 30m ./internal/quota ./internal/audit ./internal/journal`
  - `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./internal/quota ./internal/audit ./internal/journal` is silent, so
    the untagged journal files and tests build without `capfs`
  - `gofmt -l internal` prints nothing; the layering, confinement and secret-scan scripts are silent

- [x] 14. Final checkpoint: full verification
  - Ensure all tests pass, ask the user if questions arise.
  - Run every command below with `DEVELOPER_DIR=/Library/Developer/CommandLineTools`. A command that cannot start or
    does not run to completion counts as a failure, whatever the other commands report (Requirements 22.7 and 23.11)
  - Go build and format: `git diff --exit-code HEAD -- go.mod go.sum` is clean; `go mod verify`;
    `go mod tidy -diff` prints nothing; `go build -mod=readonly ./...`; `go vet ./...`; `gofmt -l cmd internal` prints
    nothing; `sh scripts/kiro-go-check.sh` exits 0 with nothing on standard error
  - Tests: `go vet ./internal/quota ./internal/audit ./internal/journal` and
    `go test -race -count=1 -timeout 30m ./internal/quota ./internal/audit ./internal/journal` exit 0;
    `go test -race -count=1 ./internal/policy ./internal/capfs` exits 0 and
    `git diff --exit-code HEAD -- internal/policy internal/capfs` is clean
  - Properties: `go test -count=1 -timeout 90m -rapid.checks=1000 ./internal/quota ./internal/audit ./internal/journal`
    passes
  - Fuzz: `go test -fuzz=FuzzAuditVerify -fuzztime=30s ./internal/audit` and
    `go test -fuzz=FuzzUndoDecode -fuzztime=30s ./internal/journal` find nothing; any new corpus file is committed
  - Isolation: for each of the three packages, `go test -c` the test binary and run it with `AIRLOCK_STATE`,
    `AIRLOCK_HOME` and `AIRLOCK_CACHE` pointing at an existing directory (exits non-zero before any test) and again at
    distinct non-existent paths (passes, and none of the three paths exists afterwards); `git status --porcelain` shows
    only the new files of the three packages and this spec
  - Hook scripts, run from the repository root while the new files are still uncommitted so the changed-lines
    Confinement_Check sees them: `python3 scripts/kiro-layering-check.py`, `python3 scripts/kiro-confinement-check.py`
    and `python3 scripts/kiro-secret-scan.py` each exit 0 with no output;
    `python3 -B -m unittest discover -s scripts -p 'test_*.py'` passes. If the files were already committed, the
    purity tests of tasks 1.2, 3.3 and 6.3 are the git-independent equivalent of the confinement scan
  - Mutation: `python3 scripts/kiro-mutation-check.py --package internal/quota --package internal/audit
    --package internal/journal` exits 0 with every entry CAUGHT, and `git status --porcelain` is the same before and
    after it runs
  - _Requirements: 1.5, 1.7, 1.8, 22.4, 22.7, 23.1, 23.2, 23.3, 23.4, 23.8, 23.9, 23.10, 23.11_

## Notes

- Test sub-tasks are not marked optional. Requirement 23.4 requires a `rapid` property for every `FOR ALL` criterion,
  23.5 a test for every `IF` criterion, 23.6 and 23.7 a register with catching tests, and Requirements 10.7 and 12.8
  two fuzz targets. This follows the sibling `policy-and-capfs` plan, where only tests with no requirement behind them
  were optional. This plan has none.
- Property 19 differs from Requirement 14.1. The design's text says a later `BeforeRemove` for a `saved` entry is a
  no-op, but Requirement 14.1 says it must save again so the removal has a record that recreates the entry. Task 7.7
  follows the requirements: it tests Requirements 13.9 and 14.2 and asserts that `BeforeRemove` on a `saved` entry
  still saves. The design text should be corrected before it is reused.
- Requirement 14.2 lets a `created` directory disappear with no record (`BeforeRemove` and `BeforeRename` write nothing
  for it), but the undo steps of Requirement 17 and the design table assume that the parent of a path exists. A child
  moved out of a created directory that is then removed, or a file moved into one and removed there, leaves an older
  `rename` or `modify` record whose parent is gone, so the step failed with `ENOENT` and left the moved entry behind
  (found by the task 9.2 generator, which draws these steps). Requirement 17.12 wins and 14.2 is kept: task 9.1 makes
  the absent directories above the path with `Mkdir` (mode `0700`) before it restores a file, directory or symlink or
  renames back, and the older `create` record of each of them removes it again. A parent that exists but cannot be
  written still fails the step. The design's Rollback table should add this rule before it is reused.
- Requirement 18.7 and 18.8 (and Property 31) say a repeated `Rollback` runs the steps again and that they are
  idempotent. They are not, in general: a `create` step removes whatever is at its path, so run a second time after an
  older `rename` step had gone back, it removed the entry that the rename had just restored (found by Property 31 with
  a host-side `chmod 0500` on one directory; the entry was lost for good). A step that reads state that a failed
  newer step should have left is wrong too. Task 9.1 therefore does two things. It skips an older record whose path is
  the same as, above or below the path of a step that failed or was skipped, and reports it as `not run`. And the
  `Journal` keeps, in memory only, the lines that a failed `Rollback` undid, so the next `Rollback` on the same
  `Journal` runs only the others; a new record or a Retire drops that memory. A `Journal` opened afresh on the
  Session_Dir has no such memory and runs every step again, which the design's `undo.jsonl` (byte-identical, no
  progress file) cannot avoid. The design's Rollback section should say this before it is reused.
- The design's `Diff` algorithm (steps 3 and 4) does not give Requirement 19 criterion 12 and Property 33 for every
  sequence the task 9.2 generator draws. Property 33 found four gaps, which task 11.5 closes and the design should
  absorb. (a) `orig(x)` matches a record of `x` itself only. A `create` or `remove` record of a directory
  above `x` that comes before any record of `x` also decides: nothing was under that directory, so `orig` is absent
  (a created directory that is later renamed made its children look like entries that existed at the start). (b) A
  path below a moved directory is not a candidate, but when the directory's own item does not merge into one `renamed`
  item (its old name is taken again, or its new name held an entry) the moved children differ from the baseline and no
  item named them. Task 11.5 then lists the entries below the moved directory through the Capfs_Root and makes them
  candidates; a directory that does merge keeps its children out (criterion 8). (c) A child that has rename records of
  its own but only moved with its directory is dropped when its directory's merged item explains its new path.
  (d) A path that now lies behind a symlinked directory is absent for a tree walk, see the next note.
- Requirement 20 criterion 10 (an `ErrSymlink` while reading the current state gives a not-compared item and an error)
  conflicts with criterion 19.1 and 19.12 when the session replaces a directory with a symlink: every path that a record
  names below it would be reported. Task 11.5 keeps criterion 10 for a path that was present at the start. A path that
  was absent at the start, and a baseline that is read at a place behind a symlink, count as absent in both states, so
  there is no item and no error. Property 33 accepts a not-compared item only with an error that wraps `ErrSymlink`.
- Requirement 18 criterion 5 (a missing or empty log changes nothing) and Decision D-7 (a successful Retire clears the
  failure latch) leave a latched `Journal` with no complete record latched after `Rollback`, because nothing is
  retired. Property 26 asserts this. `Open` on the same Session_Dir gives a fresh log.
- Requirement 21 criterion 6 breaks ties between a Summary_Line and an item by kind, but a Summary has none. Task 11.1
  puts a Summary first, then orders items by kind, then by `Orig`. The text of `removed` and `renamed` items is not
  fixed by the requirements; task 11.5 gives them a one-line description. Task 11.6 needs shortened timeouts, which the
  design does not allow for: `Journal` has an unexported `diffLimits` field that a test sets, and `diffToolPath` stays
  the only package variable.
- Real `fsync` on darwin is `F_FULLFSYNC`, about 3 ms here. A modify under the real calls costs three of them, so the
  stateful properties (P24 and P28 to P36) at 1,000 checks would take tens of minutes. Task 7.2 adds the `syncFile` and
  `testFault` seams and task 7.3 the no-op replacements, used only by those properties. Unit tests keep the real
  fsync. Go's default 10 minute package timeout is too short for the 1,000-check run, so the commands in tasks 10, 13
  and 14 pass `-timeout`.
- The mutation script gives each entry 300 seconds for build and tests together. Register entries name the focused unit
  test first and a property second, and a FIFO test always carries the 2 second guard.
- `Item.Orig` follows Requirement 20.13 (equal to `Path` unless a rename moved the entry). The design's field comment
  also says "or the item is added"; Property 37 asserts equality only for sequences with no rename record, which holds
  under both readings.
- Task 14 lists `gofmt -l cmd internal`, but the repository has no `cmd` directory yet, so gofmt reports a missing path;
  run it on `internal` until `cmd/airlock` exists. `scripts/kiro-scoped-tests.sh` gives `go test -race` five minutes,
  which the `audit` package exceeds when it runs beside `journal` (about 190 s alone, 380 s under load), so the Stop hook
  can report a timeout for a passing package. `-test.short` makes `rapid` run 20 checks, too few for the coverage
  counters of the properties, so the isolation runs use the default 100.
- The Confinement_Check scans lines added since `HEAD`, so run it before committing. The purity tests in tasks 1.2, 3.3
  and 6.3 enforce the same rules without git.
- Out of scope, as in the requirements: the `p9fs` calls to the hooks, `cmd/airlock` wiring (the `writeBudget` helper of
  Decision D-4 and the Session_Dir lock of Decision D-11), the `airlock verify`, `diff` and `rollback` commands, and
  adding the three packages to the default list of `scripts/kiro-mutation-check.py`.
- Property to task: P1 (1.4), P2 (1.5), P3 (1.6), P4 (1.7), P5 (3.7), P6 (3.8), P7 (3.9), P8 (3.10), P9 (3.11),
  P10 (4.4), P11 (4.5), P12 (4.6), P13 (4.7), P14 (4.8), P15 (4.9), P16 (6.5), P17 (6.6), P18 (7.6), P19 (7.7),
  P20 (7.8), P21 (7.9), P22 (7.10), P23 (7.11), P24 (7.12), P25 (7.13), P26 (11.14), P27 (7.14), P28 (9.4), P29 (9.5),
  P30 (9.6), P31 (9.7), P32 (9.8), P33 (11.8), P34 (11.9), P35 (11.10), P36 (11.11), P37 (11.12), P38 (11.13),
  P39 (11.3). Property 26 sits after `Diff` and `Rollback` exist because it checks that both still run on a latched
  Journal.
- The save hooks and `Diff` open project files with `capfs.Root.OpenRegular` instead of an `O_RDONLY` `OpenFile`, so
  a FIFO swapped in between the `Stat` and the open is refused instead of blocking the open (Requirement 13.2). In
  the hooks that open's `ErrNotRegular` is reported as `errSwapped`. `TestHookEntrySwappedAfterStat` has a FIFO case
  and the register entry `journal-save-open-blocks-on-fifo`.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1", "1.2"] },
    { "id": 1, "tasks": ["1.3", "1.4", "1.5", "1.6", "1.7"] },
    { "id": 2, "tasks": ["1.8"] },
    { "id": 3, "tasks": ["2"] },
    { "id": 4, "tasks": ["3.1"] },
    { "id": 5, "tasks": ["3.2", "4.1"] },
    { "id": 6, "tasks": ["3.3"] },
    { "id": 7, "tasks": ["3.4", "3.5", "3.6", "3.7", "3.8", "3.9", "3.10", "3.11", "4.2"] },
    { "id": 8, "tasks": ["4.3", "4.4", "4.5", "4.6", "4.7", "4.8", "4.9", "4.10"] },
    { "id": 9, "tasks": ["4.11"] },
    { "id": 10, "tasks": ["5"] },
    { "id": 11, "tasks": ["6.1", "6.2"] },
    { "id": 12, "tasks": ["6.3", "6.4", "6.5", "6.6", "6.7", "6.8"] },
    { "id": 13, "tasks": ["7.1"] },
    { "id": 14, "tasks": ["7.2"] },
    { "id": 15, "tasks": ["7.3"] },
    { "id": 16, "tasks": ["7.4", "7.5", "7.6", "7.7", "7.8", "7.9", "7.10", "7.11", "7.12", "7.13", "7.14"] },
    { "id": 17, "tasks": ["8"] },
    { "id": 18, "tasks": ["9.1", "9.2"] },
    { "id": 19, "tasks": ["9.3", "9.4", "9.5", "9.6", "9.7", "9.8"] },
    { "id": 20, "tasks": ["10"] },
    { "id": 21, "tasks": ["11.1"] },
    { "id": 22, "tasks": ["11.2", "11.3", "11.4"] },
    { "id": 23, "tasks": ["11.5", "11.6"] },
    { "id": 24, "tasks": ["11.7", "11.8", "11.9", "11.10", "11.11", "11.12", "11.13", "11.14"] },
    { "id": 25, "tasks": ["12.1"] },
    { "id": 26, "tasks": ["12.2"] },
    { "id": 27, "tasks": ["13"] },
    { "id": 28, "tasks": ["14"] }
  ]
}
```
