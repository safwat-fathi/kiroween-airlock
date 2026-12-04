# Requirements Document

## Introduction

This spec covers step 3 of the build order in `.kiro/steering/structure.md`: the three packages that sit directly above
`internal/policy` and `internal/capfs`.

- `internal/quota` (layer 1) is a lock-free atomic byte budget. A nil budget, or a budget created with a limit of zero
  or less, is unlimited.
- `internal/audit` (layer 1) is an append-only, hash-chained JSONL log with a streaming verifier. Every decision other
  than `allow` reaches stable storage before the append returns. `allow` records may wait. The log bounds its own size
  and a verifier tolerates a torn final line after a crash.
- `internal/journal` (layer 2) is a write-ahead undo log for project files. Before the guest changes or removes an
  entry, the journal saves a pre-image of that entry. After a creation or a rename succeeds, the journal records the
  event without waiting for storage. The journal backs `Rollback` and `Diff`. Every access to a project path goes
  through `internal/capfs`. The journal takes bytes from an `internal/quota` budget before it copies a pre-image, and it
  reads package-output names from `internal/policy`.

The requirements use the APIs that already exist. From `internal/capfs`: the `Root` methods `OpenFile`, `Stat` (whose
`Sys()` is a `*unix.Stat_t` that carries the inode), `Readlink`, `Mkdir`, `Remove`, `Rename`, `Chmod` and `Symlink`, and
the sentinels `ErrEscapes`, `ErrInvalidPath`, `ErrSymlink` and `ErrClosed`. From `internal/policy`:
`Permit.PackageOutputNames` and `Canonical`.

The step 3 check in `structure.md` becomes three statements that this spec makes testable: an over-budget take fails
without spending; a tampered or deleted audit record is detected and a torn tail is tolerated; rollback restores kinds,
modes and contents, is idempotent, and works from a fresh `Open`. Verification is `go test -race ./internal/quota
./internal/audit ./internal/journal` with `rapid` properties, fuzz seeds, the layering, confinement and secret-scan
hook scripts, and the mutation check in `scripts/kiro-mutation-check.py`.

Decisions taken where the brief was silent. Each is a candidate for review:

- `structure.md` lists `Summary` as a journal feature. This spec delivers it as the Summarize_Mode of `Diff` and adds
  no other summary function.
- `SetLimit` with a value of zero or less removes the log limit, the same convention as the Budget.
- The audit sentinel `ErrFull` and the quota sentinel `ErrFull` are separate values, because the audit package imports
  no other package of the Module.
- The journal does not refund bytes taken from the Pre_Image_Budget when a later step fails, because the Budget has no
  refund operation.
- Rollback keeps the files in `pre/` after a successful Retire, and Retire replaces any earlier `rolled-back.jsonl`.
- Diff caps each compared side at 16 MiB, the diff text of one item at 1 MiB, and each Diff_Tool run at 60 seconds.
- `Open` refuses a Session_Dir or `pre/` directory that grants any permission to group or other.
- Hook edge cases: `Take` with a negative size is an error, `BeforeRemove` on an absent path returns nil because the
  following remove fails by itself, and `Created` on an absent path is an error because the caller broke the contract.

Out of scope for this spec:

- The 9P server (`p9fs`) calling the journal hooks, holding a lock across a hook and its operation, and mapping journal
  errors to `EIO`. The journal makes no promise about a change made between a hook and its operation.
- Choosing the Session_Dir, creating the audit log path, and feeding `Limits.WriteBudgetBytes` to `quota.New`
  (`cmd/airlock`). Note for that wiring: `write_budget_bytes = 0` is a valid permit value, and `quota.New(0)` is
  unlimited.
- Sanitizing text before it reaches a terminal. Callers pass `Diff` text through `proto.SanitizeReview`, pass path names
  through `proto.OneLine`, and pass rollback and verify error text through `proto.Sanitize`.
- The `airlock verify`, `airlock diff` and `airlock rollback` commands, and notices.
- Restoring owners, timestamps, extended attributes, file flags and any file type other than regular file, directory and
  symlink.
- Resuming an existing audit log. `Create` refuses an existing file, so every session starts a new chain.
- Detecting the removal of the final records of an audit log. A hash chain alone cannot show that, so the verifier
  reports the record count for a caller that holds an expected count.
- Keeping secrets out of audit or journal content. The callers choose what they pass in.
- Recovering entries that the guest created or renamed in the moments before a crash. `create` and `rename` records are
  not fsynced (`tech.md`), so a crash can lose them and leave entries that the journal does not know.
- Adding the three packages to the default package list of `scripts/kiro-mutation-check.py`. The Mutation_Command
  names them with `--package`.

## Glossary

- **Module**: The Go module `airlock` defined by `go.mod` at the repository root.
- **Go_Env**: The environment `DEVELOPER_DIR=/Library/Developer/CommandLineTools` on an Apple Silicon macOS host.
- **Capfs_Package**: The Go package `internal/capfs`.
- **Policy_Package**: The Go package `internal/policy`.
- **Quota_Package**: The Go package `internal/quota`.
- **Audit_Package**: The Go package `internal/audit`.
- **Journal_Package**: The Go package `internal/journal`.
- **Capfs_Root**: The `*capfs.Root` that the Journal receives at `Open`. It is the only way the Journal_Package reads
  or changes a project path.
- **Budget**: The Quota_Package type created by `New(limit)`. Its method `Take(n)` removes `n` bytes from the remaining
  bytes.
- **Remaining**: The number of bytes a limited Budget can still grant.
- **Unlimited_Budget**: A nil Budget, or a Budget created with a limit of zero or less.
- **Quota_ErrFull**: The sentinel error `ErrFull` of the Quota_Package. Callers compare with `errors.Is`.
- **Audit_Log**: The open log value that `audit.Create` returns.
- **Record**: One audit entry. The caller supplies the fields Time, Phase, Op, Path, Decision and Detail. `Append`
  assigns the fields Seq, Prev and Hash and overwrites any value the caller set in them.
- **Decision**: The Record field that holds `allow`, `deny`, `canary`, `hidden` or `journal-error`. Any other value,
  including the empty string, is a Non_Allow_Decision.
- **Non_Allow_Decision**: Every Decision value other than exactly `allow`.
- **Genesis_Value**: The string `airlock-audit-v1`. It is the Prev of the first Record.
- **Record_Body**: The JSON encoding of a Record with the Hash field omitted. The encoding is deterministic: the same
  Record gives the same bytes.
- **Line**: The JSON encoding of a Record, Hash included, followed by one `\n` byte.
- **Line_Cap**: 1,048,576 bytes, counting the terminating `\n`.
- **Fsync**: A call to `Sync` on an open file, which flushes the file to stable storage.
- **Log_Size**: The number of bytes the Audit_Log has written to its file.
- **Log_Limit**: The positive byte count set by `SetLimit`. Without a Log_Limit the Audit_Log has no size bound.
- **Audit_ErrFull**: The sentinel error `ErrFull` of the Audit_Package. Callers compare with `errors.Is`.
- **Audit_ErrClosed**: The sentinel error `ErrClosed` of the Audit_Package.
- **Verifier**: The Audit_Package function `Verify(path)`. It returns the number of Records verified, a `tornTail`
  flag and an error.
- **Torn_Tail**: A final line of the log file that has no terminating `\n`.
- **Session_Dir**: The host directory that holds the journal files. It is outside the project.
- **Undo_Log**: The file `undo.jsonl` in the Session_Dir. It holds one Undo_Record per line.
- **Undo_Record**: One line of the Undo_Log. Its Kind is `modify`, `remove`, `create` or `rename`.
- **Pre_Image_Dir**: The directory `pre/` in the Session_Dir.
- **Pre_Image**: A file `pre/NNNNNN` in the Pre_Image_Dir, where `NNNNNN` is a decimal number padded with zeros to six
  digits. It holds the bytes of a regular file as they were before the guest changed or removed the file.
- **Pre_Image_Budget**: The Budget that the Journal receives at `Open`. A nil value is an Unlimited_Budget.
- **Rolled_Back_Log**: The file `rolled-back.jsonl` in the Session_Dir.
- **Diff_Temp_File**: A file `diff-*` that `Diff` creates in the Session_Dir.
- **Entry**: A regular file, directory or symlink inside the project, addressed by a slash-separated path relative to
  the Capfs_Root.
- **Entry_State**: What one Journal value remembers in memory about an Entry: `saved` (a Pre_Image of the Entry's
  baseline has been recorded), `created` (the Entry was created while this Journal value was open), or none.
- **Journal**: The value that `journal.Open` returns.
- **Journal_ErrClosed**: The sentinel error `ErrClosed` of the Journal_Package.
- **Permit**: The `policy.Permit` value that the Journal receives for its Package_Output_Names.
- **Baseline_State**: What an Entry was before the first Undo_Record that concerns the Entry. It is absent when that
  record is a `create`. Otherwise it is the type, permission bits and bytes or symlink target that the record saved.
  For an Entry that only `rename` records concern, it is the Entry as it was at its original path.
- **Current_State**: What the Journal finds at the Entry's current path, read through the Capfs_Root without following a
  symlink. The current path is the original path after every later `rename` of the Entry or of an ancestor directory.
- **Net_Zero**: An Entry whose Current_State equals its Baseline_State at the same path: absent in both, or the same
  type, the same permission bits and the same bytes or symlink target.
- **Rollback**: The Journal method that undoes every Undo_Record from newest to oldest.
- **Retire**: Renaming the Undo_Log to the Rolled_Back_Log after a Rollback in which every step succeeded.
- **Diff**: The Journal method that reports how the project differs from the Baseline_State of every Entry that the
  Undo_Log concerns.
- **Diff_Item**: One result of `Diff`. It has separate fields for the current path, the original path, the kind of
  change, and the text. The kinds of change are `added`, `modified`, `removed`, `renamed`, `mode-changed`,
  `type-changed` and `not-compared`.
- **Diff_Tool**: The host program `/usr/bin/diff`.
- **Package_Output_Names**: The list that `Permit.PackageOutputNames` returns, for example `node_modules`, `vendor`
  and `.venv`.
- **Package_Output_Tree**: For an Entry path, the shortest leading run of its components, the path itself included,
  whose last component has a Canonical_Form equal to one of the Package_Output_Names. A name such as `node_modules2`
  does not match.
- **Summarize_Mode**: The option of `Diff` that replaces the Diff_Items of one Package_Output_Tree with one
  Summary_Line.
- **Summary_Line**: One result of `Diff` in Summarize_Mode. It carries the tree path and four counts: added, removed,
  renamed and modified.
- **Layering_Check**: The script `scripts/kiro-layering-check.py`.
- **Confinement_Check**: The script `scripts/kiro-confinement-check.py`. A flagged line is a line that the script
  reports.
- **Secret_Scan**: The script `scripts/kiro-secret-scan.py`.
- **Go_Check**: The script `scripts/kiro-go-check.sh`.
- **Security_Rule_Register**: The table, exported by a test named `TestSecurityRuleRegisterExport` in a file
  `mutation_register_test.go` of a package. Each entry names one security rule, the acceptance criteria that state it,
  the tests that catch the rule's removal, and one source mutation.
- **Mutation_Command**: `python3 scripts/kiro-mutation-check.py` run with `--package` for each named package.
- **Verification_Gate**: The build or merge check for this feature. It evaluates the commands and scripts that the
  criteria of requirements 22 and 23 name.
- **Test_Suite**: The `_test.go` files of the Quota_Package, the Audit_Package and the Journal_Package.

## Requirements

### Requirement 1: Package layering, dependencies and platform

**User Story:** As the airlock developer, I want the three packages at layers 1 and 2 with no new dependency, so that
the layering table in `.kiro/steering/structure.md` keeps holding and `p9fs` and `cmd/airlock` can import them.

#### Acceptance Criteria

1. THE Quota_Package SHALL import no package whose import path begins with the Module path, in non-test and `_test.go`
   files.
2. THE Audit_Package SHALL import no package whose import path begins with the Module path, in non-test and `_test.go`
   files.
3. THE Journal_Package non-test files SHALL import, from the Module, only `internal/capfs`, `internal/quota` and
   `internal/policy`.
4. THE non-test files of the Quota_Package and the Audit_Package SHALL import only the Go standard library. THE
   non-test files of the Journal_Package SHALL import only the Go standard library, `golang.org/x/sys/unix` and the
   three Module packages of criterion 3.
5. THE Module `go.mod` and `go.sum` SHALL be byte-identical before and after this feature is added.
6. THE non-test files of the Quota_Package and the Audit_Package SHALL carry no build constraint. WHERE a file of the
   Journal_Package imports `internal/capfs`, THE file SHALL carry the build constraint `//go:build darwin`, as the
   Capfs_Package files do.
7. WHEN the Layering_Check runs from the repository root in Go_Env after the three packages exist, THE Layering_Check
   SHALL exit with status 0 and write nothing to standard output or standard error.
8. WHEN the Go_Check runs from the repository root in Go_Env, THE Go_Check SHALL exit with status 0 and write nothing
   to standard error (this criterion places no limit on standard output).

### Requirement 2: Budget construction and Take

**User Story:** As the developer of `journal` and `p9fs`, I want a byte budget with an unlimited mode, so that a session
without a limit needs no special case and an over-budget request fails without spending anything.

#### Acceptance Criteria

1. WHEN `New` is called with a limit greater than 0, THE Quota_Package SHALL return a non-nil Budget whose Remaining is
   exactly the limit.
2. WHEN `New` is called with a limit of 0 or less, including `math.MinInt64`, THE Quota_Package SHALL return an
   Unlimited_Budget.
3. WHEN `Take` is called with `n` of 0 or more on an Unlimited_Budget, THE Budget SHALL return nil, including for
   `n` equal to `math.MaxInt64`.
4. WHEN `Take` is called with `n` of 0 or more and `n` is not greater than the Remaining of a limited Budget, THE
   Budget SHALL reduce Remaining by exactly `n` and return nil. This includes `n` equal to Remaining and `n` equal to 0.
5. IF `Take` is called with `n` greater than the Remaining of a limited Budget, THEN THE Budget SHALL return an error
   for which `errors.Is(err, Quota_ErrFull)` is true and SHALL leave Remaining unchanged.
6. IF `Take` is called with `n` less than 0 on any Budget, including a nil Budget and an Unlimited_Budget, THEN THE
   Budget SHALL return a non-nil error for which `errors.Is(err, Quota_ErrFull)` is false and SHALL leave Remaining
   unchanged.
7. FOR ALL limits from 1 to 1,000,000 and all sequences of `Take` calls with `n` from 0 to 2,000,000, THE Budget SHALL
   grant a call exactly when `n` is not greater than the limit minus the sum of the sizes already granted (the
   sequential-model property).

### Requirement 3: Budget concurrency

**User Story:** As the developer of `p9fs`, I want the budget to stay exact under concurrent requests, so that many
guest writes cannot spend more than the limit together.

#### Acceptance Criteria

1. THE Budget SHALL implement `Take` with an atomic compare-and-swap loop and SHALL acquire no mutex.
2. WHEN goroutines call `Take` concurrently on a limited Budget with limit L, THE Budget SHALL grant calls whose sizes
   sum to at most L.
3. WHEN at least L+1 goroutines call `Take(1)` concurrently on a Budget with limit L of 1 to 1,000, THE Budget SHALL
   grant exactly L calls and SHALL return an error for which `errors.Is(err, Quota_ErrFull)` is true to every other call.
4. WHEN goroutines call `Take` concurrently on a nil Budget or an Unlimited_Budget, THE Budget SHALL return nil to every
   call with `n` of 0 or more.

### Requirement 4: Creating the audit log

**User Story:** As the developer of `cmd/airlock`, I want a log file that starts empty, cannot replace an existing file
and is readable only by the host user, so that every session starts a fresh chain.

#### Acceptance Criteria

1. WHEN `Create` is called with a path at which no entry exists, THE Audit_Package SHALL open the file with the flags
   `O_WRONLY|O_CREATE|O_EXCL|O_APPEND` and permission bits `0600` (before the process umask applies), and SHALL return
   an Audit_Log.
2. WHEN `Create` succeeds, THE file SHALL be a regular file of size 0 until the first `Append`.
3. IF an entry of any type exists at the path, including a symlink whose target does not exist, THEN THE Audit_Package
   SHALL return a nil Audit_Log and an error for which `errors.Is(err, fs.ErrExist)` is true, and SHALL leave that entry
   unchanged.
4. IF the open fails for any reason other than an existing entry, THEN THE Audit_Package SHALL return a nil Audit_Log
   and an error that wraps the operating-system error with `%w`, and SHALL hold no open file descriptor for the path.
5. THE Audit_Package SHALL decide in the single open call of criterion 1, and not by a check before that call, whether
   to create the file or to refuse, so that the operating system atomically refuses to replace any entry that exists at
   the path, including a symlink whose target does not exist.
6. WHEN goroutines call `Create` concurrently with one path at which no entry exists, THE Audit_Package SHALL return an
   Audit_Log to exactly one call and an error for which `errors.Is(err, fs.ErrExist)` is true to every other call.
7. IF the path is a symlink whose target does not exist, THEN THE Audit_Package SHALL create no file at the target of
   the symlink.

### Requirement 5: Record chain and encoding

**User Story:** As the user of `airlock verify`, I want every audit record chained to the one before it, so that an
edit, deletion or reorder is detectable.

#### Acceptance Criteria

1. WHEN `Append` is called on a new Audit_Log, THE Audit_Log SHALL assign `Seq` 1 to the first Record and, for each
   later Record, a `Seq` that is one greater than the `Seq` of the previous Record, and SHALL ignore any `Seq` the
   caller set.
2. WHEN the first Record is appended, THE Audit_Log SHALL set its `Prev` to the Genesis_Value.
3. WHEN a later Record is appended, THE Audit_Log SHALL set its `Prev` to the `Hash` of the previous Record.
4. THE Audit_Log SHALL set `Hash` to the lowercase hexadecimal SHA-256 of the UTF-8 bytes of `Prev` followed by the
   Record_Body.
5. THE Audit_Log SHALL write each Record as one Line with a single write call.
6. FOR ALL Records, including Records whose string fields contain `\n`, `\r`, NUL, `"`, `\` or bytes that are not valid
   UTF-8, THE Line that `Append` writes SHALL contain exactly one `\n` byte, and that byte SHALL be the last byte.
7. FOR ALL Records whose string fields are valid UTF-8, decoding the Line that `Append` wrote SHALL return a Record
   equal to the appended Record in the caller-supplied fields (Time compared with `Time.Equal`), with `Seq`, `Prev`
   and `Hash` as assigned (the round-trip property).
8. IF the Line of a Record would be longer than the Line_Cap, THEN THE Audit_Log SHALL return an error, write no byte,
   and leave `Seq` and `Prev` as they were, so that the next Record gets the same `Seq` and `Prev` this Record would
   have had.

### Requirement 6: Append concurrency, failure and Close

**User Story:** As the developer of `p9fs`, I want concurrent appends to produce a whole, ordered chain, and a failed
write to stop the log, so that a damaged log is never extended.

#### Acceptance Criteria

1. WHEN goroutines call `Append` concurrently, THE Audit_Log SHALL write every Record as a whole Line, with `Seq` values
   1 to N in file order, with no gap and no duplicate, and the Verifier SHALL accept the file.
2. IF a write or an Fsync fails during `Append`, THEN THE Audit_Log SHALL return an error that wraps the cause with
   `%w`, and every later `Append` SHALL return an error without writing.
3. WHEN `Close` is called on an open Audit_Log, THE Audit_Log SHALL Fsync the file, close the file descriptor, and
   return nil.
4. IF the Fsync in `Close` fails, THEN THE Audit_Log SHALL still close the file descriptor and SHALL return an error
   that wraps the Fsync error with `%w`.
5. WHEN `Close` is called on an Audit_Log that is already closed, THE Audit_Log SHALL return an error for which
   `errors.Is(err, Audit_ErrClosed)` is true and SHALL close nothing.
6. WHEN `Append` is called on a closed Audit_Log, THE Audit_Log SHALL return an error for which
   `errors.Is(err, Audit_ErrClosed)` is true and SHALL write nothing.

### Requirement 7: Audit fsync policy

**User Story:** As the airlock developer, I want denials to reach disk at once and allows to wait, so that a crash
cannot lose a denial and an install is not slowed by one fsync per record.

#### Acceptance Criteria

1. WHEN `Append` writes a Record whose Decision is exactly `allow`, THE Audit_Log SHALL return after the write without
   an Fsync.
2. WHEN `Append` writes a Record whose Decision is `deny`, `canary`, `hidden` or `journal-error`, THE Audit_Log SHALL
   Fsync the file before `Append` returns.
3. WHEN `Append` writes a Record whose Decision is any other Non_Allow_Decision, including the empty string, THE
   Audit_Log SHALL Fsync the file before `Append` returns.
4. WHEN 1,000 Records with Decision `allow` are appended, THE Audit_Log SHALL make no Fsync call during those appends.

### Requirement 8: Audit log size limit

**User Story:** As the developer of `cmd/airlock`, I want to bound the log size, so that a guest that triggers endless
events cannot fill the host disk.

#### Acceptance Criteria

1. WHEN `SetLimit` is called with a value greater than 0, THE Audit_Log SHALL set the Log_Limit to that value.
2. WHEN `SetLimit` is called with a value of 0 or less, THE Audit_Log SHALL remove the Log_Limit.
3. WHILE the Log_Size is less than the Log_Limit, WHEN `Append` is called with a Record whose Line is within the
   Line_Cap, THE Audit_Log SHALL write the Record in full, even when the Line takes the Log_Size past the Log_Limit.
4. WHILE the Log_Size is equal to or greater than the Log_Limit, WHEN `Append` is called, THE Audit_Log SHALL return an
   error for which `errors.Is(err, Audit_ErrFull)` is true, and SHALL perform no write and no Fsync and SHALL leave the
   file, `Seq` and `Prev` unchanged.
5. FOR ALL Log_Limits from 1 to 100,000 and all sequences of Records appended until `Append` first returns Audit_ErrFull,
   the Verifier SHALL accept the file with no Torn_Tail and with a count equal to the number of `Append` calls that
   returned nil, and the Log_Size SHALL be less than the Log_Limit plus the Line_Cap.

### Requirement 9: Verifying an audit log

**User Story:** As the user of `airlock verify`, I want a streaming check that finds every edit, deletion and reorder
in the chain, so that I can trust what the log says about a session.

#### Acceptance Criteria

1. WHEN `Verify` is called on a file whose every Line is intact and chained from the Genesis_Value, THE Verifier SHALL
   return the number of Records, a `tornTail` of false and a nil error.
2. WHEN `Verify` is called on an empty file, THE Verifier SHALL return 0 Records, a `tornTail` of false and a nil error.
3. IF the file cannot be opened or read, THEN THE Verifier SHALL return an error that wraps the operating-system error
   with `%w`.
4. THE Verifier SHALL open the file read-only and SHALL leave the file's bytes, size and mode unchanged.
5. IF a complete line is not exactly one JSON object that decodes into a Record (invalid JSON, a JSON value that is not
   an object, or any bytes after the object), THEN THE Verifier SHALL return an error.
6. IF the bytes of a complete line differ from the Line obtained by encoding the Record that the line decodes to, THEN
   THE Verifier SHALL return an error. This covers an unknown field, a duplicate key, a different key order, added
   white space and a different number format.
7. IF the first Record has a `Seq` other than 1 or a `Prev` other than the Genesis_Value, THEN THE Verifier SHALL return
   an error.
8. IF a later Record has a `Seq` other than the previous `Seq` plus 1, THEN THE Verifier SHALL return an error.
9. IF a Record has a `Prev` other than the `Hash` of the previous Record, THEN THE Verifier SHALL return an error.
10. IF a Record has a `Hash` other than the SHA-256 value that requirement 5 criterion 4 defines, THEN THE Verifier SHALL
    return an error.
11. IF a line is longer than the Line_Cap, THEN THE Verifier SHALL return an error and SHALL stop reading that line once
    the Line_Cap is exceeded.
12. THE error that the Verifier returns for a defect SHALL state the 1-based line number and the kind of defect, and
    SHALL NOT contain any field content or raw line bytes from the file.
13. FOR ALL valid logs of 1 to 50 Records and every byte position in a complete Line, except the terminating `\n` of the
    last Line, replacing that byte with a different byte value SHALL make the Verifier return an error.
14. FOR ALL valid logs of 2 to 50 Records, deleting any one complete Line other than the last SHALL make the Verifier
    return an error.
15. FOR ALL valid logs of 2 to 50 Records, swapping two different Lines, or repeating one Line immediately after
    itself, SHALL make the Verifier return an error.

### Requirement 10: Torn tail and bounded memory

**User Story:** As the user of `airlock verify`, I want a log that a crash cut short to verify up to the cut, and a
verifier whose memory does not grow with the log, so that a large log from a long session can be checked.

#### Acceptance Criteria

1. THE Verifier SHALL verify every complete Line that precedes a Torn_Tail, up to the cut, with the checks of
   requirement 9 criteria 5 to 11.
2. IF the file has a Torn_Tail and a complete line before it has a defect, THEN THE Verifier SHALL return an error.
3. IF a Torn_Tail is longer than the Line_Cap, THEN THE Verifier SHALL return an error.
4. FOR ALL valid logs of 0 to 50 Records and every truncation offset from 0 to the file size, THE Verifier SHALL return
   a nil error, a count equal to the number of complete Lines in the retained bytes, and a `tornTail` that is true
   exactly when the retained bytes do not end at a line boundary.
5. THE Verifier SHALL read the file in one forward pass and SHALL retain at most two lines of file content at a time
   (the line being checked and one line of look-ahead), so that the memory the Verifier uses does not depend on the
   number of Records.
6. THE Verifier SHALL return the number of Records it verified, so that a caller that holds an expected count can detect
   the removal of final Lines.
7. THE Test_Suite SHALL include a fuzz target for the Verifier with its seed corpus under `testdata/fuzz/`, and the
   Verifier SHALL return an error or a result without panicking for every fuzz input.
8. WHEN the final line of the file has no terminating `\n` and every complete line before it verifies, THE Verifier
   SHALL return the number of complete Lines, a `tornTail` of true and a nil error.
9. THE Verifier SHALL neither count nor decode a Torn_Tail.

### Requirement 11: Opening a journal

**User Story:** As the developer of `cmd/airlock`, I want to open a journal in the session's state directory, so that
undo state survives a crash and a restart and can be used by a later `airlock rollback`.

#### Acceptance Criteria

1. WHEN `Open` is called and the Session_Dir does not exist, THE Journal_Package SHALL create the Session_Dir and any
   missing parent directory, each with permission bits `0700`.
2. WHEN `Open` succeeds, THE Pre_Image_Dir SHALL exist with permission bits `0700`, and THE Undo_Log SHALL have
   permission bits `0600` from the time it exists.
3. IF the Session_Dir or the Pre_Image_Dir exists and is not a directory (a symlink to a directory counts as not a
   directory), or grants any permission to group or other, THEN THE Journal_Package SHALL return an error and SHALL
   create or change nothing.
4. WHEN every complete line of the Undo_Log decodes and the final line has no terminating `\n`, THE Journal_Package SHALL
   discard the final line at `Open` by truncating the file to the end of the last complete line, so that the next
   Undo_Record starts at the beginning of a line.
5. IF a complete line of the Undo_Log fails to decode (invalid JSON, an unknown field, an unknown Kind, or a missing
   field that the Kind requires), THEN THE Journal_Package SHALL return an error and SHALL leave the Undo_Log
   byte-identical.
6. WHEN `Open` runs, THE Journal SHALL number the next Pre_Image one greater than the largest number that appears in the
   name of an existing Pre_Image (a name of six or more decimal digits) or in a decoded Undo_Record, and SHALL ignore
   any other name in the Pre_Image_Dir without deleting it.
7. THE Journal SHALL create each Pre_Image with `O_EXCL` and permission bits `0600`, and IF a file with that number
   exists, THEN THE Journal SHALL return an error and leave that file unchanged.
8. WHEN `Open` finds Diff_Temp_Files left in the Session_Dir by an earlier run, THE Journal_Package SHALL remove them.
9. THE Journal SHALL keep Entry_State in memory only, so that a Journal opened on an existing Session_Dir starts with no
   Entry_State.
10. THE Journal SHALL NOT close the Capfs_Root that the Journal received at `Open`.
11. IF the final line of the Undo_Log ends with a terminating `\n`, THEN THE Journal_Package SHALL NOT truncate the
    Undo_Log at `Open`.

### Requirement 12: Undo_Record encoding

**User Story:** As the developer of `journal`, I want a strict record format that guest-chosen names cannot break, so that
a hostile file name cannot forge or hide an undo step.

#### Acceptance Criteria

1. THE Journal SHALL write each Undo_Record as one JSON object followed by one `\n`, with a single write call.
2. THE Undo_Record SHALL carry its Kind. A `modify`, `remove` or `create` record SHALL carry `Path` and the entry type
   (`file`, `dir` or `symlink`). A `rename` record SHALL carry `From` and `To`.
3. A `modify` or `remove` record of a regular file SHALL carry the permission bits, the number of bytes copied and the
   number of its Pre_Image. Such a record of a directory SHALL carry the permission bits. Such a record of a symlink
   SHALL carry the target.
4. THE Journal SHALL name a Pre_Image only by its number, and SHALL derive no part of a Pre_Image name or path from
   guest-chosen text.
5. FOR ALL Undo_Records whose strings are valid UTF-8, decoding the encoding of the record SHALL return an equal record
   (the round-trip property).
6. FOR ALL Undo_Records, including records whose paths contain `\n`, `\r`, NUL, `"`, `\` or bytes that are not valid
   UTF-8, THE line that the Journal writes SHALL contain exactly one `\n` byte, and that byte SHALL be the last byte.
7. IF a line carries a field that the format does not define, THEN THE decoder SHALL return an error.
8. THE Test_Suite SHALL include a fuzz target for Undo_Log decoding with its seed corpus under `testdata/fuzz/`, and the
   decoder SHALL return an error or a record without panicking for every fuzz input.

### Requirement 13: BeforeModify

**User Story:** As the developer of `p9fs`, I want the journal to save an entry before the guest changes its content or
attributes, so that a rollback can put the entry back.

#### Acceptance Criteria

1. WHEN `BeforeModify` is called for a regular file whose Entry_State is none, THE Journal SHALL, in this order: take
   the size that `Stat` reports for the file from the Pre_Image_Budget, copy the file's bytes into a new Pre_Image,
   Fsync the Pre_Image, append a `modify` Undo_Record, Fsync the Undo_Log, and then return nil.
2. THE Journal SHALL read the entry through the Capfs_Root with `O_RDONLY`, and SHALL examine the entry's type with
   `Stat` before opening the entry, so that no call opens a FIFO, socket or device.
3. WHEN `BeforeModify` is called for a directory, THE Journal SHALL append a `modify` record that carries the
   permission bits and Fsync the Undo_Log before `BeforeModify` returns nil. WHEN `BeforeModify` is called for a
   symlink, THE Journal SHALL do the same with the target.
4. IF the entry is a FIFO, socket or device, THEN THE Journal SHALL return an error and SHALL create no Pre_Image and
   append no record.
5. IF the entry does not exist, THEN THE Journal SHALL return an error for which `errors.Is(err, fs.ErrNotExist)` is
   true and SHALL create no Pre_Image and append no record.
6. IF the Pre_Image_Budget returns an error, THEN THE Journal SHALL return an error for which
   `errors.Is(err, Quota_ErrFull)` is true, SHALL read no byte of the file, and SHALL create no Pre_Image and append no
   record.
7. THE Journal SHALL copy no more bytes into a Pre_Image than it took from the Pre_Image_Budget, and IF the file holds
   more bytes than were taken, THEN THE Journal SHALL return an error, remove the partial Pre_Image, and append no
   record.
8. IF the open, a read, a copy, an Fsync or the record write fails, THEN THE Journal SHALL return an error that wraps the
   cause with `%w`, remove any partial Pre_Image, and leave the project entry unchanged.
9. WHEN the Entry_State of the entry is `saved` or `created`, THE Journal SHALL return nil without taking bytes from the
   Pre_Image_Budget, copying bytes or appending a record.
10. WHEN `BeforeModify` returns nil after it saved a regular file, THE Pre_Image SHALL hold exactly the bytes the file had
    when the copy ran, and the `modify` record SHALL hold the number of bytes copied and the permission bits (the low
    nine bits) of the same moment.
11. WHEN `BeforeModify` returns nil after it saved an entry of any type, THE Journal SHALL set the Entry_State of the
    entry to `saved`.
12. WHILE a call of `BeforeModify` or `BeforeRemove` for an entry is running, THE Journal SHALL hold every concurrent
    call of `BeforeModify` or `BeforeRemove` for the same entry until the running call has completed its Pre_Image and
    its record.
13. FOR ALL sequences of 1 to 20 regular files of 0 to 4,096 bytes saved through `BeforeModify` under a Pre_Image_Budget
    created with a limit of 1 to 16,384, THE Journal SHALL succeed for a file exactly when the file size is not greater
    than the Remaining of the budget at that time, and the total size of all Pre_Images SHALL NOT exceed the limit (the
    budget-conservation property).

### Requirement 14: BeforeRemove and BeforeRename

**User Story:** As the developer of `p9fs`, I want the journal to save an entry before the guest removes it or renames
another entry over it, so that the entry can be recreated.

#### Acceptance Criteria

1. WHEN `BeforeRemove` is called for an existing entry whose Entry_State is not `created`, THE Journal SHALL save the
   entry as requirement 13 describes for a file, a directory and a symlink, append a `remove` Undo_Record, Fsync the
   Undo_Log, and then return nil. This holds when the Entry_State is `saved`, because the removal needs a record that
   recreates the entry.
2. WHEN `BeforeRemove` is called for an entry whose Entry_State is `created`, THE Journal SHALL return nil, create no
   Pre_Image and append no record.
3. WHEN `BeforeRemove` is called for a path at which nothing exists, THE Journal SHALL return nil and SHALL create no
   Pre_Image and append no record.
4. WHEN `BeforeRemove` returns nil, THE Journal SHALL drop the Entry_State of the entry and of every entry below it.
5. WHEN `BeforeRename` is called with any source path and any target path, including a source path equal to the target
   path, THE Journal SHALL behave exactly as `BeforeRemove` called for the target path alone.
6. IF a step of `BeforeRemove` or `BeforeRename` fails, THEN THE Journal SHALL return an error that wraps the cause with
   `%w`, remove any partial Pre_Image, append no record and leave the project unchanged. The failure conditions of
   requirement 13 criteria 4, 6, 7 and 8 apply.

### Requirement 15: Created, Renamed and Entry_State

**User Story:** As the developer of `p9fs`, I want creations and renames recorded cheaply after they succeed, and the
journal's memory of each entry to follow the entry, so that an install that creates tens of thousands of files is not
slowed and a renamed-over file never keeps stale state.

#### Acceptance Criteria

1. WHEN `Created` is called for an entry that now exists, THE Journal SHALL append a `create` Undo_Record that carries
   the entry type, with a single write call and no Fsync, and SHALL set the Entry_State of the entry to `created`.
2. IF `Created` is called for a path at which nothing exists, THEN THE Journal SHALL return an error for which
   `errors.Is(err, fs.ErrNotExist)` is true and SHALL append no record.
3. WHEN `Renamed` is called with a source path and a target path after a successful rename, THE Journal SHALL append a
   `rename` Undo_Record, with a single write call and no Fsync.
4. WHEN `Renamed` is called, THE Journal SHALL move the Entry_State of the source entry, and of every entry below it, to
   the matching path below the target path, and SHALL discard any Entry_State that the target path or an entry below it
   held before the rename.
5. WHEN `Created` or `Renamed` is called 1,000 times, THE Journal SHALL make no Fsync call during those calls.
6. WHEN `Created` or `Renamed` returns, THE Journal SHALL make the record readable from the Undo_Log through any other
   file descriptor, whether the descriptor was already open before the call began or is opened after the call returns,
   because the Journal holds no user-space buffer.
7. FOR ALL operation sequences in which entry B has the Entry_State `saved` and entry A is renamed over B through
   `BeforeRename` and `Renamed`, THE next `BeforeModify` for B SHALL take bytes from the Pre_Image_Budget exactly when
   the Entry_State of A before the rename was none (the stale-state property).
8. FOR ALL operation sequences in which a pre-existing file P is modified through the journal, a different pre-existing
   file R is renamed over P through `BeforeRename` and `Renamed`, and P is modified again, `Rollback` SHALL restore P to
   its original bytes and R to its original bytes.

### Requirement 16: Journal concurrency, failure and Close

**User Story:** As the developer of `p9fs`, I want the journal to be safe under concurrent requests and to stop
accepting changes when its own log is damaged, so that no change goes unrecorded.

#### Acceptance Criteria

1. THE Journal SHALL be safe for concurrent calls of `BeforeModify`, `BeforeRemove`, `BeforeRename`, `Created`,
   `Renamed`, `Diff` and `Rollback` from many goroutines, and every Undo_Record SHALL be a whole line.
2. IF an append to the Undo_Log or an Fsync of the Undo_Log fails, THEN THE Journal SHALL return an error that wraps the
   cause with `%w`.
3. WHILE the Journal refuses changes under criterion 8, THE Journal SHALL still run `Diff` and `Rollback`.
4. WHEN `Close` is called on an open Journal, THE Journal SHALL Fsync the Undo_Log, close the Undo_Log file descriptor and
   return nil.
5. WHEN `Close` is called on a closed Journal, THE Journal SHALL return an error for which
   `errors.Is(err, Journal_ErrClosed)` is true. WHEN any other method is called on a closed Journal, THE Journal SHALL
   return an error for which `errors.Is(err, Journal_ErrClosed)` is true and SHALL change nothing.
6. WHEN a Capfs_Root method returns an error and the Journal returns an error because of it, THE Journal SHALL wrap the
   Capfs_Root error with `%w`, so that `errors.Is(err, capfs.ErrSymlink)` and `errors.Is(err, capfs.ErrEscapes)`
   remain true for the errors that the Capfs_Root produced.
7. THE methods of the Journal other than `Rollback` SHALL change no byte of the project tree, because those methods
   change only the Session_Dir.
8. IF an append to the Undo_Log or an Fsync of the Undo_Log has failed, THEN THE Journal SHALL return an error from every
   later call of `BeforeModify`, `BeforeRemove`, `BeforeRename`, `Created` and `Renamed`, without changing the Undo_Log
   or the Pre_Image_Dir.

### Requirement 17: Rollback restores the project

**User Story:** As the user of `airlock rollback`, I want the project put back as it was before the session, so that a
hostile install leaves nothing behind.

#### Acceptance Criteria

1. WHEN `Rollback` is called, THE Journal SHALL undo the Undo_Records one at a time from the newest to the oldest, and
   SHALL change the project only through the Capfs_Root methods `OpenFile`, `Mkdir`, `Chmod`, `Remove`, `Rename` and
   `Symlink`.
2. WHEN `Rollback` undoes a `modify` or `remove` record of a regular file, THE Journal SHALL make the entry at the
   recorded path a regular file with the bytes of the record's Pre_Image and the recorded permission bits. If an entry
   of another type is at the path, THE Journal SHALL remove that entry without recursion first.
3. WHEN `Rollback` undoes a `modify` or `remove` record of a directory, THE Journal SHALL create the directory with
   `Mkdir` if it is absent, and SHALL then set the recorded permission bits with `Chmod`, so that the process umask
   cannot narrow the mode.
4. WHEN `Rollback` undoes a `modify` or `remove` record of a symlink, THE Journal SHALL make the entry at the path a
   symlink with the recorded target, replacing a different entry without recursion.
5. WHEN `Rollback` undoes a `create` record, THE Journal SHALL remove the entry at the path with the non-recursive
   `Remove`, and SHALL treat an absent entry as success.
6. WHEN `Rollback` undoes a `rename` record, THE Journal SHALL rename the entry at the target path back to the source
   path only when the source path is absent and the target path exists, and otherwise SHALL change nothing for that
   record.
7. WHILE the process umask has any value, THE Journal SHALL restore a file or directory with exactly the recorded
   permission bits (the low nine bits).
8. WHEN the entry to restore has current permission bits that forbid writing by the host user, THE Journal SHALL
   temporarily override those bits with `Chmod` so that the host user can write the entry and the restore can
   complete.
9. THE Journal SHALL remove only entries that a `create` record or a type replacement names, and SHALL perform no
   recursive removal.
10. IF a record carries a path that the Capfs_Root rejects (absolute, containing `..`, empty or containing a NUL
    byte), THEN THE Journal SHALL fail that step with an error that wraps the Capfs_Root error and SHALL change nothing
    outside the root.
11. IF the Pre_Image that a record names is missing, or its size differs from the size in the record, THEN THE Journal
    SHALL fail that step and SHALL NOT restore a file from it.
12. FOR ALL operation sequences of 0 to 40 steps over a generated tree, where each step creates a file, directory or
    symlink, writes or truncates a file, changes permission bits, removes an entry, renames an entry, or renames one
    entry over another, and where each step runs through the Capfs_Root with the matching journal hooks, `Rollback`
    SHALL restore the tree to the same kinds, names, permission bits, file bytes and symlink targets as before the
    first step, with no extra entry (the rollback property).
13. FOR ALL operation sequences of criterion 12, a Journal opened afresh on the same Session_Dir after the original
    Journal is closed SHALL restore the same tree with `Rollback`.
14. WHEN the Journal has temporarily overridden the permission bits of an entry under criterion 8, THE Journal SHALL
    restore the bytes of the entry and then set the recorded permission bits (the low nine bits) on the entry with
    `Chmod`.

### Requirement 18: Rollback failure, idempotence and Retire

**User Story:** As the user of `airlock rollback`, I want a rollback that reports every failed step, can be repeated, and
keeps the undo log until it fully succeeds, so that a partial failure is never mistaken for a clean project.

#### Acceptance Criteria

1. WHEN a step of `Rollback` fails, THE Journal SHALL continue with the older records and SHALL return the step errors
   joined with `errors.Join`, each error stating the line number of its record and wrapping its cause with `%w`.
2. WHEN every step of `Rollback` succeeds, THE Journal SHALL Retire: rename the Undo_Log to the Rolled_Back_Log, replacing
   any existing Rolled_Back_Log, and return nil.
3. IF at least one step of `Rollback` fails, THEN THE Journal SHALL leave the Undo_Log byte-identical, SHALL NOT create
   or change the Rolled_Back_Log, and SHALL return a non-nil error.
4. THE Journal SHALL leave every Pre_Image in place after a Retire, and SHALL continue the Pre_Image numbering after the
   Retire from the next unused number.
5. WHEN `Rollback` is called and the Undo_Log is missing or empty, THE Journal SHALL return nil and SHALL change
   nothing.
6. WHEN `Rollback` is called a second time after a successful Retire, THE Journal SHALL return nil and the tree SHALL be
   identical to the tree after the first call.
7. WHEN a failed `Rollback` is repeated after the cause of the failure is removed, THE Journal SHALL restore the same
   tree as an uninterrupted Rollback, and SHALL then Retire.
8. WHEN a failure is injected into one step of `Rollback` (for example by making the directory of that step unwritable),
   THE Journal SHALL return an error from the first `Rollback` and leave the Undo_Log byte-identical. FOR ALL operation
   sequences of requirement 17 criterion 12 in which the injection affects at least one step, a second `Rollback` after
   the injection is removed SHALL return nil, and the resulting tree SHALL equal the tree before the first operation
   (the idempotence property).
9. WHEN a Retire has completed, THE Journal SHALL record the next Undo_Record in a new Undo_Log, and `Diff` SHALL
   return no item until then.

### Requirement 19: Diff content

**User Story:** As the user of `airlock diff`, I want to see exactly what the session changed, so that I can decide
whether to keep the changes or roll them back.

#### Acceptance Criteria

1. WHEN `Diff` is called, THE Journal SHALL return one Diff_Item for each Entry that the Undo_Log concerns and whose
   Current_State differs from its Baseline_State, in ascending byte order of the current path, and SHALL return no
   Diff_Item for any other Entry.
2. WHEN the Baseline_State and the Current_State of an Entry are both regular files with different bytes, THE Journal
   SHALL return a Diff_Item of kind `modified` whose text is the unified diff that the Diff_Tool produces for the two
   byte strings.
3. WHEN the Baseline_State is absent and the Current_State is present, THE Journal SHALL return a Diff_Item of kind
   `added`. The text for a regular file SHALL be the unified diff against empty content. The text for a directory SHALL
   state that the entry is a directory. The text for a symlink SHALL state the target.
4. WHEN the Baseline_State is present and the Current_State is absent, THE Journal SHALL return a Diff_Item of kind
   `removed`.
5. WHEN the Baseline_State and the Current_State have different types, THE Journal SHALL return one Diff_Item of kind
   `type-changed` that states both types.
6. WHEN the Baseline_State and the Current_State have the same type and the same bytes or target but different
   permission bits, THE Journal SHALL return a Diff_Item of kind `mode-changed` that states the old and the new bits in
   octal. THE text of any other Diff_Item of an Entry whose bits differ SHALL also state both values.
7. WHEN a `rename` record moved an Entry, or an ancestor directory of the Entry, THE Journal SHALL read the
   Current_State at the renamed path, and the Diff_Item SHALL carry both the original path and the current path.
8. WHEN a directory or file was renamed and has otherwise not changed, THE Journal SHALL return one Diff_Item of kind
   `renamed` for it, and no Diff_Item for an entry below a renamed directory that has no Undo_Record of its own.
9. WHEN an Entry is Net_Zero, THE Journal SHALL return no Diff_Item for it. This covers an Entry created and then
   removed, an Entry modified and then restored to its bytes and permission bits, and an Entry removed and then
   recreated with the same bytes and permission bits.
10. WHEN the Current_State of an Entry is a symlink, THE Journal SHALL report its target as `Readlink` returns it and
    SHALL NOT read the bytes at the target. WHEN the Current_State is a FIFO, socket or device, THE Journal SHALL report
    the type and SHALL NOT open the entry.
11. WHEN the Undo_Log is missing or empty, THE Journal SHALL return no Diff_Item and a nil error.
12. FOR ALL operation sequences of requirement 17 criterion 12, THE Journal SHALL return no Diff_Item exactly when the
    tree has the same kinds, names, permission bits, file bytes and symlink targets as before the first step (the
    exactness property).

### Requirement 20: Diff safety and bounds

**User Story:** As the airlock developer, I want `Diff` to run the host diff program without handing it a path the guest
controls, so that a planted symlink or a hostile name cannot make the host read or print the wrong thing.

#### Acceptance Criteria

1. THE Journal SHALL run the Diff_Tool by its absolute path `/usr/bin/diff` and SHALL NOT search `PATH`.
2. THE Journal SHALL pass the Diff_Tool only the arguments `-u`, two fixed labels that contain no guest-chosen byte, and
   the paths of two Diff_Temp_Files, and SHALL pass no project path.
3. WHEN `Diff` compares an Entry, THE Journal SHALL write the Baseline_State bytes (from the Pre_Image) and the
   Current_State bytes (read through the Capfs_Root) into two Diff_Temp_Files that the Journal creates in the Session_Dir
   with `O_EXCL` and permission bits `0600`.
4. THE Journal SHALL remove every Diff_Temp_File that the Journal created before `Diff` returns, on success and on every
   error path.
5. THE Journal SHALL run the Diff_Tool with the environment `LC_ALL=C` and no other variable, and with standard input set
   to the null device.
6. IF either side of a comparison is larger than 16,777,216 bytes, THEN THE Journal SHALL return a Diff_Item of kind
   `not-compared` that states the reason, SHALL NOT run the Diff_Tool for that Entry, and SHALL continue with the other
   Entries. THE Journal SHALL read at most 16,777,217 bytes of one side to decide this.
7. IF the output of the Diff_Tool for one Entry is larger than 1,048,576 bytes, THEN THE Journal SHALL keep the first
   1,048,576 bytes and SHALL state in the Diff_Item that the text is truncated.
8. IF the Diff_Tool runs longer than 60 seconds for one Entry, THEN THE Journal SHALL kill the process and return a
   Diff_Item of kind `not-compared` that states the reason.
9. WHEN the Diff_Tool exits with status 0 or 1, THE Journal SHALL treat the run as a successful comparison. IF the
   Diff_Tool cannot start or exits with a status of 2 or more, THEN THE Journal SHALL return a Diff_Item of kind
   `not-compared` and SHALL return an error, joined with `errors.Join`, in addition to the Diff_Items.
10. IF reading the Current_State returns an error for which `errors.Is(err, capfs.ErrSymlink)` is true, THEN THE Journal
    SHALL return a Diff_Item of kind `not-compared` and SHALL return that error joined with the other errors.
11. THE Journal SHALL carry, in each Diff_Item that reports a path, the current path in one field and the original path
    in a separate field, with both fields present.
12. WHEN `Diff` returns, THE Undo_Log, the Pre_Image_Dir and the project tree SHALL be identical to their state before
    the call.
13. WHEN no `rename` record moved an Entry or an ancestor directory of the Entry, THE Journal SHALL set the original
    path field and the current path field of the Diff_Item of the Entry to the same path.
14. THE Journal SHALL NOT combine the current path and the original path of a Diff_Item in a single field.
15. THE Journal SHALL NOT place a path in the header lines of the diff text.

### Requirement 21: Summarizing package-output trees

**User Story:** As the user of `airlock diff`, I want one line per installed-packages tree instead of thousands of file
diffs, so that I can read the diff of an install and still inspect any file outside those trees.

#### Acceptance Criteria

1. WHERE Summarize_Mode is requested, THE Journal SHALL return one Summary_Line for each Package_Output_Tree that
   contains at least one Diff_Item, in place of the Diff_Items inside that tree, and SHALL leave every other Diff_Item
   unchanged.
2. THE Journal SHALL find the Package_Output_Tree of a path by comparing the components of the path's Canonical_Form with
   the Package_Output_Names from the Permit, so that `Node_Modules` matches `node_modules` and `node_modules2` does not.
3. WHEN a path lies inside nested Package_Output_Trees, THE Journal SHALL use the outermost one, so that each path
   contributes to exactly one Summary_Line.
4. WHEN a Package_Output_Tree directory is itself an Entry in the Diff, THE Journal SHALL count that directory in the
   Summary_Line of its own tree and SHALL return no separate Diff_Item for it.
5. THE Summary_Line SHALL carry the tree path, the number of `added` items, the number of `removed` items, the number of
   `renamed` items, and the number of all other items.
6. THE Journal SHALL order Summary_Lines and the other Diff_Items together in ascending byte order of the tree path or
   current path.
7. WHERE the Permit lists the Package_Output_Names `node_modules`, `vendor` and `.venv`, THE Journal SHALL return one
   Summary_Line for each of the trees `node_modules`, `a/vendor` and `b/.venv` when entries in those trees changed, and
   SHALL return the other changes as individual Diff_Items.
8. WHERE Summarize_Mode is not requested, THE Journal SHALL return an individual Diff_Item for every changed Entry.
9. IF `Canonical` returns an error for a component of a path, THEN THE Journal SHALL return the Diff_Item for that path
   individually and SHALL NOT count it in a Summary_Line.
10. WHEN every Entry inside a Package_Output_Tree is Net_Zero, THE Journal SHALL return no Summary_Line for the tree.

### Requirement 22: Host file access confinement

**User Story:** As the airlock developer, I want every project path to go through capfs and every other host path to be
marked, so that the journal cannot reintroduce the symlink and race problems that capfs removes.

#### Acceptance Criteria

1. THE Journal_Package SHALL read and change a project path only through the Capfs_Root methods, and SHALL NOT pass a
   project path to a function of `os`, `syscall` or `golang.org/x/sys/unix`, or to a program that the Journal_Package
   runs.
2. THE Audit_Package and the Journal_Package SHALL use `os` file functions only on the audit log path, the Session_Dir
   and the paths inside it, and each such line that the Confinement_Check flags SHALL carry the comment
   `// airlock:allow-host-fs <reason>` on the same line or on the line above.
3. THE non-test files of the three packages SHALL contain no call of `filepath.EvalSymlinks`, `filepath.Walk` or
   `filepath.WalkDir`, and no use of `O_NOFOLLOW` that is not part of `O_NOFOLLOW_ANY`.
4. WHEN the Confinement_Check runs from the repository root in a git working tree in which the files of the three
   packages are untracked or changed relative to `HEAD`, THE Confinement_Check SHALL exit with status 0 and write
   nothing to standard output or standard error.
5. THE Journal_Package SHALL run no host program other than `/usr/bin/diff`, and SHALL run it by absolute path.
6. THE Test_Suite of the Journal_Package SHALL use a real Capfs_Root opened on a `t.TempDir()` directory, and SHALL NOT
   replace the Capfs_Root with a fake.
7. WHEN the Confinement_Check fails to run from the repository root, including through a tool error, a missing
   dependency or a misconfiguration, THE Verification_Gate SHALL report a failure that blocks the build or merge, and
   SHALL NOT count the missing run as a pass.

### Requirement 23: Verification and mutation discipline

**User Story:** As the airlock developer, I want every security rule of the three packages to have a test that fails
when the rule is removed, so that a passing test suite proves something.

#### Acceptance Criteria

1. WHEN the Verification_Gate is evaluated, THE Verification_Gate SHALL require that both `go vet ./internal/quota
   ./internal/audit ./internal/journal` and `go test -race -count=1 ./internal/quota ./internal/audit
   ./internal/journal` have run in Go_Env and have each exited with status 0.
2. WHEN the Verification_Gate is evaluated after this feature is added, THE Verification_Gate SHALL require that
   `go test -race -count=1 ./internal/policy ./internal/capfs` has run in Go_Env and has exited with status 0, with no
   change to the files of the Policy_Package and the Capfs_Package.
3. THE Test_Suite of each of the three packages SHALL include a `TestMain` that exits with a non-zero status before any
   test runs when `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an existing path, and SHALL set those three
   variables to paths below `t.TempDir()` in every test that touches files.
4. THE Test_Suite SHALL include a `rapid` property for each criterion of this document that begins with `FOR ALL`, and
   each property SHALL pass with `-rapid.checks=1000`.
5. THE Test_Suite SHALL include a test for each criterion of this document that begins with `IF`. Each test SHALL
   trigger the condition and SHALL assert the result that the criterion states and that the audit file, the Undo_Log,
   the Pre_Image_Dir and the project tree are unchanged except as the criterion states.
6. THE Test_Suite of each of the three packages SHALL include a Security_Rule_Register exported by
   `TestSecurityRuleRegisterExport`, in the format that `scripts/kiro-mutation-check.py` reads. Every named catching
   test SHALL fail, and SHALL NOT hang, when its mutation is applied.
7. THE Security_Rule_Register of the Quota_Package SHALL contain an entry for each of requirement 2 criteria 5 and 6 and
   requirement 3 criteria 1 and 2. THE Security_Rule_Register of the Audit_Package SHALL contain an entry for each of
   requirement 4 criteria 1 and 3, requirement 5 criteria 2, 3, 4 and 8, requirement 6 criterion 2, requirement 7
   criteria 1, 2 and 3, requirement 8 criterion 4, requirement 9 criteria 5 to 11, and requirement 10 criteria 1 and 8.
   THE Security_Rule_Register of the Journal_Package SHALL contain an entry for each of requirement 11 criteria 3, 5 and 7,
   requirement 13 criteria 1, 2, 6 and 7, requirement 14 criterion 2, requirement 15 criterion 4, requirement 16
   criterion 8, requirement 17 criteria 3, 6, 9, 10 and 11, requirement 18 criteria 2 and 3, requirement 19 criterion
   10, and requirement 20 criteria 1, 2 and 10.
8. WHEN the Mutation_Command runs with `--package internal/quota --package internal/audit --package internal/journal`
   from the repository root in Go_Env, THE Mutation_Command SHALL report every entry as CAUGHT and exit with status 0.
9. WHEN the Secret_Scan runs from the repository root, THE Secret_Scan SHALL exit with status 0 and write nothing to
   standard output or standard error, and any fake credential in a test fixture SHALL carry `airlock:allow-secret` with
   a reason.
10. THE Test_Suite SHALL leave no file outside `t.TempDir()` directories and SHALL NOT read or write the real home
    directory, the real Keychain or the real state directory.
11. WHEN a command that criterion 1 or criterion 2 names does not run to completion, including when the command cannot
    start, THE Verification_Gate SHALL report a failure for that command, whatever the result of the other commands.
