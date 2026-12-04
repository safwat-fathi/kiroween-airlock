# Requirements Document

## Introduction

This spec covers step 5 of the build order in `.kiro/steering/structure.md`: `internal/proto` (layer 4). It is the
only package that the macOS host (`cmd/airlock`, `internal/gate`) and the Linux guest (`cmd/airlock-init`) both import,
so it has no internal imports and must build for `GOOS=darwin GOARCH=arm64` and for
`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`.

- Vsock ports and size caps: `PortFS` 1024, `PortS3` 1025, `PortCtl` 1026, `PortProxy` 1027, `ProxyListen`
  `127.0.0.1:8080`, `MaxFrame` 1 MiB, `MaxSeedHost` 32 MiB, `MaxSeedGuest` 64 MiB and `RemovedRecord`
  `AIRLOCK.removed`.
- Wire framing: one type byte from a fixed set of 13, a 4-byte big-endian payload length, then the payload.
  `WriteFrame` hands header and payload to the writer in one `Write` call. `ReadFrame` returns `io.EOF` only at a clean
  boundary and rejects truncated frames and payloads over `MaxFrame`.
- The `Request` JSON message, and `StreamWriter` and `StreamReader`, which carry a stream as frames of one type of at
  most 256 KiB each and end it with an explicit empty frame. `StreamReader` returns `io.EOF` only after that frame.
- Three sanitizers for guest-derived text: `Sanitize`, `SanitizeReview` and `OneLine`.
- `TermFilter`, a per-byte terminal-output state machine whose output does not depend on how the input is cut into
  chunks, and the constant `TermReset` that restores terminal state on exit.

The step 5 check in `structure.md` ("frame round trip, oversize and truncated frames, `TermFilter` invariant under
chunking") becomes the testable statements of requirements 3, 4, 6, 7 and 11. Verification is
`DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/proto`,
`GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./internal/proto`, `rapid` properties run with `-rapid.checks=1000`,
fuzz seeds, the layering, confinement and secret-scan hook scripts, and the mutation check in
`scripts/kiro-mutation-check.py` driven by a Security_Rule_Register as in `internal/policy` and `internal/capfs`.

### Discrepancies and open questions

The brief for this spec and the steering files disagree, or are silent, in the places below. This spec follows the
brief and does not resolve them silently. Each item needs a decision from the repository owner.

1. **File names have two routes in the steering.** `security-invariants.md` ("Output sanitization") lists "file names"
   under `proto.Sanitize` in the first bullet and sends "guest-chosen names in one-line output" through `proto.OneLine`
   in the third. Under the brief, `Sanitize` leaves format and bidi runes, U+2028 and U+2029 untouched and lets a bare
   `\r` through, so a name printed through `Sanitize` alone can reorder or overwrite part of a line. This spec makes
   `OneLine` neutralize all of these (requirement 10) and leaves `Sanitize` as the brief defines it. The steering
   should name `OneLine` for file names.
2. **Port 1025 and the name `PortS3`.** The steering files and `README.md` name vsock ports 1024 (9P), 1026 (control)
   and 1027 (egress proxy). Nothing says what port 1025 carries or why it is called `S3`. This spec pins the value and
   the name only.
3. **Names without a steering definition.** The 13 frame-type letters, `MaxSeedHost`, `MaxSeedGuest`, `RemovedRecord`
   and the fields of `Request` and `CloneSpec` come from the brief alone. This spec fixes their values and wire names.
   It does not fix what each frame type means, which `Request` fields each seed cap bounds, or what a
   `RemovedRecord` entry means to `gate`. The design needs a source for those.
4. **Cursor addressing and erase pass `TermFilter`.** The brief allows the CSI finals `A` to `M`, `H`, `f`, `d`, `e`
   and `J` with any parameter. A guest with a tty can therefore move the cursor and erase lines, so it can overwrite
   earlier terminal output, including notices that `cmd/airlock` printed, and `CSI 3 J` clears the scrollback. The
   steering says terminal escape injection is defeated. Decide whether `J` with parameter 3 should be dropped, and
   whether `cmd/airlock` must print notices where the guest cannot overwrite them.
5. **CSI final byte `\`.** The brief lists `\` among the safe CSI finals. ECMA-48 and xterm define no such final. The
   brief may mean the backtick (U+0060, HPA). This spec keeps `\` as written.
6. **Format runes pass `TermFilter` and `Sanitize`.** Bidi and zero-width runes in valid UTF-8 reach a tty through
   `TermFilter` and reach non-tty output and stderr through `Sanitize`. This matches the brief and the steering and is
   recorded here as a residual risk.

### Decisions taken where the brief was silent

Each is a candidate for review.

- Frame handling: `ReadFrame` and `WriteFrame` refuse a type byte outside the 13 (fail closed). A zero-length frame is
  valid for every type. `ReadFrame` reads no byte beyond the frame it returns.
- Sentinel names are proposals: `ErrFrameTooLarge`, `ErrBadFrameType`, `ErrStreamClosed`, `ErrWrongFrameType`.
  Truncation uses `io.ErrUnexpectedEOF`.
- Streams: a `StreamReader` does not demultiplex, so a frame of another type is an error. `Write` of zero bytes writes
  no frame, because an empty frame is the end frame. A failed write stops the writer for good, so a damaged stream is
  never closed with an end frame. The `StreamReader` does not enforce `MaxSeedHost` or `MaxSeedGuest`; callers do.
- `Request`: `argv` and `dir` are always emitted, and `env`, `tty`, `rows`, `cols`, `seed_len` and `clone` use
  `omitempty`. `bytes` and `entries` inside `clone` are always emitted, so a present `clone` means clone mode. The
  decoder is strict (no unknown field, one object, no trailing bytes). The encoder refuses invalid UTF-8 because JSON
  encoding would silently replace it and change which file or argument the guest sees. The Go type of `env` is left to
  the design.
- Sanitizers work on strings and keep no state. A rune split across two calls becomes U+FFFD, which is safe. Each
  invalid byte becomes one U+FFFD. `SanitizeReview` shows `<U+XXXX>` with at least four uppercase hex digits.
  `OneLine` returns a double-quoted Go string literal, which gives a round-trip property.
- `TermFilter` details the brief does not give: the 64-byte cap counts the bytes between `ESC [` and the final byte;
  CAN and SUB cancel a sequence; ESC restarts one; a byte that cannot continue a sequence ends it and is processed in
  `ground`; strings end at BEL, `ESC \`, CAN or SUB; invalid UTF-8 is dropped; a sequence or rune cut off at the end of
  the input is discarded; a CSI sequence with a private marker (`<`, `=`, `>`, `?`) in its
  parameters is dropped, except `CSI ? ... h|l`; the allowed private modes are compared as exact decimal text.
- `TermReset` is an immutable constant. It sets modes 7 and 25 and resets the other allowed modes. The default of
  modes 12 and 2027 depends on the terminal, so resetting them is a proposal. It leaves out the scroll-region reset
  `CSI r`, because most terminals also move the cursor to the home position, which would overwrite the user's screen.
  A guest can set a scroll region (`r` is allowed), so the design must say how `cmd/airlock` restores it.
- `Request` validation: the decoder bounds `seed_len` by `MaxSeedHost`, `rows` and `cols` by 65,535, and every other
  integer by 0. The brief gives the caps but not which fields they bound.
- Imports: non-test files use only the standard library and none of `os`, `os/exec`, `net`, `net/http`, `syscall`,
  `unsafe`, `io/ioutil` or `path/filepath`.
- The `TestMain` environment guard of the sibling specs is carried over.

Out of scope for this spec:

- Vsock listeners and dialers, the control-protocol state machine (which frame type carries which message and in what
  order), and holding a mutex around `WriteFrame` (`cmd/airlock`, `cmd/airlock-init`).
- Enforcing `MaxSeedHost` and `MaxSeedGuest` on a stream, clone-mode tar parsing and the meaning of `RemovedRecord`
  (`internal/gate` and the guest clone code).
- Choosing which output goes through which sanitizer, writing `TermReset` and restoring termios on every exit path
  (`cmd/airlock`).
- `CheckGuestEnvName`. The brief does not place it in `internal/proto`.
- Editing `go.mod`, `go.sum`, `Makefile`, other packages, `scripts/` (including the default package list of
  `scripts/kiro-mutation-check.py`; the Mutation_Command names this package with `--package`) and the steering files.
- Testing against a real terminal emulator, and the `design.md` and `tasks.md` documents.

## Glossary

- **Module**: The Go module `airlock` defined by `go.mod` at the repository root.
- **Go_Env**: The environment `DEVELOPER_DIR=/Library/Developer/CommandLineTools` on an Apple Silicon macOS host.
- **Host_Build**: A Go build, vet or test run with `GOOS=darwin GOARCH=arm64`.
- **Guest_Build**: A Go build or vet run with `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`.
- **Proto_Package**: The Go package `internal/proto`.
- **Scoped_Paths**: The directories `.kiro/specs/proto/` and `internal/proto/`.
- **Vsock_Port**: A virtio-vsock port number. `PortFS`, `PortS3`, `PortCtl` and `PortProxy` are the four the
  Proto_Package defines.
- **Frame_Type**: One of exactly 13 byte values: `R`, `S`, `I`, `Z`, `W`, `O`, `E`, `X`, `C`, `A`, `Y`, `T` and `F`
  (ASCII letters). Every other byte value is not a Frame_Type.
- **Frame**: A Frame_Header followed by a Frame_Payload.
- **Frame_Header**: Five bytes: one Frame_Type byte, then the payload length as a 4-byte big-endian unsigned integer.
- **Frame_Payload**: The bytes after the Frame_Header. Its length is the length in the Frame_Header. A length of 0 is
  valid.
- **Max_Frame**: The constant `MaxFrame`, 1,048,576 bytes, the largest valid payload length. The Frame_Header is not
  counted.
- **Frame_Writer**: The Proto_Package function `WriteFrame`.
- **Frame_Reader**: The Proto_Package function `ReadFrame`.
- **Clean_Boundary**: The position in a byte stream at its start or immediately after the last byte of a complete
  Frame.
- **Stream**: A sequence of one or more Frames of one Frame_Type that ends with one End_Frame of the same Frame_Type.
  Every Frame before the End_Frame has a non-empty payload.
- **Stream_Chunk_Size**: 262,144 bytes (256 KiB), the largest payload that the Stream_Writer puts in one Frame.
- **End_Frame**: A Frame of the Stream's Frame_Type with an empty payload.
- **Stream_Writer**: The Proto_Package type `StreamWriter`.
- **Stream_Reader**: The Proto_Package type `StreamReader`.
- **Request**: The Proto_Package type `Request`, the JSON message that describes a command to run. Its JSON keys are
  `argv`, `dir`, `env`, `tty`, `rows`, `cols`, `seed_len` and `clone`.
- **Clone_Spec**: The Proto_Package type `CloneSpec`, the value of the `clone` key, with the JSON keys `bytes` and
  `entries`.
- **Request_Encoder**: The Proto_Package function that turns a Request into JSON bytes.
- **Request_Decoder**: The Proto_Package function that turns JSON bytes into a Request and validates it.
- **ErrFrameTooLarge**: The sentinel error of the Proto_Package for a payload length above Max_Frame.
- **ErrBadFrameType**: The sentinel error of the Proto_Package for a type byte that is not a Frame_Type.
- **ErrStreamClosed**: The sentinel error of the Proto_Package for use of a closed Stream_Writer.
- **ErrWrongFrameType**: The sentinel error of the Proto_Package for a Frame of a type other than the Stream's.
- **Control_Rune**: A rune in U+0000 to U+001F, U+007F or U+0080 to U+009F (Unicode category Cc).
- **Format_Rune**: A rune in Unicode category Cf, or with the Other_Default_Ignorable_Code_Point property, or with the
  Variation_Selector property, as the tables of the pinned Go toolchain's `unicode` package define them.
- **Line_Separator_Rune**: U+2028 or U+2029.
- **Replacement_Rune**: U+FFFD.
- **Sanitizer**: The Proto_Package function `Sanitize`.
- **Review_Sanitizer**: The Proto_Package function `SanitizeReview`.
- **One_Line_Quoter**: The Proto_Package function `OneLine`.
- **Term_Filter**: The Proto_Package type `TermFilter`. One value filters the terminal output of one run.
- **Filter_Call**: One call of a Term_Filter that takes a chunk of bytes (of any length, including 0) and returns the
  bytes to write to the terminal for that chunk. The Go signature is a design decision.
- **Filter_State**: One of `ground`, `ESC`, `ESC-intermediate`, `CSI`, `string` and `string-ESC`.
- **Allowed_C0**: The bytes BEL (0x07), BS (0x08), TAB (0x09), LF (0x0A), VT (0x0B), FF (0x0C) and CR (0x0D).
- **Printable_ASCII**: The bytes 0x20 to 0x7E.
- **ESC_Finals**: The bytes `7`, `8`, `=`, `>`, `D`, `E` and `M`, the only bytes that complete an allowed two-byte
  `ESC` sequence.
- **String_Introducer**: The byte after `ESC` that opens a string sequence: `]` (OSC), `P` (DCS), `_` (APC), `^` (PM)
  or `X` (SOS).
- **CSI_Sequence**: `ESC [`, then the CSI_Body, then one final byte in 0x40 to 0x7E.
- **CSI_Body**: The bytes between `ESC [` and the final byte: parameter bytes (0x30 to 0x3F) followed by intermediate
  bytes (0x20 to 0x2F).
- **CSI_Buffer_Cap**: 64, the largest number of CSI_Body bytes that the Term_Filter accepts in one CSI_Sequence.
- **Private_Marker**: One of the bytes `<`, `=`, `>` and `?` in the parameter bytes of a CSI_Body.
- **Safe_CSI_Finals**: The final bytes `@`, `A` to `M`, `P`, `X`, `Z`, `\`, `a`, `d`, `e`, `f`, `m`, `r`, `s` and `u`.
- **Allowed_Private_Modes**: The decimal numbers 1, 7, 12, 25, 47, 1000, 1002, 1003, 1004, 1006, 1047, 1048, 1049,
  2004, 2026 and 2027.
- **Allowed_Token**: One of: a Printable_ASCII byte; an Allowed_C0 byte; the valid UTF-8 encoding of one scalar value
  of U+00A0 or above; `ESC` followed by an ESC_Final; or one CSI_Sequence that requirement 14 allows.
- **Term_Reset**: The Proto_Package constant `TermReset`, bytes that restore terminal state after a run.
- **Security_Rule_Register**: The table exported by a test named `TestSecurityRuleRegisterExport` in
  `internal/proto/mutation_register_test.go`. Each entry names one security rule, the acceptance criteria that state
  it, the tests that catch its removal, and one source mutation, in the format `scripts/kiro-mutation-check.py` reads.
- **Mutation_Check**: Applying a recorded mutation that removes or inverts one security rule, running the named tests,
  observing at least one failure, then reverting the mutation.
- **Mutation_Command**: `python3 scripts/kiro-mutation-check.py --package internal/proto`, run from the repository
  root in Go_Env.
- **Layering_Check**: The script `scripts/kiro-layering-check.py`.
- **Confinement_Check**: The script `scripts/kiro-confinement-check.py`.
- **Secret_Scan**: The script `scripts/kiro-secret-scan.py`.
- **Go_Check**: The script `scripts/kiro-go-check.sh`.
- **Import_Purity_Test**: A test that parses every non-test `.go` file of the Proto_Package, whatever its build
  constraints, and fails when one imports a package that requirement 1 criterion 2 forbids.
- **Test_Suite**: The `_test.go` files, `rapid` properties and fuzz seed corpora of the Proto_Package.

## Requirements

### Requirement 1: Package layering, dependencies, platforms and file scope

**User Story:** As the airlock developer, I want `internal/proto` at layer 4 with no internal imports and a build for
both the macOS host and the Linux guest, so that `cmd/airlock` and `cmd/airlock-init` share one wire contract and the
guest imports no host code.

#### Acceptance Criteria

1. THE Proto_Package SHALL import no package whose import path begins with the Module path, in non-test and `_test.go`
   files, counting renamed, dot and blank (`_`) imports, under both Host_Build and Guest_Build.
2. THE non-test files of the Proto_Package SHALL import only the Go standard library, and no non-test file SHALL
   import `os`, `os/exec`, `net`, `net/http`, `syscall`, `unsafe`, `io/ioutil` or `path/filepath`.
3. THE `_test.go` files of the Proto_Package SHALL import only the Go standard library and `pgregory.net/rapid`.
4. THE non-test files of the Proto_Package SHALL carry no build constraint, no `GOOS` or `GOARCH` suffix in the file
   name, and no `import "C"`, so that the same files build for Host_Build and Guest_Build.
5. THE Module `go.mod` and `go.sum` SHALL be byte-identical before and after this feature is added.
6. THE feature SHALL add or change files only below the Scoped_Paths, measured against the commit at which the work
   starts, so that every other package, `scripts/`, `Makefile` and the steering files stay byte-identical.
7. WHEN the Layering_Check runs from the repository root in Go_Env after the Proto_Package exists, THE Layering_Check
   SHALL exit with status 0 and write nothing to standard output or standard error.
8. WHEN the Go_Check runs from the repository root in Go_Env, THE Go_Check SHALL exit with status 0 and write nothing
   to standard output or standard error.
9. WHEN `go build ./internal/proto` and `go vet ./internal/proto` run in Go_Env under Host_Build, and the same two
   commands run under Guest_Build, THE Proto_Package SHALL cause all four runs to exit with status 0 and write nothing.
   The vet runs also type-check the `_test.go` files.
10. WHEN the Confinement_Check runs from the repository root in a git working tree in which the files of the
    Proto_Package are untracked or changed relative to `HEAD`, THE Confinement_Check SHALL exit with status 0 and
    write nothing to standard output or standard error.
11. THE Test_Suite SHALL include an Import_Purity_Test with three properties: it parses every non-test `.go` file of
    the Proto_Package regardless of build constraints; it fails, and names the file and the import path, when one of
    those files imports a package that criteria 1 or 2 forbid; it fails when it finds no non-test `.go` file.
12. WHEN a Mutation_Check adds the import `_ "os"` to one non-test file of the Proto_Package, THE Import_Purity_Test
    SHALL fail, and SHALL pass again after the mutation is reverted.

### Requirement 2: Protocol constants and caps

**User Story:** As the developer of `cmd/airlock`, `cmd/airlock-init` and `gate`, I want the vsock ports and size caps
defined once, so that host and guest cannot disagree about them.

#### Acceptance Criteria

1. THE Proto_Package SHALL declare the Go constants `PortFS` with the value 1024, `PortS3` with the value 1025,
   `PortCtl` with the value 1026 and `PortProxy` with the value 1027.
2. THE four Vsock_Ports of criterion 1 SHALL be pairwise distinct.
3. THE Proto_Package SHALL declare the Go constant `ProxyListen` with the value `127.0.0.1:8080`.
4. THE Proto_Package SHALL declare the Go constants `MaxFrame` with the value 1,048,576 (`1<<20`), `MaxSeedHost` with
   the value 33,554,432 (`32<<20`) and `MaxSeedGuest` with the value 67,108,864 (`64<<20`).
5. THE Proto_Package SHALL declare the Go constant `RemovedRecord` with the value `AIRLOCK.removed`.
6. THE Proto_Package SHALL declare every value in criteria 1 to 5 as an untyped Go constant, so that no importing code
   can change it and each converts to the integer or string type that a caller needs.

### Requirement 3: Frame types and WriteFrame

**User Story:** As the developer of the host and guest control loops, I want each frame written in one `Write` call, so
that concurrent writers that serialize on a mutex, or share a connection, never interleave the bytes of two frames.

#### Acceptance Criteria

1. THE Proto_Package SHALL treat exactly the 13 byte values `R`, `S`, `I`, `Z`, `W`, `O`, `E`, `X`, `C`, `A`, `Y`, `T`
   and `F` as Frame_Types, and the other 243 byte values as not Frame_Types.
2. WHEN the Frame_Writer is called with a Frame_Type and a payload of 0 to Max_Frame bytes inclusive, THE
   Frame_Writer SHALL pass the Frame_Header and the payload to the underlying writer in exactly one `Write` call, and
   SHALL return nil.
3. FOR ALL Frame_Types and payloads of 0 to 4,096 bytes, THE bytes that the Frame_Writer writes SHALL be the type byte,
   then the payload length as a 4-byte big-endian unsigned integer, then the payload bytes (the layout property).
4. IF the payload is longer than Max_Frame, THEN THE Frame_Writer SHALL return an error for which
   `errors.Is(err, ErrFrameTooLarge)` is true and SHALL make no `Write` call.
5. IF the type byte is not a Frame_Type, THEN THE Frame_Writer SHALL return an error for which
   `errors.Is(err, ErrBadFrameType)` is true and SHALL make no `Write` call.
6. IF the underlying `Write` returns an error, THEN THE Frame_Writer SHALL return an error that wraps it with `%w`. IF
   the underlying `Write` returns fewer bytes than offered and a nil error, THEN THE Frame_Writer SHALL return an error
   for which `errors.Is(err, io.ErrShortWrite)` is true.
7. THE Frame_Writer SHALL leave the payload bytes of the caller unchanged and SHALL keep no reference to them after
   the call returns.
8. WHEN several goroutines each hold one shared mutex while calling the Frame_Writer on the same underlying writer,
   THE Frame_Reader SHALL read back every written Frame whole, with no byte of one Frame inside another, under the
   race detector.

### Requirement 4: ReadFrame

**User Story:** As the developer of the host and guest control loops, I want a reader that treats every byte from the
peer as untrusted, so that a truncated, oversized or malformed frame is an error and never a clean end of input.

#### Acceptance Criteria

1. WHEN the underlying reader returns `io.EOF` before it has delivered any byte of a Frame_Header, THE Frame_Reader
   SHALL return an error that is `io.EOF`. This is the only case in which the Frame_Reader returns `io.EOF`.
2. IF the underlying reader ends after 1 to 4 bytes of a Frame_Header, THEN THE Frame_Reader SHALL return an error for
   which `errors.Is(err, io.ErrUnexpectedEOF)` is true and `errors.Is(err, io.EOF)` is false.
3. IF the underlying reader ends after a complete Frame_Header and before all payload bytes that the header declares,
   including the case of 0 payload bytes read for a declared length above 0, THEN THE Frame_Reader SHALL return an
   error for which `errors.Is(err, io.ErrUnexpectedEOF)` is true and `errors.Is(err, io.EOF)` is false.
4. IF the declared payload length is greater than Max_Frame, THEN THE Frame_Reader SHALL return an error for which
   `errors.Is(err, ErrFrameTooLarge)` is true, SHALL read no payload byte, and SHALL allocate no buffer whose size
   comes from the declared length.
5. IF the type byte of a Frame_Header is not a Frame_Type, THEN THE Frame_Reader SHALL return an error for which
   `errors.Is(err, ErrBadFrameType)` is true and SHALL read no payload byte.
6. WHEN a complete Frame with a Frame_Type and a payload length of 0 to Max_Frame inclusive is available, THE
   Frame_Reader SHALL return the Frame_Type, a payload of exactly the declared length and a nil error, and SHALL read
   exactly 5 plus the declared length bytes from the underlying reader and no byte beyond.
7. IF the underlying reader returns an error other than `io.EOF`, THEN THE Frame_Reader SHALL return an error that
   wraps it with `%w` and for which `errors.Is(err, io.EOF)` is false.
8. THE payload that the Frame_Reader returns SHALL be a slice that no later Frame_Reader call changes.
9. FOR ALL sequences of 0 to 20 Frames with Frame_Types from the 13 and payloads of 0 to 4,096 bytes, writing the
   sequence with the Frame_Writer and reading it with the Frame_Reader through any partition of the bytes into reads,
   including reads of one byte, SHALL return the same Frames in order and then `io.EOF` (the round-trip property).
10. FOR ALL sequences of criterion 9 and every cut offset from 0 to the byte length of the sequence, reading the first
    offset bytes SHALL return the Frames that lie wholly inside them and then `io.EOF` when the offset is a
    Clean_Boundary, and otherwise an error for which `errors.Is(err, io.EOF)` is false (the truncation property).
11. FOR ALL byte strings, THE Frame_Reader SHALL return a result or an error without panicking, and every Frame it
    returns SHALL re-encode through the Frame_Writer to exactly the bytes that the Frame_Reader consumed for it.
12. THE Test_Suite SHALL include a fuzz target `FuzzReadFrame` for criterion 11 with its seed corpus under
    `testdata/fuzz/FuzzReadFrame/`. The corpus SHALL include a header with declared length 4,294,967,295, one with
    Max_Frame plus 1, one with Max_Frame and no payload, headers cut after 1, 2, 3 and 4 bytes, a type byte that is
    not a Frame_Type, and a zero-length Frame.

### Requirement 5: Request message

**User Story:** As the developer of `cmd/airlock` and `cmd/airlock-init`, I want one strict JSON encoding of the
command to run, so that the host and the guest agree on what runs and a malformed message is refused rather than
guessed at.

#### Acceptance Criteria

1. THE Request_Encoder SHALL encode a Request as one JSON object whose keys come only from `argv`, `dir`, `env`,
   `tty`, `rows`, `cols`, `seed_len` and `clone`, and encode a Clone_Spec as one JSON object with the keys `bytes` and
   `entries`.
2. THE Request_Encoder SHALL emit the keys `argv` and `dir` for every Request.
3. WHEN `env` is empty, `tty` is false, `rows`, `cols` or `seed_len` is 0, or `clone` is nil, THE Request_Encoder SHALL
   omit the key of that field. WHEN `clone` is not nil, THE Request_Encoder SHALL emit both `bytes` and `entries`,
   including when either is 0.
4. THE Request_Encoder SHALL return the same bytes for equal Requests (a deterministic encoding).
5. IF a string in a Request, including an `argv` element, `dir` or an `env` name or value, is not valid UTF-8, THEN THE
   Request_Encoder SHALL return an error and no bytes.
6. IF the encoded Request is longer than Max_Frame, THEN THE Request_Encoder SHALL return an error for which
   `errors.Is(err, ErrFrameTooLarge)` is true and no bytes.
7. FOR ALL Requests whose strings are valid UTF-8 and whose fields satisfy criterion 10, decoding the bytes that the
   Request_Encoder returns SHALL return a Request equal to the original, where an empty `env` and a nil `env` are equal
   (the round-trip property).
8. FOR ALL Requests whose strings are valid UTF-8, THE JSON object that the Request_Encoder returns SHALL contain a
   key for an optional field exactly when criterion 3 does not omit it.
9. IF the input of the Request_Decoder is not exactly one JSON object, including `null`, an array, an empty input and
   an object followed by any other byte, or the object holds a key that the Request does not define, THEN THE
   Request_Decoder SHALL return an error and no Request.
10. IF the decoded `argv` is empty or missing, or `rows` or `cols` is below 0 or above 65,535, or `seed_len` is below 0
    or above `MaxSeedHost`, or `bytes` or `entries` of a present `clone` is below 0, THEN THE Request_Decoder SHALL
    return an error and no Request.
11. THE error text of the Request_Decoder SHALL state the JSON key and the kind of defect, and SHALL NOT contain any
    element of `argv`, the value of `dir`, or any `env` name or value.
12. FOR ALL byte strings, THE Request_Decoder SHALL return a Request or an error without panicking, and every Request
    it returns SHALL satisfy criterion 10.
13. THE Test_Suite SHALL include a fuzz target `FuzzDecodeRequest` for criterion 12 with its seed corpus under
    `testdata/fuzz/FuzzDecodeRequest/`. The corpus SHALL include a minimal valid Request, a Request with every key, an
    unknown key, a valid object followed by a second object, `null`, `seed_len` of `MaxSeedHost` plus 1, a
    `rows` of 65,536, and an `argv` that is an empty array.

### Requirement 6: StreamWriter

**User Story:** As the developer of the guest output path and the host seed path, I want a stream that is always closed
by an explicit end frame and never closed after a failed write, so that the receiver can tell a complete stream from a
cut one.

#### Acceptance Criteria

1. WHEN a Stream_Writer is created with an underlying writer and a Frame_Type, THE Stream_Writer SHALL write no byte
   until the first `Write` or `Close`.
2. IF a Stream_Writer is created with a byte that is not a Frame_Type, THEN THE Proto_Package SHALL return an error for
   which `errors.Is(err, ErrBadFrameType)` is true and no Stream_Writer.
3. WHEN `Write` is called with `n` bytes and `n` is above 0, THE Stream_Writer SHALL write the bytes in order as
   Frames of the Stream's Frame_Type through the Frame_Writer, each Frame except the last carrying exactly
   Stream_Chunk_Size bytes and the last carrying 1 to Stream_Chunk_Size bytes, SHALL write all Frames before it
   returns, and SHALL return `n` and a nil error.
4. WHEN `Write` is called with 0 bytes, THE Stream_Writer SHALL write nothing and return 0 and a nil error, because an
   empty Frame is the End_Frame.
5. WHEN `Close` is called on an open Stream_Writer, THE Stream_Writer SHALL write exactly one End_Frame of the Stream's
   Frame_Type, SHALL return nil, and SHALL NOT close the underlying writer.
6. IF `Write` or `Close` is called on a closed Stream_Writer, THEN THE Stream_Writer SHALL return an error for which
   `errors.Is(err, ErrStreamClosed)` is true and SHALL write nothing.
7. IF the Frame_Writer returns an error during `Write`, THEN THE Stream_Writer SHALL return an error that wraps it with
   `%w` and a byte count that includes only bytes of Frames written whole, and every later `Write` and `Close` SHALL
   return an error without writing, so that no End_Frame follows a Frame that failed.
8. FOR ALL byte strings of 0 to 600,000 bytes and all partitions of the string into `Write` calls, followed by one
   `Close`, THE bytes written to the underlying writer SHALL parse through the Frame_Reader into Frames of the Stream's
   Frame_Type, each with a non-empty payload of at most Stream_Chunk_Size bytes, followed by exactly one End_Frame and
   a Clean_Boundary, and the concatenation of those payloads SHALL equal the string (the round-trip property).

### Requirement 7: StreamReader

**User Story:** As the developer of the clone-result and seed receivers, I want end of stream reported only after the
explicit end frame, so that a tar cut at a block boundary or a dropped connection is never read as complete.

#### Acceptance Criteria

1. WHEN a Stream_Reader is created with an underlying reader and a Frame_Type, THE Stream_Reader SHALL read no byte
   until the first `Read`. IF the byte is not a Frame_Type, THEN THE Proto_Package SHALL return an error for which
   `errors.Is(err, ErrBadFrameType)` is true and no Stream_Reader.
2. WHEN `Read` is called with a buffer and the Stream_Reader holds unread payload bytes of a Frame, THE Stream_Reader
   SHALL copy up to the buffer length of them and return that count and a nil error, and SHALL read a new Frame only
   when no unread payload byte remains.
3. WHEN the Frame_Reader returns an End_Frame, THE Stream_Reader SHALL return 0 and `io.EOF`, and every later `Read`
   SHALL return `io.EOF` without reading the underlying reader. This is the only case in which the Stream_Reader
   returns `io.EOF`.
4. IF the Frame_Reader returns `io.EOF` before an End_Frame, THEN THE Stream_Reader SHALL return an error for which
   `errors.Is(err, io.ErrUnexpectedEOF)` is true and `errors.Is(err, io.EOF)` is false.
5. IF the Frame_Reader returns any other error, THEN THE Stream_Reader SHALL return an error that wraps it with `%w`
   and for which `errors.Is(err, io.EOF)` is false.
6. IF the Frame_Reader returns a Frame whose type is not the Stream's Frame_Type, THEN THE Stream_Reader SHALL return an
   error for which `errors.Is(err, ErrWrongFrameType)` is true and `errors.Is(err, io.EOF)` is false.
7. WHEN a `Read` has returned an error other than `io.EOF`, THE Stream_Reader SHALL return the same error from every
   later `Read` without reading the underlying reader.
8. WHEN the Stream_Reader returns `io.EOF`, THE Stream_Reader SHALL have read no byte beyond the End_Frame.
9. FOR ALL byte strings of 0 to 600,000 bytes written through a Stream_Writer in any partition and read through a
   Stream_Reader with any sequence of buffer sizes from 1 to 300,000 bytes, THE Stream_Reader SHALL return the string
   and then `io.EOF` (the round-trip property).
10. FOR ALL streams of criterion 9 and every cut offset from 0 to the byte length of the stream minus 1, reading the
    first offset bytes through a Stream_Reader SHALL return an error for which `errors.Is(err, io.EOF)` is false, after
    returning only bytes that are a prefix of the original string (the truncation property). This includes the offset
    0, an empty input, and the offset that cuts off only the End_Frame.

### Requirement 8: Sanitize

**User Story:** As the developer of `cmd/airlock`, I want non-tty guest output, stderr and error text to lose every
control byte that could drive the host terminal, so that guest text cannot inject an escape sequence.

#### Acceptance Criteria

1. WHEN the Sanitizer is called with a string, THE Sanitizer SHALL build its result from the input one unit at a
   time, in order, where a unit is one decoded rune or one byte that is not part of a valid UTF-8 encoding.
2. WHEN a unit is ESC (U+001B), THE Sanitizer SHALL emit U+241B.
3. WHEN a unit is LF (U+000A), TAB (U+0009) or CR (U+000D), THE Sanitizer SHALL emit it unchanged.
4. WHEN a unit is a Control_Rune other than ESC, LF, TAB and CR, THE Sanitizer SHALL emit U+00B7. This covers U+0000 to
   U+001F, U+007F and U+0080 to U+009F, including the C1 controls U+0090, U+009B, U+009D, U+009E and U+009F that open
   a string or a CSI sequence.
5. WHEN a unit is a byte that is not part of a valid UTF-8 encoding, THE Sanitizer SHALL emit one Replacement_Rune for
   that byte, so that a run of `k` such bytes gives `k` Replacement_Runes.
6. WHEN a unit is any other rune, including a Format_Rune and a Line_Separator_Rune, THE Sanitizer SHALL emit it
   unchanged.
7. FOR ALL byte strings, THE result of the Sanitizer SHALL be valid UTF-8, SHALL contain no ESC, and SHALL contain no
   Control_Rune other than LF, TAB and CR.
8. FOR ALL byte strings `s`, `Sanitize(Sanitize(s))` SHALL equal `Sanitize(s)` (idempotence).
9. FOR ALL valid UTF-8 strings that contain no Control_Rune, THE Sanitizer SHALL return the string unchanged.
10. FOR ALL byte strings and every split of the string into two parts at any byte offset, THE concatenation of the
    Sanitizer results of the two parts SHALL satisfy criterion 7, so that sanitizing a stream chunk by chunk is safe.
11. THE Test_Suite SHALL include a decision table for the Sanitizer with at least these inputs: `ESC [ 3 1 m`;
    `ESC ] 5 2 ; c ; AAAA BEL`; NUL; DEL; `CR LF`; a bare CR; U+009B encoded as `C2 9B`; the lone byte `9B`; the lone
    bytes `C0 80`, `ED A0 80` and `F4 90 80 80`; and a multi-byte rune cut after its first byte.

### Requirement 9: SanitizeReview

**User Story:** As the developer of `airlock diff`, I want review text to show every invisible or line-rewriting
character as visible text, so that a reviewer sees what a hostile file contains and cannot be misled by how it renders.

#### Acceptance Criteria

1. WHEN the Review_Sanitizer is called with a string, THE Review_Sanitizer SHALL return the result of the Sanitizer
   for that string with the changes of criteria 2 to 4.
2. WHEN a CR is not immediately followed by an LF in the input, including a CR at the end of the input, THE
   Review_Sanitizer SHALL emit U+240D for it.
3. WHEN a CR is immediately followed by an LF, THE Review_Sanitizer SHALL emit both unchanged.
4. WHEN a unit is a Format_Rune, THE Review_Sanitizer SHALL emit `<U+`, the scalar value as at least four uppercase
   hexadecimal digits, and `>`. For example U+200B gives `<U+200B>` and U+E0001 gives `<U+E0001>`.
5. FOR ALL byte strings, THE result of the Review_Sanitizer SHALL be valid UTF-8, SHALL contain no ESC and no Format_Rune,
   SHALL contain no Control_Rune other than LF, TAB and CR, and SHALL contain a CR only directly before an LF.
6. FOR ALL byte strings `s`, `SanitizeReview(SanitizeReview(s))` SHALL equal `SanitizeReview(s)` (idempotence).
7. FOR ALL valid UTF-8 strings that contain no Control_Rune, no Format_Rune and no CR, THE Review_Sanitizer SHALL
   return the string unchanged.
8. THE Test_Suite SHALL include a decision table for the Review_Sanitizer with at least these inputs: a bare CR in the
   middle of a line; `CR CR LF`; a CR at the end of the input; U+202E; U+200B; U+FEFF; U+FE0F; U+00AD; U+E0001; and a
   rune from each of the categories Cc and Cf next to an LF.

### Requirement 10: OneLine

**User Story:** As the developer of `cmd/airlock`, I want a guest-chosen name quoted so that it stays on one line,
cannot overwrite or reorder the text around it, and can be told apart from that text, so that a hostile file name
cannot forge or hide a line of output.

#### Acceptance Criteria

1. THE One_Line_Quoter SHALL return a double-quoted Go string literal for which `strconv.Unquote` returns the input
   bytes exactly.
2. THE One_Line_Quoter SHALL escape every `"` and every `\` of the input.
3. THE One_Line_Quoter SHALL escape every Control_Rune, every Format_Rune and every Line_Separator_Rune of the input
   with a Go escape sequence (`\n`, `\r`, `\t`, `\xNN`, `\uNNNN` or `\UNNNNNNNN`) and SHALL NOT emit any of them
   unescaped.
4. THE One_Line_Quoter SHALL escape every byte that is not part of a valid UTF-8 encoding as `\xNN`.
5. THE One_Line_Quoter SHALL emit every other rune unchanged.
6. FOR ALL byte strings, THE result of the One_Line_Quoter SHALL satisfy criterion 1 (the round-trip property),
   SHALL be valid UTF-8, SHALL contain no Control_Rune, no Format_Rune and no Line_Separator_Rune, and SHALL contain no
   LF or CR byte.
7. THE Test_Suite SHALL include a decision table for the One_Line_Quoter with at least these inputs: a name with
   LF; a name with CR and then text that would overwrite the start of a line; a name with ESC; a name with U+202E in
   the middle (`evil` U+202E `gpj.exe`); a name with U+200B; a name with U+2028; a name with `"` and `\`; a name
   that ends with spaces; an empty name; a name with a lone byte `FF`; and a name of non-ASCII letters that
   contains no Control_Rune, Format_Rune or Line_Separator_Rune.
8. THE Test_Suite SHALL include a fuzz target `FuzzSanitizers` for criteria 7, 8 and 10 of requirement 8, criteria 5
   and 6 of requirement 9 and criterion 6 of this requirement, with its seed corpus under `testdata/fuzz/FuzzSanitizers/`. The
   corpus SHALL include every input of the three decision tables.

### Requirement 11: TermFilter state, chunking and output guarantees

**User Story:** As the developer of `cmd/airlock`, I want tty output filtered by a state machine whose result does not
depend on how the bytes arrive, so that a guest cannot hide an escape sequence by splitting it across reads.

#### Acceptance Criteria

1. WHEN a Term_Filter is created, THE Term_Filter SHALL be in the `ground` Filter_State and hold no byte.
2. WHEN a Filter_Call receives a chunk, THE Term_Filter SHALL return exactly the bytes that the rules of requirements
   12 to 14 allow and that this chunk completes, so that a chunk of 0 bytes returns no byte and a chunk can complete a
   sequence that an earlier chunk began.
3. THE Term_Filter SHALL emit no byte of a sequence or of a UTF-8 encoding until the sequence or encoding is complete
   and allowed, and SHALL emit no byte of a sequence or encoding that the input leaves incomplete.
4. THE Term_Filter SHALL emit only bytes that it received, unchanged and in the order received.
5. THE Term_Filter SHALL hold at most 66 bytes of earlier input between Filter_Calls (the two introducer bytes and the
   CSI_Buffer_Cap) and SHALL hold no byte of the content of a string sequence, so that its memory does not depend on the
   length of the input.
6. FOR ALL byte strings and all partitions of the string into chunks of 0 or more bytes, including partitions into
   single bytes, THE concatenation of the Filter_Call results over the chunks SHALL equal the Filter_Call result for the
   whole string as one chunk (the chunking-invariance property).
7. FOR ALL byte strings, THE result of the Term_Filter SHALL be a concatenation of Allowed_Tokens, as an independent
   recognizer in the Test_Suite decides, where the recognizer shares no code with the Term_Filter.
8. FOR ALL byte strings, filtering the result of the Term_Filter again with a new Term_Filter SHALL return the same
   bytes (idempotence).
9. THE Test_Suite SHALL include a decision table for the Term_Filter with at least one row for every rule of
   requirements 12 to 14 and, among the dropped inputs, one row each for: an OSC string ended by BEL and one ended by
   `ESC \`; an OSC 52 clipboard write; a DCS string; an APC string; a PM string; a SOS string; DA (`CSI c` and
   `CSI > c`); DSR (`CSI 6 n`); XTVERSION (`CSI > 0 q`); DECRQM (`CSI ? 1049 $ p`); window operations (`CSI 21 t`);
   a charset designation (`ESC ( B`); `ESC c`; `CSI 4 h` and `CSI 4 l`; kitty keyboard (`CSI > 1 u`, `CSI = 5 ; 1 u`,
   `CSI < u`, `CSI ? u`); modifyOtherKeys (`CSI > 4 ; 2 m`); `CSI 1 ; 2 ; 3 ; 4 ; 5 T`; a raw byte 0x9B; U+009B encoded
   as `C2 9B`; DEL; ENQ; SO; SI.
10. THE Test_Suite SHALL include a fuzz target `FuzzTermFilter` that takes a byte string and a split offset and checks
    criteria 4 and 6 to 8, with its seed corpus under `testdata/fuzz/FuzzTermFilter/`. The corpus SHALL include every
    dropped input of criterion 9, a CSI_Body of 64 bytes and one of 65 bytes, and a CSI_Sequence cut at every offset.

### Requirement 12: TermFilter ground state

**User Story:** As the host user, I want plain text and the few harmless control bytes to pass and everything else to
disappear, so that ordinary program output is readable and no control byte reaches the terminal by accident.

#### Acceptance Criteria

1. WHILE the Term_Filter is in `ground`, WHEN a Printable_ASCII byte arrives, THE Term_Filter SHALL emit it.
2. WHILE the Term_Filter is in `ground`, WHEN an Allowed_C0 byte arrives, THE Term_Filter SHALL emit it.
3. WHILE the Term_Filter is in `ground`, WHEN the byte ESC (0x1B) arrives, THE Term_Filter SHALL enter `ESC` and emit
   nothing.
4. WHILE the Term_Filter is in `ground`, WHEN any other byte of 0x00 to 0x1F arrives, or DEL (0x7F), THE Term_Filter
   SHALL drop it. This covers NUL, ENQ (0x05), SO (0x0E), SI (0x0F), CAN (0x18) and SUB (0x1A).
5. WHILE the Term_Filter is in `ground`, WHEN the bytes of a valid UTF-8 encoding of a scalar value of U+00A0 or above
   arrive, including a Format_Rune and including an encoding split across Filter_Calls, THE Term_Filter SHALL emit all
   bytes of the encoding unchanged.
6. WHILE the Term_Filter is in `ground`, WHEN the bytes of a valid UTF-8 encoding of a scalar value of U+0080 to
   U+009F (`C2 80` to `C2 9F`) arrive, THE Term_Filter SHALL drop all of them.
7. WHILE the Term_Filter is in `ground`, WHEN a byte arrives that is not part of a valid UTF-8 encoding, including a
   raw byte of 0x80 to 0x9F, a stray continuation byte, an overlong or surrogate encoding, an encoding above U+10FFFF
   and a byte of 0xF5 to 0xFF, THE Term_Filter SHALL drop it.
8. IF a byte arrives that cannot continue the UTF-8 encoding begun by bytes already held, THEN THE Term_Filter SHALL
   drop the held bytes and process the arriving byte as a new byte in `ground`.
9. THE Term_Filter SHALL decide validity of a UTF-8 encoding exactly as `unicode/utf8` defines it.

### Requirement 13: TermFilter ESC sequences and strings

**User Story:** As the host user, I want every string sequence and every escape sequence outside a short allow-list
dropped whole, so that a title, clipboard, device-control or query sequence from the guest never reaches my terminal.

#### Acceptance Criteria

1. WHILE the Term_Filter is in `ESC`, WHEN an ESC_Final arrives, THE Term_Filter SHALL emit `ESC` and that byte and
   enter `ground`.
2. WHILE the Term_Filter is in `ESC`, WHEN `[` arrives, THE Term_Filter SHALL enter `CSI` with an empty CSI_Body and
   emit nothing.
3. WHILE the Term_Filter is in `ESC`, WHEN a String_Introducer arrives, THE Term_Filter SHALL enter `string` and emit
   nothing.
4. WHILE the Term_Filter is in `ESC`, WHEN a byte of 0x20 to 0x2F arrives, THE Term_Filter SHALL enter
   `ESC-intermediate` and emit nothing.
5. WHILE the Term_Filter is in `ESC`, WHEN any other byte of 0x30 to 0x7E arrives, including `c`, `Z`, `N`, `O` and
   `\`, THE Term_Filter SHALL drop the `ESC` and that byte and enter `ground`.
6. WHILE the Term_Filter is in `ESC`, WHEN ESC arrives, THE Term_Filter SHALL drop the earlier ESC and stay in `ESC`.
   WHEN CAN (0x18) or SUB (0x1A) arrives, THE Term_Filter SHALL drop both bytes and enter `ground`. WHEN any other byte
   arrives, THE Term_Filter SHALL drop the ESC and process that byte in `ground`.
7. WHILE the Term_Filter is in `ESC-intermediate`, WHEN a byte of 0x20 to 0x2F arrives, THE Term_Filter SHALL stay in
   `ESC-intermediate`. WHEN a byte of 0x30 to 0x7E arrives, THE Term_Filter SHALL drop the sequence and enter
   `ground`. WHEN ESC arrives, THE Term_Filter SHALL drop the sequence and enter `ESC`. WHEN CAN or SUB arrives, THE
   Term_Filter SHALL drop the sequence and the byte and enter `ground`. WHEN any other byte arrives, THE Term_Filter
   SHALL drop the sequence and process that byte in `ground`.
8. WHILE the Term_Filter is in `string`, THE Term_Filter SHALL drop every byte. WHEN BEL, CAN or SUB arrives, THE
   Term_Filter SHALL drop it and enter `ground`. WHEN ESC arrives, THE Term_Filter SHALL enter `string-ESC`.
9. WHILE the Term_Filter is in `string-ESC`, WHEN `\` arrives, THE Term_Filter SHALL drop it and enter `ground`. WHEN
   any other byte arrives, THE Term_Filter SHALL treat the string as ended and process that byte as in `ESC`.
10. THE Term_Filter SHALL drop OSC, DCS, APC, PM and SOS strings of any length in full, including every byte of the
    content and of the terminator.

### Requirement 14: TermFilter CSI sequences

**User Story:** As the host user, I want only the cursor, erase, colour and mode sequences that full-screen programs
need to reach my terminal, so that a guest cannot query the terminal, change its keyboard protocol, resize its window
or switch on a mode I did not allow.

#### Acceptance Criteria

1. WHILE the Term_Filter is in `CSI`, WHEN a byte of 0x20 to 0x2F, or a byte of 0x30 to 0x3F that follows no byte of
   0x20 to 0x2F in the CSI_Body, arrives and the CSI_Body holds fewer than CSI_Buffer_Cap bytes, THE Term_Filter SHALL
   append the byte to the CSI_Body and emit nothing.
2. IF the CSI_Body would exceed CSI_Buffer_Cap bytes, or a byte of 0x30 to 0x3F arrives after a byte of 0x20 to 0x2F,
   THEN THE Term_Filter SHALL mark the sequence as dropped, keep no further byte of it, and drop every byte up to and
   including its final byte.
3. WHILE the Term_Filter is in `CSI`, WHEN ESC arrives, THE Term_Filter SHALL drop the sequence and enter `ESC`. WHEN
   CAN or SUB arrives, THE Term_Filter SHALL drop the sequence and the byte and enter `ground`. WHEN any other byte
   outside 0x20 to 0x7E arrives, THE Term_Filter SHALL drop the sequence and process that byte in `ground`.
4. WHILE the Term_Filter is in `CSI`, WHEN a final byte of 0x40 to 0x7E arrives, THE Term_Filter SHALL enter `ground`
   and emit `ESC [`, the CSI_Body and the final byte when the sequence is allowed by criteria 5 to 9, and otherwise
   emit nothing.
5. THE Term_Filter SHALL allow a CSI_Sequence with no intermediate byte, no Private_Marker in its parameter bytes, and a
   final byte in the Safe_CSI_Finals.
6. THE Term_Filter SHALL allow a CSI_Sequence with no intermediate byte, no Private_Marker, a final byte `S` or `T`, and
   at most 6 parameter bytes, none of them `;` or `:`.
7. THE Term_Filter SHALL allow a CSI_Sequence with no intermediate byte, no Private_Marker, the final byte `b`, and at
   most 4 parameter bytes.
8. THE Term_Filter SHALL allow a CSI_Sequence whose CSI_Body is zero or more decimal digits followed by one SP (0x20),
   with the final byte `q`.
9. THE Term_Filter SHALL allow a CSI_Sequence whose CSI_Body is `?` followed by one or more items separated by `;`, with
   the final byte `h` or `l`, where each item is exactly the decimal text of one Allowed_Private_Mode, with no sign, no
   leading zero and no other character.
10. THE Term_Filter SHALL drop every CSI_Sequence that criteria 5 to 9 do not allow. This covers device attribute and
    status requests, XTVERSION, DECRQM, window operations (`t`), `h` and `l` without `?`, `h` and `l` with a mode
    outside the Allowed_Private_Modes or with an empty item, kitty keyboard and modifyOtherKeys sequences (a
    Private_Marker with `u` or `m`), `T` with five parameters, and every sequence with an intermediate byte other than
    the one in criterion 8.
11. IF a CSI_Body is exactly CSI_Buffer_Cap bytes and criteria 5 to 9 otherwise allow the sequence, THEN THE Term_Filter
    SHALL emit the sequence.
12. IF a CSI_Body is CSI_Buffer_Cap plus 1 bytes, THEN THE Term_Filter SHALL emit nothing for the sequence and SHALL
    drop every byte up to and including its final byte.

### Requirement 15: TermReset

**User Story:** As the host user, I want my terminal put back after a run, so that a guest that switched on mouse
reporting, the alternate screen, bracketed paste or a hidden cursor does not leave my shell unusable.

#### Acceptance Criteria

1. THE Proto_Package SHALL declare Term_Reset as a Go string constant, so that no importing code can change it.
2. THE Term_Reset SHALL contain, for each of the 16 Allowed_Private_Modes, exactly one `ESC [ ? <mode> h` or
   `ESC [ ? <mode> l`, with `h` for modes 7 and 25 and `l` for the other 14 modes.
3. THE Term_Reset SHALL also contain `ESC [ 0 m`, `ESC [ 0 SP q` and `ESC >`.
4. THE Term_Reset SHALL consist only of the sequences of criteria 2 and 3.
5. WHEN a new Term_Filter filters the Term_Reset as one chunk, THE Term_Filter SHALL return exactly the Term_Reset.

### Requirement 16: Test discipline

**User Story:** As the airlock developer, I want the tests of a security-critical wire and sanitizing package to be able
to fail, so that a passing run shows the rules hold.

#### Acceptance Criteria

1. THE Test_Suite SHALL include a `TestMain` that exits with a non-zero status before any test runs when
   `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an existing path, and SHALL set those three variables to
   paths below `t.TempDir()` in every test that touches files.
2. THE Test_Suite SHALL include a `rapid` property for each criterion of this document that begins with `FOR ALL`, and
   each property SHALL pass with `-rapid.checks=1000` under `-race`.
3. THE Test_Suite SHALL include a test for each criterion of this document that begins with `IF`. Each test SHALL
   trigger the condition and SHALL assert the result that the criterion states, and for a Frame_Writer, Stream_Writer
   or Stream_Reader criterion SHALL assert that the underlying writer received, or the underlying reader gave up, no
   byte beyond what the criterion allows.
4. THE Test_Suite SHALL include example tests for the Frame_Writer and the Frame_Reader at payload lengths 0, 1,
   Max_Frame minus 1, Max_Frame and Max_Frame plus 1.
5. IF a `rapid` property of requirements 4, 6, 7, 8, 9, 10 or 11 completes its run without generating at least one
   case that reaches the rule it checks, THEN THE Test_Suite SHALL fail that property. The cases are: for the Frame
   properties, a sequence of at least 2 Frames and a Frame with an empty payload; for the Stream properties, a string
   longer than Stream_Chunk_Size and a Write call of 0 bytes; for the sanitizer properties, an input with ESC, one with
   a C1 control, one with an invalid byte, one with a Format_Rune and one with a bare CR; for the Term_Filter
   properties, an allowed CSI_Sequence, a CSI_Sequence dropped for a Private_Marker, a string sequence, a CSI_Body longer
   than CSI_Buffer_Cap, a UTF-8 encoding split across two chunks, and a C1 control encoded in UTF-8.
6. WHEN `go test ./internal/proto` runs in Go_Env without `-fuzz`, THE Test_Suite SHALL run every seed corpus entry of
   `FuzzReadFrame`, `FuzzDecodeRequest`, `FuzzSanitizers` and `FuzzTermFilter` as a test case, and every entry SHALL
   pass.
7. IF a fuzz run finds a failing input, THEN THE Test_Suite SHALL add that input to the seed corpus of the target under
   `internal/proto/testdata/fuzz/<target name>/` and SHALL keep it there after the fix.
8. THE Test_Suite SHALL write no file outside `t.TempDir()` directories, SHALL read or write neither the real home
   directory, the real Keychain nor the real state directory, and SHALL write no byte to a terminal.

### Requirement 17: Mutation discipline and verification commands

**User Story:** As the airlock developer, I want every security rule of `internal/proto` to have a test that fails when
the rule is removed, so that a passing test suite proves something.

#### Acceptance Criteria

1. WHEN `go vet ./internal/proto` and `go test -race -count=1 ./internal/proto` run in Go_Env, and
   `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./internal/proto` runs in Go_Env, THE Proto_Package SHALL cause all
   three commands to exit with status 0.
2. WHEN `go test -race -count=1 ./internal/policy ./internal/capfs` runs in Go_Env after this feature is added, THE
   Policy_Package and Capfs_Package tests SHALL pass without any change to those packages.
3. THE Test_Suite SHALL include a Security_Rule_Register in `internal/proto/mutation_register_test.go`, exported as JSON
   by `TestSecurityRuleRegisterExport` to the path in the flag `-register.out`, in the format of the registers of
   `internal/policy` and `internal/capfs`: a `package` value of `internal/proto`, `entries` with the fields `id`,
   `criteria`, `tests`, `file`, `old` and `new`, and `exclusions` with the fields `criterion` and `reason`.
4. THE `file` of every entry SHALL be a non-test `.go` file directly in `internal/proto`, and its `old` text SHALL occur
   exactly once in that file, and the mutated package and its tests SHALL still build.
5. THE Test_Suite SHALL include a test `TestSecurityRuleRegister` that checks the Security_Rule_Register: unique ids,
   named tests that exist as top-level `Test` or `Fuzz` functions, an `old` text that occurs exactly once, a mutation that
   changes the text, and every required criterion of criterion 6 covered by an entry or excluded with a reason of one
   sentence. The test SHALL plant one defect of each kind in a fixture under `t.TempDir()` to show that each check can
   fail.
6. THE Security_Rule_Register SHALL contain an entry for each of: requirement 1 criterion 2; requirement 2 criterion 4;
   requirement 3 criteria 2, 4, 5 and 6; requirement 4 criteria 1, 2, 3, 4, 5 and 6; requirement 5 criteria 5, 9, 10
   and 11; requirement 6 criteria 3, 4, 5 and 7; requirement 7 criteria 3, 4, 5, 6, 7 and 8; requirement 8 criteria 2,
   3, 4 and 5; requirement 9 criteria 2, 3 and 4; requirement 10 criteria 2, 3 and 4; requirement 11 criteria 3 and 6;
   requirement 12 criteria 2, 4, 6, 7 and 8; requirement 13 criteria 1, 3, 4, 5, 8, 9 and 10; requirement 14 criteria
   2, 3, 5, 6, 7, 8, 9, 10, 11 and 12; and requirement 15 criteria 2 and 3.
7. WHEN the Mutation_Command runs, THE Mutation_Command SHALL report every entry as CAUGHT and exit with status 0, and
   every named test SHALL fail, and SHALL NOT hang, when its mutation is applied.
8. WHEN the Secret_Scan runs from the repository root, THE Secret_Scan SHALL exit with status 0 and write nothing to
   standard output or standard error, and any fake credential in a test fixture SHALL carry `airlock:allow-secret`
   with a reason.
