# Implementation Plan: proto

## Overview

This plan builds `internal/proto` (layer 4, build-order step 5 in `.kiro/steering/structure.md`) in Go, the language the
design uses. The package has no internal imports and builds unchanged for `GOOS=darwin GOARCH=arm64` and
`GOOS=linux GOARCH=arm64 CGO_ENABLED=0`.

Order of work: package scaffold and shared test helpers, frame layer, stream layer, `Request`, the three sanitizers,
`TermFilter` and `TermReset`, the Security_Rule_Register, then verification on both platforms and the mutation check.
Each implementation task is followed by the tests that exercise it. Tests are written with the code (build order), so no
test sub-task is optional and none carries the `*` marker. The property tests for frame round trip (Property 6) and
chunking invariance (Property 23) are required.

Scope: edit only `.kiro/specs/proto/` and `internal/proto/`. Do not touch `go.mod`, `go.sum`, `Makefile`, `scripts/`,
the steering files or any other package. Do not overwrite `.kiro/specs/proto/.config.kiro`. Do not add a Go module; the
test files import only the standard library and `pgregory.net/rapid`.

## Tasks

- [x] 1. Set up the package scaffold and shared test helpers
  - Create `internal/proto/` with its constants, sentinel errors and the test files that every later task uses.
  - Name test helpers with a per-file prefix so files written in the same wave do not collide.

  - [x] 1.1 Create `internal/proto/const.go` and `internal/proto/errors.go`
    - Add a package comment: layer 4, the only package shared by host and guest, standard library only, no build tags.
    - Declare untyped constants: `PortFS` 1024, `PortS3` 1025, `PortCtl` 1026, `PortProxy` 1027, `ProxyListen`
      `"127.0.0.1:8080"`, `MaxFrame` `1 << 20`, `MaxSeedHost` `32 << 20`, `MaxSeedGuest` `64 << 20` and `RemovedRecord`
      `"AIRLOCK.removed"`. Do not give any of them a type.
    - Declare the sentinels `ErrFrameTooLarge`, `ErrBadFrameType`, `ErrStreamClosed`, `ErrWrongFrameType` and
      `ErrInvalidRequest` (the last is a design addition, wrapped by every decode failure).
    - Use no build constraint, no `GOOS` or `GOARCH` file-name suffix and no `import "C"`.
    - _Requirements: 1.2, 1.4, 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_

  - [x] 1.2 Write `internal/proto/main_test.go`: the environment guard
    - Mirror `internal/capfs/main_test.go`: `isolatedEnvVars`, `TestMain`, `checkPresetEnv`, `isolateEnv`,
      `TestCheckPresetEnv` and `TestIsolateEnv`.
    - `TestMain` exits with status 1 before any test runs when `AIRLOCK_STATE`, `AIRLOCK_HOME` or `AIRLOCK_CACHE` names an
      existing path (a dangling symlink counts). `HOME` is not checked.
    - `isolateEnv(t)` points the three variables at distinct, not-yet-created paths below `t.TempDir()`. Any test that
      touches files calls it. No test writes a byte to a terminal.
    - _Requirements: 16.1, 16.8_

  - [x] 1.3 Write `internal/proto/reach_test.go`: the coverage tracker for property tests
    - Add a `reachTracker` type: `seen(label)` records a label, `missing(required ...string)` returns the labels never
      seen, and `require(t, labels...)` fails the test when any is missing.
    - Each `rapid` property calls `require` after `rapid.Check`, so a run that never reaches the rule it checks fails
      (Requirement 16 criterion 5).
    - Add a test that feeds `missing` a tracker with a gap and asserts it names the gap, so the check can fail.
    - _Requirements: 16.5_

  - [x] 1.4 Write `internal/proto/const_test.go`: constant values
    - Assert each value of Requirement 2 exactly, assert the four ports are pairwise distinct, and assert the ports
      are in the range of a vsock port.
    - Assert each constant is untyped by assigning it to two different compatible types in the same file (`int` and
      `int32` for ports; `int64` and `uint32` for the caps; `string` for the two strings). The file compiles only for an
      untyped constant that fits both.
    - _Requirements: 2.1, 2.2, 2.3, 2.4, 2.5, 2.6_

  - [x] 1.5 Write `internal/proto/purity_test.go`: the Import_Purity_Test
    - Parse every non-test `.go` file of the package with `go/parser` (`ImportsOnly`) regardless of build constraints.
      Count renamed, dot and blank imports.
    - Fail, naming the file and the import path, when a non-test file imports a path that starts with the module path
      (read from `go.mod`), or one of `os`, `os/exec`, `net`, `net/http`, `syscall`, `unsafe`, `io/ioutil`,
      `path/filepath`, or any path outside the standard library.
    - Fail when a `_test.go` file imports anything but the standard library and `pgregory.net/rapid`, or a module path.
    - Fail when a non-test file has a build constraint, a `GOOS` or `GOARCH` suffix in its name, or `import "C"`.
    - Fail when it finds no non-test `.go` file.
    - Plant each defect in a fixture directory under `t.TempDir()` and assert the test logic reports it. Follow
      `internal/capfs/purity_test.go` for how its source reads are marked for the host-file-access hook.
    - _Requirements: 1.1, 1.2, 1.3, 1.4, 1.11_

  - [x] 1.6 Write `internal/proto/corpus_test.go`: fuzz corpus helpers
    - Add `parseCorpusFile` for the Go fuzz corpus format (`go test fuzz v1`, then one line per argument: `string(...)`,
      `[]byte(...)`, integer types), `loadCorpus(t, target)` for `testdata/fuzz/<target>/`, and
      `assertCorpusContains(t, target, want ...)`.
    - Add `encodeCorpusEntry(args ...any) []byte` so seed files can be written without hand-quoting.
    - Add a test that points `assertCorpusContains` at a temporary corpus with a missing entry and asserts it fails.
    - _Requirements: 4.12, 5.13, 10.8, 11.10, 16.6_

- [x] 2. Implement the frame layer
  - Frame types, `WriteFrame` and `ReadFrame`, with generators, example tests, properties and a fuzz target.

  - [x] 2.1 Implement `internal/proto/frame.go`
    - Declare `type FrameType byte`, an unexported `[13]byte` set of `R S I Z W O E X C A Y T F` and
      `func (t FrameType) Valid() bool`. Do not name the 13 types in Go (their meaning belongs to the control protocol).
    - `WriteFrame(w io.Writer, t FrameType, payload []byte) error`: check the type (`ErrBadFrameType`) and then the
      length (`ErrFrameTooLarge`), both before any `Write`. Build one buffer of header plus payload and call `Write` once.
      Wrap an underlying error with `%w`. A short write with a nil error returns an error for which
      `errors.Is(err, io.ErrShortWrite)` is true. Keep no reference to the caller's slice.
    - `ReadFrame(r io.Reader) (FrameType, []byte, error)`: return `io.EOF` itself only when no header byte was read.
      Return `io.ErrUnexpectedEOF` (never `io.EOF`) after 1 to 4 header bytes or a short payload. Check the type byte
      before reading any payload, and check the length against `MaxFrame` before any `make`. Return a fresh payload
      slice per call and read exactly 5 plus the declared length bytes. Wrap any other reader error with `%w`.
    - _Requirements: 3.1, 3.2, 3.4, 3.5, 3.6, 3.7, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 4.8_

  - [x] 2.2 Write `internal/proto/gen_frame_test.go`: frame generators and spies
    - Generators for valid and invalid type bytes (13 and 243 values), payloads, single Frames, and Frame sequences of
      0 to 20 Frames with payloads of 0 to 4,096 bytes. Bias them so a sequence of at least 2 Frames and an empty
      payload appear within 100 iterations, and record both as `reachTracker` labels.
    - A generator for partitions of a byte string into read sizes, including the all-single-bytes partition and zero
      sized reads, and a `chunkedReader` that serves a string through a partition.
    - A `spyWriter` that records every `Write` call, a `countingReader` that records bytes consumed, and a
      `failAfterReader` that fails the test when asked for a byte past a limit.
    - An independent frame encoder (type byte, big-endian length, payload) that does not call `WriteFrame`, used as the
      oracle in later tests.
    - _Requirements: 4.9, 16.5_

  - [x] 2.3 Write `internal/proto/frame_test.go`: example and `IF` tests
    - Example tests for `WriteFrame` and `ReadFrame` at payload lengths 0, 1, `MaxFrame-1`, `MaxFrame` and `MaxFrame+1`.
    - `WriteFrame`: oversize payload gives `ErrFrameTooLarge` and no `Write`; each of the 243 non-types gives
      `ErrBadFrameType` and no `Write`; an underlying error is wrapped with `%w`; a short write gives `io.ErrShortWrite`;
      every success makes exactly one `Write` call.
    - `ReadFrame`: empty input gives `io.EOF`; a cut after 1, 2, 3 and 4 header bytes gives `io.ErrUnexpectedEOF` and not
      `io.EOF`; a complete header with 0 payload bytes for a declared length above 0, and a partial payload, give
      `io.ErrUnexpectedEOF`; declared lengths 4,294,967,295 and `MaxFrame+1` give `ErrFrameTooLarge` after reading only 5
      bytes; a non-type byte gives `ErrBadFrameType` after reading only 5 bytes; a non-EOF reader error is wrapped and is
      not `io.EOF`; a valid Frame followed by sentinel bytes consumes exactly 5 plus the length bytes.
    - Assert exactly 13 byte values are Frame_Types.
    - _Requirements: 3.1, 3.4, 3.5, 3.6, 4.1, 4.2, 4.3, 4.4, 4.5, 4.6, 4.7, 16.3, 16.4_

  - [x] 2.4 Write property test for frame-type classification
    - File: `internal/proto/prop_frame_type_test.go`
    - **Property 1: Frame-type classification is exact**
    - **Validates: Requirements 3.1, 3.5, 4.5**

  - [x] 2.5 Write property test for frame layout
    - File: `internal/proto/prop_frame_layout_test.go`
    - **Property 2: Frame layout**
    - **Validates: Requirements 3.2, 3.3**

  - [x] 2.6 Write property test for payload non-retention
    - File: `internal/proto/prop_frame_noretain_test.go`
    - **Property 3: `WriteFrame` does not retain or mutate the caller's payload**
    - **Validates: Requirements 3.7**

  - [x] 2.7 Write property test for concurrent writers
    - File: `internal/proto/prop_frame_concurrent_test.go`
    - **Property 4: Concurrent `WriteFrame` calls never interleave**
    - Run goroutines that hold one shared mutex around `WriteFrame`, and a second variant without the mutex over a
      writer that is atomic per `Write` call, so the one-`Write`-call rule is what keeps frames whole. Run under `-race`.
    - **Validates: Requirements 3.8**

  - [x] 2.8 Write property test for oversize lengths
    - File: `internal/proto/prop_frame_oversize_test.go`
    - **Property 5: Oversize or unreachable lengths are rejected before any read or allocation**
    - Use a reader that fails the test if asked for a byte after the header, and assert the bytes allocated across the
      call (`runtime.MemStats.TotalAlloc` delta) stay below 64 KiB.
    - **Validates: Requirements 4.4**

  - [x] 2.9 Write property test for frame round trip
    - File: `internal/proto/prop_frame_roundtrip_test.go`
    - **Property 6: Frame round trip**
    - Use the partition generator, including one-byte reads. Require the labels "sequence of at least 2 Frames" and
      "empty payload".
    - **Validates: Requirements 4.9**

  - [x] 2.10 Write property test for frame truncation
    - File: `internal/proto/prop_frame_truncation_test.go`
    - **Property 7: Frame truncation**
    - Draw the cut offset, biased to 0, every Frame boundary and one byte either side. Also cut at every offset of a small
      fixed sequence (payloads of at most 16 bytes) in an example test, so the "every offset" wording is covered.
    - **Validates: Requirements 4.10**

  - [x] 2.11 Write property test and fuzz target for `ReadFrame` totality
    - Files: `internal/proto/prop_frame_total_test.go`, `internal/proto/fuzz_readframe_test.go`, corpus under
      `internal/proto/testdata/fuzz/FuzzReadFrame/`
    - **Property 8: `ReadFrame` totality and self-consistency**
    - Count consumed bytes with `countingReader` and assert each returned Frame re-encodes to exactly those bytes.
    - `FuzzReadFrame` seeds: a header declaring 4,294,967,295; one declaring `MaxFrame+1`; one declaring `MaxFrame` with
      no payload; headers cut after 1, 2, 3 and 4 bytes; a non-type byte; a zero-length Frame. Add a test that uses
      `assertCorpusContains` for every one of them.
    - **Validates: Requirements 4.11, 4.12**

  - [x] 2.12 Write property test for payload independence
    - File: `internal/proto/prop_frame_independent_test.go`
    - **Property 9: `ReadFrame`'s returned payload is independent of later calls**
    - **Validates: Requirements 4.8**

- [x] 3. Checkpoint - Ensure the frame layer passes
  - Ensure all tests pass, ask the user if questions arise.

- [x] 4. Implement the stream layer
  - `StreamWriter` and `StreamReader` on top of the frame layer.

  - [x] 4.1 Implement `internal/proto/stream.go`
    - `NewStreamWriter(w io.Writer, t FrameType) (*StreamWriter, error)` and `NewStreamReader(r io.Reader, t FrameType)
      (*StreamReader, error)` return `ErrBadFrameType` (wrapped) and a nil value for a byte that is not a Frame_Type.
      Neither constructor reads or writes.
    - `StreamWriter.Write`: 0 bytes writes nothing and returns `0, nil`. Otherwise write Frames of exactly 262,144 bytes
      (an unexported `streamChunkSize`) and one last Frame of 1 to 262,144 bytes through `WriteFrame`, and return `n`. On a
      `WriteFrame` error, return it wrapped with `%w` and a count of whole Frames only, and mark the writer failed so every
      later `Write` and `Close` returns an error (`ErrStreamClosed` joined with the original) and writes nothing.
    - `StreamWriter.Close`: write exactly one empty Frame, return nil, never close the underlying writer. Use after close
      returns `ErrStreamClosed` and writes nothing.
    - `StreamReader.Read`: serve unread payload first and read a new Frame only when none is left. An empty Frame of the
      stream's type returns `0, io.EOF`, and every later `Read` returns `io.EOF` without touching the reader. `io.EOF`
      from `ReadFrame` becomes a wrapped `io.ErrUnexpectedEOF`. A frame of another type gives `ErrWrongFrameType`. Any
      other error is wrapped with `%w`. Every non-EOF error is sticky. A zero-length buffer returns `0, nil` without
      reading, and a comment states that choice.
    - _Requirements: 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8_

  - [x] 4.2 Write `internal/proto/gen_stream_test.go`: stream generators
    - A byte-string generator up to 600,000 bytes, weighted so that strings longer than 262,144 bytes are rare enough for
      `-race -rapid.checks=1000` to finish well inside the 300 seconds the mutation check allows per entry, yet appear
      within 100 iterations. Record the labels "longer than Stream_Chunk_Size" and "Write of 0 bytes".
    - Generators for partitions into `Write` calls (including zero-length writes) and for read-buffer size sequences of 1
      to 300,000 bytes. Use a literal 262,144 in tests, not the package's unexported constant.
    - A `failingWriter` that fails on the Nth `Write`, a `closeRecorder` writer, and a reader with a hard cap on the number
      of reads so a mutated loop fails instead of hanging.
    - _Requirements: 6.8, 7.9, 7.10, 16.5_

  - [x] 4.3 Write `internal/proto/stream_test.go`: example and `IF` tests
    - `StreamWriter`: nothing written before the first `Write` or `Close`; a non-type byte gives `ErrBadFrameType`; a
      zero-byte `Write` writes nothing; `Close` writes exactly one End_Frame and does not close the underlying writer;
      `Write` and `Close` after `Close` give `ErrStreamClosed` and write nothing; a failed `Write` wraps the cause, reports
      whole Frames only, and every later `Write` and `Close` returns an error and writes nothing (no End_Frame).
    - `StreamReader`: nothing read before the first `Read`; a non-type byte gives `ErrBadFrameType`; an End_Frame gives
      `io.EOF` and later reads do not touch the reader; `io.EOF` before the End_Frame gives `io.ErrUnexpectedEOF` and not
      `io.EOF`; another reader error is wrapped and not `io.EOF`; a wrong-type Frame gives `ErrWrongFrameType`; a non-EOF
      error repeats on every later `Read` with no further read; no byte beyond the End_Frame is consumed.
    - _Requirements: 6.1, 6.2, 6.4, 6.5, 6.6, 6.7, 7.1, 7.2, 7.3, 7.4, 7.5, 7.6, 7.7, 7.8, 16.3_

  - [x] 4.4 Write property test for the StreamWriter round trip
    - File: `internal/proto/prop_stream_write_test.go`
    - **Property 31: StreamWriter round trip**
    - Require the labels "longer than Stream_Chunk_Size" and "Write of 0 bytes".
    - **Validates: Requirements 6.3, 6.4, 6.5, 6.8**

  - [x] 4.5 Write property test for failed stream writes
    - File: `internal/proto/prop_stream_failure_test.go`
    - **Property 32: A failed `StreamWriter` write is never followed by an `End_Frame`**
    - **Validates: Requirements 6.7**

  - [x] 4.6 Write property test for StreamReader round trip and truncation
    - File: `internal/proto/prop_stream_read_test.go`
    - **Property 33: StreamReader round trip and truncation**
    - Draw the cut offset for long streams (biased to 0, each Frame boundary, one byte either side, and the length minus 1,
      which cuts off only the End_Frame) and cut at every offset of a small stream. Assert the bytes returned before the
      error are a prefix of the string, and that the error repeats.
    - **Validates: Requirements 7.2, 7.6, 7.7, 7.8, 7.9, 7.10**

- [x] 5. Implement the `Request` message
  - Strict JSON encoding and decoding of the command to run.

  - [x] 5.1 Implement `internal/proto/request.go`
    - Declare `CloneSpec{Bytes, Entries int64}` with keys `bytes` and `entries` (no `omitempty`) and
      `Request{Argv []string; Dir string; Env map[string]string; TTY bool; Rows, Cols int; SeedLen int64; Clone *CloneSpec}`
      with the JSON keys and `omitempty` rules of the design.
    - `EncodeRequest(Request) ([]byte, error)`: check every `argv` element, `dir` and every `env` name and value with
      `utf8.ValidString` before `json.Marshal`, and return an error and no bytes for invalid UTF-8. An encoding longer than
      `MaxFrame` returns `ErrFrameTooLarge` and no bytes. Error text never contains the offending value.
    - `DecodeRequest([]byte) (Request, error)`: accept exactly one JSON object and nothing else. The first byte must be `{`
      and no byte may follow the object, whitespace included (the literal reading of Requirement 5 criterion 9; record it in
      a comment). Use `json.Decoder` with `DisallowUnknownFields`. Take numeric fields only from JSON integers, and reject a
      string, fraction or exponent for them. Then range-check by hand: non-empty `argv`; `rows` and `cols` in 0..65,535;
      `seed_len` in 0..`MaxSeedHost`; `clone.bytes` and `clone.entries` at least 0.
    - Every decode error wraps `ErrInvalidRequest` and has fixed text that names the JSON key and the kind of defect. Never
      forward `encoding/json` error text, which echoes unknown key names, and never include a submitted value.
    - _Requirements: 5.1, 5.2, 5.3, 5.4, 5.5, 5.6, 5.9, 5.10, 5.11_

  - [x] 5.2 Write `internal/proto/gen_request_test.go`: `Request` generators
    - A `Request` generator with every optional field present and absent in every combination, `argv` of 1 to a few
      elements, `env` of 0 to several entries (nil and empty both), valid UTF-8 strings, and boundary values for `rows`,
      `cols`, `seed_len`, `clone.bytes` and `clone.entries` at and next to their limits.
    - A generator for hostile and malformed JSON documents whose `argv`, `dir`, `env` and unknown-key names carry unique
      marker strings, for the error-text property. Mark any credential-shaped fixture `airlock:allow-secret` with a reason.
    - An independent key-presence oracle written from the omission rules of Requirement 5 criterion 3.
    - _Requirements: 5.7, 5.8, 5.12, 5.11_

  - [x] 5.3 Write `internal/proto/request_test.go`: example and `IF` tests
    - Key-presence table: minimal `Request`, every key, `clone` with `bytes` and `entries` of 0 (both keys emitted), empty
      and nil `env`.
    - Encoder: invalid UTF-8 in `argv`, `dir`, an `env` name and an `env` value each give an error and no bytes; an encoding
      over `MaxFrame` gives `ErrFrameTooLarge` and no bytes.
    - Decoder rejection table: `null`, an array, empty input, a number, an object followed by a second object, an object
      followed by one byte (including a newline), an unknown key, a string or fractional number for `rows`, `argv` missing,
      `null` and `[]`, `rows` and `cols` of -1, 65,535 (accepted) and 65,536, `seed_len` of -1, `MaxSeedHost` (accepted)
      and `MaxSeedHost+1`, and negative `clone.bytes` and `clone.entries`.
    - Error text: for each rejected field, assert the text names the key and does not contain the `argv` element, `dir` value
      or `env` name or value.
    - _Requirements: 5.1, 5.2, 5.3, 5.5, 5.6, 5.9, 5.10, 5.11, 16.3_

  - [x] 5.4 Write property test for `Request` round trip and key presence
    - File: `internal/proto/prop_request_roundtrip_test.go`
    - **Property 10: `Request` round trip and optional-key presence**
    - **Validates: Requirements 5.1, 5.2, 5.3, 5.7, 5.8**

  - [x] 5.5 Write property test for encoder determinism
    - File: `internal/proto/prop_request_determinism_test.go`
    - **Property 11: `EncodeRequest` is deterministic**
    - Build equal `Request` values with `env` maps filled in different orders, and with nil and empty `env`.
    - **Validates: Requirements 5.4**

  - [x] 5.6 Write property test and fuzz target for decoder totality
    - Files: `internal/proto/prop_request_total_test.go`, `internal/proto/fuzz_decoderequest_test.go`, corpus under
      `internal/proto/testdata/fuzz/FuzzDecodeRequest/`
    - **Property 12: `DecodeRequest` totality and range invariant**
    - `FuzzDecodeRequest` seeds: a minimal valid `Request`; one with every key; an unknown key; a valid object followed by
      a second object; `null`; `seed_len` of `MaxSeedHost+1`; `rows` of 65,536; an empty `argv` array. Add a test that
      uses `assertCorpusContains` for each.
    - **Validates: Requirements 5.10, 5.12, 5.13**

  - [x] 5.7 Write property test for guest content in decoder errors
    - File: `internal/proto/prop_request_errtext_test.go`
    - **Property 13: `DecodeRequest` errors never carry guest content**
    - Walk the whole `errors.Unwrap` chain and check each message against every marker, including an unknown key name.
    - **Validates: Requirements 5.11**

- [x] 6. Checkpoint - Ensure the stream and request tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 7. Implement the three sanitizers
  - `Sanitize`, `SanitizeReview` and `OneLine`, all stateless and built from one unit iterator.

  - [x] 7.1 Implement `internal/proto/sanitize.go`
    - Add the shared unit iterator over `utf8.DecodeRuneInString`: a `RuneError` of width 1 is one invalid byte, and
      anything else is one rune (an encoded U+FFFD is a rune, not an error).
    - Add classifiers for Control_Rune (U+0000 to U+001F, U+007F, U+0080 to U+009F), Format_Rune (`unicode.Cf`,
      `unicode.Other_Default_Ignorable_Code_Point` or `unicode.Variation_Selector`) and Line_Separator_Rune
      (U+2028, U+2029).
    - `Sanitize(string) string`: ESC becomes U+241B; LF, TAB and CR are kept; any other Control_Rune becomes U+00B7; each
      invalid byte becomes one U+FFFD; every other rune, Format_Rune and Line_Separator_Rune included, is kept.
    - _Requirements: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6_

  - [x] 7.2 Implement `internal/proto/sanitizereview.go`
    - `SanitizeReview(string) string`: the result of `Sanitize` with three changes. A CR that is not directly followed by an
      LF (including a CR at the end of the input) becomes U+240D. A CR directly followed by an LF is kept with it. A
      Format_Rune becomes `<U+` plus at least four uppercase hexadecimal digits plus `>`.
    - _Requirements: 9.1, 9.2, 9.3, 9.4_

  - [x] 7.3 Implement `internal/proto/oneline.go`
    - `OneLine(string) string` returns a double-quoted Go string literal that `strconv.Unquote` inverts. Escape `"` and `\`.
      Escape every Control_Rune, Format_Rune and Line_Separator_Rune with `\n`, `\r`, `\t`, `\xNN`, `\uNNNN` or
      `\UNNNNNNNN`, and every invalid byte as `\xNN`. Keep every other rune. Do not call `strconv.Quote`, which leaves
      most Cf runes and U+2028 and U+2029 unescaped. The result has no raw LF or CR byte.
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5_

  - [x] 7.4 Write `internal/proto/gen_text_test.go`: text generators
    - A byte-string generator that mixes plain ASCII, ESC sequences, every Control_Rune (C1 raw bytes and C1 as UTF-8),
      Format_Runes (including supplementary-plane U+E0001), Line_Separator_Runes, bidi overrides, a bare CR, CR LF, and
      invalid-UTF-8 runs of varying length.
    - Record the labels "ESC", "C1 control", "invalid byte", "Format_Rune" and "bare CR" so each sanitizer property can
      require them.
    - Add independent oracle helpers for "no Control_Rune other than LF, TAB, CR", "valid UTF-8" and "contains a
      Format_Rune", written from the glossary and the `unicode` tables, not from the package's classifiers.
    - _Requirements: 8.7, 9.5, 10.6, 16.5_

  - [x] 7.5 Write `internal/proto/sanitize_test.go`: the `Sanitize` decision table
    - Rows: `ESC [ 3 1 m`; `ESC ] 5 2 ; c ; AAAA BEL`; NUL; DEL; `CR LF`; a bare CR; U+009B as `C2 9B`; the lone byte `9B`;
      the lone bytes `C0 80`, `ED A0 80` and `F4 90 80 80`; a multi-byte rune cut after its first byte. Add rows for each
      rule of Requirement 8 (a Format_Rune and U+2028 kept, an encoded U+FFFD kept, a run of `k` invalid bytes giving `k`
      U+FFFD). Export the inputs in a package-level slice for the fuzz corpus test.
    - _Requirements: 8.2, 8.3, 8.4, 8.5, 8.6, 8.11_

  - [x] 7.6 Write `internal/proto/sanitizereview_test.go`: the `SanitizeReview` decision table
    - Rows: a bare CR in the middle of a line; `CR CR LF`; a CR at the end of the input; U+202E; U+200B; U+FEFF; U+FE0F;
      U+00AD; U+E0001 (`<U+E0001>`); a Cc rune and a Cf rune next to an LF. Export the inputs for the fuzz corpus test.
    - _Requirements: 9.2, 9.3, 9.4, 9.8_

  - [x] 7.7 Write `internal/proto/oneline_test.go`: the `OneLine` decision table
    - Rows: a name with LF; a name with CR followed by text that would overwrite a line start; a name with ESC;
      `evil` U+202E `gpj.exe`; a name with U+200B; a name with U+2028; a name with `"` and `\`; a name that ends with spaces;
      an empty name; a name with the lone byte `FF`; a name of non-ASCII letters with no Control_Rune, Format_Rune or
      Line_Separator_Rune (kept unescaped). Assert each result with `strconv.Unquote`. Export the inputs for the corpus test.
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 10.5, 10.7_

  - [x] 7.8 Write property test for Sanitize closure
    - File: `internal/proto/prop_sanitize_closure_test.go`
    - **Property 14: Sanitize closure**
    - Require the labels "ESC", "C1 control", "invalid byte", "Format_Rune" and "bare CR".
    - **Validates: Requirements 8.7**

  - [x] 7.9 Write property test for Sanitize idempotence
    - File: `internal/proto/prop_sanitize_idempotent_test.go`
    - **Property 15: Sanitize idempotence**
    - **Validates: Requirements 8.8**

  - [x] 7.10 Write property test for Sanitize on clean text
    - File: `internal/proto/prop_sanitize_identity_test.go`
    - **Property 16: Sanitize is the identity on already-clean text**
    - **Validates: Requirements 8.9**

  - [x] 7.11 Write property test for Sanitize chunking safety
    - File: `internal/proto/prop_sanitize_split_test.go`
    - **Property 17: Sanitize is safe to apply chunk by chunk**
    - **Validates: Requirements 8.10**

  - [x] 7.12 Write property test for invalid-byte runs
    - File: `internal/proto/prop_sanitize_invalid_test.go`
    - **Property 18: Invalid-byte runs map one-for-one to replacement runes**
    - Build each input from complete runes separated by runs of `k` bytes that no valid encoding can contain (0x80 to 0xBF
      after a complete rune, 0xC0, 0xC1, 0xF5 to 0xFF).
    - **Validates: Requirements 8.5**

  - [x] 7.13 Write property test for SanitizeReview closure
    - File: `internal/proto/prop_review_closure_test.go`
    - **Property 19: SanitizeReview closure**
    - **Validates: Requirements 9.5**

  - [x] 7.14 Write property test for SanitizeReview idempotence
    - File: `internal/proto/prop_review_idempotent_test.go`
    - **Property 20: SanitizeReview idempotence**
    - **Validates: Requirements 9.6**

  - [x] 7.15 Write property test for SanitizeReview on clean text
    - File: `internal/proto/prop_review_identity_test.go`
    - **Property 21: SanitizeReview is the identity on already-clean text**
    - **Validates: Requirements 9.7**

  - [x] 7.16 Write property test for `OneLine`
    - File: `internal/proto/prop_oneline_test.go`
    - **Property 22: `OneLine` round trip and output shape**
    - **Validates: Requirements 10.1, 10.6**

  - [x] 7.17 Write the `FuzzSanitizers` target and its corpus
    - Files: `internal/proto/fuzz_sanitizers_test.go`, corpus under `internal/proto/testdata/fuzz/FuzzSanitizers/`
    - Check, for one input: the `Sanitize` closure, idempotence and split safety (Properties 14, 15, 17), the
      `SanitizeReview` closure and idempotence (Properties 19, 20), and the `OneLine` round trip and shape (Property 22).
    - Seed the corpus with every input of the three decision tables, and add a test that uses `assertCorpusContains` with
      the exported input slices of tasks 7.5 to 7.7.
    - _Requirements: 8.7, 8.8, 8.10, 9.5, 9.6, 10.6, 10.8_

- [x] 8. Checkpoint - Ensure the sanitizer tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 9. Implement `TermFilter` and `TermReset`
  - A chunking-invariant terminal output filter and the constant that restores the terminal after a run.

  - [x] 9.1 Implement the `TermFilter` state machine in `internal/proto/termfilter.go`
    - Declare `TermFilter`, `NewTermFilter()` and `(*TermFilter).Filter(chunk []byte) []byte` with the six states `ground`,
      `ESC`, `ESC-intermediate`, `CSI`, `string` and `string-ESC`. State is the state value, a CSI body buffer of at most 64
      bytes, a "dropped" flag and at most 3 held UTF-8 bytes. `Filter` returns a new slice and never aliases or keeps
      `chunk`. The `string` states keep no content.
    - Ground (Requirement 12): emit Printable_ASCII and Allowed_C0; ESC enters `ESC`; drop other C0, DEL, C1 as `C2 80` to
      `C2 9F`, and any byte that is not part of a valid encoding; emit valid encodings of U+00A0 and above whole, including
      one split across calls; a byte that cannot continue a held encoding drops the held bytes and is processed in `ground`.
      Decide validity with `unicode/utf8` (for example `utf8.FullRune` and `utf8.DecodeRune` on the held bytes plus the new
      byte).
    - `ESC`, `ESC-intermediate`, `string` and `string-ESC` (Requirement 13) exactly as written, including CAN and SUB, ESC
      restarting a sequence, and `ESC \` ending a string.
    - `CSI` (Requirement 14 criteria 1 to 4, 11, 12): collect up to 64 body bytes; an overflow or a parameter byte after an
      intermediate byte sets the dropped flag and keeps no more of the body; ESC, CAN, SUB and other bytes outside
      0x20 to 0x7E end the sequence as the requirement says; a final byte returns to `ground` and emits `ESC [`, the body
      and the final byte only when `csiAllowed(body, final)` is true. For now `csiAllowed` returns false, so the filter
      fails closed until task 9.2.
    - _Requirements: 11.1, 11.2, 11.3, 11.4, 11.5, 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 12.7, 12.8, 12.9, 13.1, 13.2, 13.3, 13.4, 13.5, 13.6, 13.7, 13.8, 13.9, 13.10, 14.1, 14.2, 14.3, 14.4_

  - [x] 9.2 Implement the CSI allow-list in `internal/proto/termfilter.go`
    - Replace the stub with `csiAllowed(body []byte, final byte) bool` from Requirement 14 criteria 5 to 10:
      no intermediate byte, no Private_Marker (`<`, `=`, `>`, `?`) and a final byte in `@`, `A` to `M`, `P`, `X`, `Z`, `\`, `a`,
      `d`, `e`, `f`, `m`, `r`, `s`, `u` with any parameters; `S` or `T` with at most 6 parameter bytes and no `;` or `:`;
      `b` with at most 4 parameter bytes; zero or more digits then one SP with final `q`; and `?` followed by `;`-separated
      items, final `h` or `l`, each item exactly the decimal text of one of 1, 7, 12, 25, 47, 1000, 1002, 1003, 1004, 1006,
      1047, 1048, 1049, 2004, 2026, 2027 (no sign, no leading zero, no empty item). Compare modes as exact text.
    - Do not special-case any parameter of an allowed final (`CSI 3 J` passes; design decision D-2) and keep `\` as written
      (open question 5).
    - A body of exactly 64 bytes that otherwise matches is emitted; a body of 65 bytes is dropped through its final byte.
    - _Requirements: 14.5, 14.6, 14.7, 14.8, 14.9, 14.10, 14.11, 14.12_

  - [x] 9.3 Implement `internal/proto/termreset.go`
    - Declare `const TermReset` as an untyped string constant (a concatenation of literals): for each of the 16 allowed
      private modes in order, one `ESC [ ? <mode> h` (modes 7 and 25) or `ESC [ ? <mode> l` (the other 14), then
      `ESC [ 0 m`, `ESC [ 0 SP q` and `ESC >`, and nothing else. Do not add `CSI r`.
    - _Requirements: 15.1, 15.2, 15.3, 15.4_

  - [x] 9.4 Write `internal/proto/recognizer_test.go`: the independent Allowed_Token recognizer
    - Write `recognizeAllowedTokens(out []byte) bool` from the glossary (Printable_ASCII, Allowed_C0, one valid encoding of
      U+00A0 or above, `ESC` plus an ESC_Final, one allowed CSI sequence). It shares no code with `termfilter.go`, uses its
      own private-mode list and finals table, and does not call `csiAllowed`.
    - Add a hand-checked accept and reject table so the recognizer itself can fail: an OSC body, `ESC c`, a lone ESC, a raw
      0x9B and `CSI c` are rejected; `TermReset` is accepted.
    - _Requirements: 11.7_

  - [x] 9.5 Write `internal/proto/gen_term_test.go`: terminal byte-string generators
    - Generate plain text, every allowed and disallowed CSI shape, bodies of 63, 64 and 65 bytes, every String_Introducer
      with BEL, `ESC \`, CAN and SUB terminators, UTF-8 split across chunks, and C1 controls encoded in UTF-8.
    - Add a partition generator that yields chunks of 0 or more bytes, including the all-single-bytes partition.
    - Record the labels "allowed CSI", "CSI dropped for Private_Marker", "string sequence", "CSI body over cap",
      "UTF-8 split across chunks" and "C1 in UTF-8".
    - _Requirements: 11.6, 16.5_

  - [x] 9.6 Write `internal/proto/termfilter_table_test.go`: ground, ESC and string decision table
    - One named row per rule of Requirements 12 and 13, each naming its criterion. Include: OSC ended by BEL and by `ESC \`;
      OSC 52; DCS; APC; PM; SOS; a charset designation `ESC ( B`; `ESC c`; a raw byte 0x9B; U+009B as `C2 9B`; DEL; ENQ; SO;
      SI; CAN and SUB in every state; a UTF-8 encoding split across two calls; a held encoding cut by an invalid byte.
    - Assert `Filter` returns a new slice, never aliases `chunk`, and returns no byte for a zero-length chunk. Export the
      dropped inputs for the corpus test.
    - _Requirements: 11.2, 11.3, 11.9, 12.1, 12.2, 12.3, 12.4, 12.5, 12.6, 12.7, 12.8, 13.1, 13.2, 13.3, 13.4, 13.5, 13.6, 13.7, 13.8, 13.9, 13.10, 16.3_

  - [x] 9.7 Write `internal/proto/termfilter_csi_table_test.go`: CSI decision table
    - One named row per rule of Requirement 14, each naming its criterion, for the allowed shapes (finals, `S` and `T` with 6
      parameters, `b` with 4, `q` with SP, every allowed private mode) and for the dropped inputs: DA (`CSI c`, `CSI > c`);
      DSR (`CSI 6 n`); XTVERSION (`CSI > 0 q`); DECRQM (`CSI ? 1049 $ p`); window operations (`CSI 21 t`); `CSI 4 h` and
      `CSI 4 l`; kitty keyboard (`CSI > 1 u`, `CSI = 5 ; 1 u`, `CSI < u`, `CSI ? u`); modifyOtherKeys (`CSI > 4 ; 2 m`);
      `CSI 1 ; 2 ; 3 ; 4 ; 5 T`; unknown, signed, zero-padded and empty private-mode items; bodies of exactly 64 and 65 bytes;
      a parameter byte after an intermediate byte; ESC, CAN, SUB and a raw high byte inside a body. Export the dropped inputs
      for the corpus test.
    - _Requirements: 11.9, 14.1, 14.2, 14.3, 14.4, 14.5, 14.6, 14.7, 14.8, 14.9, 14.10, 14.11, 14.12, 16.3_

  - [x] 9.8 Write `internal/proto/termreset_test.go`: `TermReset` tests
    - Parse `TermReset` with a test-local parser and assert: it is a string constant (`const _ string = TermReset`); it has
      exactly one toggle for each of the 16 modes, `h` for 7 and 25 and `l` for the others; it contains `ESC [ 0 m`,
      `ESC [ 0 SP q` and `ESC >`; it contains nothing else; and a new `TermFilter` returns exactly `TermReset` when given it
      as one chunk and when given it one byte at a time.
    - _Requirements: 15.1, 15.2, 15.3, 15.4, 15.5_

  - [x] 9.9 Write property test for chunking invariance
    - File: `internal/proto/prop_term_chunking_test.go`
    - **Property 23: `TermFilter` output does not depend on chunking**
    - Cover partitions with empty chunks and the all-single-bytes partition. Require all six `TermFilter` labels.
    - **Validates: Requirements 11.6**

  - [x] 9.10 Write property test for allowed-token output
    - File: `internal/proto/prop_term_tokens_test.go`
    - **Property 24: `TermFilter` output is exactly a concatenation of allowed tokens**
    - Use `recognizeAllowedTokens`, and assert no byte of any OSC, DCS, APC, PM or SOS string or terminator appears.
    - **Validates: Requirements 11.7, 13.10**

  - [x] 9.11 Write property test for `TermFilter` idempotence
    - File: `internal/proto/prop_term_idempotent_test.go`
    - **Property 25: `TermFilter` idempotence**
    - **Validates: Requirements 11.8**

  - [x] 9.12 Write property test for byte provenance
    - File: `internal/proto/prop_term_subsequence_test.go`
    - **Property 26: `TermFilter` never fabricates or reorders bytes**
    - **Validates: Requirements 11.4**

  - [x] 9.13 Write property test for bounded memory
    - File: `internal/proto/prop_term_memory_test.go`
    - **Property 27: `TermFilter` memory is bounded independent of input length**
    - After every `Filter` call, assert the held bytes (CSI body, pending UTF-8 and the two introducer bytes of the state)
      never exceed 66 and that no buffer capacity grows after a 1 MiB string sequence.
    - **Validates: Requirements 11.5**

  - [x] 9.14 Write property test for the UTF-8 judgment
    - File: `internal/proto/prop_term_utf8_test.go`
    - **Property 28: `TermFilter`'s UTF-8 validity judgment matches `unicode/utf8`**
    - Use inputs with no ESC and no disallowed C0 byte, and compare with an oracle built from `utf8.DecodeRune` that drops
      invalid bytes and U+0080 to U+009F and keeps U+00A0 and above.
    - **Validates: Requirements 12.9**

  - [x] 9.15 Write property test for the CSI allow-list
    - File: `internal/proto/prop_term_csi_test.go`
    - **Property 29: `TermFilter`'s CSI allow-list is exactly the five documented shapes**
    - Build sequences from random parameter, intermediate and final bytes with and without a Private_Marker, including
      bodies of 63 to 66 bytes. Decide the expected result with a test-local function written from Requirement 14 criteria
      5 to 10, not from `csiAllowed`.
    - **Validates: Requirements 14.4, 14.5, 14.6, 14.7, 14.8, 14.10**

  - [x] 9.16 Write property test for the private-mode grammar
    - File: `internal/proto/prop_term_privmode_test.go`
    - **Property 30: Private-mode set/reset grammar is exact**
    - Generate lists of valid modes and lists with an unknown mode, a leading zero, a sign, an empty item, a trailing `;`,
      a `?` that is not first, and extra characters. Use a test-local list of the 16 modes.
    - **Validates: Requirements 14.9**

  - [x] 9.17 Write the `FuzzTermFilter` target and its corpus
    - Files: `internal/proto/fuzz_termfilter_test.go`, corpus under `internal/proto/testdata/fuzz/FuzzTermFilter/`
    - Take a byte string and a split offset and check byte provenance (Property 26), chunking invariance at the split
      (Property 23), the independent recognizer (Property 24) and idempotence (Property 25).
    - Seed the corpus with every dropped input of the decision tables (tasks 9.6 and 9.7), a CSI body of 64 bytes and one of
      65 bytes, and one CSI sequence cut at every offset. Add a test that uses `assertCorpusContains` for each.
    - _Requirements: 11.4, 11.6, 11.7, 11.8, 11.10_

- [x] 10. Checkpoint - Ensure the TermFilter tests pass
  - Ensure all tests pass, ask the user if questions arise.

- [x] 11. Add the Security_Rule_Register
  - Every security rule gets a named test and one source mutation that `scripts/kiro-mutation-check.py` can apply.
  - The mutation check runs each entry's tests with `-race -rapid.checks=1000` and allows 300 seconds per entry for build
    and tests. Name fast tests (decision tables first, properties where the property is the only catcher), and write the
    tests so a mutated rule makes them fail instead of hang (bounded loops, capped reads).

  - [x] 11.1 Write `internal/proto/mutation_register_test.go`: register machinery
    - Mirror `internal/capfs/mutation_register_test.go`: the `-register.out` flag, `regPackage = "internal/proto"`,
      `regPackageDir`, `regEntry` (`id`, `criteria`, `tests`, `file`, `old`, `new`) and `regExclusion` (`criterion`,
      `reason`), package-level `regEntries` and `regExclusions` slices that the entry files fill from `init`, and
      `TestSecurityRuleRegisterExport` that writes the JSON.
    - Add `registerProblems(...)` that reports: a duplicate id; a named test that is not a top-level `Test` or `Fuzz`
      function; a `file` that is not a non-test `.go` file directly in `internal/proto`; an `old` text that does not occur
      exactly once; a mutation that does not change the text; and a required criterion that is neither covered nor excluded
      with a one-sentence reason. Keep the list of required criteria from Requirement 17 criterion 6.
    - Add tests that plant one defect of each kind in a fixture under `t.TempDir()` and assert `registerProblems` reports it.
    - _Requirements: 17.3, 17.4, 17.5_

  - [x] 11.2 Add register entries for the constants, imports, frames, streams and `Request`
    - File: `internal/proto/mutation_entries_wire_test.go`
    - One entry per rule: Requirement 1 criterion 2 (a banned import added to a non-test file, caught by the Import_Purity_Test);
      Requirement 2 criterion 4 (a changed cap); Requirement 3 criteria 2, 4, 5 and 6; Requirement 4 criteria 1, 2, 3, 4, 5 and 6;
      Requirement 5 criteria 5, 9, 10 and 11; Requirement 6 criteria 3, 4, 5 and 7; Requirement 7 criteria 3, 4, 5, 6, 7 and 8.
    - Each `old` text is copied from the source and occurs once in its file; each `new` text builds and makes at least one
      named test fail. Use the tests of tasks 1.5, 2.3 to 2.11, 4.3 to 4.6 and 5.3 to 5.7.
    - _Requirements: 1.12, 17.3, 17.4, 17.6_

  - [x] 11.3 Add register entries for the sanitizers
    - File: `internal/proto/mutation_entries_text_test.go`
    - One entry per rule: Requirement 8 criteria 2, 3, 4 and 5; Requirement 9 criteria 2, 3 and 4; Requirement 10 criteria 2, 3
      and 4. Use the decision tables of tasks 7.5 to 7.7 and the properties of tasks 7.8 to 7.16.
    - _Requirements: 17.3, 17.4, 17.6_

  - [x] 11.4 Add register entries for `TermFilter` and `TermReset`
    - File: `internal/proto/mutation_entries_term_test.go`
    - One entry per rule: Requirement 11 criteria 3 and 6; Requirement 12 criteria 2, 4, 6, 7 and 8; Requirement 13 criteria 1, 3,
      4, 5, 8, 9 and 10; Requirement 14 criteria 2, 3, 5, 6, 7, 8, 9, 10, 11 and 12; Requirement 15 criteria 2 and 3. Use the
      tests of tasks 9.6 to 9.16.
    - _Requirements: 17.3, 17.4, 17.6_

  - [x] 11.5 Write `TestSecurityRuleRegister` for the real register
    - Append to `internal/proto/mutation_register_test.go`: run `registerProblems` on `regEntries` and `regExclusions` and fail
      on any problem. Add a one-sentence exclusion for each required criterion that no source mutation can break, if any.
    - Check by hand that the export test runs:
      `go test -count=1 -run '^TestSecurityRuleRegisterExport$' ./internal/proto -register.out=<temp file>`.
    - _Requirements: 17.3, 17.5, 17.6_

- [x] 12. Run the verification commands
  - Run each command from the repository root with `DEVELOPER_DIR=/Library/Developer/CommandLineTools`. Fix any failure in
    `internal/proto/` and run the failing command again, then run the earlier ones once more if the fix touched shared code.

  - [x] 12.1 Verify the host build (darwin/arm64)
    - `GOOS=darwin GOARCH=arm64 go build ./internal/proto` and `GOOS=darwin GOARCH=arm64 go vet ./internal/proto` exit 0 and
      print nothing.
    - `go test -race -count=1 ./internal/proto` passes, and `go test -race -count=1 ./internal/proto -rapid.checks=1000`
      passes.
    - `go test -count=1 -v -run 'FuzzReadFrame|FuzzDecodeRequest|FuzzSanitizers|FuzzTermFilter' ./internal/proto` shows every
      seed corpus entry running and passing.
    - `gofmt -l internal` prints nothing, and `sh scripts/kiro-go-check.sh` exits 0 with no output.
    - _Requirements: 1.8, 1.9, 16.2, 16.6, 17.1_

  - [x] 12.2 Verify the guest build (linux/arm64, no cgo)
    - `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build ./internal/proto` and
      `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./internal/proto` exit 0 and print nothing. The vet run also type-checks the
      `_test.go` files.
    - _Requirements: 1.4, 1.9, 17.1_

  - [x] 12.3 Verify hooks, scope and neighbouring packages
    - `python3 scripts/kiro-layering-check.py`, `python3 scripts/kiro-confinement-check.py` and
      `python3 scripts/kiro-secret-scan.py` each exit 0 with no output. Every fake credential in a fixture carries
      `airlock:allow-secret` with a reason.
    - `git diff --exit-code -- go.mod go.sum` exits 0, and `git status --porcelain` lists only paths below
      `.kiro/specs/proto/` and `internal/proto/`.
    - `go test -race -count=1 ./internal/policy ./internal/capfs` passes with no change to those packages, and
      `sh scripts/kiro-scoped-tests.sh` exits 0.
    - _Requirements: 1.5, 1.6, 1.7, 1.10, 17.2, 17.8_

  - [x] 12.4 Run the mutation check
    - `python3 scripts/kiro-mutation-check.py --package internal/proto` reports every entry as CAUGHT and exits 0. Run it with a
      long timeout (the baseline suite and up to 300 seconds per entry).
    - For any UNCAUGHT, TIMEOUT or INVALID entry, fix the test or the entry, never the rule, and run the whole command again.
      Afterwards `git status --porcelain` shows no file changed by the script, and `internal/proto/` builds and passes
      `go test -race -count=1 ./internal/proto`.
    - Do not edit `scripts/kiro-mutation-check.py`; its default package list stays as it is.
    - _Requirements: 1.12, 17.4, 17.7_

- [x] 13. Final checkpoint - Ensure all tests pass
  - Ensure all tests pass, ask the user if questions arise.

## Notes

- No test sub-task is marked optional. `.kiro/steering/structure.md` writes tests with the code, and the Security_Rule_Register
  and the mutation check need every named test to exist.
- Tag each property test with `// Feature: proto, Property N: <text>` and use at least 100 iterations (1,000 under
  `-rapid.checks=1000`).
- Keep large inputs rare in generators. The mutation check runs each entry's tests under `-race` with 1,000 iterations and
  300 seconds per entry in all.
- A fuzz run that finds a failing input adds that input to `internal/proto/testdata/fuzz/<target>/` and keeps it there after
  the fix (Requirement 16 criterion 7).
- Each task ends with `go vet ./internal/proto && go test -race -count=1 ./internal/proto` and
  `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./internal/proto` passing, run with
  `DEVELOPER_DIR=/Library/Developer/CommandLineTools`.
- Choices made while writing the tasks, for the repository owner to confirm: task 5.1 rejects any byte before or after the
  JSON object, whitespace included, and takes numeric fields only from JSON integers; task 4.1 returns `0, nil` for a
  zero-length `Read` buffer; task 4.1 returns `ErrStreamClosed` joined with the cause after a failed write; tasks 2.10 and
  4.6 draw the cut offset in the property and cut at every offset only for small inputs.
- Behaviour that the requirements leave open and that the code and tests fix as follows. `DecodeRequest` matches keys the way
  `encoding/json` does, so a key that differs only in letter case (`ARGV`) is accepted, a repeated key is not rejected and
  the last value wins, and `null` for an optional field leaves it unset. A zero-length `StreamReader.Read` returns `0, nil`
  only after the end-of-stream and sticky-error checks, so after the End_Frame or an error it still returns `io.EOF` or that
  error.
- Requirement 14 criterion 3 names CAN and SUB for `CSI` apart from "any other byte outside 0x20 to 0x7E". Both end the
  sequence and are dropped in `ground`, so the separate rule and the general rule give the same output and no source
  mutation tells them apart. The register covers the general rule (entry `proto-term-csi-other-byte-lost`).
- The CSI_Buffer_Cap of 64 means one `CSI ? ... h` or `l` carries at most 15 of the 16 Allowed_Private_Modes (all 16 make a
  68-byte body). `TermReset` writes one sequence per mode, so it is not affected.
- The open questions and decisions D-1 to D-3 in `requirements.md` and `design.md` stay open. In particular `CSI 3 J` and `\`
  pass the filter as written, and `cmd/airlock` owns the scroll-region restore and the choice of sanitizer for each output.

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1.1"] },
    { "id": 1, "tasks": ["1.2", "1.3", "1.4", "1.5", "1.6", "2.1"] },
    { "id": 2, "tasks": ["2.2"] },
    { "id": 3, "tasks": ["2.3", "2.4", "2.5", "2.6", "2.7", "2.8", "2.9", "2.10", "2.11", "2.12"] },
    { "id": 4, "tasks": ["3"] },
    { "id": 5, "tasks": ["4.1", "5.1"] },
    { "id": 6, "tasks": ["4.2", "5.2"] },
    { "id": 7, "tasks": ["4.3", "4.4", "4.5", "4.6", "5.3", "5.4", "5.5", "5.6", "5.7"] },
    { "id": 8, "tasks": ["6"] },
    { "id": 9, "tasks": ["7.1"] },
    { "id": 10, "tasks": ["7.2", "7.3", "7.4"] },
    { "id": 11, "tasks": ["7.5", "7.6", "7.7", "7.8", "7.9", "7.10", "7.11", "7.12", "7.13", "7.14", "7.15", "7.16"] },
    { "id": 12, "tasks": ["7.17"] },
    { "id": 13, "tasks": ["8"] },
    { "id": 14, "tasks": ["9.1"] },
    { "id": 15, "tasks": ["9.2", "9.3", "9.4", "9.5"] },
    { "id": 16, "tasks": ["9.6", "9.7", "9.8", "9.9", "9.10", "9.11", "9.12", "9.13", "9.14", "9.15", "9.16"] },
    { "id": 17, "tasks": ["9.17"] },
    { "id": 18, "tasks": ["10"] },
    { "id": 19, "tasks": ["11.1"] },
    { "id": 20, "tasks": ["11.2", "11.3", "11.4"] },
    { "id": 21, "tasks": ["11.5"] },
    { "id": 22, "tasks": ["12.1", "12.2"] },
    { "id": 23, "tasks": ["12.3"] },
    { "id": 24, "tasks": ["12.4"] },
    { "id": 25, "tasks": ["13"] }
  ]
}
```
