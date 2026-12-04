# Design Document

## Overview

This design covers build-order step 5 from `.kiro/steering/structure.md`: `internal/proto` (layer 4), the one
package the macOS host (`cmd/airlock`, `internal/gate`) and the Linux guest (`cmd/airlock-init`) both import. It has
no internal imports, builds unmodified for `GOOS=darwin GOARCH=arm64` and `GOOS=linux GOARCH=arm64 CGO_ENABLED=0`,
and holds four unrelated-looking but equally load-bearing jobs:

- **Wire framing.** `WriteFrame`/`ReadFrame` move one typed, length-prefixed blob per call over a vsock connection,
  and `StreamWriter`/`StreamReader` turn a sequence of such frames into an `io.Writer`/`io.Reader` with an explicit
  end marker, so a cut connection is never mistaken for a complete stream.
- **One JSON message.** `Request` (and its `clone` sub-object `CloneSpec`) is the strict, round-trippable
  description of a command to run, so the host and the guest agree byte-for-byte on what runs.
- **Output sanitizing.** `Sanitize`, `SanitizeReview` and `OneLine` turn guest-controlled text into host-safe text
  for three different destinations (non-tty output and stderr; review/diff text; a single quoted line), so a
  hostile file name or environment value cannot inject a terminal escape, forge a line of output, or hide text
  behind an invisible or reordering character.
- **Terminal filtering.** `TermFilter` is a byte-at-a-time state machine that lets a short, reviewed set of cursor,
  erase, colour and mode sequences reach a real tty and drops everything else — including every query, title,
  clipboard and keyboard-protocol sequence — whole, regardless of how the guest's output is chunked across reads.
  `TermReset` puts the modes `TermFilter` allows a guest to set back to their defaults.

Every exported function in this package is pure: no file, network, clock, environment or Keychain access, and (for
`TermFilter`) no shared mutable state beyond one value's own buffer. That is exactly the shape property-based
testing is strongest at, so this design leans on `rapid` more heavily than `internal/policy`'s own design did —
there is no capfs-shaped I/O layer here to fall back to example tests for. The properties below are organized the
same way the requirements already group them: frame/stream round trips and truncation, `Request` round trips and
validation, three sanitizers with overlapping but distinct guarantees, and a terminal filter whose correctness is
almost entirely a set of universal (not example) claims.

Scope boundaries restated from the requirements: no vsock listeners or dialers, no control-protocol state machine
(which frame type carries which message, and in what order), no enforcement of `MaxSeedHost`/`MaxSeedGuest` on a
live stream, no clone-mode tar parsing, no `CheckGuestEnvName`, and no writing of `TermReset` or restoring of
termios on an exit path — all of that is `cmd/airlock`'s, `internal/gate`'s or `cmd/airlock-init`'s job, built on
top of what this package exposes.

### Research notes informing the design

- **`encoding/json` strict decoding without a third-party library.** The steering's TOML rule
  (`DisallowUnknownFields`) has a direct `encoding/json` analogue: `json.NewDecoder(r).DisallowUnknownFields()`
  rejects an unknown key, but, unlike `go-toml/v2`, the stdlib decoder does not by itself reject trailing bytes
  after the first JSON value, or a second top-level value. `Request` decoding therefore calls `Decode` once into a
  wire struct and then confirms no further token remains in the input (Requirement 5 criterion 9) rather than
  relying on `json.Unmarshal`'s implicit "whole input must be one value" behavior, which `Unmarshal` enforces only
  for *extra non-whitespace bytes*, not for "another complete JSON value follows" in all encoder/decoder pairings —
  being explicit keeps that behavior independent of stdlib version.
- **`encoding/json` map key order is already deterministic.** `json.Marshal` of a Go map sorts keys in
  byte-wise-ascending order before writing them, unconditionally, since Go 1.12. `Request.Env` can therefore be a
  plain `map[string]string` (Decision D-R1) without the package hand-rolling sorted output for Requirement 5
  criterion 4 (deterministic encoding) — the standard library already gives it for free, and encoding/json already
  omits a nil or zero-length map under `omitempty`, matching "an empty `env` and a nil `env` are equal" directly.
- **UTF-8 decoding is driven entirely by `unicode/utf8.DecodeRuneInString`.** Every unit boundary the sanitizers and
  `TermFilter` need (one rune, or one byte that is not part of a valid encoding) falls out of that one stdlib
  function: it returns `(RuneError, 1)` for exactly the malformed-byte case the design needs to treat as "one
  invalid byte, emit one replacement", and returns the rune and its width for everything else, including
  `RuneError` deliberately encoded as U+FFFD in the input (which must round-trip as itself, not be mistaken for an
  error). Requirement 12 criterion 9 ("decide validity exactly as `unicode/utf8` defines it") is satisfied by using
  that function directly rather than reimplementing UTF-8 validation, and Property 30 below exists to prove that
  choice holds even as a differential check (in case a future refactor inlines the logic).
- **Case folding / NFC are not used here.** Unlike `internal/policy`'s `Canonical`, nothing in `internal/proto`
  normalizes or case-folds text: sanitizers and the terminal filter act on *exact* runes and bytes, because
  normalizing guest-controlled display text before it reaches a terminal would be one more place a hostile
  normalization-sensitive character could hide. `golang.org/x/text` is correctly absent from this package's
  dependency list.
- **`strconv.Quote`/`Unquote` almost, but not quite, give `OneLine` for free.** `strconv.Quote` already escapes `"`,
  `\`, and every ASCII control byte, and produces a literal `Unquote` inverts. But it passes most non-ASCII runes
  through unescaped (it only escapes runes `!utf8.ValidRune` or in category `Cc`/`!IsPrint`, and Go's `unicode.IsPrint`
  treats most `Cf` runes, and U+2028/U+2029, as *printable*), so a bidi override or a line separator would survive
  unescaped through `strconv.Quote` alone. `OneLine` therefore cannot just call `strconv.Quote`; it rebuilds the
  escaping unit-by-unit the same way the other two sanitizers do, additionally escaping `Format_Rune` and
  `Line_Separator_Rune`, and uses `strconv.QuoteRune`-style escape selection (`\uNNNN` vs `\UNNNNNNNN`) only for the
  runes this design decides must be escaped. This is the direct answer to open question 1's "file names" routing:
  see Decision D-1.

## Architecture

### Package placement

```mermaid
graph BT
  subgraph Layer4["Layer 4"]
    proto["internal/proto\nports & caps, Frame, Stream,\nRequest/CloneSpec, Sanitize/SanitizeReview/OneLine,\nTermFilter, TermReset"]
  end
  proto -. "imports nothing internal" .-> none0[" "]
  style none0 fill:none,stroke:none
  gomod["go.mod (module root)\ngo 1.27.4 · stdlib only (+ pgregory.net/rapid in _test.go)"]
  gomod --- proto
  host["cmd/airlock, internal/gate (darwin)"] -->|"import"| proto
  guest["cmd/airlock-init (linux)"] -->|"import"| proto
```

`internal/proto` is the *only* package imported by both a host package and `cmd/airlock-init`
(`.kiro/steering/structure.md`). Every other layer-4+ package (`internal/vm`, `internal/egress`, `internal/gate`,
`cmd/airlock`) is host-only; `cmd/airlock-init` imports `proto` only. Non-test files import nothing beyond the Go
standard library (Requirement 1 criterion 2); `_test.go` files additionally import `pgregory.net/rapid`
(Requirement 1 criterion 3). No file carries a build tag, a `GOOS`/`GOARCH` suffix, or `import "C"` (Requirement 1
criterion 4), so the same source builds the host and guest binaries.

### File layout

| File | Contents |
| --- | --- |
| `const.go` | `PortFS`, `PortS3`, `PortCtl`, `PortProxy`, `ProxyListen`, `MaxFrame`, `MaxSeedHost`, `MaxSeedGuest`, `RemovedRecord` — all untyped |
| `errors.go` | every sentinel error of the package (see Error Handling) |
| `frame.go` | `FrameType`, `(FrameType).Valid`, `WriteFrame`, `ReadFrame` |
| `stream.go` | `StreamWriter`, `NewStreamWriter`, `StreamReader`, `NewStreamReader` |
| `request.go` | `Request`, `CloneSpec`, `EncodeRequest`, `DecodeRequest` |
| `sanitize.go` | `Sanitize`, rune/unit classification helpers shared with `sanitizereview.go` and `oneline.go` |
| `sanitizereview.go` | `SanitizeReview` |
| `oneline.go` | `OneLine` |
| `termfilter.go` | `TermFilter`, `NewTermFilter`, `(*TermFilter).Filter`, the CSI/private-mode tables |
| `termreset.go` | `TermReset` |

Tests, `rapid` properties and fuzz targets live beside the code as `*_test.go`; fuzz seed corpora live under
`internal/proto/testdata/fuzz/<target>/` (Requirement 4 criterion 12, Requirement 5 criterion 13, Requirement 10
criterion 8, Requirement 11 criterion 10).

### Frame and Stream control flow

```mermaid
flowchart LR
  subgraph Writer side
    A["caller bytes"] -->|"Write"| SW["StreamWriter\n(chunks to Stream_Chunk_Size)"]
    SW -->|"WriteFrame, one per chunk"| CONN1(("conn"))
    SW2["Close"] -->|"WriteFrame, empty payload"| CONN1
  end
  subgraph Reader side
    CONN2(("conn")) -->|"ReadFrame"| SR["StreamReader\n(demultiplexes nothing;\nwrong type is an error)"]
    SR -->|"Read"| B["caller buffer"]
  end
  CONN1 -. "same vsock connection" .-> CONN2
```

A `StreamWriter`/`StreamReader` pair is a thin, stateful wrapper around repeated `WriteFrame`/`ReadFrame` calls of
one `FrameType`. Neither type owns the connection: `Close` never closes the underlying `io.Writer`, and nothing in
this package dials, listens, or multiplexes frames of different types on one connection — the control-protocol
state machine that decides which `FrameType` means what, and interleaves several logical streams on one vsock
port, is out of scope here (cmd/airlock, cmd/airlock-init, internal/gate).

### `TermFilter` state machine

```mermaid
stateDiagram-v2
  [*] --> ground
  ground --> ESC: ESC (emit nothing)
  ESC --> ground: ESC_Final (emit ESC+byte)
  ESC --> CSI: '[' (emit nothing)
  ESC --> string: String_Introducer (emit nothing)
  ESC --> ESC_intermediate: 0x20-0x2F
  ESC --> ground: 0x30-0x7E, not a final (drop ESC+byte)
  ESC --> ESC: ESC (drop earlier ESC)
  ESC --> ground: CAN/SUB (drop both)
  ESC_intermediate --> ESC_intermediate: 0x20-0x2F
  ESC_intermediate --> ground: 0x30-0x7E (drop sequence)
  ESC_intermediate --> ESC: ESC (drop sequence)
  ESC_intermediate --> ground: CAN/SUB (drop sequence+byte)
  CSI --> CSI: param/intermediate byte, body < cap (emit nothing)
  CSI --> ground: final byte 0x40-0x7E (emit iff allowed by Req 14.5-14.9)
  CSI --> ESC: ESC (drop sequence)
  CSI --> ground: CAN/SUB or byte outside 0x20-0x7E (drop sequence[+byte])
  string --> ground: BEL/CAN/SUB (drop)
  string --> string_ESC: ESC
  string --> string: any other byte (drop)
  string_ESC --> ground: '\' (drop, string terminated)
  string_ESC --> ESC: any other byte (string ends, byte reprocessed as in ESC)
```

Every state transition in this diagram is a row of the mandated decision table (Requirement 11 criterion 9); the
diagram itself is non-normative documentation, not a second source of truth — the Go `switch` on `(state, byte)` in
`termfilter.go` and the requirement text are authoritative. Two facts this diagram makes visually clear, and which
drive Property 29 and Property 30 below: every path out of `CSI` and `string*` either returns to `ground` having
emitted *either* nothing (dropped) *or* the whole, unmodified sequence (allowed) — there is no state from which a
partial sequence can leak — and `string`/`string-ESC` never transition anywhere that emits a byte, which is the
state-machine-level reason OSC/DCS/APC/PM/SOS content can never reach the terminal (Requirement 13 criterion 10).

## Components and Interfaces

### Constants (Requirement 2)

```go
package proto

const (
    PortFS    = 1024
    PortS3    = 1025
    PortCtl   = 1026
    PortProxy = 1027

    ProxyListen = "127.0.0.1:8080"

    MaxFrame     = 1 << 20    // 1,048,576
    MaxSeedHost  = 32 << 20   // 33,554,432
    MaxSeedGuest = 64 << 20   // 67,108,864

    RemovedRecord = "AIRLOCK.removed"
)
```

All ten are declared with `const NAME = value` (no explicit type), so each is an untyped Go constant that converts
to whatever integer or string type a caller needs without a cast (Requirement 2 criterion 6); a test asserts this
by assigning each to two different compatible types (e.g. `int` and `int32` for the ports; `int64` and `uint32`
for the size caps) in the same file, which only compiles for an untyped constant whose value fits both.

### Frame layer (Requirement 3, 4)

```go
type FrameType byte

// Valid reports whether t is one of the 13 Frame_Types.
func (t FrameType) Valid() bool

var (
    ErrFrameTooLarge = errors.New("proto: frame payload exceeds MaxFrame")
    ErrBadFrameType  = errors.New("proto: byte is not a Frame_Type")
)

// WriteFrame writes one Frame_Header and payload to w in exactly one Write call.
func WriteFrame(w io.Writer, t FrameType, payload []byte) error

// ReadFrame reads exactly one Frame from r: 5 header bytes, then the declared payload length, no more.
func ReadFrame(r io.Reader) (FrameType, []byte, error)
```

Design points:

- **The 13 Frame_Type values are not named.** The requirements fix the byte values (`R`, `S`, `I`, `Z`, `W`, `O`,
  `E`, `X`, `C`, `A`, `Y`, `T`, `F`) and explicitly leave what each one *means* — which frame type carries a
  `Request`, which carries stdout, and so on — to the control-protocol design, out of scope here (open question 3).
  Giving them Go names such as `FrameRequest` or `FrameStdout` in this package would silently make that decision.
  `frameTypeSet` is therefore an unexported `[13]byte` used only by `(FrameType).Valid`; callers in later specs
  define their own named constants of type `proto.FrameType` once the control protocol exists.
- **`WriteFrame` validates before writing.** Type and length are checked first; `Write` is called exactly once,
  with the 5 header bytes and the payload concatenated into one buffer the function builds, so a mutex-protected
  concurrent writer (Requirement 3 criterion 8) can never have another goroutine's `WriteFrame` call interleave
  bytes into the middle of this one (the one-`Write`-call rule is the whole reason that property holds).
- **`ReadFrame` never allocates from an unchecked length.** The length is validated against `MaxFrame` before any
  `make([]byte, n)`, so a maliciously large declared length (up to 2^32-1) cannot be used to force a large
  allocation (Requirement 4 criterion 4) — this is the frame-layer analogue of capfs's "never trust a declared size
  before checking it" discipline.
- **`io.EOF` is reserved for exactly one case.** `ReadFrame` returns `io.EOF` (unwrapped) only when the underlying
  reader is exhausted *before* any header byte is read; every other short-read case returns an error for which
  `errors.Is(err, io.ErrUnexpectedEOF)` is true and `errors.Is(err, io.EOF)` is false (Requirement 4 criteria 1-3).
  This lets a caller loop `for { t, p, err := ReadFrame(r); if err == io.EOF { break } ... }` and treat every other
  error, including a truncated frame, as a hard failure rather than a clean end of input.

### Stream layer (Requirement 6, 7)

```go
var (
    ErrStreamClosed   = errors.New("proto: stream is closed")
    ErrWrongFrameType = errors.New("proto: frame is not the stream's Frame_Type")
)

type StreamWriter struct { /* unexported: w io.Writer, t FrameType, closed bool */ }

// NewStreamWriter returns ErrBadFrameType (wrapped) and a nil *StreamWriter if t is not a Frame_Type.
func NewStreamWriter(w io.Writer, t FrameType) (*StreamWriter, error)
func (s *StreamWriter) Write(p []byte) (int, error) // io.Writer
func (s *StreamWriter) Close() error                // io.Closer; never closes w

type StreamReader struct { /* unexported: r io.Reader, t FrameType, pending []byte, done bool, sticky error */ }

func NewStreamReader(r io.Reader, t FrameType) (*StreamReader, error)
func (s *StreamReader) Read(p []byte) (int, error) // io.Reader
```

Design points:

- **`StreamWriter`/`StreamReader` implement the standard `io` interfaces** (`io.WriteCloser`, `io.Reader`), so
  callers can hand a `*StreamWriter` to `io.Copy` or wrap stdout piping through it with the rest of the standard
  library, instead of this package inventing its own streaming interface.
- **A failed write poisons the writer permanently.** Once `WriteFrame` fails inside `Write`, `StreamWriter` records
  that failure; every later `Write` or `Close` returns an error without attempting another `WriteFrame` call
  (Requirement 6 criterion 7). This is what guarantees a receiver reading through `StreamReader` never sees an
  `End_Frame` for a stream that was actually cut short on the writer's side — the one property that makes "end of
  stream" trustworthy at all (steering: "a tar cut at a block boundary reads as complete" is exactly the failure
  mode this rule prevents).
- **`StreamReader` does not demultiplex.** It is constructed for one `FrameType` and treats any other type read
  from the connection as `ErrWrongFrameType` (Requirement 7 criterion 6); interleaving frames of different logical
  streams on one connection, if a later spec wants that, needs a demultiplexing layer above this one, not inside
  it.
- **A non-`io.EOF` read error is sticky.** Once `Read` has returned an error other than `io.EOF`, every later `Read`
  returns that same error without issuing another underlying read (Requirement 7 criterion 7) — a caller that
  calls `Read` again after a non-EOF error (which `io.Reader`'s contract allows) cannot accidentally resume reading
  a connection that is actually in an unknown state.

### `Request` / `CloneSpec` (Requirement 5)

```go
type CloneSpec struct {
    Bytes   int64 `json:"bytes"`
    Entries int64 `json:"entries"`
}

type Request struct {
    Argv    []string          `json:"argv"`
    Dir     string            `json:"dir"`
    Env     map[string]string `json:"env,omitempty"`
    TTY     bool              `json:"tty,omitempty"`
    Rows    int               `json:"rows,omitempty"`
    Cols    int               `json:"cols,omitempty"`
    SeedLen int64             `json:"seed_len,omitempty"`
    Clone   *CloneSpec        `json:"clone,omitempty"`
}

var ErrInvalidRequest = errors.New("proto: invalid Request")

// EncodeRequest is the Request_Encoder.
func EncodeRequest(r Request) ([]byte, error)

// DecodeRequest is the Request_Decoder.
func DecodeRequest(data []byte) (Request, error)
```

Design points:

- **`Env` is `map[string]string`, decided in the design as the glossary leaves it open (Decision D-R1).**
  `encoding/json` already marshals a Go map with sorted keys and omits a nil-or-empty map under `omitempty`, so this
  type gives Requirement 5's determinism (criterion 4) and "nil `env` equals empty `env`" (criterion 7) for free,
  without a custom marshaler or a parallel ordered-pairs type.
  `CloneSpec` has no `omitempty` on either field, matching "when `clone` is not nil, emit both `bytes` and
  `entries`, including when either is 0" (criterion 3) directly — the Go zero value of `int64` already prints as
  `0`, so nothing special is needed there.
- **Encoding validates UTF-8 before marshaling.** `EncodeRequest` walks every `argv` element, `Dir`, and every
  `Env` key and value with `utf8.ValidString` before calling `json.Marshal`; `encoding/json` itself would silently
  replace invalid UTF-8 with U+FFFD rather than error (Requirement 5 criterion 5 explicitly rejects this
  possibility, because a silent replacement would change which file or argument the guest actually named).
- **Decoding is two-stage: structural, then semantic.** `DecodeRequest` first decodes into a wire struct through a
  `json.Decoder` with `DisallowUnknownFields()` set, confirms the decoder's stream position leaves no further
  non-whitespace byte (rejecting a second JSON value or trailing garbage, criterion 9), then range-checks `Rows`,
  `Cols`, `SeedLen`, and (if `Clone` is present) `Bytes`/`Entries`, and non-emptiness of `Argv`, by hand
  (criterion 10). Keeping range-checking out of the JSON-decode step means every validation error's text is built
  by this package, not inherited from `encoding/json`'s own `UnmarshalTypeError` text — which matters for criterion
  11 (error text must never contain `argv`, `dir`, or `env` content): the error always names the JSON key and the
  kind of defect ("seed_len exceeds MaxSeedHost", "rows is negative", "clone.bytes is negative"), built from the
  key name and bound, never from the submitted value, let alone an unrelated field's content.
- **`ErrInvalidRequest`.** The requirements do not mandate a decoder sentinel (unlike `ErrFrameTooLarge`,
  `ErrBadFrameType`, `ErrStreamClosed`, `ErrWrongFrameType`, which the glossary names explicitly). This design adds
  `ErrInvalidRequest`, wrapped by every decode failure, as a proposal consistent with `internal/policy`'s
  `ErrInvalidPermit`/`ErrInvalidAirlockToml` pattern, so a caller can `errors.Is` a decode failure without string
  matching. `EncodeRequest`'s own two failure modes keep their own sentinels (`ErrFrameTooLarge` for an oversize
  encoding, matching criterion 6 exactly; a plain wrapped error for invalid UTF-8, since no sentinel is named for
  that case either and none seems needed — the caller already knows which `Request` it built).

### Sanitizers (Requirement 8, 9, 10)

```go
func Sanitize(s string) string
func SanitizeReview(s string) string
func OneLine(s string) string
```

All three take and return a Go `string`, which — like every other string in this codebase — is simply a byte
sequence with no UTF-8-validity precondition, matching "FOR ALL byte strings" in the requirements. All three are
built from one shared unit iterator (`sanitize.go`) that walks the input exactly as `TermFilter`'s `ground` state
does: `utf8.DecodeRuneInString` at each position; a `RuneError` with width 1 is one invalid byte (one
`Replacement_Rune` out, Requirement 8 criterion 5); anything else is one rune. `Sanitize` is the base case;
`SanitizeReview` and `OneLine` each override the per-unit decision for a few rune classes (format runes, line
separators, `CR`, and — for `OneLine` only — `"`, `\`, and the LF/CR *bytes* specifically, since `OneLine`'s result
must contain no raw LF or CR byte at all, escaped or not, to stay on one line).

Decision D-1 resolves open question 1 (file names: `Sanitize` or `OneLine`) concretely: a guest-chosen **file
name**, inserted into any host-printed message, goes through `OneLine`, never through `Sanitize` alone. `Sanitize`
by design leaves `Format_Rune`s, `Line_Separator_Rune`s and a bare `CR` untouched (Requirement 8 criterion 6) —
correct for ordinary guest *content* flowing to a non-tty sink, where those runes cannot forge a line or move
output around, but exactly what would let a name such as `` "evil\u202Egpj.exe" `` render as `evilexe.jpg` or let a
name containing a bare `CR` overwrite the start of the line it is embedded in once that combined line reaches a
terminal (steering: "Guest-chosen names in one-line output go through `proto.OneLine`" already says this; the
first bullet of `security-invariants.md`, which lists "file names" under `Sanitize`, is imprecise about this one
case and should be read together with its own third bullet, not amended by this spec). `SanitizeReview` is for
*review/diff* text as a whole (where showing a raw name inline, with its invisible characters made visible via
`<U+XXXX>`, is exactly the point), not a substitute for `OneLine` when a name must be embedded in a single line of
running prose.

### `TermFilter` / `TermReset` (Requirement 11-15)

```go
type TermFilter struct { /* unexported: state, csi body/flags, held UTF-8 prefix */ }

func NewTermFilter() *TermFilter

// Filter is the Filter_Call. It returns a newly allocated slice; it never aliases chunk, and it never retains
// chunk after the call returns.
func (f *TermFilter) Filter(chunk []byte) []byte

const TermReset = "" + /* 16 private-mode toggles, in Allowed_Private_Modes order, then SGR/cursor-style/keypad resets; see Data Models */ ""
```

Design points:

- **`Filter([]byte) []byte`, not an `io.Writer`.** The Go signature is explicitly left open by the glossary. A
  pure `[]byte -> []byte` method, rather than a `Filter(w io.Writer, chunk []byte) error` that writes through, keeps
  `TermFilter` itself free of any I/O (consistent with every other exported function in this package) and makes the
  chunking-invariance and idempotence properties direct equalities on return values instead of requiring a spy
  writer. `cmd/airlock` (out of scope here) is the one place that calls `Filter` and then writes the result to the
  real tty.
- **State is exactly the five values the glossary names** (`ground`, `ESC`, `ESC-intermediate`, `CSI`, `string`,
  `string-ESC`), plus the CSI body buffer (at most `CSI_Buffer_Cap` = 64 bytes), a boolean for "this CSI sequence
  is already marked dropped", and at most 4 bytes of a UTF-8 encoding started but not finished by the current chunk.
  66 bytes total (2 introducer bytes conceptually accounted for by the state itself, plus the 64-byte body) is the
  bound Requirement 11 criterion 5 states; the implementation keeps the actual number at or under that by never
  buffering `string`-state content (it is dropped byte by byte, not accumulated) and by capping the CSI body write
  at 64 before transitioning to "dropped".
- **CSI final `\` (open question 5).** `Safe_CSI_Finals` includes the literal byte `0x5C` (backslash) exactly as
  the requirements glossary defines it, even though neither ECMA-48 nor xterm assigns a CSI sequence ending in `\`
  — the brief may have meant the backtick HPA (`` ` ``, 0x60), but the requirements text is explicit ("This spec
  keeps `\` as written") and the glossary is the frozen source of truth this design implements against. The
  practical effect is harmless either way: allowing one more unassigned CSI final byte lets through a sequence no
  real terminal defines, which a real terminal will itself ignore. This is recorded here, not silently fixed, so a
  future revision of the requirements can correct it without the design and the spec disagreeing about which byte
  is meant.
- **Cursor addressing, erase, and scrollback (open question 4).** `Safe_CSI_Finals` (`@`, `A`-`M`, `P`, `X`, `Z`,
  `\`, `a`, `d`, `e`, `f`, `m`, `r`, `s`, `u`) is implemented exactly as the requirements fix it, with no
  parameter-value special-casing — in particular `CSI 3 J` (erase-scrollback, final `J` is in the `A`-`M` range)
  passes, as does ordinary cursor motion. Narrowing this (for example, rejecting `J` specifically when its sole
  parameter is `3`) would contradict Requirement 14 criterion 5 as written, which allows every parameter
  combination for every final byte in `Safe_CSI_Finals`. **Decision D-2 (default, recorded for user review):**
  implement criterion 5 exactly as specified; accept the residual risk that a guest with a tty can scroll, erase,
  and reposition the cursor anywhere on screen, including over text `cmd/airlock` printed earlier on the same
  screen, and clear scrollback history. The mitigation this design places on `cmd/airlock` (out of scope to
  implement here, but recorded as a requirement on that future spec): a security-relevant host notice — a kill
  notice, a canary alert — must not rely on the tty screen as its only record. It is already written to the
  hash-chained audit log regardless (`internal/audit`, unaffected by anything the guest does to the screen), and
  `cmd/airlock` should print it to the terminal *after* the guest's turn has definitively ended (for `kill`, the VM
  is already stopped by the time the notice prints; for `alert` during `agent:code`, `cmd/airlock` has no such
  natural quiet point and must treat the on-screen notice as a convenience, not the record of truth). If the
  repository owner wants `CSI 3 J` specifically dropped, that is a one-line change to the `Safe_CSI_Finals` check
  (special-case final `J` with the single parameter `3`) and a corresponding requirements change — flagged here,
  not made unilaterally.
- **Scroll-region restoration (the open point the requirements explicitly leave to this design).** `r`
  (DECSTBM, set scroll region) is in `Safe_CSI_Finals`, so a guest can narrow the scrolling region for the
  remainder of the session. `TermReset` cannot itself reset it: Requirement 15 criterion 4 fixes `TermReset`'s
  content to *exactly* the 16 private-mode toggles plus `ESC[0m`, `ESC[0 SP q`, and `ESC>` — adding `CSI r` to the
  constant would violate that criterion outright, and the requirements note why it was left out even as an option:
  a bare `CSI r` (reset the scroll region to the full screen) also moves the cursor to the home position on most
  terminals, which would overwrite whatever is already on the user's screen. **Decision D-3:** `cmd/airlock`
  (out of scope here) restores the scroll region as a *second*, separate write, after `TermReset`, consisting of
  `ESC 7` (DECSC, save cursor position and attributes — `7` is an `ESC_Final`), then `ESC [ r` (DECSTBM with no
  parameters, reset to full screen, which also homes the cursor as a side effect), then `ESC 8` (DECRC, restore the
  saved cursor position). Because this sequence is host-authored and sent directly to the real terminal — not
  guest output — it does not pass through `TermFilter` at all (`TermFilter` only ever processes bytes that arrived
  from the guest) and is therefore unconstrained by `Safe_CSI_Finals` or by `TermReset`'s fixed content; it is
  simply three ESC/CSI sequences `cmd/airlock` writes on its own authority, net effect "scroll region back to full
  screen, cursor exactly where it was". This is recorded as the answer the requirements ask the design to supply,
  for `cmd/airlock`'s own spec to implement.
- **Open questions 2 and 3 (port 1025 / `PortS3`; the frame-type letters, `MaxSeedHost`/`MaxSeedGuest`,
  `RemovedRecord`, and the `Request`/`CloneSpec` field names).** This design pins every *value* exactly as the
  requirements state (see Constants, and `Request`/`CloneSpec` above) and assigns no additional *meaning* to any
  of them beyond what the requirements already give. `PortS3`'s name is carried forward unexplained — nothing in
  this package listens on it or otherwise uses the value — and the two size caps and `RemovedRecord` are declared
  but not read or enforced by anything in this package (`StreamReader` does not enforce `MaxSeedHost`/`MaxSeedGuest`
  on a live stream, per the glossary's own "Decisions taken where the brief was silent"). A future spec (most
  likely `internal/gate`, which owns clone mode) is the source for what frame type carries what, which field bounds
  which seed cap in practice, and what a `RemovedRecord` entry means to a tar consumer.

## Data Models

### Frame wire layout

```
byte 0       : Frame_Type (one of 13 ASCII letters)
bytes 1-4    : payload length, big-endian uint32, 0..MaxFrame
bytes 5..    : payload (exactly the declared length)
```

A `Stream` is a sequence of Frames of one `Frame_Type`, each (except the last) carrying exactly
`Stream_Chunk_Size` (262,144) payload bytes, terminated by one `End_Frame` of the same type with a zero-length
payload. Every Frame before the `End_Frame` has a non-empty payload — a zero-byte `Write` call on a `StreamWriter`
writes nothing, precisely so an all-zero-length `Write` cannot be confused with the end marker.

### `Request` JSON shape

```json
{
  "argv": ["pnpm", "install"],
  "dir": "workspace",
  "env": {"NODE_ENV": "production"},
  "tty": false,
  "rows": 0,
  "cols": 0,
  "seed_len": 1048576,
  "clone": {"bytes": 2097152, "entries": 413}
}
```

`argv` and `dir` are always present, even when `argv` is (invalidly, for a decoder) empty or `dir` is `""`. Every
other key is present only when its Go value is non-zero per the table below; `clone`, when present, always carries
both `bytes` and `entries`, including a literal `0`.

| Go field | JSON key | Omitted when | Decoder range |
| --- | --- | --- | --- |
| `Argv []string` | `argv` | never | non-empty |
| `Dir string` | `dir` | never | any string (incl. `""`) |
| `Env map[string]string` | `env` | nil or empty | any keys/values (validated for UTF-8 at encode) |
| `TTY bool` | `tty` | `false` | — |
| `Rows int` | `rows` | `0` | `0..65535` |
| `Cols int` | `cols` | `0` | `0..65535` |
| `SeedLen int64` | `seed_len` | `0` | `0..MaxSeedHost` |
| `Clone *CloneSpec` | `clone` | `nil` | — |
| `Clone.Bytes int64` | `clone.bytes` | never (while `clone` present) | `>= 0` |
| `Clone.Entries int64` | `clone.entries` | never (while `clone` present) | `>= 0` |

### `TermReset` content

| Sequence | Purpose |
| --- | --- |
| `ESC [ ? 1 h` ... one per mode | Set/reset each of the 16 `Allowed_Private_Modes`: `h` for modes 7 and 25 (show cursor, send-on-focus... matching the brief's default-on expectation), `l` for the other 14 (mouse reporting variants, bracketed paste, alt-screen variants, synchronized-update, and so on) |
| `ESC [ 0 m` | SGR reset: clear colour/bold/underline etc. |
| `ESC [ 0 SP q` | DECSCUSR reset: default cursor style |
| `ESC >` | Numeric keypad mode (an `ESC_Final`, not a CSI sequence) |

`TermReset` is declared as an untyped Go string constant (`const TermReset = "..."`), so no importing code can
mutate it, and filtering it through a fresh `TermFilter` as one chunk returns it unchanged byte-for-byte
(Requirement 15 criterion 5) — every sequence in it is, by construction, one this design's own `Safe_CSI_Finals`
and `Allowed_Private_Modes`/`ESC_Finals` tables already allow.

### `TermFilter` internal state

```go
type filterState int
const (
    stGround filterState = iota
    stESC
    stESCIntermediate
    stCSI
    stString
    stStringESC
)

type TermFilter struct {
    state     filterState
    csiBody   []byte // len <= CSI_Buffer_Cap; reused across calls, not reallocated per chunk
    csiDrop   bool   // this CSI sequence already exceeded CSI_Buffer_Cap or broke parameter ordering
    pendingUTF []byte // 0..3 bytes of an incomplete UTF-8 encoding held from ground state
}
```

No field holds `string`-state content: the `string` and `string-ESC` states drop every byte immediately and carry
no buffer, which is what keeps memory bounded regardless of how long a hostile OSC/DCS/APC/PM/SOS string is
(Requirement 11 criterion 5).

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system —
essentially, a formal statement about what the system should do. Properties serve as the bridge between
human-readable specifications and machine-verifiable correctness guarantees.*

`internal/proto` is pure input/output logic end to end — there is no capfs-shaped I/O layer to fall back on here —
so property-based testing is the primary testing technique for almost every exported function, and the 33
properties below are drawn directly from the prework analysis's "yes - property" criteria, after reflection removed
redundancy: the many `WHILE`/`WHEN` state-machine rules of Requirements 12-14 are exercised by the mandated decision
table and fuzz corpus (Requirement 11 criterion 9, Requirement 14 criterion 9) rather than restated as separate
properties, since each is subsumed by the chunking-invariance, token-concatenation, or CSI-classification
properties below; the several per-rule "FOR ALL" criteria of Requirements 3-10 that describe the same guarantee
from two angles (for example, criteria 5.2/5.3/5.1 and the combined shape property 5.8) are likewise collapsed into
one property each.

Each property is implemented by a single `rapid` property test running at least 100 iterations (1,000 under
`-rapid.checks=1000`), tagged `// Feature: proto, Property N: <text>`.

### Property 1: Frame-type classification is exact

*For any* byte value, `FrameType(b).Valid()` returns true if and only if `b` is one of the 13 bytes `R`, `S`, `I`,
`Z`, `W`, `O`, `E`, `X`, `C`, `A`, `Y`, `T`, `F`, and this is the only fact both `WriteFrame` and `ReadFrame` use to
accept or reject a type byte.

**Validates: Requirements 3.1, 3.5, 4.5**

### Property 2: Frame layout

*For any* `FrameType` and any payload of 0 to 4,096 bytes, the bytes `WriteFrame` writes are the type byte, the
payload length as a 4-byte big-endian unsigned integer, then the payload, written in exactly one `Write` call.

**Validates: Requirements 3.2, 3.3**

### Property 3: `WriteFrame` does not retain or mutate the caller's payload

*For any* payload, mutating the caller's slice after `WriteFrame` returns never changes what was written, and
`WriteFrame` keeps no reference to the slice across calls.

**Validates: Requirements 3.7**

### Property 4: Concurrent `WriteFrame` calls never interleave

*For any* sequence of Frames written by several goroutines that each hold one shared mutex around a `WriteFrame`
call on the same underlying writer, `ReadFrame` reads back every Frame whole, with no byte of one Frame appearing
inside another, under the race detector.

**Validates: Requirements 3.8**

### Property 5: Oversize or unreachable lengths are rejected before any read or allocation

*For any* declared payload length above `MaxFrame`, `ReadFrame` returns an error for which
`errors.Is(err, ErrFrameTooLarge)` is true, reads no payload byte, and allocates no buffer sized from the declared
length.

**Validates: Requirements 4.4**

### Property 6: Frame round trip

*For any* sequence of 0 to 20 Frames with `FrameType`s from the 13 and payloads of 0 to 4,096 bytes, writing the
sequence with `WriteFrame` and reading it back with `ReadFrame` through any partition of the bytes into reads —
including one byte at a time — returns the same Frames in the same order, then `io.EOF`.

**Validates: Requirements 4.9**

### Property 7: Frame truncation

*For any* sequence of Property 6 and every cut offset from 0 to the sequence's byte length, reading only the first
`offset` bytes returns the Frames that lie wholly inside them, then `io.EOF` exactly when the offset is a
Clean_Boundary, and otherwise an error for which `errors.Is(err, io.EOF)` is false.

**Validates: Requirements 4.10**

### Property 8: `ReadFrame` totality and self-consistency

*For any* byte string, `ReadFrame` returns a result or an error without panicking, and every Frame it returns
re-encodes through `WriteFrame` to exactly the bytes `ReadFrame` consumed to produce it.

**Validates: Requirements 4.11**

### Property 9: `ReadFrame`'s returned payload is independent of later calls

*For any* sequence of Frames, mutating a payload slice `ReadFrame` already returned does not change what a later
`ReadFrame` call on the same reader returns.

**Validates: Requirements 4.8**

### Property 10: `Request` round trip and optional-key presence

*For any* `Request` whose strings are valid UTF-8 and whose fields satisfy the decoder's range rules, decoding the
bytes `EncodeRequest` returns yields a `Request` equal to the original (an empty `env` and a nil `env` are equal),
and the encoded JSON object contains a key for each optional field (`env`, `tty`, `rows`, `cols`, `seed_len`,
`clone`, and — when `clone` is present — `bytes`/`entries`) exactly when that field is non-zero.

**Validates: Requirements 5.1, 5.2, 5.3, 5.7, 5.8**

### Property 11: `EncodeRequest` is deterministic

*For any* two equal `Request` values, `EncodeRequest` returns the same bytes for both.

**Validates: Requirements 5.4**

### Property 12: `DecodeRequest` totality and range invariant

*For any* byte string, `DecodeRequest` returns a `Request` or an error without panicking, and every `Request` it
returns satisfies the decoder's range rules (non-empty `argv`; `rows`/`cols` in `0..65535`; `seed_len` in
`0..MaxSeedHost`; a present `clone`'s `bytes`/`entries` both `>= 0`).

**Validates: Requirements 5.10, 5.12**

### Property 13: `DecodeRequest` errors never carry guest content

*For any* malformed or out-of-range JSON document, including one whose `argv`, `dir`, or `env` entries contain
secret-looking or adversarial text, `DecodeRequest`'s returned error names the offending JSON key and the kind of
defect, but neither its text nor the text of any error reachable through `errors.Unwrap` contains any `argv`
element, the value of `dir`, or any `env` name or value from the input.

**Validates: Requirements 5.11**

### Property 14: Sanitize closure

*For any* byte string, the result of `Sanitize` is valid UTF-8 and contains no ESC and no `Control_Rune` other
than LF, TAB, and CR.

**Validates: Requirements 8.7**

### Property 15: Sanitize idempotence

*For any* byte string `s`, `Sanitize(Sanitize(s))` equals `Sanitize(s)`.

**Validates: Requirements 8.8**

### Property 16: Sanitize is the identity on already-clean text

*For any* valid UTF-8 string containing no `Control_Rune`, `Sanitize` returns the string unchanged.

**Validates: Requirements 8.9**

### Property 17: Sanitize is safe to apply chunk by chunk

*For any* byte string and any split of it into two parts at any byte offset, the concatenation of `Sanitize`
applied to each part separately still satisfies Property 14 (valid UTF-8, no ESC, no disallowed `Control_Rune`).

**Validates: Requirements 8.10**

### Property 18: Invalid-byte runs map one-for-one to replacement runes

*For any* run of `k` consecutive bytes that are not part of a valid UTF-8 encoding, `Sanitize` emits exactly `k`
consecutive `Replacement_Rune`s for that run.

**Validates: Requirements 8.5**

### Property 19: SanitizeReview closure

*For any* byte string, the result of `SanitizeReview` is valid UTF-8, contains no ESC and no `Format_Rune`, contains
no `Control_Rune` other than LF, TAB, and CR, and contains a CR only directly before an LF.

**Validates: Requirements 9.5**

### Property 20: SanitizeReview idempotence

*For any* byte string `s`, `SanitizeReview(SanitizeReview(s))` equals `SanitizeReview(s)`.

**Validates: Requirements 9.6**

### Property 21: SanitizeReview is the identity on already-clean text

*For any* valid UTF-8 string containing no `Control_Rune`, no `Format_Rune`, and no CR, `SanitizeReview` returns the
string unchanged.

**Validates: Requirements 9.7**

### Property 22: `OneLine` round trip and output shape

*For any* byte string, the result of `OneLine` is a double-quoted Go string literal for which `strconv.Unquote`
returns exactly the input bytes; the result is valid UTF-8; it contains no `Control_Rune`, `Format_Rune`, or
`Line_Separator_Rune`; and it contains no raw LF or CR byte.

**Validates: Requirements 10.1, 10.6**

### Property 23: `TermFilter` output does not depend on chunking

*For any* byte string and any way of partitioning it into chunks of 0 or more bytes — including a partition into
single bytes — the concatenation of `Filter` results over the chunks equals the `Filter` result for the whole
string given as one chunk.

**Validates: Requirements 11.6**

### Property 24: `TermFilter` output is exactly a concatenation of allowed tokens

*For any* byte string, the bytes a `TermFilter` returns are a concatenation of `Allowed_Token`s, as judged by an
independent recognizer that shares no code with `TermFilter` and that in particular confirms no byte of any OSC,
DCS, APC, PM, or SOS string (including its terminator) ever appears in the output.

**Validates: Requirements 11.7, 13.10**

### Property 25: `TermFilter` idempotence

*For any* byte string, filtering the result of `TermFilter` again with a new `TermFilter` returns the same bytes.

**Validates: Requirements 11.8**

### Property 26: `TermFilter` never fabricates or reorders bytes

*For any* byte string, every byte `TermFilter` emits is a byte it received, unchanged, and the emitted bytes occur
in the same relative order as in the input.

**Validates: Requirements 11.4**

### Property 27: `TermFilter` memory is bounded independent of input length

*For any* byte string and any chunking of it, the number of bytes a `TermFilter` value holds between `Filter`
calls never exceeds 66, and no string-sequence content is ever held.

**Validates: Requirements 11.5**

### Property 28: `TermFilter`'s UTF-8 validity judgment matches `unicode/utf8`

*For any* byte string, at every position where `TermFilter` in `ground` state decides whether the following bytes
are a valid encoding of a scalar value, that decision agrees with `utf8.DecodeRuneInString` at the same position.

**Validates: Requirements 12.9**

### Property 29: `TermFilter`'s CSI allow-list is exactly the five documented shapes

*For any* `CSI_Sequence` with no `Private_Marker`, `TermFilter` emits it unchanged if and only if it has no
intermediate byte and a final byte in `Safe_CSI_Finals`, or a final byte `S`/`T` with at most 6 non-`;`/`:`
parameter bytes, or a final byte `b` with at most 4 parameter bytes, or a body of zero or more decimal digits
followed by one space with final byte `q`; every `CSI_Sequence` matching none of these, including every device
attribute, status, XTVERSION, DECRQM, window-operation, kitty-keyboard, and modifyOtherKeys sequence, is dropped in
full.

**Validates: Requirements 14.4, 14.5, 14.6, 14.7, 14.8, 14.10**

### Property 30: Private-mode set/reset grammar is exact

*For any* `CSI_Sequence` whose body starts with `?`, `TermFilter` emits it unchanged if and only if the final byte
is `h` or `l`, the rest of the body is one or more `;`-separated items, and every item is exactly the decimal text
of one `Allowed_Private_Mode` with no sign, no leading zero, and no other character — a list with an unknown mode
number, a leading zero, a sign, an empty item, or any other malformed item is dropped in full.

**Validates: Requirements 14.9**

### Property 31: StreamWriter round trip

*For any* byte string of 0 to 600,000 bytes and any partition of it into `Write` calls followed by one `Close`, the
bytes written to the underlying writer parse through `ReadFrame` into Frames of the stream's `FrameType`, each with
a non-empty payload of at most `Stream_Chunk_Size` bytes, followed by exactly one `End_Frame` and a Clean_Boundary,
and the concatenation of those payloads equals the original string.

**Validates: Requirements 6.3, 6.4, 6.5, 6.8**

### Property 32: A failed `StreamWriter` write is never followed by an `End_Frame`

*For any* byte string and partition into `Write` calls, and any point at which the underlying writer is made to
fail, the byte count `StreamWriter` reports includes only whole Frames actually written, and every `Write` or
`Close` call after the failure returns an error without writing any further byte — in particular, no `End_Frame` is
ever written after a failed `Write`.

**Validates: Requirements 6.7**

### Property 33: StreamReader round trip and truncation

*For any* byte string of 0 to 600,000 bytes written through a `StreamWriter` in any partition: reading it back
through a `StreamReader` with any sequence of buffer sizes from 1 to 300,000 bytes returns the original string and
then `io.EOF`; and for every cut offset from 0 to the stream's byte length minus 1 (including an offset that cuts
off only the `End_Frame`), reading only the first `offset` bytes through a `StreamReader` returns only a prefix of
the original string followed by an error for which `errors.Is(err, io.EOF)` is false, and once any `Read` call has
returned a non-`io.EOF` error, every later `Read` call returns that same error without reading the underlying
reader again.

**Validates: Requirements 7.2, 7.6, 7.7, 7.8, 7.9, 7.10**

## Error Handling

### Sentinel errors

| Sentinel | Raised when |
| --- | --- |
| `ErrFrameTooLarge` | `WriteFrame`'s payload, or `ReadFrame`'s declared length, exceeds `MaxFrame` (3.4, 4.4); `EncodeRequest`'s encoded size exceeds `MaxFrame` (5.6) |
| `ErrBadFrameType` | `WriteFrame`'s or `ReadFrame`'s type byte is not one of the 13 (3.5, 4.5); `NewStreamWriter`/`NewStreamReader` given a non-`Frame_Type` byte (6.2, 7.1) |
| `ErrStreamClosed` | `Write` or `Close` called on a `StreamWriter` that is already closed, including one poisoned by a write failure (6.6, 6.7) |
| `ErrWrongFrameType` | `StreamReader` reads a Frame whose type is not the stream's (7.6) |
| `ErrInvalidRequest` | any `DecodeRequest` rejection: malformed JSON, an unknown key, more than one top-level value, or a field outside its range (5.9, 5.10) — a design addition, not named by the glossary |

Every error that wraps an underlying fault (a short underlying `Write`/`Read`, an `io.Writer`/`io.Reader` returning
a non-`io.EOF` error) uses `%w`, so `errors.Is(err, io.ErrShortWrite)`, `errors.Is(err, io.ErrUnexpectedEOF)`, and
`errors.Unwrap` down to the original error all work (Requirements 3.6, 4.2, 4.3, 4.7, 6.7, 7.4, 7.5), matching the
steering's "wrap errors with `%w`" rule and the sibling packages' own sentinel-comparison discipline.

### Fail-closed rules specific to this package

- **`ReadFrame`/`DecodeRequest`/`TermFilter` never panic on adversarial input.** Each is directly fuzzed
  (`FuzzReadFrame`, `FuzzDecodeRequest`, `FuzzTermFilter`) precisely because every byte either of them sees comes
  from an untrusted guest; a panic there would crash the host process handling a live session, which is a stronger
  failure mode than returning an error.
- **An unrecognized or ambiguous `CSI_Sequence` is dropped, never forwarded.** `TermFilter` has no "unsure, pass it
  through" branch: every exit from `CSI` state either emits the whole sequence because it positively matched
  the package's own `Allowed_Token` grammar (Property 29, 30), or drops it; there is no code path that forwards a
  sequence whose classification was inconclusive.
- **No secret-shaped content leaks through an error.** `DecodeRequest`'s and `EncodeRequest`'s error
  text never contains the raw document, the raw line, or the value of a validated field, matching
  `internal/policy`'s "never echo the offending value" discipline for exactly the same reason (a `Request`'s
  `argv`/`dir`/`env` can carry anything a hostile `package.json` script or agent chose to put there).
- **A write failure permanently closes a `StreamWriter`; a non-EOF read error is permanently sticky on a
  `StreamReader`.** Both rules exist so "the stream ended cleanly" (an `End_Frame` was seen) is trustworthy exactly
  once computed, and is never computed from a connection already known to be in a bad state.

### Mutation-register convention (Requirement 17)

This package follows the same Security_Rule_Register convention `internal/capfs/mutation_register_test.go` and
`internal/policy/mutation_register_test.go` already established, so `scripts/kiro-mutation-check.py` needs no
change beyond adding `internal/proto` to the packages it checks (it already accepts a repeatable `--package` flag
for exactly this):

- `internal/proto/mutation_register_test.go` declares `regPackage = "internal/proto"`, a `-register.out` flag, and
  the same JSON shape (`package`, `entries` with `id`/`criteria`/`tests`/`file`/`old`/`new`, `exclusions` with
  `criterion`/`reason`) the two existing registers export.
- Every entry's `file` is a non-test `.go` file directly in `internal/proto` (never `_test.go`, never a
  subdirectory — this package has no subdirectories), its `old` text occurs exactly once in that file, and the
  mutated package and its tests still build — the same four checks `registerProblems` already makes in
  `internal/capfs`, reused here with `regPackageDir = "internal/proto/"`.
  `TestSecurityRuleRegister` plants one defect of each kind (duplicate id, missing test function, old text absent
  or duplicated, uncovered criterion, and so on) against a fixture package under `t.TempDir()`, exactly mirroring
  the existing `TestSecurityRuleRegister` in both sibling packages, so every one of those checks is itself shown
  able to fail.
- The register must account for every criterion Requirement 17 criterion 6 lists (reproduced in the requirements
  document itself — around 90 criteria across Requirements 1-15), each either covered by an entry or excused by a
  one-sentence exclusion, the same accounting `secregRequired`/`regRequiredCounts` already perform for `policy` and
  `capfs`.
- Representative entries this design anticipates (final wording decided when the register is written, per the
  existing convention's "pick the rule, copy its exact source text" instructions):
  - the frame-type-validity check (`Valid`/the 13-byte table) backing 3.1/3.5/4.5 and Property 1;
  - the `MaxFrame` bound in `ReadFrame` before allocation (4.4);
  - the "no `Write` after a failed `Write`, no `End_Frame`" guard in `StreamWriter` (6.7);
  - the UTF-8 pre-validation in `EncodeRequest` (5.5);
  - the `DisallowUnknownFields`/trailing-data check in `DecodeRequest` (5.9);
  - the ESC-to-U+241B and other-control-to-U+00B7 mappings in `Sanitize` (8.2, 8.4);
  - the CR-without-LF-to-U+240D and Format_Rune-to-`<U+XXXX>` mappings in `SanitizeReview` (9.2, 9.4);
  - the `"`/`\`/control/format/line-separator escaping in `OneLine` (10.2, 10.3);
  - the `CSI_Buffer_Cap` enforcement and the private-mode exact-grammar check in `TermFilter` (14.2, 14.9);
  - the `TermReset` content check (15.2-15.4).
- `scripts/kiro-mutation-check.py` is unchanged; running
  `python3 scripts/kiro-mutation-check.py --package internal/policy --package internal/capfs --package internal/proto`
  (or any subset) drives all three registers through the one existing tool (Requirement 17 criterion 7).

## Testing Strategy

### Dual approach

- **Property tests (`pgregory.net/rapid` v1.3.0)** implement the 33 correctness properties above, one `rapid`
  property each, at least 100 iterations (1,000 under `-rapid.checks=1000`), tagged
  `// Feature: proto, Property N: <text>`. This is the primary technique for this package: almost every exported
  function is pure, so almost every acceptance criterion phrased as `FOR ALL` in the requirements maps directly to
  one of the properties above, exactly as Requirement 16 criterion 2 demands.
- **Unit / table / decision-table tests** cover every criterion phrased as `IF` (Requirement 16 criterion 3) and
  the explicit decision tables the requirements mandate: the `Sanitize` table (8.11), the `SanitizeReview` table
  (9.8), the `OneLine` table (10.7, including the bidi-override "evil"+U+202E+"gpj.exe" example that is this
  spec's direct answer to file-name handling), and the combined `TermFilter` table spanning every rule of
  Requirements 12-14 plus the named dropped-sequence rows (11.9) — mirroring the decision-table style already used
  throughout `internal/policy` and `internal/capfs`.
- **Fuzz targets**, each with a seed corpus under `internal/proto/testdata/fuzz/<target>/` in Go's corpus format:
  - `FuzzReadFrame` (Property 8): a header with declared length 4,294,967,295; one with `MaxFrame`+1; one with
    `MaxFrame` and no payload; headers cut after 1, 2, 3, and 4 bytes; a non-`Frame_Type` byte; a zero-length Frame
    (Requirement 4 criterion 12).
  - `FuzzDecodeRequest` (Property 12): a minimal valid `Request`; one with every key; an unknown key; a valid
    object followed by a second object; `null`; `seed_len` of `MaxSeedHost`+1; `rows` of 65,536; an empty `argv`
    array (Requirement 5 criterion 13).
  - `FuzzSanitizers` (Properties 14, 15, 17, 19, 20, 22): every input of the three decision tables above
    (Requirement 10 criterion 8).
  - `FuzzTermFilter` (Properties 23, 25, 26): every dropped input of the `TermFilter` decision table, a
    `CSI_Body` of 64 bytes and one of 65 bytes, and a `CSI_Sequence` cut at every offset (Requirement 11
    criterion 10).
- Found fuzzing failures are added to, and kept in, the target's seed corpus after the fix (Requirement 16
  criterion 7), the same discipline `internal/policy`'s `FuzzCanonical`/`FuzzDecideProtects` already follow.

### Generators

- **Frame/Stream byte-string and partition generators** produce the inputs Properties 2, 3, 6-9, 31-33 need:
  random `FrameType`s drawn from the 13 valid bytes (and, for the rejection-side properties, from the 243 that are
  not); random payload bytes; and random partitions of a byte sequence into read/write chunk boundaries, including
  the all-single-bytes partition the requirements call out explicitly as a case every chunking property must
  reach (Requirement 16 criterion 5).
- **`Request` generator** produces `Request` values with every optional field present and absent in every
  combination, `argv` of 1 to a handful of elements, `env` with 0 to several entries, both UTF-8-valid and
  (for the encoder-rejection property) UTF-8-invalid strings in `argv`/`dir`/`env`, and boundary values for
  `rows`/`cols`/`seed_len`/`clone.bytes`/`clone.entries` at and around their limits.
- **Text generator for the three sanitizers** mixes plain ASCII, every `Control_Rune` (including the C1 range
  U+0080-U+009F and its UTF-8-encoded form), `Format_Rune`s (including at least one supplementary-plane one, such
  as U+E0001), `Line_Separator_Rune`s, bidi override characters, bare `CR`, `CR LF` pairs, and invalid-UTF-8 byte
  runs of varying lengths, so each property's coverage-count assertion (Requirement 16 criterion 5: "an input with
  ESC, one with a C1 control, one with an invalid byte, one with a Format_Rune, and one with a bare CR") is
  satisfiable, not just theoretically possible.
- **`TermFilter` byte-string generator** mixes plain text, every allowed and disallowed `CSI_Sequence` shape
  (including boundary `CSI_Body` lengths at and around `CSI_Buffer_Cap`), every string-introducer type, UTF-8
  sequences deliberately split across chunk boundaries, and C1 controls encoded in UTF-8 — again so Requirement 16
  criterion 5's named required cases for Requirements 4, 6-11 are reachable and counted, not merely possible; a
  property whose run never reaches its mandated case fails that run.

### Import purity and package-scope tests

- `Import_Purity_Test` (mirroring `internal/policy`'s own, reused almost verbatim: it already parses *any*
  directory's non-test `.go` files and checks a module-path prefix and a banned-imports set, so `internal/proto`'s
  version differs only in which directory it points at) parses every non-test `.go` file of `internal/proto`
  regardless of build constraints, fails naming the file and import path on a forbidden import, and fails if it
  finds zero non-test files (Requirement 1 criteria 11-12). Because `internal/proto` must build for both
  `GOOS=darwin` and `GOOS=linux CGO_ENABLED=0` from the *same* files (criterion 4), this test additionally confirms
  no file carries a build constraint or a `GOOS`/`GOARCH` suffix in its name, which the `policy`/`capfs` version did
  not need to check (those packages are host-only).
- A **guest-buildability check** is a plain tooling invocation, not a new test:
  `GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go vet ./internal/proto` alongside the ordinary darwin
  `go vet`/`go test -race` (Requirement 1 criterion 9, Requirement 17 criterion 1).

### Hygiene and isolation (Requirement 16)

- `TestMain` aborts (non-zero exit, before any test) when `AIRLOCK_STATE`, `AIRLOCK_HOME`, or `AIRLOCK_CACHE` names
  an existing path, exactly mirroring `internal/capfs/main_test.go`'s `checkPresetEnv`/`isolateEnv` pair
  byte-for-byte in behavior (down to excluding `HOME` from the check) — this package has no filesystem access of
  its own to isolate, but the convention is kept uniform across every package so a developer running the whole
  suite with a stray `AIRLOCK_STATE` pointed at a real directory gets the same early, loud failure everywhere.
- No test in this package writes a file outside `t.TempDir()` (most tests need none at all, since the package does
  no I/O); none opens a real terminal device; none reads the real home directory, Keychain, or state directory
  (Requirement 16 criterion 8).
- Target command: `DEVELOPER_DIR=/Library/Developer/CommandLineTools go test -race -count=1 ./internal/proto`
  passes with zero skips, alongside the unchanged `go test -race -count=1 ./internal/policy ./internal/capfs`
  (Requirement 17 criterion 2) — this feature touches neither package's files, so their own test suites are
  unaffected by construction (Requirement 1 criterion 6 scopes every change to `.kiro/specs/proto/` and
  `internal/proto/`).

### Why property-based testing fits here especially well

Every other spec in this repository pairs a pure logic package with an I/O-heavy one (`policy` with `capfs`;
presumably `quota`/`audit`/`journal` similarly). `internal/proto` has no such pairing: frames, streams, a JSON
message, three sanitizers, and a terminal filter are all pure functions (or, for `TermFilter`, a pure state
machine) over byte strings and small structured values, with round trips, idempotence, chunk-invariance, and
exact-classification as the natural universal claims. That is why this design carries 33 properties against a
requirements document of similar size to `policy-and-capfs`'s (which needed only 33 properties across two
packages, one of which — `capfs` — leaned on example/table tests for most of its own guarantees). Nothing in this
package is IaC, UI, or simple CRUD, so no part of this section is replaced by snapshot or schema testing.
