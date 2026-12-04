package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"
	"sync"
	"testing"
	"testing/iotest"

	"pgregory.net/rapid"
)

// Frame generators, spies and the oracle encoder shared by the frame tests (tasks 2.3 to 2.12) and by the stream tests.
//
// What is here:
//
//	frameItem                       one Frame as a test sees it: a type and a payload
//	frameTestTypes, frameTestBadTypes   the 13 valid type bytes and the 243 other byte values
//	genFrameType, genFrameBadType   generators for a valid and for an invalid type byte
//	genFramePayload                 payloads of 0 to 4,096 bytes
//	genFrameItem, genFrameSeq       a single Frame, and a sequence of 0 to 20 Frames
//	genFramePartition               a partition of a byte string into read sizes
//	chunkedReader                   serves a byte string through a partition
//	spyWriter, countingReader, failAfterReader   spies on the Writer and Reader that the code under test sees
//	frameEncode, frameEncodeHeader, frameEncodeSeq, frameBoundaries   the oracle encoder
//
// The oracle encoder and the type tables are written from Requirements 3 and 4, not from frame.go, so a mistake in
// WriteFrame or in the package's type set does not also hide in the test oracle.

const (
	// frameTestMaxPayload is the largest payload the generators produce (Requirement 4 criterion 9).
	frameTestMaxPayload = 4096
	// frameTestMaxSeq is the largest number of Frames in a generated sequence (Requirement 4 criterion 9).
	frameTestMaxSeq = 20
)

// Labels for reachTracker (Requirement 16 criterion 5). The first two are the cases that the Frame properties of
// requirements 4, 6 and 7 must reach. The generators record them as they build a value, so a property only calls
// tr.require(t, ...) after rapid.Check. The last two describe partitions and are extras that a property may require.
const (
	frameReachSeq2         = "sequence of at least 2 Frames"
	frameReachEmptyPayload = "empty payload"
	frameReachSingleBytes  = "all-single-bytes partition"
	frameReachZeroRead     = "zero-sized read"
)

// frameTestTypes lists the 13 Frame_Types as literal letters, from Requirement 3 criterion 1. It is not derived from
// frame.go.
var frameTestTypes = [13]FrameType{'R', 'S', 'I', 'Z', 'W', 'O', 'E', 'X', 'C', 'A', 'Y', 'T', 'F'}

// frameTestBadTypes lists the other 243 byte values, in ascending order.
var frameTestBadTypes = frameBuildBadTypes()

func frameBuildBadTypes() []FrameType {
	out := make([]FrameType, 0, 256-len(frameTestTypes))
	for b := range 256 {
		if !frameTestIsType(byte(b)) {
			out = append(out, FrameType(b))
		}
	}
	return out
}

// frameTestIsType reports whether b is one of the 13 Frame_Types, by the test's own table.
func frameTestIsType(b byte) bool {
	return slices.Contains(frameTestTypes[:], FrameType(b))
}

// frameItem is one Frame as the tests see it. The payload may be nil or empty for a Frame with no payload.
type frameItem struct {
	typ     FrameType
	payload []byte
}

// frameItemsEqual reports whether a and b hold the same Frames in the same order. A nil payload equals an empty one.
func frameItemsEqual(a, b []frameItem) bool {
	return slices.EqualFunc(a, b, func(x, y frameItem) bool {
		return x.typ == y.typ && bytes.Equal(x.payload, y.payload)
	})
}

// frameSeen records label on tr, and does nothing when tr is nil, so a generator can be used without a tracker.
func frameSeen(tr *reachTracker, label string) {
	if tr != nil {
		tr.seen(label)
	}
}

// genFrameType draws one of the 13 Frame_Types.
func genFrameType() *rapid.Generator[FrameType] {
	return rapid.SampledFrom(frameTestTypes[:])
}

// genFrameBadType draws one of the 243 byte values that are not Frame_Types.
func genFrameBadType() *rapid.Generator[FrameType] {
	return rapid.SampledFrom(frameTestBadTypes)
}

// genFramePayload draws a payload of 0 to frameTestMaxPayload bytes. A quarter of the draws are empty, and the rest are
// spread over short, medium and long lengths with a few draws at the edges of the range, so that an empty payload shows
// up within 100 iterations of any property that draws a few Frames. It records frameReachEmptyPayload on tr when it
// draws an empty one. The result is never nil.
func genFramePayload(tr *reachTracker) *rapid.Generator[[]byte] {
	return rapid.Custom(func(t *rapid.T) []byte {
		var n int
		switch rapid.IntRange(0, 7).Draw(t, "payload class") {
		case 0, 1:
			n = 0
		case 2, 3:
			n = rapid.IntRange(1, 16).Draw(t, "short payload length")
		case 4, 5:
			n = rapid.IntRange(17, 512).Draw(t, "medium payload length")
		case 6:
			n = rapid.IntRange(513, frameTestMaxPayload).Draw(t, "long payload length")
		default:
			n = rapid.SampledFrom([]int{1, frameTestMaxPayload - 1, frameTestMaxPayload}).Draw(t, "edge payload length")
		}
		if n == 0 {
			frameSeen(tr, frameReachEmptyPayload)
			return []byte{}
		}
		return frameRandomBytes(t, n)
	})
}

// frameRandomBytes returns n bytes. Short ones are drawn byte by byte, so a failing case shrinks to readable bytes. Long
// ones come from a ChaCha8 stream seeded by two drawn values, because drawing 4,096 bytes one at a time would make a
// sequence of 20 Frames too slow for -rapid.checks=1000 under -race.
func frameRandomBytes(t *rapid.T, n int) []byte {
	if n <= 64 {
		return rapid.SliceOfN(rapid.Byte(), n, n).Draw(t, "payload bytes")
	}
	var seed [32]byte
	binary.LittleEndian.PutUint64(seed[0:], rapid.Uint64().Draw(t, "payload seed a"))
	binary.LittleEndian.PutUint64(seed[8:], rapid.Uint64().Draw(t, "payload seed b"))
	out := make([]byte, n)
	if _, err := rand.NewChaCha8(seed).Read(out); err != nil {
		t.Fatalf("ChaCha8.Read: %v", err)
	}
	return out
}

// genFrameItem draws one Frame: a valid type and a payload from genFramePayload.
func genFrameItem(tr *reachTracker) *rapid.Generator[frameItem] {
	typ, payload := genFrameType(), genFramePayload(tr)
	return rapid.Custom(func(t *rapid.T) frameItem {
		return frameItem{typ: typ.Draw(t, "frame type"), payload: payload.Draw(t, "frame payload")}
	})
}

// genFrameSeq draws a sequence of 0 to frameTestMaxSeq Frames. One draw in eight is empty and one in eight has a single
// Frame, so three in four have at least two. It records frameReachSeq2 on tr for a sequence of 2 or more Frames, and
// frameReachEmptyPayload through genFramePayload.
func genFrameSeq(tr *reachTracker) *rapid.Generator[[]frameItem] {
	item := genFrameItem(tr)
	return rapid.Custom(func(t *rapid.T) []frameItem {
		var n int
		switch rapid.IntRange(0, 7).Draw(t, "sequence class") {
		case 0:
			n = 0
		case 1:
			n = 1
		default:
			n = rapid.IntRange(2, frameTestMaxSeq).Draw(t, "sequence length")
		}
		seq := make([]frameItem, n)
		for i := range seq {
			seq[i] = item.Draw(t, "frame")
		}
		if n >= 2 {
			frameSeen(tr, frameReachSeq2)
		}
		return seq
	})
}

// genFramePartition draws a partition of total bytes into read sizes: non-negative ints that add up to total. Zero sizes
// are allowed; they stand for a Read call that returns no byte and a nil error. Feed the result to newChunkedReader.
//
// Every draw picks one of: one byte per read (the all-single-bytes partition, one draw in four); the whole string in one
// read; single bytes with a zero-sized read before each one and at the end; or random cut points, up to 256 of them, where
// equal cut points and cuts at either end give zero-sized reads. It records frameReachSingleBytes for the first kind when
// total is at least 2, and frameReachZeroRead whenever the partition holds a zero.
func genFramePartition(total int, tr *reachTracker) *rapid.Generator[[]int] {
	return rapid.Custom(func(t *rapid.T) []int {
		var sizes []int
		switch rapid.IntRange(0, 7).Draw(t, "partition class") {
		case 0, 1:
			sizes = slices.Repeat([]int{1}, total)
			if total >= 2 {
				frameSeen(tr, frameReachSingleBytes)
			}
		case 2:
			sizes = []int{total}
		case 3:
			for range total {
				sizes = append(sizes, 0, 1)
			}
			sizes = append(sizes, 0)
		default:
			maxCuts := rapid.SampledFrom([]int{3, 32, 256}).Draw(t, "most cut points")
			cuts := make([]int, rapid.IntRange(0, maxCuts).Draw(t, "cut points"))
			for i := range cuts {
				cuts[i] = rapid.IntRange(0, total).Draw(t, "cut")
			}
			slices.Sort(cuts)
			prev := 0
			for _, c := range cuts {
				sizes = append(sizes, c-prev)
				prev = c
			}
			sizes = append(sizes, total-prev)
		}
		if slices.Contains(sizes, 0) {
			frameSeen(tr, frameReachZeroRead)
		}
		return sizes
	})
}

// chunkedReader serves data through a partition. Each Read call that has room for a byte and finds data left consumes
// the next entry of sizes and returns at most that many bytes. An entry of 0 gives a read of 0 bytes and a nil error. An
// entry larger than the caller's buffer gives a short read and the rest of the entry is not served again, so a reader
// with a small buffer still gets all the data. When the entries run out it serves as many bytes as the buffer holds. Once
// the data is gone it returns 0 and io.EOF, even if entries are left, and never returns a byte together with io.EOF.
//
// A Read with an empty buffer returns 0 and a nil error and consumes no entry. The reader does not copy data, and the
// caller must not change it while the reader is in use. A negative size is a bug in the test, so newChunkedReader panics.
type chunkedReader struct {
	data  []byte
	sizes []int
	pos   int // bytes of data served
	next  int // index of the next entry of sizes
}

func newChunkedReader(data []byte, sizes []int) *chunkedReader {
	for _, s := range sizes {
		if s < 0 {
			panic(fmt.Sprintf("chunkedReader: negative read size %d", s))
		}
	}
	return &chunkedReader{data: data, sizes: sizes}
}

func (r *chunkedReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	take := len(p)
	if r.next < len(r.sizes) {
		take = min(take, r.sizes[r.next])
		r.next++
	}
	take = min(take, len(r.data)-r.pos)
	n := copy(p, r.data[r.pos:r.pos+take])
	r.pos += n
	return n, nil
}

// spyWriter records every Write call, in order, with a copy of the bytes it was given, and returns success unless told
// otherwise. It is safe for concurrent use, and each Write is atomic with respect to the others, which is the kind of
// writer that Requirement 3 criterion 8 relies on.
//
// Set err before the first Write to make every call return 0 and err, or shortBy to make every call report
// len(p)-shortBy bytes written (never below 0) and a nil error. The call is recorded either way.
type spyWriter struct {
	mu      sync.Mutex
	calls   [][]byte
	err     error
	shortBy int
}

func (w *spyWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.calls = append(w.calls, bytes.Clone(p))
	if w.err != nil {
		return 0, w.err
	}
	if w.shortBy > 0 {
		return max(len(p)-w.shortBy, 0), nil
	}
	return len(p), nil
}

// numCalls returns how many Write calls the writer has seen.
func (w *spyWriter) numCalls() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.calls)
}

// snapshot returns a copy of every Write call's bytes, in call order.
func (w *spyWriter) snapshot() [][]byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([][]byte, len(w.calls))
	for i, c := range w.calls {
		out[i] = bytes.Clone(c)
	}
	return out
}

// joined returns the bytes of every Write call, in order, as one slice.
func (w *spyWriter) joined() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return bytes.Join(w.calls, nil)
}

// countingReader wraps a reader and counts what the code under test takes from it: n is the number of bytes returned so
// far and reads the number of Read calls. A test that needs the bytes one call consumed subtracts n before and after.
type countingReader struct {
	r     io.Reader
	n     int
	reads int
}

func newCountingReader(r io.Reader) *countingReader { return &countingReader{r: r} }

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	c.reads++
	return n, err
}

// failAfterReporter is the part of testing.TB that failAfterReader uses. *testing.T and *rapid.T satisfy it, and a
// recording fake lets a test show that the reader can fail.
type failAfterReporter interface {
	Helper()
	Errorf(format string, args ...any)
}

// errReadPastLimit is what failAfterReader returns from a read it has refused.
var errReadPastLimit = errors.New("failAfterReader: read past limit")

// failAfterReader wraps a reader and fails the test when the code under test asks for a byte past limit. A Read counts as
// asking for len(p) bytes, so it fails when the bytes served so far plus len(p) exceed limit, and then reads nothing from
// the wrapped reader and returns errReadPastLimit, so the code under test stops as well. io.ReadFull on a buffer of
// exactly the bytes still needed never trips it. An empty buffer never trips it either. It uses Errorf, not Fatalf,
// because the code under test may call Read on another goroutine.
type failAfterReader struct {
	t      failAfterReporter
	r      io.Reader
	limit  int
	served int
}

func newFailAfterReader(t failAfterReporter, r io.Reader, limit int) *failAfterReader {
	return &failAfterReader{t: t, r: r, limit: limit}
}

func (f *failAfterReader) Read(p []byte) (int, error) {
	if f.served+len(p) > f.limit {
		f.t.Helper()
		f.t.Errorf("reader asked for %d bytes after %d were served, past the limit of %d", len(p), f.served, f.limit)
		return 0, errReadPastLimit
	}
	n, err := f.r.Read(p)
	f.served += n
	return n, err
}

// frameEncodeHeader returns the 5 header bytes for type typ and payload length length: the type byte and the length as a
// 4-byte big-endian unsigned integer. It writes each byte by hand and does not validate the type or the length, so a
// test can build the headers that ReadFrame must refuse.
func frameEncodeHeader(typ FrameType, length uint32) []byte {
	return []byte{byte(typ), byte(length >> 24), byte(length >> 16), byte(length >> 8), byte(length)}
}

// frameEncode returns one Frame as it must appear on the wire: the header, then the payload. It is the oracle for
// WriteFrame and does not call it. It does not validate the type.
func frameEncode(typ FrameType, payload []byte) []byte {
	return append(frameEncodeHeader(typ, uint32(len(payload))), payload...)
}

// frameEncodeSeq returns the Frames of items one after another, which is the byte stream a reader sees. An empty
// sequence gives an empty (non-nil) slice.
func frameEncodeSeq(items []frameItem) []byte {
	out := []byte{}
	for _, it := range items {
		out = append(out, frameEncode(it.typ, it.payload)...)
	}
	return out
}

// frameBoundaries returns the offsets of the Clean_Boundaries in frameEncodeSeq(items): 0, then the offset after each
// Frame. The result always starts with 0 and its last element is the length of the encoding.
func frameBoundaries(items []frameItem) []int {
	out := []int{0}
	for _, it := range items {
		out = append(out, out[len(out)-1]+frameHeaderLen+len(it.payload))
	}
	return out
}

// ---- tests of the helpers ----

func TestGenFrameTypeTables(t *testing.T) {
	var letters []byte
	for _, ft := range frameTestTypes {
		letters = append(letters, byte(ft))
	}
	if got, want := string(letters), "RSIZWOEXCAYTF"; got != want {
		t.Fatalf("frameTestTypes = %q, want %q", got, want)
	}
	if len(frameTestBadTypes) != 243 {
		t.Fatalf("len(frameTestBadTypes) = %d, want 243", len(frameTestBadTypes))
	}
	covered := make(map[byte]int)
	for _, ft := range frameTestTypes {
		covered[byte(ft)]++
	}
	for _, ft := range frameTestBadTypes {
		if frameTestIsType(byte(ft)) {
			t.Errorf("bad type 0x%02x is a Frame_Type", byte(ft))
		}
		covered[byte(ft)]++
	}
	for b := range 256 {
		if covered[byte(b)] != 1 {
			t.Errorf("byte 0x%02x is in the two tables %d times, want exactly once", b, covered[byte(b)])
		}
	}
}

func TestGenFrameEncodeVectors(t *testing.T) {
	long := bytes.Repeat([]byte{0xAB}, 300)
	tests := []struct {
		name string
		got  []byte
		want []byte
	}{
		{"empty payload", frameEncode('R', nil), []byte("R\x00\x00\x00\x00")},
		{"three bytes", frameEncode('F', []byte("abc")), []byte("F\x00\x00\x00\x03abc")},
		{"length above one byte", frameEncode('S', long), append([]byte("S\x00\x00\x01\x2c"), long...)},
		{"header MaxFrame", frameEncodeHeader('W', MaxFrame), []byte("W\x00\x10\x00\x00")},
		{"header is big-endian", frameEncodeHeader('R', 0x01020304), []byte("R\x01\x02\x03\x04")},
		{"header 4294967295", frameEncodeHeader('R', 0xFFFFFFFF), []byte("R\xff\xff\xff\xff")},
		{"type is not validated", frameEncodeHeader(0x00, 0), []byte("\x00\x00\x00\x00\x00")},
		{"empty sequence", frameEncodeSeq(nil), []byte{}},
		{
			"sequence",
			frameEncodeSeq([]frameItem{{'R', []byte("a")}, {'S', nil}, {'T', []byte("xyz")}}),
			[]byte("R\x00\x00\x00\x01a" + "S\x00\x00\x00\x00" + "T\x00\x00\x00\x03xyz"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !bytes.Equal(tc.got, tc.want) {
				t.Fatalf("got %q, want %q", tc.got, tc.want)
			}
		})
	}

	if got := frameBoundaries(nil); !slices.Equal(got, []int{0}) {
		t.Errorf("frameBoundaries(nil) = %v, want [0]", got)
	}
	items := []frameItem{{'R', []byte("a")}, {'S', nil}, {'T', []byte("xyz")}}
	if got, want := frameBoundaries(items), []int{0, 6, 11, 19}; !slices.Equal(got, want) {
		t.Errorf("frameBoundaries = %v, want %v", got, want)
	}
	if got := len(frameEncodeSeq(items)); got != 19 {
		t.Errorf("len(frameEncodeSeq) = %d, want 19", got)
	}
}

func TestGenFrameItemsEqual(t *testing.T) {
	a := []frameItem{{'R', nil}, {'S', []byte("x")}}
	tests := []struct {
		name string
		b    []frameItem
		want bool
	}{
		{"same", []frameItem{{'R', nil}, {'S', []byte("x")}}, true},
		{"nil payload equals empty", []frameItem{{'R', []byte{}}, {'S', []byte("x")}}, true},
		{"other type", []frameItem{{'R', nil}, {'T', []byte("x")}}, false},
		{"other payload", []frameItem{{'R', nil}, {'S', []byte("y")}}, false},
		{"shorter", a[:1], false},
		{"longer", append(slices.Clone(a), frameItem{'F', nil}), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := frameItemsEqual(a, tc.b); got != tc.want {
				t.Fatalf("frameItemsEqual = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestGenFrameGeneratorsReach checks the invariants of the generators and that a run of rapid.Check reaches the cases that
// Requirement 16 criterion 5 asks for. It fails when a generator stops producing one of them.
func TestGenFrameGeneratorsReach(t *testing.T) {
	var tr reachTracker
	seq := genFrameSeq(&tr)
	untracked := genFrameSeq(nil) // a nil tracker must be accepted
	good, bad := genFrameType(), genFrameBadType()

	checkItems := func(rt *rapid.T, items []frameItem) {
		if len(items) > frameTestMaxSeq {
			rt.Fatalf("sequence of %d Frames, want at most %d", len(items), frameTestMaxSeq)
		}
		for _, it := range items {
			if !frameTestIsType(byte(it.typ)) {
				rt.Fatalf("generated type 0x%02x is not a Frame_Type", byte(it.typ))
			}
			if it.payload == nil || len(it.payload) > frameTestMaxPayload {
				rt.Fatalf("generated payload has length %d (nil: %v), want 0 to %d and not nil",
					len(it.payload), it.payload == nil, frameTestMaxPayload)
			}
		}
	}

	rapid.Check(t, func(rt *rapid.T) {
		items := seq.Draw(rt, "sequence")
		checkItems(rt, items)
		checkItems(rt, untracked.Draw(rt, "untracked sequence"))

		if ft := good.Draw(rt, "valid type"); !frameTestIsType(byte(ft)) {
			rt.Fatalf("genFrameType drew 0x%02x, not a Frame_Type", byte(ft))
		}
		if ft := bad.Draw(rt, "invalid type"); frameTestIsType(byte(ft)) {
			rt.Fatalf("genFrameBadType drew 0x%02x, a Frame_Type", byte(ft))
		}

		// A partition adds up to the data, and a chunkedReader serves exactly the data through it.
		data := frameEncodeSeq(items)
		sizes := genFramePartition(len(data), &tr).Draw(rt, "partition")
		sum := 0
		for _, s := range sizes {
			if s < 0 {
				rt.Fatalf("negative read size %d in %v", s, sizes)
			}
			sum += s
		}
		if sum != len(data) {
			rt.Fatalf("partition adds up to %d, want %d", sum, len(data))
		}
		got, err := io.ReadAll(newChunkedReader(data, sizes))
		if err != nil || !bytes.Equal(got, data) {
			rt.Fatalf("chunkedReader served %d bytes with error %v, want the %d bytes of data", len(got), err, len(data))
		}
	})
	tr.require(t, frameReachSeq2, frameReachEmptyPayload, frameReachSingleBytes, frameReachZeroRead)
}

func TestChunkedReaderServesPartition(t *testing.T) {
	r := newChunkedReader([]byte("0123456789"), []int{3, 0, 4, 3})
	buf := make([]byte, 100)
	want := []struct {
		data string
		err  error
	}{{"012", nil}, {"", nil}, {"3456", nil}, {"789", nil}, {"", io.EOF}, {"", io.EOF}}
	for i, w := range want {
		n, err := r.Read(buf)
		if string(buf[:n]) != w.data || err != w.err {
			t.Fatalf("read %d = %q, %v; want %q, %v", i, buf[:n], err, w.data, w.err)
		}
	}
}

func TestChunkedReaderSmallBuffer(t *testing.T) {
	// The one entry of 10 is larger than the 4-byte buffer. The rest of it is not served again, and the reader falls back
	// to the size of the buffer once the entries run out, so no byte is lost.
	r := newChunkedReader([]byte("0123456789"), []int{10})
	buf := make([]byte, 4)
	var got []string
	for {
		n, err := r.Read(buf)
		if n > 0 {
			got = append(got, string(buf[:n]))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{"0123", "4567", "89"}; !slices.Equal(got, want) {
		t.Fatalf("reads = %q, want %q", got, want)
	}
}

func TestChunkedReaderEmptyBufferAndEOF(t *testing.T) {
	r := newChunkedReader([]byte("abc"), []int{2, 1})
	if n, err := r.Read(nil); n != 0 || err != nil {
		t.Fatalf("Read with an empty buffer = %d, %v; want 0, nil", n, err)
	}
	buf := make([]byte, 8)
	if n, _ := r.Read(buf); string(buf[:n]) != "ab" {
		t.Fatalf("first entry served %q after an empty-buffer read, want \"ab\" (the entry must not be consumed)", buf[:n])
	}

	// Data gone but entries left: EOF at once, with no byte.
	r = newChunkedReader([]byte("a"), []int{1, 0, 0})
	if n, err := r.Read(buf); n != 1 || err != nil {
		t.Fatalf("Read = %d, %v; want 1, nil", n, err)
	}
	if n, err := r.Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("Read after the data = %d, %v; want 0, io.EOF", n, err)
	}
	if n, err := newChunkedReader(nil, nil).Read(buf); n != 0 || err != io.EOF {
		t.Fatalf("Read of no data = %d, %v; want 0, io.EOF", n, err)
	}
}

func TestChunkedReaderRejectsNegativeSize(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("newChunkedReader accepted a negative size")
		}
	}()
	newChunkedReader([]byte("a"), []int{1, -1})
}

func TestSpyWriterRecordsEveryCall(t *testing.T) {
	w := &spyWriter{}
	buf := []byte("abc")
	if n, err := w.Write(buf); n != 3 || err != nil {
		t.Fatalf("Write = %d, %v; want 3, nil", n, err)
	}
	buf[0] = 'X' // the spy must have kept a copy
	if n, err := w.Write(nil); n != 0 || err != nil {
		t.Fatalf("Write(nil) = %d, %v; want 0, nil", n, err)
	}
	if n, err := w.Write([]byte("de")); n != 2 || err != nil {
		t.Fatalf("Write = %d, %v; want 2, nil", n, err)
	}

	if got := w.numCalls(); got != 3 {
		t.Fatalf("numCalls = %d, want 3", got)
	}
	calls := w.snapshot()
	if len(calls) != 3 || string(calls[0]) != "abc" || string(calls[1]) != "" || string(calls[2]) != "de" {
		t.Fatalf("snapshot = %q, want [\"abc\" \"\" \"de\"]", calls)
	}
	calls[0][0] = 'Y' // changing the snapshot must not change the spy
	if got := string(w.joined()); got != "abcde" {
		t.Fatalf("joined = %q, want \"abcde\"", got)
	}
}

func TestSpyWriterInjectedFailures(t *testing.T) {
	boom := errors.New("boom")
	w := &spyWriter{err: boom}
	if n, err := w.Write([]byte("abc")); n != 0 || err != boom {
		t.Fatalf("Write with err set = %d, %v; want 0, %v", n, err, boom)
	}
	if w.numCalls() != 1 || string(w.joined()) != "abc" {
		t.Fatalf("a failed Write was not recorded: %d calls, %q", w.numCalls(), w.joined())
	}

	w = &spyWriter{shortBy: 2}
	if n, err := w.Write([]byte("abcde")); n != 3 || err != nil {
		t.Fatalf("short Write = %d, %v; want 3, nil", n, err)
	}
	if n, err := w.Write([]byte("a")); n != 0 || err != nil {
		t.Fatalf("short Write of 1 byte = %d, %v; want 0, nil", n, err)
	}
}

func TestSpyWriterConcurrentCallsStayWhole(t *testing.T) {
	const writers, perWriter, size = 8, 50, 16
	w := &spyWriter{}
	var wg sync.WaitGroup
	for i := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			p := bytes.Repeat([]byte{byte('a' + i)}, size)
			for range perWriter {
				if _, err := w.Write(p); err != nil {
					t.Errorf("Write: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	calls := w.snapshot()
	if len(calls) != writers*perWriter {
		t.Fatalf("recorded %d calls, want %d", len(calls), writers*perWriter)
	}
	for _, c := range calls {
		if len(c) != size || !bytes.Equal(c, bytes.Repeat(c[:1], size)) {
			t.Fatalf("a call was split or mixed: %q", c)
		}
	}
}

func TestCountingReaderCounts(t *testing.T) {
	cr := newCountingReader(newChunkedReader([]byte("abcdefgh"), []int{3, 0, 5}))
	buf := make([]byte, 16)
	for i, w := range []struct {
		n, total int
		err      error
	}{{3, 3, nil}, {0, 3, nil}, {5, 8, nil}, {0, 8, io.EOF}} {
		n, err := cr.Read(buf)
		if n != w.n || err != w.err || cr.n != w.total || cr.reads != i+1 {
			t.Fatalf("read %d: got n=%d err=%v counted=%d reads=%d; want n=%d err=%v counted=%d reads=%d",
				i, n, err, cr.n, cr.reads, w.n, w.err, w.total, i+1)
		}
	}

	boom := errors.New("boom")
	cr = newCountingReader(iotest.ErrReader(boom))
	if n, err := cr.Read(buf); n != 0 || err != boom || cr.n != 0 || cr.reads != 1 {
		t.Fatalf("error read: n=%d err=%v counted=%d reads=%d; want 0, %v, 0, 1", n, err, cr.n, cr.reads, boom)
	}
}

// failAfterFakeReporter records what failAfterReader reports instead of failing the test.
type failAfterFakeReporter struct {
	helpers int
	errs    []string
}

func (f *failAfterFakeReporter) Helper() { f.helpers++ }

func (f *failAfterFakeReporter) Errorf(format string, args ...any) {
	f.errs = append(f.errs, fmt.Sprintf(format, args...))
}

func TestFailAfterReaderLimit(t *testing.T) {
	data := []byte("0123456789")
	singles := slices.Repeat([]int{1}, len(data))

	t.Run("reads up to the limit without a report", func(t *testing.T) {
		var rep failAfterFakeReporter
		r := newFailAfterReader(&rep, newChunkedReader(data, singles), 5)
		buf := make([]byte, 5)
		if n, err := io.ReadFull(r, buf); n != 5 || err != nil || string(buf) != "01234" {
			t.Fatalf("ReadFull = %d, %v, %q; want 5, nil, \"01234\"", n, err, buf)
		}
		if n, err := r.Read(nil); n != 0 || err != nil {
			t.Fatalf("Read with an empty buffer at the limit = %d, %v; want 0, nil", n, err)
		}
		if len(rep.errs) != 0 {
			t.Fatalf("reported %q with every read inside the limit", rep.errs)
		}
	})

	t.Run("one byte past the limit", func(t *testing.T) {
		var rep failAfterFakeReporter
		r := newFailAfterReader(&rep, newChunkedReader(data, singles), 5)
		if _, err := io.ReadFull(r, make([]byte, 5)); err != nil {
			t.Fatal(err)
		}
		n, err := r.Read(make([]byte, 1))
		if n != 0 || !errors.Is(err, errReadPastLimit) {
			t.Fatalf("Read past the limit = %d, %v; want 0, errReadPastLimit", n, err)
		}
		if len(rep.errs) != 1 || rep.helpers == 0 {
			t.Fatalf("reports = %q, helpers = %d; want one report and Helper called", rep.errs, rep.helpers)
		}
	})

	t.Run("a request larger than what is left is refused unread", func(t *testing.T) {
		var rep failAfterFakeReporter
		r := newFailAfterReader(&rep, newChunkedReader(data, nil), 5)
		if n, err := r.Read(make([]byte, 6)); n != 0 || !errors.Is(err, errReadPastLimit) {
			t.Fatalf("Read of 6 with a limit of 5 = %d, %v; want 0, errReadPastLimit", n, err)
		}
		buf := make([]byte, 5)
		if n, err := io.ReadFull(r, buf); n != 5 || err != nil || string(buf) != "01234" {
			t.Fatalf("ReadFull after the refused read = %d, %v, %q; the refused read must not consume input", n, err, buf)
		}
		if len(rep.errs) != 1 {
			t.Fatalf("reports = %q, want exactly one", rep.errs)
		}
	})

	t.Run("end of input before the limit is not a report", func(t *testing.T) {
		var rep failAfterFakeReporter
		r := newFailAfterReader(&rep, newChunkedReader([]byte("abc"), nil), 5)
		if _, err := io.ReadFull(r, make([]byte, 3)); err != nil {
			t.Fatal(err)
		}
		if n, err := r.Read(make([]byte, 2)); n != 0 || err != io.EOF {
			t.Fatalf("Read at end of input = %d, %v; want 0, io.EOF", n, err)
		}
		if len(rep.errs) != 0 {
			t.Fatalf("reported %q for a read inside the limit", rep.errs)
		}
	})
}
