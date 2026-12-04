package proto

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 4: For any sequence of Frames written by several goroutines that each hold one shared mutex
// around a WriteFrame call on the same underlying writer, ReadFrame reads back every Frame whole, with no byte of one
// Frame appearing inside another, under the race detector.
//
// **Validates: Requirements 3.8**
//
// Two tests run the property, each over the same generator and the same check:
//
//	TestPropFrameConcMutex        the goroutines share one sync.Mutex around every WriteFrame call, as Requirement 3
//	                              criterion 8 words it, and the underlying writer is NOT atomic per Write call: it
//	                              appends each Write in small pieces and lets other goroutines run between them. Only the
//	                              mutex keeps a Frame contiguous.
//	TestPropFrameConcAtomicWriter the goroutines share no mutex at all, and the underlying writer is atomic per Write call
//	                              (a mutex inside the writer). Only WriteFrame's single Write call per Frame keeps a Frame
//	                              contiguous, which is why WriteFrame must make exactly one. Under -race it also shows
//	                              that WriteFrame keeps no unguarded state of its own.
//
// After the goroutines finish, the combined bytes must parse with ReadFrame into whole Frames, with no error before a
// clean io.EOF, and the Frames read must be a permutation of the Frames sent (every Frame the same number of times).
//
// The guard against a vacuous run: a property run fails unless it generated at least two writers that each had a Frame,
// and unless the shared writer saw bytes of different goroutines next to each other, so the goroutines really did compete
// for it. The harness tests at the end of the file show that each variant fails against a writer or a locking mistake
// that the property exists to catch.

const (
	// propFrameConcMaxWriters is the most goroutines one property case starts.
	propFrameConcMaxWriters = 8
	// propFrameConcPiece is the size of the pieces that the non-atomic writer appends between yields. It is not a
	// divisor of the 5-byte header or of any generated payload length class, so cuts land inside headers and payloads.
	propFrameConcPiece = 13

	propFrameConcReachMulti  = "at least 2 writers with Frames"
	propFrameConcReachSwitch = "bytes of different goroutines next to each other in the output"
)

// propFrameConcSink is the one underlying writer that all goroutines share. It records the writer id of each append, so a
// run can tell whether goroutines took turns, and it is memory-safe for concurrent use in both modes, so a failing run
// shows bad bytes and not a crash.
//
//	piece == 0   atomic per Write call: the whole Write is appended while mu is held (the writer Requirement 3 criterion 8
//	             relies on). Each Write also yields before it takes the lock, so a Frame split over two Write calls would
//	             be open to another goroutine's bytes in between.
//	piece > 0    not atomic per Write call: the Write is appended piece bytes at a time, with mu held only for one piece
//	             and a yield after each, like a connection that accepts a Write in several parts. Without an outer lock
//	             around the whole Write, other goroutines' bytes land between the parts.
type propFrameConcSink struct {
	piece int

	mu       sync.Mutex
	buf      []byte
	any      bool
	lastID   int
	switches int // number of appends whose writer id differs from the previous append's
}

// appendLocked appends p for writer id. The caller holds s.mu.
func (s *propFrameConcSink) appendLocked(id int, p []byte) {
	if s.any && s.lastID != id {
		s.switches++
	}
	s.any, s.lastID = true, id
	s.buf = append(s.buf, p...)
}

func (s *propFrameConcSink) writeAs(id int, p []byte) (int, error) {
	runtime.Gosched()
	if s.piece <= 0 {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.appendLocked(id, p)
		return len(p), nil
	}
	for off := 0; off < len(p); off += s.piece {
		end := min(off+s.piece, len(p))
		s.mu.Lock()
		s.appendLocked(id, p[off:end])
		s.mu.Unlock()
		runtime.Gosched()
	}
	return len(p), nil
}

// result returns the bytes written and the number of changes of writer. Call it only after every writer has returned.
func (s *propFrameConcSink) result() (out []byte, switches int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf, s.switches
}

// propFrameConcPort is the io.Writer one goroutine hands to the Frame writer: it forwards to the shared sink under the
// goroutine's id.
type propFrameConcPort struct {
	id   int
	sink *propFrameConcSink
}

func (p propFrameConcPort) Write(b []byte) (int, error) { return p.sink.writeAs(p.id, b) }

// propFrameConcWrite is the shape of WriteFrame. The harness tests substitute a deliberately broken one.
type propFrameConcWrite func(w io.Writer, t FrameType, payload []byte) error

// propFrameConcRun starts one goroutine per entry of writers, releases them together, and waits for all of them. Each
// goroutine writes its Frames in order through write to its own port on sink. When mu is not nil the goroutine holds mu
// around every write call; otherwise it holds no lock. A goroutine yields before each Frame, outside the lock, so that
// the others get a turn. It returns one error per goroutine (nil for success), and stops a goroutine at its first error.
func propFrameConcRun(sink *propFrameConcSink, mu *sync.Mutex, write propFrameConcWrite, writers [][]frameItem) []error {
	errs := make([]error, len(writers))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, items := range writers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			port := propFrameConcPort{id: i, sink: sink}
			<-start
			for _, it := range items {
				runtime.Gosched()
				if err := propFrameConcWriteOne(mu, write, port, it); err != nil {
					errs[i] = err // each goroutine owns its own element; the caller reads after wg.Wait
					return
				}
			}
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func propFrameConcWriteOne(mu *sync.Mutex, write propFrameConcWrite, w io.Writer, it frameItem) error {
	if mu != nil {
		mu.Lock()
		defer mu.Unlock()
	}
	return write(w, it.typ, it.payload)
}

// propFrameConcDiff reports whether out is what the property demands of the bytes that writers produced: a sequence of
// whole Frames that ReadFrame parses, with no error, up to a clean io.EOF, and that is a permutation of the Frames in
// writers. It returns "" when it is, and otherwise a description of the first defect. The expected Frames are encoded by
// the test's own oracle, frameEncode, and not by WriteFrame.
func propFrameConcDiff(out []byte, writers [][]frameItem) string {
	want := make(map[string]int)
	total := 0
	for _, items := range writers {
		for _, it := range items {
			want[string(frameEncode(it.typ, it.payload))]++
			total++
		}
	}

	got := make(map[string]int)
	r := bytes.NewReader(out)
	n := 0
	for {
		typ, payload, err := ReadFrame(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Sprintf("ReadFrame failed after %d whole Frames and %d of %d bytes: %v", n, len(out)-r.Len(), len(out), err)
		}
		got[string(frameEncode(typ, payload))]++
		n++
	}
	if n != total {
		return fmt.Sprintf("read %d Frames from the output, but %d were written", n, total)
	}
	for k, c := range want {
		if got[k] != c {
			return fmt.Sprintf("a Frame of type %q with %d payload bytes was written %d times and read back %d times",
				k[0], len(k)-frameHeaderLen, c, got[k])
		}
	}
	return ""
}

// propFrameConcCheck runs the property. When locked is true the goroutines share one mutex and the sink is non-atomic;
// otherwise they share no mutex and the sink is atomic per Write call.
func propFrameConcCheck(t *testing.T, locked bool) {
	var tr reachTracker
	seq := genFrameSeq(&tr)

	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(2, propFrameConcMaxWriters).Draw(rt, "writers")
		writers := make([][]frameItem, n)
		withFrames := 0
		for i := range writers {
			writers[i] = seq.Draw(rt, fmt.Sprintf("Frames of writer %d", i))
			if len(writers[i]) > 0 {
				withFrames++
			}
		}
		if withFrames >= 2 {
			tr.seen(propFrameConcReachMulti)
		}

		sink := &propFrameConcSink{}
		var mu *sync.Mutex
		if locked {
			sink.piece = propFrameConcPiece
			mu = new(sync.Mutex)
		}
		for i, err := range propFrameConcRun(sink, mu, WriteFrame, writers) {
			if err != nil {
				rt.Fatalf("WriteFrame in goroutine %d: %v", i, err)
			}
		}

		out, switches := sink.result()
		if switches > 0 {
			tr.seen(propFrameConcReachSwitch)
		}
		if d := propFrameConcDiff(out, writers); d != "" {
			rt.Fatalf("%s", d)
		}
	})
	tr.require(t, frameReachSeq2, frameReachEmptyPayload, propFrameConcReachMulti, propFrameConcReachSwitch)
}

// TestPropFrameConcMutex is the property as Requirement 3 criterion 8 states it: goroutines that share a mutex around
// WriteFrame, over a writer that is not atomic per Write call.
func TestPropFrameConcMutex(t *testing.T) { propFrameConcCheck(t, true) }

// TestPropFrameConcAtomicWriter is the second variant: no mutex, a writer that is atomic per Write call, so that the one
// Write call per Frame is what keeps Frames whole.
func TestPropFrameConcAtomicWriter(t *testing.T) { propFrameConcCheck(t, false) }

// ---- harness tests: each shows that a check above can fail ----

// propFrameConcWorkload returns a fixed workload of writers goroutines with frames Frames each. Every Frame has its
// writer number and index as its first two payload bytes, so no two Frames are equal, and payload lengths run from 24 to
// 119 bytes.
func propFrameConcWorkload(writers, frames int) [][]frameItem {
	out := make([][]frameItem, writers)
	for w := range out {
		for i := range frames {
			size := 24 + (w*37+i*11)%96
			p := make([]byte, size)
			p[0], p[1] = byte(w), byte(i)
			for j := 2; j < size; j++ {
				p[j] = byte(w*31 + i*17 + j)
			}
			out[w] = append(out[w], frameItem{typ: frameTestTypes[(w+i)%len(frameTestTypes)], payload: p})
		}
	}
	return out
}

// propFrameConcWriteSplit is a WriteFrame that hands the header and the payload to the writer in two Write calls. It has
// the one defect that the one-Write rule of Requirement 3 criterion 2 exists to prevent.
func propFrameConcWriteSplit(w io.Writer, t FrameType, payload []byte) error {
	if _, err := w.Write(frameEncodeHeader(t, uint32(len(payload)))); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

// propFrameConcRounds is how many runs of the fixed workload a harness test tries before it gives up on seeing a defect.
// A defect shows in nearly every run, so the limit is only a bound on the test's running time.
const propFrameConcRounds = 100

// propFrameConcFirstDiff runs the fixed workload up to rounds times with the given configuration and returns the first
// non-empty description from propFrameConcDiff, or "" when every round was clean.
func propFrameConcFirstDiff(t *testing.T, piece int, locked bool, write propFrameConcWrite, rounds int) string {
	t.Helper()
	workload := propFrameConcWorkload(4, 25)
	for range rounds {
		sink := &propFrameConcSink{piece: piece}
		var mu *sync.Mutex
		if locked {
			mu = new(sync.Mutex)
		}
		for i, err := range propFrameConcRun(sink, mu, write, workload) {
			if err != nil {
				t.Fatalf("write in goroutine %d: %v", i, err)
			}
		}
		out, _ := sink.result()
		if d := propFrameConcDiff(out, workload); d != "" {
			return d
		}
	}
	return ""
}

// TestPropFrameConcControls runs the two correct configurations of the property on the fixed workload. The detection
// tests below use the same workload, so these runs show that what they detect comes from the defect and not from the
// workload.
func TestPropFrameConcControls(t *testing.T) {
	if d := propFrameConcFirstDiff(t, propFrameConcPiece, true, WriteFrame, 30); d != "" {
		t.Errorf("shared mutex, non-atomic writer: %s", d)
	}
	if d := propFrameConcFirstDiff(t, 0, false, WriteFrame, 30); d != "" {
		t.Errorf("no mutex, atomic writer: %s", d)
	}
}

// TestPropFrameConcDetectsSplitWrite shows that the atomic-writer variant fails for a Frame writer that makes two Write
// calls per Frame, which is the defect that variant exists to catch.
func TestPropFrameConcDetectsSplitWrite(t *testing.T) {
	if d := propFrameConcFirstDiff(t, 0, false, propFrameConcWriteSplit, propFrameConcRounds); d == "" {
		t.Fatalf("a Frame writer that splits each Frame over two Write calls was not detected in %d runs", propFrameConcRounds)
	}
}

// TestPropFrameConcDetectsMissingMutex shows that the mutex variant fails when the goroutines do not hold the mutex over
// a writer that is not atomic per Write call.
func TestPropFrameConcDetectsMissingMutex(t *testing.T) {
	if d := propFrameConcFirstDiff(t, propFrameConcPiece, false, WriteFrame, propFrameConcRounds); d == "" {
		t.Fatalf("goroutines without a mutex over a non-atomic writer were not detected in %d runs", propFrameConcRounds)
	}
}

// TestPropFrameConcDiff checks propFrameConcDiff itself on hand-built outputs.
func TestPropFrameConcDiff(t *testing.T) {
	a := frameItem{'R', []byte("alpha")}
	b := frameItem{'S', nil}
	c := frameItem{'T', []byte("charlie")}
	writers := [][]frameItem{{a, b}, {c}}
	enc := func(items ...frameItem) []byte { return frameEncodeSeq(items) }

	tests := []struct {
		name  string
		out   []byte
		clean bool
	}{
		{"the Frames in writer order", enc(a, b, c), true},
		{"the Frames in another order", enc(c, a, b), true},
		{"the Frames of two writers taken in turn", enc(a, c, b), true},
		{"a Frame missing", enc(a, b), false},
		{"a Frame twice and another missing", enc(a, a, c), false},
		{"an extra Frame", enc(a, b, c, c), false},
		{"a payload byte changed", append(enc(a, b), bytes.Replace(enc(c), []byte("charlie"), []byte("charlia"), 1)...), false},
		{"the output cut inside a payload", enc(a, b, c)[:len(enc(a, b, c))-1], false},
		{"the output cut inside a header", enc(a, b, c)[:len(enc(a, b, c))-len(enc(c))+2], false},
		{
			// Header of c, then all of a, then the payload of c: the shape that a split write produces.
			"one Frame inside another",
			append(append(append([]byte{}, enc(c)[:frameHeaderLen]...), enc(a)...), append(enc(c)[frameHeaderLen:], enc(b)...)...),
			false,
		},
		{"trailing garbage", append(enc(a, b, c), 0xFF), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := propFrameConcDiff(tc.out, writers)
			if tc.clean && d != "" {
				t.Fatalf("clean output reported as a defect: %s", d)
			}
			if !tc.clean && d == "" {
				t.Fatal("defective output was not reported")
			}
		})
	}

	if d := propFrameConcDiff(nil, nil); d != "" {
		t.Errorf("no writers and no output reported as a defect: %s", d)
	}
	if d := propFrameConcDiff([]byte{}, [][]frameItem{{}, {}}); d != "" {
		t.Errorf("writers with no Frames and no output reported as a defect: %s", d)
	}
}

// TestPropFrameConcAtomicSinkKeepsWritesWhole shows that the atomic sink is atomic per Write call, and that the
// non-atomic one is not, so each variant uses the writer that it claims to.
func TestPropFrameConcAtomicSinkKeepsWritesWhole(t *testing.T) {
	const writers, perWriter, size = 8, 40, 61
	run := func(piece int) (out []byte) {
		sink := &propFrameConcSink{piece: piece}
		var wg sync.WaitGroup
		for i := range writers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p := bytes.Repeat([]byte{byte('a' + i)}, size)
				for range perWriter {
					if n, err := sink.writeAs(i, p); n != size || err != nil {
						t.Errorf("writeAs = %d, %v; want %d, nil", n, err, size)
					}
				}
			}()
		}
		wg.Wait()
		out, _ = sink.result()
		return out
	}
	// whole reports whether out is a concatenation of whole size-byte runs of one letter each.
	whole := func(out []byte) bool {
		if len(out) != writers*perWriter*size {
			return false
		}
		for off := 0; off < len(out); off += size {
			run := out[off : off+size]
			if !bytes.Equal(run, bytes.Repeat(run[:1], size)) {
				return false
			}
		}
		return true
	}

	if out := run(0); !whole(out) {
		t.Fatal("the atomic sink split or mixed a Write call")
	}
	for range propFrameConcRounds {
		if !whole(run(propFrameConcPiece)) {
			return
		}
	}
	t.Fatalf("the non-atomic sink kept every Write call whole in %d runs, so it is not non-atomic", propFrameConcRounds)
}
