package proto

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 9: ReadFrame's returned payload is independent of later calls
//
// For any sequence of Frames, mutating a payload slice ReadFrame already returned does not change what a later ReadFrame
// call on the same reader returns.
//
// **Validates: Requirements 4.8**
//
// TestPropFrameIndep reads a generated sequence of Frames through ReadFrame, keeps every payload slice it returns, and
// writes to those slices in two phases while a model of what each slice must hold stays in the test's own memory:
//
//   - Right after read i, and before read i+1, the test mutates payload i. Every later read must still return the Frame
//     that was written, and every payload kept so far must still hold what the model says. This catches a later call that
//     writes into an earlier payload (one reused buffer), and a payload that shares storage with data a later call reads.
//   - After the last read, the test mutates each payload in a drawn order and checks all the others after each step. This
//     catches two payloads that share storage, including the one that comes from an empty payload that is a view of
//     another payload's memory, or of a slab that holds all of them.
//
// A mutation is one of: leave the slice alone, flip every byte, append to it, or flip every byte up to its capacity.
// Append fills all the spare capacity of the slice, or grows it by one byte when it has none, and the capacity flip
// reaches the same memory through p[:cap(p)], so a payload with spare capacity that is not its own cannot hide. Empty
// payloads get the same mutations as the rest (Requirement 4 criterion 8 does not except them), and the reads go through
// a drawn partition of the bytes, one-byte reads among them.
//
// TestPropFrameIndepDetectsViolations runs the same checks against deliberately broken ReadFrame stand-ins, so the
// property is shown able to fail.

// Labels for reachTracker. The property also requires frameReachSeq2 and frameReachEmptyPayload, which genFrameSeq
// records.
const (
	propFrameIndepReachFlip        = "flipped the bytes of a payload"
	propFrameIndepReachAppend      = "appended to a payload"
	propFrameIndepReachAppendEmpty = "appended to an empty payload"
	propFrameIndepReachFlipCap     = "flipped a payload up to its capacity"
	propFrameIndepReachBetween     = "mutated a payload before a later read"
	propFrameIndepReachAfter       = "mutated a payload after the last read"
)

// propFrameIndepMaxProblems caps how many problems one run reports, so that a payload that stays wrong does not fill the
// failure message.
const propFrameIndepMaxProblems = 8

// propFrameIndepJunk is the byte that append writes. It differs from what the flip makes of the test bytes (0x22 in the
// capacity test) and is unlikely in generated data, which only lowers the power of a detection run and never fails a
// correct ReadFrame.
const propFrameIndepJunk = 0xEE

// propFrameIndepMutation is one way the test writes to a payload slice it has been given.
type propFrameIndepMutation int

const (
	propFrameIndepNone    propFrameIndepMutation = iota // leave the slice alone
	propFrameIndepFlip                                  // flip every byte of the slice
	propFrameIndepAppend                                // append to the slice; the result is thrown away
	propFrameIndepFlipCap                               // flip every byte of p[:cap(p)]
)

var propFrameIndepAllMutations = []propFrameIndepMutation{
	propFrameIndepNone, propFrameIndepFlip, propFrameIndepAppend, propFrameIndepFlipCap,
}

func (m propFrameIndepMutation) String() string {
	switch m {
	case propFrameIndepNone:
		return "no change"
	case propFrameIndepFlip:
		return "flip"
	case propFrameIndepAppend:
		return "append"
	case propFrameIndepFlipCap:
		return "flip to capacity"
	default:
		return fmt.Sprintf("mutation(%d)", int(m))
	}
}

// propFrameIndepPlan says what the test does to each payload. All three slices have one entry per Frame.
type propFrameIndepPlan struct {
	during []propFrameIndepMutation // during[i] is applied to payload i right after read i, before read i+1
	after  []propFrameIndepMutation // after[i] is applied to payload i once every Frame has been read
	order  []int                    // the order in which the after mutations are applied: a permutation of 0 to n-1
}

// propFrameIndepUniform returns a plan that applies during to every payload after its read and after to every payload
// after the last read, in ascending order.
func propFrameIndepUniform(n int, during, after propFrameIndepMutation) propFrameIndepPlan {
	p := propFrameIndepPlan{
		during: slices.Repeat([]propFrameIndepMutation{during}, n),
		after:  slices.Repeat([]propFrameIndepMutation{after}, n),
		order:  make([]int, n),
	}
	for i := range p.order {
		p.order[i] = i
	}
	return p
}

// propFrameIndepReadFunc has the signature of ReadFrame, so that the checks can run against a broken stand-in.
type propFrameIndepReadFunc func(r io.Reader) (FrameType, []byte, error)

// propFrameIndepMutate writes to p as m says and applies the same change to want, the test's own copy of what p must hold
// now. A mutation that reaches past len(p) (append, capacity flip) changes memory that the model does not cover. That
// memory does not belong to p, so it is another payload's if anyone's, and the run finds that out when it compares the
// other payloads to their models.
func propFrameIndepMutate(p, want []byte, m propFrameIndepMutation) {
	switch m {
	case propFrameIndepNone:
	case propFrameIndepFlip:
		for j := range p {
			p[j] ^= 0xFF
		}
		for j := range want {
			want[j] ^= 0xFF
		}
	case propFrameIndepAppend:
		// Fill every byte of spare capacity, so that a slice into a larger buffer reaches all the bytes after it. A slice
		// with no spare capacity grows by one byte, which must reallocate and so touch nothing else.
		n := max(cap(p)-len(p), 1)
		_ = append(p, bytes.Repeat([]byte{propFrameIndepJunk}, n)...)
	case propFrameIndepFlipCap:
		full := p[:cap(p)]
		for j := range full {
			full[j] ^= 0xFF
		}
		for j := range want {
			want[j] ^= 0xFF
		}
	default:
		panic(fmt.Sprintf("propFrameIndepMutate: unknown mutation %d", int(m)))
	}
}

// propFrameIndepShow prints a payload for a failure message: its first bytes in hex and its length.
func propFrameIndepShow(b []byte) string {
	const keep = 12
	if len(b) <= keep {
		return fmt.Sprintf("%x (%d bytes)", b, len(b))
	}
	return fmt.Sprintf("%x... (%d bytes)", b[:keep], len(b))
}

// propFrameIndepRun reads the Frames of items through read, one Frame per call and through the read sizes in sizes, and
// applies plan to the payloads it gets back. It returns a description of every place where a payload, or a later read,
// differs from what the Frames and the test's own writes say it must be. No problem means ReadFrame kept every payload
// separate from every other payload and from every later call.
func propFrameIndepRun(read propFrameIndepReadFunc, items []frameItem, sizes []int, plan propFrameIndepPlan, tr *reachTracker) []string {
	if len(plan.during) != len(items) || len(plan.after) != len(items) || len(plan.order) != len(items) {
		panic(fmt.Sprintf("propFrameIndepRun: plan for %d/%d/%d Frames, have %d",
			len(plan.during), len(plan.after), len(plan.order), len(items)))
	}

	var problems []string
	fail := func(format string, args ...any) {
		if len(problems) < propFrameIndepMaxProblems {
			problems = append(problems, fmt.Sprintf(format, args...))
		}
	}

	r := newChunkedReader(frameEncodeSeq(items), sizes)
	held := make([][]byte, len(items))   // the slices that ReadFrame returned, as it returned them
	expect := make([][]byte, len(items)) // what each held slice must contain now, according to the test
	got := 0                             // how many Frames have been read

	// checkHeld compares every payload read so far with its model.
	checkHeld := func(when string) {
		for j := range got {
			if bytes.Equal(held[j], expect[j]) {
				continue
			}
			detail := ""
			if len(held[j]) == len(expect[j]) {
				detail = fmt.Sprintf(", first difference at byte %d", firstDiff(held[j], expect[j]))
			}
			fail("%s: payload %d is %s, want %s%s", when, j, propFrameIndepShow(held[j]), propFrameIndepShow(expect[j]), detail)
		}
	}
	mutate := func(i int, m propFrameIndepMutation) {
		switch m {
		case propFrameIndepFlip:
			frameSeen(tr, propFrameIndepReachFlip)
		case propFrameIndepAppend:
			frameSeen(tr, propFrameIndepReachAppend)
			if len(held[i]) == 0 {
				frameSeen(tr, propFrameIndepReachAppendEmpty)
			}
		case propFrameIndepFlipCap:
			frameSeen(tr, propFrameIndepReachFlipCap)
		}
		propFrameIndepMutate(held[i], expect[i], m)
	}

	// Phase 1: read every Frame, and mutate payload i before read i+1.
	for i, it := range items {
		typ, payload, err := read(r)
		if err != nil {
			fail("ReadFrame call %d returned %v, want Frame %d", i, err, i)
			return problems
		}
		if typ != it.typ {
			fail("ReadFrame call %d returned type %q, want %q", i, byte(typ), byte(it.typ))
		}
		held[i], expect[i], got = payload, bytes.Clone(it.payload), i+1
		checkHeld(fmt.Sprintf("after ReadFrame call %d", i))

		if m := plan.during[i]; m != propFrameIndepNone {
			mutate(i, m)
			frameSeen(tr, propFrameIndepReachBetween)
			checkHeld(fmt.Sprintf("after the test applied %v to payload %d (right after its read)", m, i))
		}
	}

	// The read that reports the end of input is one more later call.
	if _, _, err := read(r); err != io.EOF {
		fail("ReadFrame after the last Frame returned %v, want io.EOF", err)
	}
	checkHeld("after the ReadFrame call that reported end of input")

	// Phase 2: with every Frame read, mutate each payload in turn and check all of them after each step.
	for _, i := range plan.order {
		m := plan.after[i]
		if m == propFrameIndepNone {
			continue
		}
		mutate(i, m)
		frameSeen(tr, propFrameIndepReachAfter)
		checkHeld(fmt.Sprintf("after the test applied %v to payload %d (after the last read)", m, i))
	}
	return problems
}

// firstDiff returns the index of the first byte at which a and b differ, for two slices of the same length.
func firstDiff(a, b []byte) int {
	for i := range a {
		if a[i] != b[i] {
			return i
		}
	}
	return -1
}

func TestPropFrameIndep(t *testing.T) {
	var tr reachTracker
	seq := genFrameSeq(&tr)
	mutation := rapid.SampledFrom(propFrameIndepAllMutations)

	rapid.Check(t, func(rt *rapid.T) {
		items := seq.Draw(rt, "frames")
		n := len(items)
		sizes := genFramePartition(len(frameEncodeSeq(items)), &tr).Draw(rt, "read sizes")
		indexes := make([]int, n)
		for i := range indexes {
			indexes[i] = i
		}
		plan := propFrameIndepPlan{
			during: rapid.SliceOfN(mutation, n, n).Draw(rt, "mutation right after each read"),
			after:  rapid.SliceOfN(mutation, n, n).Draw(rt, "mutation after the last read"),
			order:  rapid.Permutation(indexes).Draw(rt, "order of the mutations after the last read"),
		}

		if problems := propFrameIndepRun(ReadFrame, items, sizes, plan, &tr); len(problems) > 0 {
			rt.Fatalf("a payload returned by ReadFrame was changed by a later call or by another payload "+
				"(%d Frames, plan during=%v after=%v order=%v):\n  %s",
				n, plan.during, plan.after, plan.order, strings.Join(problems, "\n  "))
		}
	})

	tr.require(t, frameReachSeq2, frameReachEmptyPayload,
		propFrameIndepReachFlip, propFrameIndepReachAppend, propFrameIndepReachAppendEmpty,
		propFrameIndepReachFlipCap, propFrameIndepReachBetween, propFrameIndepReachAfter)
}

// TestPropFrameIndepEveryMutationPair runs ReadFrame through every pair of a mutation right after each read and a mutation
// after the last read, on Frames that include empty payloads at the start, the middle and the end, with one-byte reads.
// The random run is not certain to draw every pair.
func TestPropFrameIndepEveryMutationPair(t *testing.T) {
	items := []frameItem{
		{'R', []byte{}}, {'S', []byte("abc")}, {'T', []byte{}}, {'F', bytes.Repeat([]byte{0x5A}, 300)}, {'I', []byte{}},
	}
	sizes := slices.Repeat([]int{1}, len(frameEncodeSeq(items)))
	for _, during := range propFrameIndepAllMutations {
		for _, after := range propFrameIndepAllMutations {
			t.Run(fmt.Sprintf("%v then %v", during, after), func(t *testing.T) {
				plan := propFrameIndepUniform(len(items), during, after)
				if problems := propFrameIndepRun(ReadFrame, items, sizes, plan, nil); len(problems) > 0 {
					t.Fatalf("ReadFrame payloads are not independent: %q", problems)
				}
			})
		}
	}
}

// TestPropFrameIndepDetectsViolations runs propFrameIndepRun on ReadFrame and on stand-ins that each break Requirement 4
// criterion 8 in one way, and asserts that the run reports the stand-ins and not ReadFrame. Each plan is also run against
// ReadFrame itself, so that a plan that fails on every reader cannot pass for a detection.
func TestPropFrameIndepDetectsViolations(t *testing.T) {
	// reuses one buffer for every payload: a later call overwrites an earlier payload.
	reused := func() propFrameIndepReadFunc {
		shared := make([]byte, 64)
		return func(r io.Reader) (FrameType, []byte, error) {
			typ, p, err := ReadFrame(r)
			if err != nil {
				return typ, p, err
			}
			n := copy(shared, p)
			return typ, shared[:n], nil
		}
	}

	// puts every payload into one slab, each payload a slice of it that runs on to the end of the slab (no three-index
	// slice): appending to a payload overwrites the payloads after it.
	slab := func() propFrameIndepReadFunc {
		arena := make([]byte, 0, 64)
		return func(r io.Reader) (FrameType, []byte, error) {
			typ, p, err := ReadFrame(r)
			if err != nil {
				return typ, p, err
			}
			off := len(arena)
			arena = append(arena, p...)
			return typ, arena[off:], nil
		}
	}

	// returns an empty payload as a zero-length view of the last non-empty payload, with that payload's capacity:
	// appending to the empty one overwrites the other.
	emptyView := func() propFrameIndepReadFunc {
		var last []byte
		return func(r io.Reader) (FrameType, []byte, error) {
			typ, p, err := ReadFrame(r)
			if err != nil {
				return typ, p, err
			}
			if len(p) == 0 && last != nil {
				return typ, last[:0], nil
			}
			if len(p) > 0 {
				last = p
			}
			return typ, p, nil
		}
	}

	// clears the payload that it returned on the previous call, at the start of every call.
	recycles := func() propFrameIndepReadFunc {
		var prev []byte
		return func(r io.Reader) (FrameType, []byte, error) {
			clear(prev)
			typ, p, err := ReadFrame(r)
			prev = p
			return typ, p, err
		}
	}

	distinct := []frameItem{{'R', []byte("abc")}, {'S', []byte("xyz")}, {'T', []byte("def")}}
	same := []frameItem{{'R', []byte("abc")}, {'S', []byte("abc")}}
	withEmpty := []frameItem{{'R', []byte("abc")}, {'S', []byte{}}}

	none, flip, appendM := propFrameIndepNone, propFrameIndepFlip, propFrameIndepAppend

	tests := []struct {
		name  string
		read  func() propFrameIndepReadFunc
		items []frameItem
		plan  propFrameIndepPlan
		want  string // a substring of a reported problem
	}{
		{
			"reused buffer, distinct payloads", reused, distinct,
			propFrameIndepUniform(len(distinct), none, none),
			"after ReadFrame call 1: payload 0 is",
		},
		{
			// With equal payloads only the test's own write tells the reused buffer from a payload that kept its content.
			"reused buffer, equal payloads", reused, same,
			propFrameIndepUniform(len(same), flip, none),
			"after ReadFrame call 1: payload 0 is",
		},
		{
			"recycled previous payload", recycles, distinct,
			propFrameIndepUniform(len(distinct), none, none),
			"after ReadFrame call 1: payload 0 is",
		},
		{
			"slab without a capacity limit", slab, distinct,
			propFrameIndepUniform(len(distinct), none, appendM),
			"after the test applied append to payload 0 (after the last read): payload 1 is",
		},
		{
			"empty payload that views another payload", emptyView, withEmpty,
			propFrameIndepUniform(len(withEmpty), appendM, none),
			"after the test applied append to payload 1 (right after its read): payload 0 is",
		},
		{
			"empty payload that views another payload, capacity flip", emptyView, withEmpty,
			propFrameIndepUniform(len(withEmpty), none, propFrameIndepFlipCap),
			"after the test applied flip to capacity to payload 1 (after the last read): payload 0 is",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sizes := slices.Repeat([]int{1}, len(frameEncodeSeq(tc.items)))

			if problems := propFrameIndepRun(ReadFrame, tc.items, sizes, tc.plan, nil); len(problems) > 0 {
				t.Fatalf("the plan fails on ReadFrame itself, so it proves nothing: %q", problems)
			}

			problems := propFrameIndepRun(tc.read(), tc.items, sizes, tc.plan, nil)
			if !strings.Contains(strings.Join(problems, "\n"), tc.want) {
				t.Fatalf("problems = %q, want one containing %q", problems, tc.want)
			}
		})
	}
}

// TestPropFrameIndepRunReportsReadFailures shows that a read that fails, or that does not report end of input after the
// last Frame, is a problem and not a pass.
func TestPropFrameIndepRunReportsReadFailures(t *testing.T) {
	items := []frameItem{{'R', []byte("abc")}, {'S', []byte("xyz")}}
	plan := propFrameIndepUniform(len(items), propFrameIndepNone, propFrameIndepNone)

	// stops after the first Frame with a read error.
	failing := func(r io.Reader) (FrameType, []byte, error) {
		return 0, nil, io.ErrUnexpectedEOF
	}
	problems := propFrameIndepRun(failing, items, nil, plan, nil)
	if !strings.Contains(strings.Join(problems, "\n"), "ReadFrame call 0 returned") {
		t.Errorf("a failing read: problems = %q, want one that names call 0", problems)
	}

	// reads one Frame too many instead of reporting the end of input.
	var calls int
	overrun := func(r io.Reader) (FrameType, []byte, error) {
		calls++
		if calls > len(items) {
			return 'R', []byte("extra"), nil
		}
		return ReadFrame(r)
	}
	problems = propFrameIndepRun(overrun, items, nil, plan, nil)
	if !strings.Contains(strings.Join(problems, "\n"), "after the last Frame returned") {
		t.Errorf("no end of input: problems = %q, want one about the read after the last Frame", problems)
	}

	// returns the wrong type for a Frame.
	wrongType := func(r io.Reader) (FrameType, []byte, error) {
		typ, p, err := ReadFrame(r)
		if err == nil {
			typ = 'F'
		}
		return typ, p, err
	}
	problems = propFrameIndepRun(wrongType, items, nil, plan, nil)
	if !strings.Contains(strings.Join(problems, "\n"), "returned type") {
		t.Errorf("a wrong type: problems = %q, want a type problem", problems)
	}
}

// TestPropFrameIndepMutationsReachSpareCapacity shows what each mutation does to a payload that sits in a larger
// allocation, which is what lets the property see a payload whose capacity is not its own, and that no mutation changes
// the bytes of a payload that has no spare capacity beyond its model.
func TestPropFrameIndepMutationsReachSpareCapacity(t *testing.T) {
	const base, flipped = 0x22, 0xDD // 0x22 ^ 0xFF
	tests := []struct {
		m           propFrameIndepMutation
		wantBacking []byte // the six bytes of the allocation afterwards
		wantModel   []byte // the model of the two-byte payload afterwards
	}{
		{propFrameIndepNone, []byte{base, base, base, base, base, base}, []byte{base, base}},
		{propFrameIndepFlip, []byte{flipped, flipped, base, base, base, base}, []byte{flipped, flipped}},
		{propFrameIndepAppend, []byte{base, base, propFrameIndepJunk, propFrameIndepJunk, propFrameIndepJunk, propFrameIndepJunk}, []byte{base, base}},
		{propFrameIndepFlipCap, []byte{flipped, flipped, flipped, flipped, flipped, flipped}, []byte{flipped, flipped}},
	}
	for _, tc := range tests {
		t.Run(tc.m.String(), func(t *testing.T) {
			backing := bytes.Repeat([]byte{base}, 6)
			p := backing[:2]
			model := bytes.Clone(p)
			propFrameIndepMutate(p, model, tc.m)
			if !bytes.Equal(backing, tc.wantBacking) {
				t.Errorf("allocation = %x, want %x", backing, tc.wantBacking)
			}
			if !bytes.Equal(model, tc.wantModel) {
				t.Errorf("model = %x, want %x", model, tc.wantModel)
			}

			// A payload with no spare capacity, empty or not, ends up equal to its model.
			for _, n := range []int{0, 2} {
				own := make([]byte, n) // make gives a slice whose capacity is its length
				for j := range own {
					own[j] = base
				}
				ownModel := bytes.Clone(own)
				propFrameIndepMutate(own, ownModel, tc.m)
				if !bytes.Equal(own, ownModel) {
					t.Errorf("%d-byte payload = %x, model = %x", n, own, ownModel)
				}
			}
		})
	}
}
