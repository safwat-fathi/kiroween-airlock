package policy

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// prop4MaxInput is the longest byte string Property 4 generates (Requirement 5.14).
const prop4MaxInput = 8192

// prop4Goroutines is how many goroutines call Canonical concurrently on each input, besides the
// two sequential calls on the test goroutine.
const prop4Goroutines = 2

// prop4Result is one Canonical outcome. A panic is recorded instead of propagated so that it can be
// reported with its input, including when it happens on another goroutine.
type prop4Result struct {
	out    string
	err    error
	panicV any
}

// prop4Call calls Canonical(in) and recovers any panic into the result.
func prop4Call(in string) (r prop4Result) {
	defer func() {
		if v := recover(); v != nil {
			r = prop4Result{panicV: v}
		}
	}()
	r.out, r.err = Canonical(in)
	return r
}

// prop4Same reports whether a and b are the same outcome: equal output, and either both errors nil
// or both non-nil with identical text.
func prop4Same(a, b prop4Result) bool {
	if a.out != b.out || (a.err == nil) != (b.err == nil) {
		return false
	}
	return a.err == nil || a.err.Error() == b.err.Error()
}

func (r prop4Result) String() string {
	if r.panicV != nil {
		return fmt.Sprintf("panic(%v)", r.panicV)
	}
	return fmt.Sprintf("(%q, %v)", r.out, r.err)
}

// prop4DrawLength draws a target length in [0, prop4MaxInput], weighted towards short inputs, the
// 4,096-byte limit and the 8,192-byte maximum.
func prop4DrawLength(t *rapid.T) int {
	switch rapid.IntRange(0, 4).Draw(t, "lengthClass") {
	case 0:
		return rapid.IntRange(0, 64).Draw(t, "length")
	case 1:
		return rapid.IntRange(65, 1024).Draw(t, "length")
	case 2:
		return rapid.IntRange(maxPathBytes-6, maxPathBytes+6).Draw(t, "length")
	case 3:
		return rapid.IntRange(maxPathBytes+7, prop4MaxInput).Draw(t, "length")
	default:
		return prop4MaxInput
	}
}

// prop4RepeatTo repeats unit until it is at least n bytes long and cuts it to exactly n bytes. The
// cut may split a UTF-8 sequence, which is wanted here. An empty unit is padded with 'a'.
func prop4RepeatTo(unit string, n int) string {
	if unit == "" {
		unit = "a"
	}
	return strings.Repeat(unit, n/len(unit)+1)[:n]
}

// prop4DrawChunk draws one piece of a byte soup: a well-formed component, separators and runs of
// '/', runs of '.', NUL, an invalid UTF-8 sequence, a Rejected_Rune, any rune, random bytes, or a
// component of 250 to 260 bytes.
func prop4DrawChunk(t *rapid.T) string {
	switch rapid.IntRange(0, 9).Draw(t, "chunkKind") {
	case 0:
		return drawComponent(t)
	case 1:
		return "/"
	case 2:
		return strings.Repeat("/", rapid.IntRange(1, 4).Draw(t, "slashes"))
	case 3:
		return strings.Repeat(".", rapid.IntRange(1, 4).Draw(t, "dots"))
	case 4:
		return "\x00"
	case 5:
		return rapid.SampledFrom(invalidUTF8Seqs).Draw(t, "invalid")
	case 6:
		return string(rapid.SampledFrom(rejectedRunes).Draw(t, "rejected"))
	case 7:
		return string(rapid.Rune().Draw(t, "rune"))
	case 8:
		return string(rapid.SliceOfN(rapid.Byte(), 1, 8).Draw(t, "bytes"))
	default:
		return fillTo(drawSeed(t), rapid.IntRange(maxComponentBytes-5, maxComponentBytes+5).Draw(t, "longComp"))
	}
}

// prop4GenInput generates raw byte strings of 0 to prop4MaxInput bytes in four modes: a shared
// shaped path (accepted and rejected shapes, including 4,090 to 4,096-byte paths), a byte soup of
// prop4DrawChunk pieces repeated to a drawn length, well-formed components filled to a length near
// or over the limit (half the time at most 4,096 bytes), and random bytes repeated to a drawn length.
func prop4GenInput() *rapid.Generator[string] {
	shaped := genShapedPath()
	return rapid.Custom(func(t *rapid.T) string {
		var in string
		switch rapid.IntRange(0, 3).Draw(t, "mode") {
		case 0:
			in = shaped.Draw(t, "shaped").Path
		case 1:
			var b strings.Builder
			for range rapid.IntRange(1, 16).Draw(t, "chunks") {
				b.WriteString(prop4DrawChunk(t))
			}
			in = prop4RepeatTo(b.String(), prop4DrawLength(t))
		case 2:
			hi := maxPathBytes // half the time at or under the limit, so near-limit inputs are accepted
			if rapid.Bool().Draw(t, "overLimit") {
				hi = prop4MaxInput
			}
			in = fillPath(t, drawSeed(t), rapid.IntRange(maxPathBytes-8, hi).Draw(t, "total"))
		default:
			unit := rapid.SliceOfN(rapid.Byte(), 1, 64).Draw(t, "unit")
			in = prop4RepeatTo(string(unit), prop4DrawLength(t))
		}
		if len(in) > prop4MaxInput {
			in = in[:prop4MaxInput]
		}
		return in
	})
}

// Feature: policy-and-capfs, Property 4: For any byte string of length 0 to 8,192 bytes, the Canonicalizer returns
// without panicking, yielding exactly one of (nil error, a Canonical_Form) or (an ErrBadPath-wrapping Path_Error, the
// empty string), and repeated calls with the same input return the same result.
//
// **Validates: Requirements 5.14, 5.9**
func TestPropCanonicalTotal(t *testing.T) {
	var accepted, rejected, acceptedNearLimit, overLimit, invalidUTF8, withNUL int

	rapid.Check(t, func(rt *rapid.T) {
		in := prop4GenInput().Draw(rt, "input")
		if len(in) > prop4MaxInput {
			rt.Fatalf("generator produced %d bytes, over %d", len(in), prop4MaxInput)
		}

		first := prop4Call(in)
		if first.panicV != nil {
			rt.Fatalf("Canonical(%q) panicked: %v", in, first.panicV)
		}
		switch {
		case first.err == nil:
			if (first.out == "") != (in == "") {
				rt.Fatalf("Canonical(%q) = %q, nil; want the empty root form only for the empty input", in, first.out)
			}
		case !errors.Is(first.err, ErrBadPath):
			rt.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", in, first.err)
		case first.out != "":
			rt.Fatalf("Canonical(%q) = %q, %v; want the empty string with an error", in, first.out, first.err)
		}

		if again := prop4Call(in); !prop4Same(first, again) {
			rt.Fatalf("Canonical(%q) returned %v, then %v", in, first, again)
		}
		var wg sync.WaitGroup
		results := make([]prop4Result, prop4Goroutines)
		for i := range results {
			wg.Go(func() { results[i] = prop4Call(in) })
		}
		wg.Wait()
		for i, r := range results {
			if !prop4Same(first, r) {
				rt.Fatalf("Canonical(%q) returned %v, but %v on goroutine %d", in, first, r, i)
			}
		}

		if first.err == nil {
			accepted++
			if len(in) >= maxPathBytes-6 {
				acceptedNearLimit++
			}
		} else {
			rejected++
		}
		if len(in) > maxPathBytes {
			overLimit++
		}
		if !utf8.ValidString(in) {
			invalidUTF8++
		}
		if strings.IndexByte(in, 0) >= 0 {
			withNUL++
		}
	})
	if t.Failed() {
		return
	}
	t.Logf("accepted %d (%d of 4,090 bytes or more), rejected %d; over 4,096 bytes %d, invalid UTF-8 %d, with NUL %d",
		accepted, acceptedNearLimit, rejected, overLimit, invalidUTF8, withNUL)
	for _, c := range []struct {
		n    int
		what string
	}{
		{accepted, "was accepted"},
		{rejected, "was rejected"},
		{acceptedNearLimit, "of 4,090 bytes or more was accepted"},
		{overLimit, "was over 4,096 bytes"},
		{invalidUTF8, "was invalid UTF-8"},
		{withNUL, "contained NUL"},
	} {
		if c.n == 0 {
			t.Errorf("no generated input %s", c.what)
		}
	}
}
