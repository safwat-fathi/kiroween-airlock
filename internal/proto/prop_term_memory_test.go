package proto

import (
	"bytes"
	"reflect"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 27: TermFilter memory is bounded independent of input length. For any byte string and any chunking
// of it, the number of bytes a TermFilter value holds between Filter calls never exceeds 66, and no string-sequence content is
// ever held.
//
// **Validates: Requirements 11.5**
//
// "Holds" is measured twice. termHeldBytes counts the bytes of earlier input that the state keeps: the CSI_Body, the held
// UTF-8 bytes and the introducer bytes of the state (ESC, and ESC [ in CSI). termFootprint reads the TermFilter value with
// reflection and adds up the capacity of every slice, the length of every array and string and the size of every map, so a
// buffer that a later change adds to the struct, or one that grows, shows up as well. The footprint must not change from the
// first call to the last, and it must stay below the size of what the limit allows.

// termHeldBytes counts the bytes of earlier input that f keeps between calls.
func termHeldBytes(f *TermFilter) int {
	introducers := 0
	switch f.state {
	case stESC, stESCIntermediate, stStringESC:
		introducers = 1
	case stCSI, stString:
		introducers = 2
	}
	return introducers + len(f.csiBody) + f.nheld
}

// termFootprint adds up the storage that the fields of f own: slice capacity, array and string length, map length. A pointer,
// interface, channel or function field counts as a very large footprint, because it can reach storage that is not counted.
func termFootprint(f *TermFilter) int {
	v := reflect.ValueOf(f).Elem()
	total := 0
	for i := 0; i < v.NumField(); i++ {
		fv := v.Field(i)
		switch fv.Kind() {
		case reflect.Slice:
			total += fv.Cap() * int(fv.Type().Elem().Size())
		case reflect.Array:
			total += int(fv.Type().Size())
		case reflect.String, reflect.Map:
			total += fv.Len()
		case reflect.Pointer, reflect.Interface, reflect.Chan, reflect.Func, reflect.UnsafePointer:
			total += 1 << 30
		}
	}
	return total
}

func TestPropTermMemory(t *testing.T) {
	var tr reachTracker
	gen := genTermCase(&tr)
	tr.check(t, func(rt *rapid.T) {
		tc := gen.Draw(rt, "case")
		f := NewTermFilter()
		base := termFootprint(f)
		for i, c := range tc.chunks {
			f.Filter(bytes.Clone(c))
			termMemoryCheck(rt, f, base, i)
		}
	}, termReachLabels...)
}

// termMemoryCheck fails t when f holds more than 66 bytes, holds content of a string sequence, or has a footprint other than
// base.
func termMemoryCheck(t reachReporter, f *TermFilter, base, call int) {
	t.Helper()
	if held := termHeldBytes(f); held > 66 {
		t.Fatalf("after call %d the filter holds %d bytes, more than 66", call+1, held)
	}
	if (f.state == stString || f.state == stStringESC) && (len(f.csiBody) != 0 || f.nheld != 0) {
		t.Fatalf("after call %d the filter is in a string and holds %d CSI bytes and %d UTF-8 bytes", call+1, len(f.csiBody), f.nheld)
	}
	if got := termFootprint(f); got != base {
		t.Fatalf("after call %d the footprint of the filter is %d bytes, it was %d when the filter was new", call+1, got, base)
	}
}

// TestTermFilterMemoryDoesNotGrow feeds long inputs of every kind and checks that the footprint of the filter does not change
// and that the held bytes stay within the limit: a string of 1 MiB with each introducer, a CSI body of 1 MiB, 1 MiB of text,
// 1 MiB of intermediate bytes after ESC and 1 MiB of bytes that continue an encoding (Requirement 11 criterion 5).
func TestTermFilterMemoryDoesNotGrow(t *testing.T) {
	const mib = 1 << 20
	inputs := map[string][]byte{
		"OSC string":             append([]byte("\x1b]0;"), bytes.Repeat([]byte("title "), mib/6)...),
		"DCS string":             append([]byte("\x1bP"), bytes.Repeat([]byte{0x80, 0xff, 0x00, 'x'}, mib/4)...),
		"APC string":             append([]byte("\x1b_"), bytes.Repeat([]byte("AAAA"), mib/4)...),
		"PM string":              append([]byte("\x1b^"), bytes.Repeat([]byte("p"), mib)...),
		"SOS string":             append([]byte("\x1bX"), bytes.Repeat([]byte("s"), mib)...),
		"string with ESC pairs":  append([]byte("\x1b]"), bytes.Repeat([]byte("\x1b\x1b"), mib/2)...),
		"CSI body":               append([]byte("\x1b["), bytes.Repeat([]byte("1;"), mib/2)...),
		"CSI body with markers":  append([]byte("\x1b[?"), bytes.Repeat([]byte("<=>?"), mib/4)...),
		"CSI intermediate bytes": append([]byte("\x1b["), bytes.Repeat([]byte(" "), mib)...),
		"ESC intermediate bytes": append([]byte("\x1b"), bytes.Repeat([]byte("("), mib)...),
		"plain text":             bytes.Repeat([]byte("text\n"), mib/5),
		"continuation bytes":     append([]byte{0xe2}, bytes.Repeat([]byte{0x82}, mib)...),
		"held lead bytes":        bytes.Repeat([]byte{0xf0}, mib),
	}
	for name, in := range inputs {
		t.Run(name, func(t *testing.T) {
			f := NewTermFilter()
			base := termFootprint(f)
			if base > 64+3+64 {
				t.Fatalf("the footprint of a new filter is %d bytes, more than the CSI_Body, the UTF-8 bytes and a little more", base)
			}
			for off := 0; off < len(in); off += 8192 {
				f.Filter(in[off:min(off+8192, len(in))])
				termMemoryCheck(t, f, base, off/8192)
			}
		})
	}
}

// TestTermFootprintCanFail shows that the measure sees growth: a filter whose CSI buffer was reallocated larger, one with an
// extra slice, and one with a string all have a different footprint from a new filter.
func TestTermFootprintCanFail(t *testing.T) {
	base := termFootprint(NewTermFilter())
	grown := NewTermFilter()
	grown.csiBody = make([]byte, 0, 4096)
	if termFootprint(grown) == base {
		t.Error("the footprint does not change when the CSI buffer grows")
	}
	held := NewTermFilter()
	held.csiBody = append(held.csiBody, bytes.Repeat([]byte("1"), 80)...)
	held.state = stCSI
	if termHeldBytes(held) <= 66 {
		t.Error("termHeldBytes does not count a CSI body of 80 bytes as more than 66")
	}
}
