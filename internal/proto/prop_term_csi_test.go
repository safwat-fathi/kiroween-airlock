package proto

import (
	"bytes"
	"fmt"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 29: TermFilter's CSI allow-list is exactly the five documented shapes. For any CSI_Sequence with no
// Private_Marker, TermFilter emits it unchanged if and only if it has no intermediate byte and a final byte in Safe_CSI_Finals,
// or a final byte S/T with at most 6 non-;/: parameter bytes, or a final byte b with at most 4 parameter bytes, or a body of
// zero or more decimal digits followed by one space with final byte q; every CSI_Sequence matching none of these, including
// every device attribute, status, XTVERSION, DECRQM, window-operation, kitty-keyboard, and modifyOtherKeys sequence, is
// dropped in full.
//
// **Validates: Requirements 14.4, 14.5, 14.6, 14.7, 14.8, 14.10**
//
// The sequences come from genTermCSI: random parameter, intermediate and final bytes, with and without a Private_Marker, with
// bodies of 62 to 70 bytes and the fixed list of real and probing sequences. The expected result is termCSIExpected, written
// from Requirement 14 criteria 5 to 10. Each sequence is put between two text bytes, so that the check also shows that the
// filter is back in ground after the sequence, whether it was emitted or dropped, and it is cut into chunks. The property also
// needs bodies of 63, 64, 65 and 66 bytes, a sequence dropped for a Private_Marker and one dropped for an intermediate byte.
func TestPropTermCSI(t *testing.T) {
	var tr reachTracker
	gen := genTermCSI()
	tr.check(t, func(rt *rapid.T) {
		c := gen.Draw(rt, "CSI")
		for _, l := range c.termLabels() {
			tr.seen(l)
		}
		if n := len(c.body); n >= 63 && n <= 66 {
			tr.seen(fmt.Sprintf("body of %d bytes", n))
		}
		if bytes.ContainsAny(c.body[:min(len(c.body), 64)], " !\"#$%&'()*+,-./") {
			tr.seen("intermediate byte")
		}
		if !c.allowed {
			tr.seen("dropped")
		}
		in := termInput{data: append(append([]byte("x"), c.seq...), 'y')}
		chunks := genTermChunks(nil, in).Draw(rt, "chunks")
		termCSICheck(rt, c, termFilterChunks(chunks))
	}, termReachAllowedCSI, termReachPrivateDrop, termReachOverCap, "body of 63 bytes", "body of 64 bytes", "body of 65 bytes", "body of 66 bytes", "intermediate byte", "dropped")
}

// termCSICheck fails t when out, the filter's result for "x" + c.seq + "y", is not "x" + c.seq + "y" for an allowed sequence and
// "xy" for any other.
func termCSICheck(t reachReporter, c termCSI, out []byte) {
	t.Helper()
	want := []byte("xy")
	if c.allowed {
		want = append(append([]byte("x"), c.seq...), 'y')
	}
	if !bytes.Equal(out, want) {
		t.Fatalf("CSI %q (allowed: %v): got %q, want %q", c.seq, c.allowed, out, want)
	}
}
