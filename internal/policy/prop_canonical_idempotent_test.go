package policy

import (
	"errors"
	"testing"

	"pgregory.net/rapid"
)

// genProp1Input draws an input for Property 1: half the time a genShapedPath path, otherwise
// (except for 1 in 10 draws) a case or normalization variant of one, so more accepted inputs differ
// from their canonical form. The remaining draws are the empty path, which names the project root.
func genProp1Input() *rapid.Generator[shapedPath] {
	shaped := genShapedPath()
	return rapid.Custom(func(t *rapid.T) shapedPath {
		sp := shaped.Draw(t, "shaped")
		switch k := rapid.IntRange(0, 9).Draw(t, "source"); {
		case k < 5:
			return sp
		case k < 9:
			return shapedPath{Path: variantOf(sp.Path).Draw(t, "variant"), Shape: sp.Shape}
		default:
			return shapedPath{Path: "", Shape: shapePlain}
		}
	})
}

// Feature: policy-and-capfs, Property 1: For any input the Canonicalizer accepts, applying the Canonicalizer to its
// own output returns the same output and a nil error.
//
// **Validates: Requirements 5.10, 21.1**
func TestPropCanonicalIdempotent(t *testing.T) {
	var accepted, acceptedNonASCII, acceptedChanged, rejected int
	var acceptedShapes shapeCounts
	gen := genProp1Input()

	rapid.Check(t, func(rt *rapid.T) {
		sp := gen.Draw(rt, "input")
		p := sp.Path

		canon, err := Canonical(p)
		if err != nil {
			if !errors.Is(err, ErrBadPath) {
				rt.Fatalf("Canonical(%q) error %v does not wrap ErrBadPath", p, err)
			}
			rejected++
			return // the property covers only accepted inputs
		}

		again, err := Canonical(canon)
		if err != nil {
			rt.Fatalf("Canonical(%q) = %q, but Canonical(%q) failed: %v", p, canon, canon, err)
		}
		if again != canon {
			rt.Fatalf("Canonical(%q) = %q, but Canonical(%q) = %q", p, canon, canon, again)
		}

		accepted++
		acceptedShapes.add(sp.Shape)
		if hasNonASCII(p) {
			acceptedNonASCII++
		}
		if canon != p {
			acceptedChanged++
		}
	})
	if t.Failed() {
		return
	}

	t.Logf("accepted %d (non-ASCII %d, canonical form differs %d), rejected %d; accepted per shape: %v",
		accepted, acceptedNonASCII, acceptedChanged, rejected, acceptedShapes)
	if accepted == 0 {
		t.Error("Canonical accepted no generated input, so idempotence was never checked")
	}
	if acceptedNonASCII == 0 {
		t.Error("Canonical accepted no generated non-ASCII input")
	}
	if acceptedChanged == 0 {
		t.Error("Canonical accepted no generated input whose canonical form differs from it")
	}
}
