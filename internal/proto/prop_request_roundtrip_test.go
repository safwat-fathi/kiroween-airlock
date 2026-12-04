package proto

import (
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 10: Request round trip and optional-key presence. For any Request whose strings are valid UTF-8
// and whose fields satisfy the decoder's range rules, decoding the bytes EncodeRequest returns yields a Request equal to
// the original (an empty env and a nil env are equal), and the encoded JSON object contains a key for each optional field
// (env, tty, rows, cols, seed_len, clone, and, when clone is present, bytes and entries) exactly when that field is non-zero.
//
// **Validates: Requirements 5.1, 5.2, 5.3, 5.7, 5.8**
//
// The keys are read back from the encoding with encoding/json into a map and compared with requestExpectedKeys, which is
// written from Requirement 5 criterion 3. The test also needs the generator to have produced each presence and absence of
// each optional field (see TestGenRequestGeneratorsReach), and requires those labels here.
func TestPropRequestRoundTrip(t *testing.T) {
	var tr reachTracker
	gen := genRequest()
	tr.check(t, func(rt *rapid.T) {
		r := gen.Draw(rt, "request")
		b, err := EncodeRequest(r)
		if err != nil {
			rt.Fatalf("EncodeRequest(%+v) = %v, want nil", r, err)
		}
		top, clone := requestJSONKeys(rt, b)
		wantTop, wantClone := requestExpectedKeys(r)
		if !slices.Equal(top, wantTop) || !slices.Equal(clone, wantClone) {
			rt.Fatalf("keys of %s = %q and %q, want %q and %q", b, top, clone, wantTop, wantClone)
		}
		got, err := DecodeRequest(b)
		if err != nil || !requestEqual(got, r) {
			rt.Fatalf("DecodeRequest(%s) = %+v, %v; want %+v", b, got, err, r)
		}

		for label, ok := range map[string]bool{
			"env": len(r.Env) > 0, "no env": len(r.Env) == 0, "tty": r.TTY, "no tty": !r.TTY,
			"rows": r.Rows != 0, "no rows": r.Rows == 0, "cols": r.Cols != 0, "no cols": r.Cols == 0,
			"seed_len": r.SeedLen != 0, "no seed_len": r.SeedLen == 0, "clone": r.Clone != nil, "no clone": r.Clone == nil,
			"clone of zeros": r.Clone != nil && *r.Clone == CloneSpec{},
		} {
			if ok {
				tr.seen(label)
			}
		}
	}, "env", "no env", "tty", "no tty", "rows", "no rows", "cols", "no cols", "seed_len", "no seed_len", "clone", "no clone", "clone of zeros")
}
