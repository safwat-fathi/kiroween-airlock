package proto

import (
	"bytes"
	"slices"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 11: EncodeRequest is deterministic. For any two equal Request values, EncodeRequest returns the
// same bytes for both.
//
// **Validates: Requirements 5.4**
//
// The second value is built from the first with its env entries added in the reverse order, a fresh argv slice, and a nil
// or an empty env when the first has none, so what differs is exactly what an encoder could be sensitive to. Each value is
// encoded several times, because Go randomizes map iteration order from one range statement to the next.
func TestPropRequestDeterminism(t *testing.T) {
	gen := genRequest()
	rapid.Check(t, func(rt *rapid.T) {
		a := gen.Draw(rt, "request")
		b := Request{Argv: slices.Clone(a.Argv), Dir: a.Dir, TTY: a.TTY, Rows: a.Rows, Cols: a.Cols, SeedLen: a.SeedLen}
		if a.Clone != nil {
			c := *a.Clone
			b.Clone = &c
		}
		if len(a.Env) == 0 {
			if rapid.Bool().Draw(rt, "nil env") {
				a.Env, b.Env = nil, map[string]string{}
			} else {
				a.Env, b.Env = map[string]string{}, nil
			}
		} else {
			keys := make([]string, 0, len(a.Env))
			for k := range a.Env {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			b.Env = make(map[string]string, len(keys))
			for _, k := range slices.Backward(keys) {
				b.Env[k] = a.Env[k]
			}
		}
		if !requestEqual(a, b) {
			rt.Fatalf("the two Requests differ: %+v and %+v", a, b)
		}

		want, err := EncodeRequest(a)
		if err != nil {
			rt.Fatalf("EncodeRequest: %v", err)
		}
		for i := range 8 {
			for name, r := range map[string]Request{"first": a, "second": b} {
				got, err := EncodeRequest(r)
				if err != nil || !bytes.Equal(got, want) {
					rt.Fatalf("encoding %d of the %s Request = %s, %v; want %s", i, name, got, err, want)
				}
			}
		}
	})
}
