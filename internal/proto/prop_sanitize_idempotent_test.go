package proto

import (
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 15: Sanitize idempotence. For any byte string s, Sanitize(Sanitize(s)) equals Sanitize(s).
//
// **Validates: Requirements 8.8**
func TestPropSanitizeIdempotent(t *testing.T) {
	var tr reachTracker
	gen := genText(&tr)
	tr.check(t, func(rt *rapid.T) {
		sanitizeIdempotentCheck(rt, "Sanitize", gen.Draw(rt, "input"), Sanitize)
	}, textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR)
}

// sanitizeIdempotentCheck fails t when out(out(in)) differs from out(in).
func sanitizeIdempotentCheck(t reachReporter, name, in string, out func(string) string) {
	t.Helper()
	once := out(in)
	if twice := out(once); twice != once {
		t.Fatalf("%s is not idempotent: %s(%q) = %q but applied again gives %q", name, name, in, once, twice)
	}
}
