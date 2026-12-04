package proto

import (
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 20: SanitizeReview idempotence. For any byte string s, SanitizeReview(SanitizeReview(s)) equals
// SanitizeReview(s).
//
// **Validates: Requirements 9.6**
func TestPropReviewIdempotent(t *testing.T) {
	var tr reachTracker
	gen := genText(&tr)
	tr.check(t, func(rt *rapid.T) {
		sanitizeIdempotentCheck(rt, "SanitizeReview", gen.Draw(rt, "input"), SanitizeReview)
	}, textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR)
}
