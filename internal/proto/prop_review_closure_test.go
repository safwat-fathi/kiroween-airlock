package proto

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 19: SanitizeReview closure. For any byte string, the result of SanitizeReview is valid UTF-8,
// contains no ESC and no Format_Rune, contains no Control_Rune other than LF, TAB, and CR, and contains a CR only directly
// before an LF.
//
// **Validates: Requirements 9.5**
func TestPropReviewClosure(t *testing.T) {
	var tr reachTracker
	gen := genText(&tr)
	tr.check(t, func(rt *rapid.T) {
		reviewClosureCheck(rt, gen.Draw(rt, "input"))
	}, textReachESC, textReachC1, textReachInvalid, textReachFormat, textReachBareCR)
}

// reviewClosureCheck fails t when SanitizeReview(in) breaks any part of Requirement 9 criterion 5. It is also the body of
// the review closure check in FuzzSanitizers.
func reviewClosureCheck(t reachReporter, in string) {
	t.Helper()
	sanitizeClosureCheck(t, "SanitizeReview", in, SanitizeReview)
	got := SanitizeReview(in)
	if textHasFormat(got) {
		t.Fatalf("SanitizeReview(%q) = %q holds a Format_Rune", in, got)
	}
	if strings.Contains(strings.ReplaceAll(got, "\r\n", ""), "\r") {
		t.Fatalf("SanitizeReview(%q) = %q holds a CR that is not directly before an LF", in, got)
	}
}
