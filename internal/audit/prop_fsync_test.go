package audit

import (
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 9 counts the calls that Append makes on its file. The file is a memFile, so no disk is involved and each
// Append can be looked at on its own: the calls it made are the tail of memFile.callOrder that was not there before.
// Every helper here starts with "fs".

// The classes fsClassify gives a Decision. The property fails if a run never reached one of them.
const (
	fsClassAllow       = "exact allow"
	fsClassDeny        = "deny"
	fsClassCanary      = "canary"
	fsClassHidden      = "hidden"
	fsClassJournalErr  = "journal-error"
	fsClassEmpty       = "empty"
	fsClassAllowVaried = "variant of allow"
	fsClassNearMiss    = "other near-miss"
	fsClassArbitrary   = "arbitrary string"
)

// fsClasses lists every class, for the coverage guard.
var fsClasses = []string{
	fsClassAllow, fsClassDeny, fsClassCanary, fsClassHidden, fsClassJournalErr,
	fsClassEmpty, fsClassAllowVaried, fsClassNearMiss, fsClassArbitrary,
}

// fsClassify names the kind of Decision d is. A variant of allow is a string that differs from "allow" only in case or
// in surrounding white space ("Allow", "ALLOW", " allow", "allow\n"). A near-miss is any other string the generator
// keeps in its near-miss pool. Everything else is arbitrary text.
func fsClassify(d string) string {
	switch {
	case d == DecisionAllow:
		return fsClassAllow
	case d == DecisionDeny:
		return fsClassDeny
	case d == DecisionCanary:
		return fsClassCanary
	case d == DecisionHidden:
		return fsClassHidden
	case d == DecisionJournalError:
		return fsClassJournalErr
	case d == "":
		return fsClassEmpty
	case strings.EqualFold(strings.TrimSpace(d), DecisionAllow):
		return fsClassAllowVaried
	case slices.Contains(nearMissDecisions, d):
		return fsClassNearMiss
	default:
		return fsClassArbitrary
	}
}

// Feature: quota-audit-journal, Property 9: Fsync happens exactly for a non-allow decision
func TestProp9FsyncHappensExactlyForANonAllowDecision(t *testing.T) {
	reached := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		// Decision strings come from genDecision: the named values, near-misses of allow and arbitrary strings. Fields
		// that are not valid UTF-8 are allowed in every field, Decision included, because the compare Append makes is
		// on the string as the caller gave it.
		opts := recordOpts{invalidUTF8: rapid.Bool().Draw(rt, "invalidUTF8"), chainJunk: rapid.Bool().Draw(rt, "chainJunk")}
		recs := genRecords(opts, 1, 30).Draw(rt, "records")

		m := newMemFile()
		l := newLog(m, 0)
		for i, r := range recs {
			syncsBefore := m.syncCalls()
			callsBefore := len(m.callOrder())

			if err := l.Append(r); err != nil {
				rt.Fatalf("Append of record %d of %d (Decision %q) = %v, want nil", i+1, len(recs), r.Decision, err)
			}

			class := fsClassify(r.Decision)
			reached[class]++

			wantSyncs := 1
			wantCalls := []string{callWrite, callSync}
			if r.Decision == DecisionAllow {
				wantSyncs = 0
				wantCalls = []string{callWrite}
			}
			if got := m.syncCalls() - syncsBefore; got != wantSyncs {
				rt.Fatalf("Append of Decision %q (%s) made %d Sync calls, want %d", r.Decision, class, got, wantSyncs)
			}
			// The Sync, when there is one, comes after the Write of this record, and the record is written once.
			if got := m.callOrder()[callsBefore:]; !slices.Equal(got, wantCalls) {
				rt.Fatalf("Append of Decision %q (%s) made the calls %q, want %q", r.Decision, class, got, wantCalls)
			}
		}
	})

	for _, class := range fsClasses {
		if reached[class] == 0 {
			t.Errorf("no check reached a Decision of class %q, so the property does not cover it (reached: %v)", class, reached)
		}
	}
}
