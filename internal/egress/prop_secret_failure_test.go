package egress

import (
	"errors"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 21: A failed secret resolution is never cached
//
// For any sequence of Secret_Func outcomes (errors, empty values and values with a control byte, followed by a
// success) for one Credential_Reference, every request before the first success calls Secret_Func again and fails,
// and the first success is the value that every later request reuses without a call.
//
// A failure is any of: an error, an empty string, a value with a byte below 0x20 and a value with 0x7f. The error of
// a failed request must not hold the rejected value, because the value may be a secret that arrived with a control
// byte. After the first success the resolver is given outcomes that differ from it, and the property checks that none
// of them is ever consulted.
//
// Counters fail the run if no failure of each of the four kinds was drawn and if the sequence never had zero failures
// before the success (the plain cache path).
//
// **Validates: Requirements 14.4**

var errP21Resolver = errors.New("egress test: resolver failure")

type p21Outcome struct {
	kind  string // "error", "empty", "control", "del" or "ok"
	value string
}

func TestProp21FailedSecretResolutionIsNeverCached(t *testing.T) {
	ctx := secrettestContext(t)
	kinds := map[string]int{}
	zeroFailures := 0

	rapid.Check(t, func(rt *rapid.T) {
		body := rapid.StringMatching(`[a-zA-Z0-9]{1,12}`)
		failure := rapid.Custom(func(rt *rapid.T) p21Outcome {
			switch rapid.IntRange(0, 3).Draw(rt, "failure kind") {
			case 0:
				return p21Outcome{kind: "error", value: "tsv-p21-" + body.Draw(rt, "ignored value")}
			case 1:
				return p21Outcome{kind: "empty"}
			case 2:
				c := rapid.IntRange(0, 0x1f).Draw(rt, "control byte")
				return p21Outcome{kind: "control", value: "tsv-p21-" + body.Draw(rt, "prefix") + string(rune(c)) + body.Draw(rt, "suffix")}
			default:
				return p21Outcome{kind: "del", value: "tsv-p21-" + body.Draw(rt, "prefix") + "\x7f"}
			}
		})
		failures := rapid.SliceOfN(failure, 0, 8).Draw(rt, "failures")
		success := "tsv-p21-ok-" + body.Draw(rt, "success value")
		later := rapid.IntRange(1, 4).Draw(rt, "later requests")

		const ref = "env:AIRLOCK_P21"
		seq := append(append([]p21Outcome{}, failures...), p21Outcome{kind: "ok", value: success})
		next, calls := 0, 0
		cache := newSecretCache(func(string) (string, error) {
			calls++
			if next >= len(seq) {
				// A call after the success: the cache served a value that it should have kept.
				return "tsv-p21-late-call", nil
			}
			o := seq[next]
			next++
			if o.kind == "error" {
				return "", errP21Resolver
			}
			return o.value, nil
		})

		if len(failures) == 0 {
			zeroFailures++
		}
		for i, o := range failures {
			kinds[o.kind]++
			got, err := cache.get(ctx, ref)
			if err == nil || got != "" {
				rt.Fatalf("request %d (%s outcome) = %q, %v; want a failure", i, o.kind, got, err)
			}
			if o.value != "" && strings.Contains(err.Error(), o.value) {
				rt.Fatalf("request %d: the error text holds the rejected value %q: %v", i, o.value, err)
			}
			if calls != i+1 {
				rt.Fatalf("after request %d Secret_Func was called %d times, want %d (a failure must not be cached)", i, calls, i+1)
			}
		}
		for i := 0; i <= later; i++ {
			got, err := cache.get(ctx, ref)
			if err != nil || got != success {
				rt.Fatalf("request after the failures (#%d) = %q, %v; want %q", i, got, err, success)
			}
		}
		if calls != len(failures)+1 {
			rt.Fatalf("Secret_Func was called %d times, want %d: the first success must be reused", calls, len(failures)+1)
		}
	})

	for _, k := range []string{"error", "empty", "control", "del"} {
		if kinds[k] == 0 {
			vacuous(t, "vacuous run: no %q failure was drawn", k)
		}
	}
	if zeroFailures == 0 {
		vacuous(t, "vacuous run: no sequence succeeded at the first request")
	}
}
