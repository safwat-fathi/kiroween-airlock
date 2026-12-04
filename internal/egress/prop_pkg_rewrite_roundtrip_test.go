package egress

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 45: Metadata rewriting round-trips when the rewrite target is absent
//
// For any metadata response body containing no occurrence of the Rewrite_Base, rewriting the body and then
// substituting every occurrence of Rewrite_Base-followed-by-Prefix back to the corresponding Rewrite_Match reproduces
// the original bytes exactly.
//
// The bodies come from the generator of Property 44 with no fragment that holds the Rewrite_Base (a body that has one by
// chance is discarded). The inverse is written here from the routes: for each route, the plain pair (Rewrite_Base followed
// by the Prefix, and the Upstream with a trailing slash) and the escaped pair (the same two texts with each "/" written
// as "\/"). It scans the output left to right and, at each Rewrite_Base, takes the pair whose replacement text is there;
// the replacement texts of the routes do not contain one another, so the choice is unique. Counters fail the run unless a
// body with a plain match, one with an escaped match and one with an overlapping pair were each round-tripped after a
// change.
//
// **Validates: Requirements 26.8**

func TestProp45RewriteRoundTrip(t *testing.T) {
	rw := newPkgRewriter(testRoutes())
	type pair struct{ repl, match string }
	var pairs []pair
	for _, r := range testRoutes() {
		up := r.Upstream
		if !strings.HasSuffix(up, "/") {
			up += "/"
		}
		to := rewriteBase + r.Prefix
		pairs = append(pairs, pair{to, up}, pair{strings.ReplaceAll(to, "/", `\/`), strings.ReplaceAll(up, "/", `\/`)})
	}
	unrewrite := func(s string) string {
		var b strings.Builder
		for i := 0; i < len(s); {
			hit := false
			for _, p := range pairs {
				if strings.HasPrefix(s[i:], p.repl) {
					b.WriteString(p.match)
					i += len(p.repl)
					hit = true
					break
				}
			}
			if !hit {
				b.WriteByte(s[i])
				i++
			}
		}
		return b.String()
	}

	seen := map[string]int{}
	changed := 0
	rapid.Check(t, func(rt *rapid.T) {
		body := bodyFragments(rt, false, seen)
		if strings.Contains(body, rewriteBase) || strings.Contains(body, strings.ReplaceAll(rewriteBase, "/", `\/`)) {
			rt.Skip("the body holds the Rewrite_Base")
		}
		out := string(rw.rewriteMeta([]byte(body)))
		if out != body {
			changed++
		}
		if back := unrewrite(out); back != body {
			rt.Fatalf("round trip failed:\nbody %q\nout  %q\nback %q", body, out, back)
		}
	})
	for _, k := range []string{"plain", "escaped", "overlap"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q fragment", k)
		}
	}
	if changed == 0 {
		vacuous(t, "vacuous run: no body was changed by the rewrite")
	}
}
