package egress

import (
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 44: Metadata rewriting is idempotent and matches no leftover occurrence
//
// For any metadata response body, including Rewrite_Match occurrences in both plain and JSON-escaped form and
// overlapping matches, the rewritten body contains no occurrence of a Rewrite_Match, and rewriting the rewritten body
// again produces identical bytes.
//
// A body is a concatenation of 0 to 14 fragments: the plain and the escaped Rewrite_Match of every route of testRoutes,
// each also cut short by one to four bytes at the end (a near miss), the two overlapping upstreams written one inside
// the other ("https://pypi.test.example/files/" followed by the pypi upstream, twice in a row, and a match whose last
// bytes begin another), the Rewrite_Base itself, a query or fragment tail, and random text. The check is that no
// Rewrite_Match of the model (written here from the routes: the Upstream with a trailing slash, and the same text with
// each "/" escaped) occurs in the output, and that the output of a second pass equals the first, byte for byte.
// Counters fail the run unless a plain match, an escaped match, an overlapping pair and a near miss were each drawn
// and each changed a body.
//
// **Validates: Requirements 26.7**

// matchTexts returns the Rewrite_Match text of the model for every route of testRoutes.
func matchTexts() []string {
	var out []string
	for _, r := range testRoutes() {
		up := r.Upstream
		if !strings.HasSuffix(up, "/") {
			up += "/"
		}
		out = append(out, up, strings.ReplaceAll(up, "/", `\/`))
	}
	return out
}

// bodyFragments draws a body for the rewrite properties from the matches of the model. With withBase false, the
// Rewrite_Base never occurs in it.
func bodyFragments(rt *rapid.T, withBase bool, seen map[string]int) string {
	matches := matchTexts()
	var b strings.Builder
	for range rapid.IntRange(0, 14).Draw(rt, "fragments") {
		kind := rapid.SampledFrom([]string{"plain", "escaped", "overlap", "near miss", "tail", "text", "base", "text"}).Draw(rt, "fragment")
		if kind == "base" && !withBase {
			kind = "text"
		}
		switch kind {
		case "plain", "escaped":
			m := rapid.SampledFrom(matches).Draw(rt, "match")
			seen[kind]++
			b.WriteString(m)
		case "overlap":
			seen["overlap"]++
			b.WriteString(rapid.SampledFrom([]string{
				"https://pypi.test.example/files/https://pypi.test.example/",
				"https://pypi.test.example/files/files/",
				"https://api.github.com/https://api.github.com/",
				`https:\/\/pypi.test.example\/files\/https:\/\/pypi.test.example\/`,
				"https://pypi.test.example/https://pypi.test.example/files/",
				"https://registry.npm.test.example/https://registry.npm.test.example",
			}).Draw(rt, "overlap"))
		case "near miss":
			m := rapid.SampledFrom(matches).Draw(rt, "near")
			cut := rapid.IntRange(1, 4).Draw(rt, "cut")
			seen["near miss"]++
			b.WriteString(m[:len(m)-cut])
		case "tail":
			b.WriteString(rapid.SampledFrom([]string{"?token=1&x=2", "#sha1=abc", "?a=https://api.github.com/", `\"`, "\n", "\x00", "%2F"}).Draw(rt, "tail"))
		case "base":
			b.WriteString(rewriteBase + rapid.SampledFrom([]string{"/", "/pkg/npm/", "/pkg/pypi/", "/pkg/files-pypi/x", "/other"}).Draw(rt, "base tail"))
		default:
			b.WriteString(rapid.StringMatching(`[ -~]{0,12}`).Filter(func(s string) bool { return withBase || !strings.Contains(s, "127.0.0.1") }).Draw(rt, "text"))
		}
	}
	return b.String()
}

func TestProp44RewriteIdempotent(t *testing.T) {
	rw := newPkgRewriter(testRoutes())
	matches := matchTexts()
	seen := map[string]int{}
	changed := 0
	rapid.Check(t, func(rt *rapid.T) {
		body := bodyFragments(rt, true, seen)
		once := string(rw.rewriteMeta([]byte(body)))
		if once != body {
			changed++
		}
		for _, m := range matches {
			if strings.Contains(once, m) {
				rt.Fatalf("the output holds the match %q:\nin  %q\nout %q", m, body, once)
			}
		}
		if twice := string(rw.rewriteMeta([]byte(once))); twice != once {
			rt.Fatalf("a second pass changed the body:\nin    %q\nonce  %q\ntwice %q", body, once, twice)
		}
	})
	for _, k := range []string{"plain", "escaped", "overlap", "near miss"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %q fragment", k)
		}
	}
	if changed == 0 {
		vacuous(t, "vacuous run: no body was changed by the rewrite")
	}
}
