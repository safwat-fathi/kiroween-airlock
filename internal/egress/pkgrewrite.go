package egress

import (
	"bytes"
	"sort"
	"strings"

	"airlock/internal/policy"
)

// This file holds the rewriting of registry metadata (Requirement 26.3, 26.7, 26.8): each download link that points at
// a registry is turned into a link that points back at the Handler, so that every file a package manager fetches goes
// through the same GET-only route.

// rewriteBase is the Rewrite_Base: where the guest reaches the Handler.
const rewriteBase = "http://127.0.0.1:8080"

// rewriteRule is one Rewrite_Match and its replacement.
type rewriteRule struct {
	match, repl []byte
}

// pkgRewriter holds the rules of every Registry_Route of the Permit, longest match first, and the set of bytes that a
// match can start with.
type pkgRewriter struct {
	rules []rewriteRule
	first [256]bool
}

// newPkgRewriter builds the rules of routes. Each route gives two: its Upstream with a trailing "/" added when
// absent, and the same text with each "/" written as "\/" (the JSON-escaped form); each maps to the Rewrite_Base followed
// by the Prefix, written the same way. Where two rules have the same text, the first route wins.
func newPkgRewriter(routes []policy.RegistryRoute) *pkgRewriter {
	rw := &pkgRewriter{}
	seen := map[string]bool{}
	add := func(match, repl string) {
		if match == "" || seen[match] {
			return
		}
		seen[match] = true
		rw.rules = append(rw.rules, rewriteRule{[]byte(match), []byte(repl)})
	}
	for _, r := range routes {
		up := r.Upstream
		if !strings.HasSuffix(up, "/") {
			up += "/"
		}
		to := rewriteBase + r.Prefix
		add(up, to)
		add(strings.ReplaceAll(up, "/", `\/`), strings.ReplaceAll(to, "/", `\/`))
	}
	sort.SliceStable(rw.rules, func(i, j int) bool { return len(rw.rules[i].match) > len(rw.rules[j].match) })
	for _, rule := range rw.rules {
		rw.first[rule.match[0]] = true
	}
	return rw
}

// rewriteMeta replaces each Rewrite_Match in body with its replacement, in one pass from left to right. At each
// position it takes the longest rule that matches and continues after the match, and every other byte, the query and
// the fragment of each URL included, is copied as it is. The cost is linear in the length of body times the number of
// rules. It returns body itself when nothing matched.
func (rw *pkgRewriter) rewriteMeta(body []byte) []byte {
	var out []byte
	copied := 0 // body[:copied] is already in out, or needs no copy yet
	for i := 0; i < len(body); {
		if !rw.first[body[i]] {
			i++
			continue
		}
		matched := false
		for _, rule := range rw.rules {
			if bytes.HasPrefix(body[i:], rule.match) {
				if out == nil {
					out = make([]byte, 0, len(body))
				}
				out = append(out, body[copied:i]...)
				out = append(out, rule.repl...)
				i += len(rule.match)
				copied = i
				matched = true
				break
			}
		}
		if !matched {
			i++
		}
	}
	if out == nil {
		return body
	}
	return append(out, body[copied:]...)
}
