package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 32 narrows a base Permit with an airlock.toml document that Narrow accepts and asks one thing of the
// routes: a Registry_Route or Provider_Route is in the narrowed Permit exactly when the registry or provider that owns
// it is selected. The expectation is Requirements 14.1 and 14.14 (D-39) restated here, and does not come from
// narrow.go. It is built from the base Permit's own RegistryRoutes and ProviderRoutes getters, which give one record
// per route naming its owner, and from the gaSelection that describes the document (Kept and Dropped, as the
// generator of Property 24 defines them).
//
// For each category, with the selection taken from the descriptor:
//
//   - for each dropped entry, no route of the narrowed Permit is owned by it, and no route prefix of the base entry is
//     routed at all (prefixes are unique across registries and providers);
//   - for each upstream host of each dropped entry, the host is routed by the narrowed Permit exactly when a kept
//     entry of the base has a route to it. Matching is by route record, never by host string alone, because a kept
//     entry may legitimately use the same upstream host: then the host must stay, through the kept entry, and a host
//     that no kept entry uses must be gone. This is the case for registries that share a host with one another, for
//     providers, and for a registry and a provider (the cross-category case needs no extra check, since the exact
//     comparison below covers the other category too);
//   - each kept entry has exactly its base routes, all of them and unchanged, and the narrowed Permit's whole route
//     list is the base list with the routes of dropped entries removed, in document order.
//
// A document that lists every registry and provider name drops nothing, so every route must stay (the mirror case).
// A document that lists every name but one registry or provider drops exactly that entry, which is how the rarer
// cases (a host shared with a kept entry, a GitHub archive host shared by two registries) are reached on every run
// and not only when the generated document happens to drop the right entry.
//
// The base Permits are the default permit, the narrowing unit test's permit (narunitDoc: multi-route registries and
// the GitHub archive hosts on packagist) and propnrrSharedDoc, which has registries that share an upstream host with
// one another and with a provider, a registry with two routes to one host, two providers on one host and two
// registries on codeload.github.com. rapid chooses among them and, one check in six, a generated Permit
// (genAirlockBase), and draws the document with genAirlockAccepted, so what varies is which entries are dropped and
// how the document is written. Generating a full base Permit on every check would cost most of the policy package's
// time budget (Requirement 23.2).
//
// A run that never reached one of the cases below fails (Requirements 21.10, 22.7); see propnrrCounts.require.

// propnrrSharedDoc is a base permit with every shape of route sharing that dropping an entry must respect. Hosts:
//
//   - shared.example.org: alpha and beta (registry and registry) and provider "three" (registry and provider);
//   - codeload.github.com: alpha and beta, both GitHub_Archive_Host route upstreams;
//   - api.github.com: beta only, so dropping beta removes it;
//   - gamma.example.org: gamma, and twice in delta (two routes of one registry on one host);
//   - llm.example.org: providers "one" and "two".
const propnrrSharedDoc = `[[egress.registries]]
name = "alpha"

  [[egress.registries.routes]]
  prefix = "/pkg/alpha/"
  upstream = "https://shared.example.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/alpha-dist/"
  upstream = "https://codeload.github.com/"

[[egress.registries]]
name = "beta"
credential = "env:AIRLOCK_BETA"

  [[egress.registries.routes]]
  prefix = "/pkg/beta/"
  upstream = "https://shared.example.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/beta-api/"
  upstream = "https://api.github.com/"

  [[egress.registries.routes]]
  prefix = "/pkg/beta-dist/"
  upstream = "https://codeload.github.com/"

[[egress.registries]]
name = "gamma"

  [[egress.registries.routes]]
  prefix = "/pkg/gamma/"
  upstream = "https://gamma.example.org/"

[[egress.registries]]
name = "delta"

  [[egress.registries.routes]]
  prefix = "/pkg/delta/"
  upstream = "https://gamma.example.org/"

  [[egress.registries.routes]]
  prefix = "/pkg/delta-files/"
  upstream = "https://gamma.example.org/files/"

[[egress.providers]]
name = "one"
prefix = "/provider/one/"
upstream = "https://llm.example.org/"
auth_header = "x-api-key"
credential = "keychain:airlock-one"

[[egress.providers]]
name = "two"
prefix = "/provider/two/"
upstream = "https://llm.example.org/v2/"
auth_header = "authorization"
auth_scheme = "Bearer"
credential = "env:AIRLOCK_TWO"

[[egress.providers]]
name = "three"
prefix = "/provider/three/"
upstream = "https://shared.example.org/llm/"
auth_header = "x-api-key"
credential = "keychain:airlock-three"
`

// propnrrKey is the part of a route that the property reads: the owning entry, the prefix and the upstream host.
type propnrrKey struct{ owner, prefix, host string }

func propnrrRegistryKey(r RegistryRoute) propnrrKey { return propnrrKey{r.Registry, r.Prefix, r.Host} }
func propnrrProviderKey(r ProviderRoute) propnrrKey { return propnrrKey{r.Provider, r.Prefix, r.Host} }

// propnrrArchiveHost reports whether h is one of the two GitHub_Archive_Hosts. It is written out here and not taken
// from hosts.go, so that the test does not depend on the code it checks.
func propnrrArchiveHost(h string) bool { return h == "codeload.github.com" || h == "api.github.com" }

// propnrrStats is what a run reached in one category.
type propnrrStats struct {
	dropped        int // dropped entries checked
	droppedMulti   int // ... with two or more routes
	droppedArchive int // ... with a route to a GitHub_Archive_Host
	shared         int // (dropped entry, host) pairs where a kept entry of the category also routes the host
	sharedArchive  int // ... where the host is a GitHub_Archive_Host
	goneHosts      int // (dropped entry, host) pairs where no kept entry routes the host, so it left the Permit
	goneArchive    int // ... where the host is a GitHub_Archive_Host
	kept           int // kept entries compared
	keptRoutes     int // routes of kept entries compared
	keptMulti      int // kept entries with two or more routes compared
	untouched      int // accepted documents that dropped nothing from a category that has entries
}

// propnrrCounts is what a run reached.
type propnrrCounts struct {
	checks    int // base Permits drawn
	generated int // ... that were generated and not one of the fixed ones
	accepted  int // generated documents Narrow accepted
	leaveOne  int // documents that list every name but one registry or provider, which Narrow accepted
	reg, prov propnrrStats
	cross     int // (dropped entry, host) pairs where a kept entry of the other category routes the host
	mirror    int // list-every-name documents that kept every route
}

// require fails t for every case the run did not reach.
func (c *propnrrCounts) require(t testing.TB) {
	t.Helper()
	need := func(n int, what string) {
		t.Helper()
		if n == 0 {
			t.Errorf("the run reached no %s", what)
		}
	}
	need(c.generated, "generated base Permit")
	need(c.accepted, "accepted airlock.toml")
	need(c.leaveOne, "accepted airlock.toml that drops exactly one registry or provider")
	need(c.reg.dropped, "dropped registry")
	need(c.prov.dropped, "dropped provider")
	need(c.reg.droppedMulti, "dropped registry with two or more routes")
	need(c.reg.droppedArchive, "dropped registry with a route to codeload.github.com or api.github.com")
	need(c.reg.goneArchive, "GitHub_Archive_Host of a dropped registry that left the narrowed Permit")
	need(c.reg.shared, "dropped registry whose upstream host a kept registry also routes")
	need(c.reg.sharedArchive, "dropped registry whose GitHub_Archive_Host a kept registry also routes")
	need(c.prov.shared, "dropped provider whose upstream host a kept provider also routes")
	need(c.cross, "dropped entry whose upstream host a kept entry of the other category also routes")
	need(c.reg.goneHosts, "upstream host of a dropped registry that left the narrowed Permit")
	need(c.prov.goneHosts, "upstream host of a dropped provider that left the narrowed Permit")
	need(c.reg.kept, "kept registry compared")
	need(c.reg.keptMulti, "kept registry with two or more routes compared")
	need(c.prov.kept, "kept provider compared")
	need(c.reg.untouched, "accepted airlock.toml that dropped no registry from a base that has some")
	need(c.prov.untouched, "accepted airlock.toml that dropped no provider from a base that has some")
	need(c.mirror, "list-every-name airlock.toml that kept every route")
}

func (c *propnrrCounts) summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "%d base Permits (%d generated); documents: accepted %d, drop one entry %d, list every name %d; "+
		"cross-category shared hosts %d", c.checks, c.generated, c.accepted, c.leaveOne, c.mirror, c.cross)
	for _, s := range []struct {
		what string
		st   propnrrStats
	}{{"registries", c.reg}, {"providers", c.prov}} {
		fmt.Fprintf(&b, "\n  %s: dropped %d (with two or more routes %d, with a GitHub archive route %d); hosts of dropped entries "+
			"kept by another entry %d (GitHub archive %d), gone %d (GitHub archive %d); kept entries compared %d (%d routes, %d with two or more); "+
			"documents that dropped none %d",
			s.what, s.st.dropped, s.st.droppedMulti, s.st.droppedArchive, s.st.shared, s.st.sharedArchive,
			s.st.goneHosts, s.st.goneArchive, s.st.kept, s.st.keptRoutes, s.st.keptMulti, s.st.untouched)
	}
	return b.String()
}

// propnrrEntry holds the singular names of the categories, for failure messages.
var propnrrEntry = [numGACategories]string{gaRegistries: "registry", gaAgents: "agent", gaProviders: "provider"}

// propnrrRoutes checks the routes of category cat (gaRegistries or gaProviders) in the narrowed Permit, given as got,
// against the base Permit's routes baseRoutes and the selection sel, and adds what it reached to st. It returns the
// distinct upstream hosts of the dropped entries and of the kept entries, taken from the base routes.
func propnrrRoutes[R comparable](k *propnnwCase, sel gaSelection, cat gaCategory, baseRoutes, got []R, key func(R) propnrrKey,
	st *propnrrStats) (droppedHosts, keptHosts []string) {
	entry := propnrrEntry[cat]
	dropped, kept := sel.Dropped(k.base.Permit, cat), sel.Kept(k.base.Permit, cat)
	owned := func(routes []R, name string) []R {
		return slices.DeleteFunc(slices.Clone(routes), func(r R) bool { return key(r).owner != name })
	}
	hostIn := func(routes []R, h string) int {
		return slices.IndexFunc(routes, func(r R) bool { return key(r).host == h })
	}

	for _, d := range dropped {
		own := owned(baseRoutes, d)
		if len(own) == 0 {
			k.fatalf("the base %s %q has no routes, so dropping it says nothing about routes", entry, d)
		}
		st.dropped++
		if len(own) > 1 {
			st.droppedMulti++
		}

		// Nothing the entry owns, and no prefix it had, is routed.
		for _, g := range got {
			gk := key(g)
			if gk.owner == d {
				k.fatalf("the narrowed Permit still has route %+v of the dropped %s %q (Requirement 14.14)", g, entry, d)
			}
			for _, o := range own {
				if gk.prefix == key(o).prefix {
					k.fatalf("the narrowed Permit still routes prefix %q of the dropped %s %q, through %+v (Requirement 14.14)",
						gk.prefix, entry, d, g)
				}
			}
		}

		// Each host of the entry is routed exactly when a kept entry routes it.
		archive := false
		var hosts []string
		for _, o := range own {
			if h := key(o).host; !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
		for _, h := range hosts {
			viaKept := slices.ContainsFunc(baseRoutes, func(r R) bool { return key(r).host == h && slices.Contains(kept, key(r).owner) })
			i := hostIn(got, h)
			switch {
			case i >= 0 && !viaKept:
				k.fatalf("host %q of the dropped %s %q is still routed by %+v, and no kept %s routes it (Requirement 14.14)",
					h, entry, d, got[i], entry)
			case i < 0 && viaKept:
				k.fatalf("host %q of the dropped %s %q is also routed by a kept %s, but the narrowed Permit does not route it any more",
					h, entry, d, entry)
			}
			isArchive := propnrrArchiveHost(h)
			archive = archive || isArchive
			switch {
			case viaKept:
				st.shared++
				if isArchive {
					st.sharedArchive++
				}
			default:
				st.goneHosts++
				if isArchive {
					st.goneArchive++
				}
			}
			if !slices.Contains(droppedHosts, h) {
				droppedHosts = append(droppedHosts, h)
			}
		}
		if archive {
			st.droppedArchive++
		}
	}

	// Each kept entry has all of its routes, unchanged; the whole list is the base list less the dropped entries'.
	for _, name := range kept {
		want, have := owned(baseRoutes, name), owned(got, name)
		if !slices.Equal(have, want) {
			k.fatalf("the kept %s %q has routes %+v in the narrowed Permit; the base has %+v (Requirement 14.1)", entry, name, have, want)
		}
		st.kept++
		st.keptRoutes += len(want)
		if len(want) > 1 {
			st.keptMulti++
		}
		for _, r := range want {
			if h := key(r).host; !slices.Contains(keptHosts, h) {
				keptHosts = append(keptHosts, h)
			}
		}
	}
	want := slices.DeleteFunc(slices.Clone(baseRoutes), func(r R) bool { return !slices.Contains(kept, key(r).owner) })
	if !slices.Equal(got, want) {
		k.fatalf("the narrowed Permit's %s routes are %+v; want the base's routes of the kept entries in document order, %+v (Requirements 14.1, 14.14)",
			entry, got, want)
	}
	if len(dropped) == 0 && len(kept) > 0 {
		st.untouched++
	}
	return droppedHosts, keptHosts
}

// propnrrCheck narrows k.base with the accepted document a and checks the routes of both categories.
func propnrrCheck(k *propnnwCase, c *propnrrCounts, a gaAccepted) {
	base := k.base.Permit
	n, err := Narrow(base, a.Doc)
	if err != nil {
		k.fatalf("Narrow rejected a generated document: %v", err)
	}
	regDropped, regKept := propnrrRoutes(k, a.Sel, gaRegistries, base.RegistryRoutes(), n.RegistryRoutes(), propnrrRegistryKey, &c.reg)
	provDropped, provKept := propnrrRoutes(k, a.Sel, gaProviders, base.ProviderRoutes(), n.ProviderRoutes(), propnrrProviderKey, &c.prov)
	// A host that a dropped entry shares with a kept entry of the other category stays on the kept entry's route; the
	// exact comparison of that category above is what requires it.
	for _, h := range regDropped {
		if slices.Contains(provKept, h) {
			c.cross++
		}
	}
	for _, h := range provDropped {
		if slices.Contains(regKept, h) {
			c.cross++
		}
	}
}

// propnrrSelectAll returns the selection that lists every registry and provider name of p, and leaves agents absent.
func propnrrSelectAll(p Permit) gaSelection {
	var sel gaSelection
	for _, cat := range []gaCategory{gaRegistries, gaProviders} {
		sel.Present[cat], sel.Names[cat] = true, gaBaseNames(p, cat)
	}
	return sel
}

// propnrrDoc renders sel as an airlock.toml document with one key for each category it lists.
func propnrrDoc(sel gaSelection) []byte {
	var b strings.Builder
	for cat := range numGACategories {
		if !sel.Present[cat] {
			continue
		}
		q := make([]string, len(sel.Names[cat]))
		for i, n := range sel.Names[cat] {
			q[i] = gpBasicString(n)
		}
		fmt.Fprintf(&b, "%s = [%s]\n", gaCategoryKeys[cat], strings.Join(q, ", "))
	}
	return []byte(b.String())
}

// propnrrEntryRef names one registry or provider of a base Permit.
type propnrrEntryRef struct {
	cat  gaCategory
	name string
}

// propnrrLeaveOne draws one registry or provider of k.base and checks the document that lists every name but that
// one. It does nothing when the base has no registry and no provider.
func propnrrLeaveOne(k *propnnwCase, c *propnrrCounts) {
	var refs []propnrrEntryRef
	for _, cat := range []gaCategory{gaRegistries, gaProviders} {
		for _, n := range gaBaseNames(k.base.Permit, cat) {
			refs = append(refs, propnrrEntryRef{cat, n})
		}
	}
	if len(refs) == 0 {
		return
	}
	ref := rapid.SampledFrom(refs).Draw(k.rt, "dropped")
	sel := propnrrSelectAll(k.base.Permit)
	sel.Names[ref.cat] = slices.DeleteFunc(sel.Names[ref.cat], func(n string) bool { return n == ref.name })
	k.kind, k.doc = "drop-one", propnrrDoc(sel)
	propnrrCheck(k, c, gaAccepted{Doc: k.doc, Sel: sel})
	c.leaveOne++
}

// propnrrMirror narrows k.base with a document that selects every registry and provider, which drops nothing, and
// requires every route to stay, in order.
func propnrrMirror(k *propnnwCase, c *propnrrCounts) {
	base := k.base.Permit
	k.kind, k.doc = "list-every-name", propnrrDoc(propnrrSelectAll(base))
	n, err := Narrow(base, k.doc)
	if err != nil {
		k.fatalf("Narrow rejected a document that lists every name of the base: %v", err)
	}
	if got, want := n.RegistryRoutes(), base.RegistryRoutes(); !slices.Equal(got, want) {
		k.fatalf("a document that drops no registry left the narrowed Permit with registry routes %+v; the base has %+v (Requirement 14.14)", got, want)
	}
	if got, want := n.ProviderRoutes(), base.ProviderRoutes(); !slices.Equal(got, want) {
		k.fatalf("a document that drops no provider left the narrowed Permit with provider routes %+v; the base has %+v (Requirement 14.14)", got, want)
	}
	if len(base.RegistryRoutes())+len(base.ProviderRoutes()) > 0 {
		c.mirror++
	}
}

// propnrrBases parses the fixed base Permits.
func propnrrBases(t *testing.T) []gaBase {
	var out []gaBase
	for _, doc := range [][]byte{DefaultPermitBytes(), []byte(narunitDoc), []byte(propnrrSharedDoc)} {
		out = append(out, gaBase{Doc: doc, Permit: narunitParse(t, doc)})
	}
	return out
}

// Feature: policy-and-capfs, Property 32: Narrowing removes a dropped entry's routes. For any base Permit and
// accepted Airlock_Toml, a Registry_Route or Provider_Route is in the narrowed Permit if and only if its owning
// registry or provider is, and every route host in the narrowed Permit is the host of a route whose owning entry the
// Airlock_Toml selected (or did not restrict).
//
// Each check draws a base Permit (one of three fixed ones, or one check in six a generated one) and an accepted
// document, narrows, and asks the questions listed at the top of this file of the registry routes and the provider
// routes; it then asks them again for a document that lists every name but one drawn registry or provider, and
// narrows with a document that lists every name and requires every route to stay. The run fails if
// it never dropped a registry or a provider, a registry with two or more routes, or a registry with a route to
// codeload.github.com or api.github.com; never saw such a GitHub host leave the Permit, or stay because a kept
// registry also routes it; never saw a host stay because a kept registry, a kept provider or a kept entry of the other
// category also routes it, or leave because none does; never compared a kept registry (one with two or more routes
// too) or a kept provider; or never saw a document that drops nothing keep every route (Requirement 22.7).
//
// **Validates: Requirements 14.1, 14.14**
func TestPropNarrowRoutes(t *testing.T) {
	bases := propnrrBases(t)
	var c propnrrCounts
	rapid.Check(t, func(rt *rapid.T) {
		var b gaBase
		if rapid.IntRange(0, 5).Draw(rt, "generatedBase?") == 0 {
			b = genAirlockBase().Draw(rt, "base")
			c.generated++
		} else {
			b = bases[rapid.IntRange(0, len(bases)-1).Draw(rt, "fixedBase")]
		}
		c.checks++
		k := &propnnwCase{rt: rt, base: b, kind: "accepted"}

		a := genAirlockAccepted(b.Permit).Draw(rt, "accepted")
		k.doc = a.Doc
		propnrrCheck(k, &c, a)
		c.accepted++
		propnrrLeaveOne(k, &c)
		propnrrMirror(k, &c)
	})
	if t.Failed() {
		return
	}
	t.Logf("%s", c.summary())
	c.require(t)
}
