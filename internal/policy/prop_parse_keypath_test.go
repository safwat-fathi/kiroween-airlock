package policy

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// propkpStyle is how a document for Property 10 was broken.
type propkpStyle int

const (
	propkpStandardUnknown propkpStyle = iota // gpSpliceUnknownKey: an unknown key in a standard table
	propkpStandardWrong                      // gpSpliceWrongType: a wrong-typed value in a standard table
	propkpInlineUnknown                      // an unknown key in an inline table
	propkpInlineWrong                        // a wrong-typed value in an inline table
	propkpCaseVariant                        // a case variant of a schema key, standard or inline

	numPropkpStyles
)

var propkpStyleNames = [numPropkpStyles]string{
	"standard unknown key", "standard wrong type", "inline unknown key", "inline wrong type", "case-variant key",
}

// propkpSplicesPerCheck is how many times each shared splice helper runs per check. The helpers draw the table
// themselves, so repeats keep the rarer table kinds (limits, egress) reached in every run.
const propkpSplicesPerCheck = 3

// propkpSchemaKeys lists, per table kind, every key the permit schema defines there (Parse's wire schema). The
// property checks it against permitSchema, so a case variant is always drawn from the real keys.
var propkpSchemaKeys = [numGPTableKinds][]string{
	gpTableRoot:     {"package_outputs", "egress", "mcp", "phases"},
	gpTableEgress:   {"connect_hosts", "agents", "registries", "providers"},
	gpTableRegistry: {"name", "credential", "routes"},
	gpTableRoute:    {"prefix", "upstream"},
	gpTableProvider: {"name", "prefix", "upstream", "auth_header", "auth_scheme", "credential"},
	gpTableMCP:      {"name", "url", "tools", "credential"},
	gpTablePhase:    {"writable", "deny", "canaries", "canary_action", "connect_hosts", "limits"},
	gpTableLimits:   {"write_budget_bytes", "session_seconds"},
}

// propkpSchemaFields returns the permitSchema node fields for a table kind.
func propkpSchemaFields(k gpTableKind) map[string]*tomlSchema {
	root := permitSchema.fields
	egress := root["egress"].fields
	phase := root["phases"].elem.fields
	switch k {
	case gpTableRoot:
		return root
	case gpTableEgress:
		return egress
	case gpTableRegistry:
		return egress["registries"].fields
	case gpTableRoute:
		return egress["registries"].fields["routes"].fields
	case gpTableProvider:
		return egress["providers"].fields
	case gpTableMCP:
		return root["mcp"].fields
	case gpTablePhase:
		return phase
	case gpTableLimits:
		return phase["limits"].fields
	default:
		panic("propkpSchemaFields: invalid table kind " + k.String())
	}
}

// propkpCheckSchemaKeys fails t unless propkpSchemaKeys matches permitSchema exactly for every table kind.
func propkpCheckSchemaKeys(t *testing.T) {
	t.Helper()
	for k := range numGPTableKinds {
		want := slices.Sorted(maps.Keys(propkpSchemaFields(k)))
		got := slices.Sorted(slices.Values(propkpSchemaKeys[k]))
		if !slices.Equal(got, want) {
			t.Fatalf("propkpSchemaKeys[%v] = %q, permitSchema defines %q", k, got, want)
		}
	}
}

// propkpValueFor returns a TOML value of the type s accepts, so a case-variant key carries a value the real key
// would take: a fallback match would decode it silently rather than fail on its type.
func propkpValueFor(s *tomlSchema) string {
	switch s.kind {
	case tomlKindString:
		return `"x"`
	case tomlKindInt:
		return "1"
	case tomlKindStringArray:
		return `["**"]`
	case tomlKindTable, tomlKindMap:
		return "{}"
	case tomlKindTableArray:
		return "[{}]"
	default:
		panic("propkpValueFor: schema node of unknown kind")
	}
}

// propkpDrawCaseVariant draws a key that differs from key but is equal to it under Unicode case folding
// (strings.EqualFold): title case, upper case, random letter toggles, or an ASCII letter replaced by a non-ASCII
// rune that folds to it (U+017F for s, U+212A for k).
func propkpDrawCaseVariant(t *rapid.T, key string) string {
	switch rapid.IntRange(0, 3).Draw(t, "variantKind") {
	case 0:
		return strings.ToUpper(key[:1]) + key[1:]
	case 1:
		return strings.ToUpper(key)
	case 2:
		var letters []int
		for i := range len(key) {
			if key[i] >= 'a' && key[i] <= 'z' {
				letters = append(letters, i)
			}
		}
		picks := rapid.SliceOfNDistinct(rapid.SampledFrom(letters), 1, len(letters), rapid.ID[int]).Draw(t, "toggled")
		b := []byte(key)
		for _, i := range picks {
			b[i] -= 'a' - 'A'
		}
		return string(b)
	default:
		var at []int
		for i := range len(key) {
			if key[i] == 's' || key[i] == 'k' {
				at = append(at, i)
			}
		}
		if len(at) == 0 {
			return strings.ToUpper(key)
		}
		i := rapid.SampledFrom(at).Draw(t, "foldAt")
		r := "\u017f" // LATIN SMALL LETTER LONG S folds to s
		if key[i] == 'k' {
			r = "\u212a" // KELVIN SIGN folds to k
		}
		return key[:i] + r + key[i+1:]
	}
}

// propkpEnsureAllKinds returns a copy of d that renders at least one table of every kind, each with at least one
// key, so every style can reach every table kind in every check.
func propkpEnsureAllKinds(d gpDoc) gpDoc {
	c := d.clone()
	c.PackageOutputs = gpNonNil(c.PackageOutputs)
	c.Agents = gpNonNil(c.Agents)
	if len(c.Registries) == 0 {
		name := gpFreshName(nil)
		c.Registries = append(c.Registries, gpRegistry{Name: name,
			Routes: []gpRoute{{Prefix: "/pkg/" + name + "/", Upstream: gpURL{Host: "registry.example.com", Path: "/"}}}})
	}
	if len(c.Providers) == 0 {
		c.Providers = append(c.Providers, gpAddedProvider(c, gpURL{Host: "api.example.com", Path: "/"}))
	}
	if len(c.MCP) == 0 {
		c.MCP = append(c.MCP, gpMCP{Name: gpFreshName(nil), URL: gpURL{Host: "mcp.example.com", Path: "/"}})
	}
	if len(c.Phases) == 0 {
		c.Phases = append(c.Phases, gpPhase{Name: namePkgInstall})
	}
	ph := &c.Phases[0]
	ph.Writable = gpNonNil(ph.Writable)
	if ph.Limits == nil {
		ph.Limits = &gpLimits{}
	}
	if ph.Limits[limitWriteBudgetBytes] == nil {
		ph.Limits[limitWriteBudgetBytes] = gpPtr(limitTable[limitWriteBudgetBytes].defPkgInstall)
	}
	return c
}

// propkpRenderInline renders the tables of a document with every table inline: one root line per top-level key,
// egress, registries with their routes, providers, MCP servers, phases and limits all as inline tables or inline
// arrays of inline tables. It renders the same key/value pairs as gpRender, so the Key_Paths are the same.
func propkpRenderInline(ts []gpTable) []byte {
	pairs := func(tb gpTable) []string {
		out := make([]string, len(tb.KVs))
		for i, kv := range tb.KVs {
			out[i] = gpKey(kv.Key) + " = " + kv.Raw
		}
		return out
	}
	inline := func(items []string) string { return "{" + strings.Join(items, ", ") + "}" }
	array := func(items []string) string { return "[" + strings.Join(items, ", ") + "]" }

	var root, egress, regs, provs, mcps, phases, reg, routes, ph []string
	egressSeen, inReg, inPh := false, false, false
	phName := ""
	flushReg := func() {
		if inReg {
			if len(routes) > 0 {
				reg = append(reg, "routes = "+array(routes))
			}
			regs = append(regs, inline(reg))
		}
		reg, routes, inReg = nil, nil, false
	}
	flushPh := func() {
		if inPh {
			phases = append(phases, gpBasicString(phName)+" = "+inline(ph))
		}
		ph, inPh = nil, false
	}
	for _, tb := range ts {
		switch tb.Kind {
		case gpTableRoot:
			root = append(root, pairs(tb)...)
		case gpTableEgress:
			egress, egressSeen = append(egress, pairs(tb)...), true
		case gpTableRegistry:
			flushReg()
			reg, inReg = pairs(tb), true
		case gpTableRoute:
			routes = append(routes, inline(pairs(tb)))
		case gpTableProvider:
			provs = append(provs, inline(pairs(tb)))
		case gpTableMCP:
			mcps = append(mcps, inline(pairs(tb)))
		case gpTablePhase:
			flushPh()
			phName, ph, inPh = tb.Path[1], pairs(tb), true
		case gpTableLimits:
			ph = append(ph, "limits = "+inline(pairs(tb)))
		default:
			panic("propkpRenderInline: invalid table kind " + tb.Kind.String())
		}
	}
	flushReg()
	flushPh()
	if len(regs) > 0 {
		egress = append(egress, "registries = "+array(regs))
	}
	if len(provs) > 0 {
		egress = append(egress, "providers = "+array(provs))
	}
	if egressSeen || len(egress) > 0 {
		root = append(root, "egress = "+inline(egress))
	}
	if len(mcps) > 0 {
		root = append(root, "mcp = "+array(mcps))
	}
	if len(phases) > 0 {
		root = append(root, "phases = "+inline(phases))
	}
	return []byte(strings.Join(root, "\n") + "\n")
}

// propkpRender renders ts with standard table headers or, if inline, with inline tables only.
func propkpRender(ts []gpTable, inline bool) []byte {
	if inline {
		return propkpRenderInline(ts)
	}
	return gpRender(ts)
}

// propkpTablesOf returns the indexes of the tables in ts of kind k that write at least minKVs keys.
func propkpTablesOf(ts []gpTable, k gpTableKind, minKVs int) []int {
	var idx []int
	for i, tb := range ts {
		if tb.Kind == k && len(tb.KVs) >= minKVs {
			idx = append(idx, i)
		}
	}
	return idx
}

// propkpCheckRejected fails t unless Parse rejects doc with ErrInvalidPermit, returns the zero Permit, and names
// keyPath exactly (quoted, as every schema error quotes its Key_Path).
func propkpCheckRejected(t *rapid.T, what, keyPath string, doc []byte) {
	p, err := Parse(doc)
	if !errors.Is(err, ErrInvalidPermit) || !p.Equal(Permit{}) {
		t.Fatalf("%s at %q: Parse = %v; want ErrInvalidPermit and the zero Permit\n--- document ---\n%s--- end ---",
			what, keyPath, err, doc)
	}
	if want := `"` + keyPath + `"`; !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %q does not name the Key_Path %s\n--- document ---\n%s--- end ---", what, err, want, doc)
	}
}

// Feature: policy-and-capfs, Property 10: For any otherwise valid document with an unknown key, or a known key given
// a value of the wrong TOML type, spliced at any nesting level, Parse returns ErrInvalidPermit, returns no Permit,
// and the error text contains the key's Key_Path. Each check breaks one generated document in standard tables
// (the shared splice helpers), in inline tables (unknown keys and wrong types), and with a case variant of a real
// schema key, at every table kind, with and without the real key beside it, including `Writable` next to `writable`.
//
// **Validates: Requirements 3.3, 3.15**
func TestPropParseKeyPath(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	propkpCheckSchemaKeys(t)
	var reached [numPropkpStyles][numGPTableKinds]int
	var shadowed [numGPTableKinds]int // case variants written next to the real key in the same table
	var writableShadow [2]int         // `Writable` next to `writable`, standard and inline
	rapid.Check(t, func(rt *rapid.T) {
		d := propkpEnsureAllKinds(genPermitDoc().Draw(rt, "permit").Model)
		ts := d.tables()

		// Vacuity: the unbroken document parses in both renderings, to the same Permit, so every rejection below
		// comes from the one key the mutation touched.
		want := gpMustParse(rt, gpRender(ts))
		if got := gpMustParse(rt, propkpRenderInline(ts)); !got.Equal(want) {
			rt.Fatalf("the inline rendering parses to a different Permit\n--- standard ---\n%s--- inline ---\n%s--- end ---",
				gpRender(ts), propkpRenderInline(ts))
		}

		for range propkpSplicesPerCheck {
			u := gpSpliceUnknownKey(rt, d)
			propkpCheckRejected(rt, "standard unknown key", u.KeyPath, u.Doc)
			reached[propkpStandardUnknown][u.Table]++

			w := gpSpliceWrongType(rt, d)
			propkpCheckRejected(rt, "standard wrong type", w.KeyPath, w.Doc)
			reached[propkpStandardWrong][w.Table]++
		}

		for k := range numGPTableKinds {
			// An unknown key inside an inline table of kind k.
			{
				ts := d.tables()
				i := rapid.SampledFrom(propkpTablesOf(ts, k, 0)).Draw(rt, "inlineUnknownTable")
				key := rapid.SampledFrom(gpUnknownKeys).Draw(rt, "unknownKey")
				at := rapid.IntRange(0, len(ts[i].KVs)).Draw(rt, "unknownAt")
				ts[i].KVs = slices.Insert(ts[i].KVs, at, gpKV{Key: key, Raw: rapid.SampledFrom(gpUnknownRaws).Draw(rt, "unknownRaw")})
				propkpCheckRejected(rt, "inline unknown key", gpKeyPathOf(ts[i], key), propkpRenderInline(ts))
				reached[propkpInlineUnknown][k]++
			}

			// A wrong-typed value inside an inline table of kind k.
			{
				ts := d.tables()
				i := rapid.SampledFrom(propkpTablesOf(ts, k, 1)).Draw(rt, "inlineWrongTable")
				kv := &ts[i].KVs[rapid.IntRange(0, len(ts[i].KVs)-1).Draw(rt, "wrongKey")]
				kv.Raw = rapid.SampledFrom(gpWrongRaws[kv.Kind]).Draw(rt, "wrongRaw")
				propkpCheckRejected(rt, "inline wrong type", gpKeyPathOf(ts[i], kv.Key), propkpRenderInline(ts))
				reached[propkpInlineWrong][k]++
			}

			// A case variant of a schema key of kind k, alone or next to the real key, in either rendering.
			{
				ts := d.tables()
				i := rapid.SampledFrom(propkpTablesOf(ts, k, 1)).Draw(rt, "variantTable")
				shadow := rapid.Bool().Draw(rt, "shadow")
				var key string
				if shadow {
					key = ts[i].KVs[rapid.IntRange(0, len(ts[i].KVs)-1).Draw(rt, "shadowKey")].Key
				} else {
					key = rapid.SampledFrom(propkpSchemaKeys[k]).Draw(rt, "variantKey")
				}
				variant := propkpDrawCaseVariant(rt, key)
				if variant == key || !strings.EqualFold(variant, key) {
					rt.Fatalf("propkpDrawCaseVariant(%q) = %q, want a different key equal under case folding", key, variant)
				}
				at := rapid.IntRange(0, len(ts[i].KVs)).Draw(rt, "variantAt")
				ts[i].KVs = slices.Insert(ts[i].KVs, at, gpKV{Key: variant, Raw: propkpValueFor(propkpSchemaFields(k)[key])})
				propkpCheckRejected(rt, "case variant of "+key, gpKeyPathOf(ts[i], variant),
					propkpRender(ts, rapid.Bool().Draw(rt, "variantInline")))
				reached[propkpCaseVariant][k]++
				if shadow {
					shadowed[k]++
				}
			}
		}

		// `Writable = ["**"]` next to a phase's real `writable`, in both renderings: it must be refused by name,
		// never decoded into (or over) the writable list.
		for r, inline := range []bool{false, true} {
			ts := d.tables()
			var cands []int
			for _, i := range propkpTablesOf(ts, gpTablePhase, 1) {
				if slices.ContainsFunc(ts[i].KVs, func(kv gpKV) bool { return kv.Key == "writable" }) {
					cands = append(cands, i)
				}
			}
			i := rapid.SampledFrom(cands).Draw(rt, "writableShadowTable")
			at := rapid.IntRange(0, len(ts[i].KVs)).Draw(rt, "writableShadowAt")
			ts[i].KVs = slices.Insert(ts[i].KVs, at, gpKV{Key: "Writable", Raw: `["**"]`})
			propkpCheckRejected(rt, "Writable next to writable", gpKeyPathOf(ts[i], "Writable"), propkpRender(ts, inline))
			writableShadow[r]++
		}
	})
	for s := range numPropkpStyles {
		for k := range numGPTableKinds {
			if reached[s][k] == 0 {
				t.Errorf("%s never reached a %v table", propkpStyleNames[s], k)
			}
		}
	}
	for k := range numGPTableKinds {
		if shadowed[k] == 0 {
			t.Errorf("no case variant was written next to its real key in a %v table", k)
		}
	}
	if writableShadow[0] == 0 || writableShadow[1] == 0 {
		t.Errorf("Writable next to writable reached %d standard and %d inline documents; want both > 0",
			writableShadow[0], writableShadow[1])
	}
	t.Logf("reached per style and table kind %v: %v; shadowed: %v", gpTableKindNames, reached, shadowed)
}
