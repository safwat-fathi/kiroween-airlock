package policy

import (
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 9 (Requirement 3.13): a bad credential value never reaches the text of a parser error.
//
// Leak detection. A secret leaks if any error in the chain (through Unwrap() error and Unwrap() []error) contains,
// ignoring ASCII case, either the whole secret or any propcredWindow-byte window of a run of ASCII letters and
// digits in it. Every bad value gpDrawBadCredential draws holds a 12 to 16 byte marker, so an echo of the marker
// alone, of part of it or in another case is caught too. A token that the document also holds outside the secret
// (an entry name, host or pattern the parser may echo legitimately) cannot tell a leak from a legitimate echo, so it
// is left out of that case's check and counted as ambiguous.
//
// No source line here holds a key-shaped literal: every secret is drawn at run time from letters and digits, so the
// secret scan has nothing to flag.

// propcredWindow is the shortest marker gpDrawBadCredential draws.
const propcredWindow = 12

// propcredValidRef replaces a bad value to give the same document without the secret.
const propcredValidRef = "keychain:airlock-propcred-clean"

// propcredCredFields are the credential fields as Parse names them, one per field kind.
var propcredCredFields = []string{"egress.registries.credential", "egress.providers.credential", "mcp.credential"}

// propcredRefRE restates the Credential_Reference grammar (D-10) rather than calling the parser's copy, so a drawn
// value that is accidentally valid is caught as a test bug.
var propcredRefRE = regexp.MustCompile(`^(keychain:airlock-[a-z0-9-]{1,64}|env:AIRLOCK_[A-Z0-9_]{1,64})$`)

// propcredUnknownShapes and propcredWrongShapes wrap a quoted secret into the raw TOML value of an unknown key, or of
// a known key of each value kind with a TOML type the schema does not allow there.
var (
	propcredUnknownShapes = []string{"%s", "[%s]", "{ token = %s }", "[{ token = %s }]", "[1, %s]"}
	propcredWrongShapes   = map[gpValKind][]string{
		gpValString:  {"[%s]", "{ value = %s }", "[[%s]]"},
		gpValStrings: {"%s", "[[%s]]", "{ value = %s }", "[%s, 1]"},
		gpValInt:     {"%s", "[%s]", "{ value = %s }"},
	}
)

func propcredIsAlnum(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// propcredTokens returns, lowercased and without duplicates, secret itself and every propcredWindow-byte window of
// each run of ASCII letters and digits in secret.
func propcredTokens(secret string) []string {
	var out []string
	add := func(s string) {
		s = strings.ToLower(s)
		if s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	add(secret)
	for i := 0; i < len(secret); {
		if !propcredIsAlnum(secret[i]) {
			i++
			continue
		}
		j := i
		for j < len(secret) && propcredIsAlnum(secret[j]) {
			j++
		}
		for k := i; k+propcredWindow <= j; k++ {
			add(secret[k : k+propcredWindow])
		}
		i = j
	}
	return out
}

// propcredChain returns err and every error reachable from it through Unwrap() error and Unwrap() []error.
func propcredChain(err error) []error {
	var out []error
	var walk func(error)
	walk = func(e error) {
		if e == nil {
			return
		}
		out = append(out, e)
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, c := range u.Unwrap() {
				walk(c)
			}
		case interface{ Unwrap() error }:
			walk(u.Unwrap())
		}
	}
	walk(err)
	return out
}

// propcredLeak looks for the tokens of each secret in the text of every error in err's chain, ignoring ASCII case.
// Tokens that clean holds (in any case) are skipped and counted as ambiguous. It returns a description of the first
// leak, or "", and how many tokens it checked and skipped.
func propcredLeak(err error, clean []byte, secrets ...string) (leak string, checked, ambiguous int) {
	lowClean := strings.ToLower(string(clean))
	chain := propcredChain(err)
	texts := make([]string, len(chain))
	for i, e := range chain {
		texts[i] = strings.ToLower(e.Error())
	}
	for _, s := range secrets {
		for _, tok := range propcredTokens(s) {
			if strings.Contains(lowClean, tok) {
				ambiguous++
				continue
			}
			checked++
			for i, txt := range texts {
				if strings.Contains(txt, tok) {
					return fmt.Sprintf("error %d of %d in the chain (%T) contains %q", i+1, len(texts), chain[i], tok),
						checked, ambiguous
				}
			}
		}
	}
	return "", checked, ambiguous
}

// propcredRejected parses doc and fails t unless Parse returns an error wrapping ErrInvalidPermit and the zero
// Permit.
func propcredRejected(t gpFatalfer, what string, doc []byte) error {
	p, err := Parse(doc)
	if err == nil {
		t.Fatalf("%s: Parse accepted the document\n--- document ---\n%s--- end ---", what, doc)
	}
	if !errors.Is(err, ErrInvalidPermit) {
		t.Fatalf("%s: errors.Is(err, ErrInvalidPermit) = false for %q\n--- document ---\n%s--- end ---", what, err, doc)
	}
	if !p.Equal(Permit{}) || !reflect.DeepEqual(p, Permit{}) {
		t.Fatalf("%s: Parse returned a non-zero Permit with error %q", what, err)
	}
	return err
}

// propcredReplace returns a copy of m in which the credential field holding old holds repl instead, and that
// field's name as Parse reports it. ok is false if no credential field holds old.
func propcredReplace(m gpDoc, old, repl string) (c gpDoc, field string, ok bool) {
	c = m.clone()
	hit := func(p **string) bool {
		if *p == nil || **p != old {
			return false
		}
		*p = gpPtr(repl)
		return true
	}
	for i := range c.Registries {
		if hit(&c.Registries[i].Credential) {
			return c, propcredCredFields[0], true
		}
	}
	for i := range c.Providers {
		if hit(&c.Providers[i].Credential) {
			return c, propcredCredFields[1], true
		}
	}
	for i := range c.MCP {
		if hit(&c.MCP[i].Credential) {
			return c, propcredCredFields[2], true
		}
	}
	return m, "", false
}

// propcredDrawToken draws a secret-like run of 20 to 40 letters and digits with at least one upper-case and one
// lower-case letter, so neither Credential_Reference form accepts it behind either prefix.
func propcredDrawToken(t *rapid.T) string {
	return rapid.StringMatching(`[A-Z][a-z][A-Za-z0-9]{18,38}`).Draw(t, "token")
}

// propcredDrawEdgeValue draws a bad value of a kind Requirement 3.13 names that gpBadCredentialForms does not: empty,
// a bare or partial prefix, a raw secret-like token, or such a token behind a prefix it does not fit.
func propcredDrawEdgeValue(t *rapid.T) string {
	tok := propcredDrawToken(t)
	return rapid.SampledFrom([]string{
		"", "keychain:", "env:", "keychain:airlock-", "env:AIRLOCK_",
		tok, "keychain:airlock-" + tok, "env:AIRLOCK_" + tok, "keychain:" + tok, "env:" + tok,
	}).Draw(t, "edgeValue")
}

// propcredDrawSecret draws a value to hide under an unknown key or a wrong-typed value: a gpDrawBadCredential value
// (with its marker) or a secret-like token.
func propcredDrawSecret(t *rapid.T) string {
	if rapid.Bool().Draw(t, "sharedSecret?") {
		return gpDrawBadCredential(t)
	}
	return propcredDrawToken(t)
}

// propcredNeedsBasic reports whether s holds a quote, a backslash or a control character, so only a TOML basic
// string can hold it.
func propcredNeedsBasic(s string) bool {
	return strings.ContainsFunc(s, func(r rune) bool { return r == '\'' || r == '"' || r == '\\' || r < 0x20 || r == 0x7f })
}

// propcredQuoteAs renders s as a TOML basic (style 0), literal (1), multi-line basic (2) or multi-line literal
// (any other style) string. A secret that propcredNeedsBasic is always a basic string.
func propcredQuoteAs(s string, style int) string {
	if propcredNeedsBasic(s) {
		return gpBasicString(s)
	}
	switch style {
	case 0:
		return gpBasicString(s)
	case 1:
		return "'" + s + "'"
	case 2:
		return `"""` + s + `"""`
	default:
		return "'''" + s + "'''"
	}
}

// propcredQuote draws a style and renders s with propcredQuoteAs. It draws nothing for a secret that
// propcredNeedsBasic.
func propcredQuote(t *rapid.T, s string) string {
	if propcredNeedsBasic(s) {
		return gpBasicString(s)
	}
	return propcredQuoteAs(s, rapid.IntRange(0, 3).Draw(t, "quoteStyle"))
}

// propcredSpliceUnknown adds an unknown key (from gpUnknownKeys) holding secret, in a drawn shape, at a drawn
// position of a drawn table of d.
func propcredSpliceUnknown(t *rapid.T, d gpDoc, secret string) ([]byte, gpTableKind) {
	ts := d.tables()
	i := rapid.IntRange(0, len(ts)-1).Draw(t, "unknownTable")
	key := rapid.SampledFrom(gpUnknownKeys).Draw(t, "unknownKey")
	raw := fmt.Sprintf(rapid.SampledFrom(propcredUnknownShapes).Draw(t, "unknownShape"), propcredQuote(t, secret))
	at := rapid.IntRange(0, len(ts[i].KVs)).Draw(t, "unknownAt")
	ts[i].KVs = slices.Insert(ts[i].KVs, at, gpKV{Key: key, Raw: raw})
	return gpRender(ts), ts[i].Kind
}

// propcredSpliceWrongType replaces the value of a drawn key of d with a wrong-typed value holding secret. With
// credOnly it draws among the credential keys and fails t if d has none; otherwise it draws a table that writes keys,
// then a key in it, adding package_outputs first if d writes no key.
func propcredSpliceWrongType(t *rapid.T, d gpDoc, secret string, credOnly bool) ([]byte, gpTableKind) {
	ts := d.tables()
	var ti, ki int
	if credOnly {
		var cands [][2]int
		for i, tb := range ts {
			for j, kv := range tb.KVs {
				if kv.Key == "credential" {
					cands = append(cands, [2]int{i, j})
				}
			}
		}
		if len(cands) == 0 {
			t.Fatalf("propcredSpliceWrongType: the document writes no credential key")
		}
		c := rapid.SampledFrom(cands).Draw(t, "wrongCredKey")
		ti, ki = c[0], c[1]
	} else {
		var tables []int
		for i, tb := range ts {
			if len(tb.KVs) > 0 {
				tables = append(tables, i)
			}
		}
		if len(tables) == 0 {
			d = d.clone()
			d.PackageOutputs = []string{"vendor"}
			ts = d.tables()
			tables = []int{0}
		}
		ti = rapid.SampledFrom(tables).Draw(t, "wrongTable")
		ki = rapid.IntRange(0, len(ts[ti].KVs)-1).Draw(t, "wrongKey")
	}
	kv := &ts[ti].KVs[ki]
	kv.Raw = fmt.Sprintf(rapid.SampledFrom(propcredWrongShapes[kv.Kind]).Draw(t, "wrongShape"), propcredQuote(t, secret))
	return gpRender(ts), ts[ti].Kind
}

// propcredSweepSecrets are the fixed secrets the sweep hides. Each is built at run time, so no source line holds a
// key-shaped literal. The first is a secret-like token, the second a bad Credential_Reference, and the third a bad
// value that only a basic string can hold (a control character and a non-ASCII rune).
var propcredSweepSecrets = []string{
	"Zq" + strings.Repeat("k3M9p", 5),
	"keychain:airlock-" + strings.Repeat("m4n8x", 4) + "_",
	"env:AIRLOCK_" + strings.ToUpper(strings.Repeat("v2b6h", 3)) + "\n\u00e9",
}

// propcredSweepModel is a fixed document that Parse accepts and that holds every table kind, each with at least one
// key: a registry with a route, a provider and an MCP server with credentials, and a phase with both limits set.
func propcredSweepModel() gpDoc {
	var lim gpLimits
	for f := range numLimitFields {
		lim[f] = gpPtr(limitTable[f].max)
	}
	return gpDoc{
		PackageOutputs: []string{"vendor"},
		EgressHeader:   true,
		ConnectHosts:   []string{"hosts.example.com"},
		Agents:         []string{"claude"},
		Registries: []gpRegistry{{
			Name: "npm", Credential: gpPtr(propcredValidRef),
			Routes: []gpRoute{{Prefix: "/pkg/npm/", Upstream: gpURL{Host: "registry.example.com", Path: "/"}}},
		}},
		Providers: []gpProvider{{
			Name: "anthropic", Prefix: "/provider/anthropic/", Upstream: gpURL{Host: "api.example.com", Path: "/"},
			AuthHeader: "x-api-key", Credential: gpPtr(propcredValidRef),
		}},
		MCP: []gpMCP{{
			Name: "docs", URL: gpURL{Host: "mcp.example.com", Path: "/"}, Tools: []string{"search"},
			Credential: gpPtr(propcredValidRef),
		}},
		Phases: []gpPhase{{Name: namePkgInstall, Writable: []string{"node_modules/**"}, Limits: &lim}},
	}
}

// propcredSweep is the deterministic half of Property 9. On propcredSweepModel it hides each of
// propcredSweepSecrets under an unknown key in every table (in every propcredUnknownShapes shape, at the start and at
// the end of the table) and as a wrong-typed value of every key (in every propcredWrongShapes shape), and fails t
// unless Parse rejects each document without echoing the secret. The random half draws one table per iteration, so a
// table kind that few generated documents hold (limits) can be missed by a whole run. The sweep reaches every kind
// on every run. It returns, per table kind, how many documents it checked for leaks.
func propcredSweep(t *testing.T) (unknown, wrong [numGPTableKinds]int) {
	t.Helper()
	model := propcredSweepModel()
	clean := model.render()
	gpMustParse(t, clean) // the document is valid but for the splice
	n := 0                // rotates the quote style and the unknown key, so every one is used
	check := func(what string, doc []byte, secret string, count *int) {
		t.Helper()
		err := propcredRejected(t, what, doc)
		leak, checked, _ := propcredLeak(err, clean, secret)
		if leak != "" {
			t.Fatalf("sweep: %s leaked: %s\nerror: %v\n--- document ---\n%s--- end ---", what, leak, err, doc)
		}
		if checked > 0 {
			*count++
		}
	}
	for _, secret := range propcredSweepSecrets {
		for i := range model.tables() {
			for _, shape := range propcredUnknownShapes {
				for _, atEnd := range []bool{false, true} {
					ts := model.tables() // fresh: the splice below changes the table in place
					raw := fmt.Sprintf(shape, propcredQuoteAs(secret, n%4))
					key := gpUnknownKeys[n%len(gpUnknownKeys)]
					n++
					at := 0
					if atEnd {
						at = len(ts[i].KVs)
					}
					ts[i].KVs = slices.Insert(ts[i].KVs, at, gpKV{Key: key, Raw: raw})
					check("secret under an unknown key in a "+ts[i].Kind.String()+" table", gpRender(ts), secret,
						&unknown[ts[i].Kind])
				}
			}
		}
		for i, tb := range model.tables() {
			for j, kv := range tb.KVs {
				for _, shape := range propcredWrongShapes[kv.Kind] {
					ts := model.tables()
					ts[i].KVs[j].Raw = fmt.Sprintf(shape, propcredQuoteAs(secret, n%4))
					n++
					check("wrong-typed secret in "+gpKeyPathOf(tb, kv.Key), gpRender(ts), secret, &wrong[tb.Kind])
				}
			}
		}
	}
	return unknown, wrong
}

// Feature: policy-and-capfs, Property 9: For any invalid Credential_Reference value placed in any credential field
// of an otherwise valid document, the error Parse returns names the credential field, and neither its text nor the
// text of any error reachable through errors.Unwrap contains the offending value.
//
// Each case also hides secret-like values under unknown keys and in wrong-typed values (in every table kind, and in
// credential keys), and runs gpSpliceUnknownKey and gpSpliceWrongType on the document holding the bad credential:
// none of those errors may echo a secret either. Every rejection must wrap ErrInvalidPermit and return the zero
// Permit.
//
// The random run draws one table per iteration, so a table kind that few generated documents hold, such as limits,
// is reached in only most runs. After it, propcredSweep splices fixed secrets into every table and key of a fixed
// document. Its counts join the random ones, so every table kind is reached on every run and the checks below that
// fail on zero cannot fail by chance.
//
// **Validates: Requirements 3.13**
func TestPropParseCredentialRedaction(t *testing.T) {
	var (
		credCases, credChecked       [3]int
		unknownChecked, wrongChecked [numGPTableKinds]int
		edgeChecked                  int
		wrongCredChecked             int
		sharedUnknownChecked         int
		sharedWrongChecked           int
		ambiguous                    int
	)
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")

		// A bad value in a registry, provider or MCP credential field.
		b := gpWithBadCredential(rt, g.Model)
		model, value, field := b.Model, b.Value, b.Field
		edge := rapid.IntRange(0, 2).Draw(rt, "edge?") == 0
		if edge {
			value = propcredDrawEdgeValue(rt)
			var f string
			var ok bool
			if model, f, ok = propcredReplace(b.Model, b.Value, value); !ok || f != b.Field {
				rt.Fatalf("no credential field holds the gpWithBadCredential value (found %q, want %q)", f, b.Field)
			}
		}
		if propcredRefRE.MatchString(value) {
			rt.Fatalf("test bug: drawn bad value %q is a valid Credential_Reference", value)
		}
		kind := slices.Index(propcredCredFields, field)
		if kind < 0 {
			rt.Fatalf("gpWithBadCredential named an unknown credential field %q", field)
		}
		clean, cleanField, ok := propcredReplace(model, value, propcredValidRef)
		if !ok || cleanField != field {
			rt.Fatalf("no credential field %s holds the bad value (found %q)", field, cleanField)
		}
		cleanDoc := clean.render()
		gpMustParse(rt, cleanDoc) // the document is valid but for the bad value
		doc := model.render()
		err := propcredRejected(rt, "bad credential in "+field, doc)
		if !strings.Contains(err.Error(), field) {
			rt.Fatalf("error %q does not name the credential field %s", err, field)
		}
		leak, checked, amb := propcredLeak(err, cleanDoc, value)
		if leak != "" {
			rt.Fatalf("bad value in %s leaked: %s\nerror: %v\n--- document ---\n%s--- end ---", field, leak, err, doc)
		}
		credCases[kind]++
		ambiguous += amb
		if checked > 0 {
			credChecked[kind]++
			if edge {
				edgeChecked++
			}
		}

		// A secret under an unknown key, in any table.
		secret := propcredDrawSecret(rt)
		udoc, utable := propcredSpliceUnknown(rt, g.Model, secret)
		err = propcredRejected(rt, "secret under an unknown key in a "+utable.String()+" table", udoc)
		if leak, checked, amb = propcredLeak(err, g.Doc, secret); leak != "" {
			rt.Fatalf("secret under an unknown key leaked: %s\nerror: %v\n--- document ---\n%s--- end ---", leak, err, udoc)
		}
		ambiguous += amb
		if checked > 0 {
			unknownChecked[utable]++
		}

		// A secret as a wrong-typed value of any key.
		secret = propcredDrawSecret(rt)
		wdoc, wtable := propcredSpliceWrongType(rt, g.Model, secret, false)
		err = propcredRejected(rt, "wrong-typed secret in a "+wtable.String()+" table", wdoc)
		if leak, checked, amb = propcredLeak(err, g.Doc, secret); leak != "" {
			rt.Fatalf("wrong-typed secret leaked: %s\nerror: %v\n--- document ---\n%s--- end ---", leak, err, wdoc)
		}
		ambiguous += amb
		if checked > 0 {
			wrongChecked[wtable]++
		}

		// A secret as a wrong-typed value of a credential key (clean has at least the restored one).
		secret = propcredDrawSecret(rt)
		cdoc, _ := propcredSpliceWrongType(rt, clean, secret, true)
		err = propcredRejected(rt, "wrong-typed secret in a credential key", cdoc)
		if leak, checked, amb = propcredLeak(err, cleanDoc, secret); leak != "" {
			rt.Fatalf("wrong-typed secret in a credential key leaked: %s\nerror: %v\n--- document ---\n%s--- end ---", leak, err, cdoc)
		}
		ambiguous += amb
		if checked > 0 {
			wrongCredChecked++
		}

		// The shared splices on the document that holds the bad credential: the schema error must not echo it.
		u := gpSpliceUnknownKey(rt, model)
		err = propcredRejected(rt, "unknown key "+u.KeyPath+" beside a bad credential", u.Doc)
		if leak, checked, amb = propcredLeak(err, cleanDoc, value); leak != "" {
			rt.Fatalf("bad credential leaked through an unknown-key error: %s\nerror: %v\n--- document ---\n%s--- end ---", leak, err, u.Doc)
		}
		ambiguous += amb
		if checked > 0 {
			sharedUnknownChecked++
		}
		w := gpSpliceWrongType(rt, model)
		err = propcredRejected(rt, "wrong type at "+w.KeyPath+" beside a bad credential", w.Doc)
		if leak, checked, amb = propcredLeak(err, cleanDoc, value); leak != "" {
			rt.Fatalf("bad credential leaked through a wrong-type error: %s\nerror: %v\n--- document ---\n%s--- end ---", leak, err, w.Doc)
		}
		ambiguous += amb
		if checked > 0 {
			sharedWrongChecked++
		}
	})
	if t.Failed() {
		return
	}
	randUnknown, randWrong := unknownChecked, wrongChecked // what the random run reached alone, for the log
	sweepUnknown, sweepWrong := propcredSweep(t)
	for k := range numGPTableKinds {
		unknownChecked[k] += sweepUnknown[k]
		wrongChecked[k] += sweepWrong[k]
	}
	for k, f := range propcredCredFields {
		if credChecked[k] == 0 {
			t.Errorf("no bad value in %s was checked for leaks (%d cases, all ambiguous)", f, credCases[k])
		}
	}
	if edgeChecked == 0 {
		t.Error("no edge-form bad value (raw token, or token behind a prefix it does not fit) was checked for leaks")
	}
	for k := range numGPTableKinds {
		if unknownChecked[k] == 0 {
			t.Errorf("no secret under an unknown key in a %v table was checked for leaks", k)
		}
		if wrongChecked[k] == 0 {
			t.Errorf("no wrong-typed secret in a %v table was checked for leaks", k)
		}
	}
	if wrongCredChecked == 0 {
		t.Error("no wrong-typed secret in a credential key was checked for leaks")
	}
	if sharedUnknownChecked == 0 || sharedWrongChecked == 0 {
		t.Errorf("shared splices beside a bad credential checked: unknown key %d, wrong type %d; want both > 0",
			sharedUnknownChecked, sharedWrongChecked)
	}
	t.Logf("credential cases (registry, provider, MCP): %v, checked %v, edge forms checked %d; unknown-key tables %v "+
		"(random run alone %v); wrong-type tables %v (random run alone %v); wrong-typed credential keys %d; "+
		"shared splices %d/%d; ambiguous tokens skipped %d",
		credCases, credChecked, edgeChecked, unknownChecked, randUnknown, wrongChecked, randWrong, wrongCredChecked,
		sharedUnknownChecked, sharedWrongChecked, ambiguous)
}

// propcredOpaque and propcredOpaqueMulti hide the text of the errors they wrap, so only a chain walk finds it.
type propcredOpaque struct{ inner error }

func (e propcredOpaque) Error() string { return "opaque" }
func (e propcredOpaque) Unwrap() error { return e.inner }

type propcredOpaqueMulti struct{ inner []error }

func (e propcredOpaqueMulti) Error() string   { return "opaque" }
func (e propcredOpaqueMulti) Unwrap() []error { return e.inner }

// TestPropcredLeakDetector checks that the leak check of Property 9 can fail: it finds a secret through both Unwrap
// forms, in another case and in part, and skips only tokens the clean document holds.
func TestPropcredLeakDetector(t *testing.T) {
	marker := strings.Repeat("q7w8e9r", 2) // 14 bytes, built so no literal looks like a key
	value := "keychain:airlock-" + marker + "_"
	cases := []struct {
		name  string
		err   error
		clean string
		leak  bool
	}{
		{"no echo", fmt.Errorf("%w: mcp.credential in entry 1 is not a valid Credential_Reference", ErrInvalidPermit), "", false},
		{"whole value", fmt.Errorf("%w: bad %s", ErrInvalidPermit, value), "", true},
		{"upper case", errors.New(strings.ToUpper(marker)), "", true},
		{"first 12 bytes", errors.New("x" + marker[:propcredWindow] + "x"), "", true},
		{"11 bytes", errors.New(marker[:propcredWindow-1]), "", false},
		{"behind Unwrap() error", fmt.Errorf("%w: x", propcredOpaque{errors.New(marker)}), "", true},
		{"behind Unwrap() []error", propcredOpaque{propcredOpaqueMulti{[]error{errors.New("a"), errors.New(marker)}}}, "", true},
		{"ambiguous", errors.New(marker), "name = \"" + strings.ToUpper(marker) + "\"", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			leak, _, amb := propcredLeak(tc.err, []byte(tc.clean), value)
			if (leak != "") != tc.leak {
				t.Errorf("propcredLeak = %q, want leak %v", leak, tc.leak)
			}
			if tc.name == "ambiguous" && amb == 0 {
				t.Error("a token the clean document holds was not counted as ambiguous")
			}
		})
	}
}
