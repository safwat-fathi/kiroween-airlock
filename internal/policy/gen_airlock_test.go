package policy

// Shared rapid generators for airlock.toml documents (Requirements 14.7, 14.8, 21.10).
//
//   - genAirlockBase draws a base Permit from genPermitDocAny and, two times in three per category, tops it up to
//     two to five registries, agents and providers, so selections are often proper, non-trivial subsets.
//   - genAirlockAccepted(base) draws a document Narrow must accept, with a gaSelection describing it: each of
//     registries, agents and providers is absent (keep all), an empty list (keep none), a proper subset, or every
//     base name, in any order. Documents vary key order, string style (basic, literal, multi-line basic, multi-line
//     literal, basic with a \u or \U escape), quoted keys, single-line and multi-line arrays, trailing commas,
//     comments, blank lines, CRLF line ends, and include empty, comment-only and exactly 65,536-byte documents.
//   - genAirlockRejected(base) draws a document Narrow must reject with ErrInvalidAirlockToml, one fault each: a name
//     not in the base (including near misses and names from another category), a case variant of a base name, a
//     repeated name, an unknown key (bare, dotted, table, inline table, array of tables), a case variant of a key
//     such as `Registries`, a value of the wrong TOML type, or a document over 65,536 bytes.
//
// Use the descriptor rather than re-deriving the expected result:
//
//	b := genAirlockBase().Draw(t, "base")
//	a := genAirlockAccepted(b.Permit).Draw(t, "airlock")
//	n, err := Narrow(b.Permit, a.Doc)
//	... gaBaseNames(n, gaRegistries) must equal a.Sel.Kept(b.Permit, gaRegistries) ...
//
// gaCounts records what a run reached, so a property can fail when a shape it depends on never occurred.

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// gaCategory is one selectable airlock.toml category.
type gaCategory int

const (
	gaRegistries gaCategory = iota
	gaAgents
	gaProviders

	numGACategories

	gaNoCategory gaCategory = -1 // a rejected document whose fault is not tied to a category
)

var gaCategoryKeys = [numGACategories]string{"registries", "agents", "providers"}

func (c gaCategory) String() string {
	if c < 0 || c >= numGACategories {
		return "no-category"
	}
	return gaCategoryKeys[c]
}

// gaBaseNames returns the names of p's entries in category c, in Permit order.
func gaBaseNames(p Permit, c gaCategory) []string {
	switch c {
	case gaRegistries:
		out := make([]string, len(p.registries))
		for i, r := range p.registries {
			out[i] = r.name
		}
		return out
	case gaAgents:
		return slices.Clone(p.agents)
	case gaProviders:
		out := make([]string, len(p.providers))
		for i, pr := range p.providers {
			out[i] = pr.Provider
		}
		return out
	default:
		panic("gaBaseNames: invalid category " + c.String())
	}
}

// gaSelection describes what an accepted document selects. For each category, Present false means the key is
// absent; otherwise Names lists the names in document order (an empty, non-nil slice for an empty list).
type gaSelection struct {
	Present [numGACategories]bool
	Names   [numGACategories][]string
}

// Kept returns the base names Narrow keeps in category c, in base order.
func (s gaSelection) Kept(base Permit, c gaCategory) []string {
	b := gaBaseNames(base, c)
	if !s.Present[c] {
		return b
	}
	return slices.DeleteFunc(b, func(n string) bool { return !slices.Contains(s.Names[c], n) })
}

// Dropped returns the base names Narrow leaves out of category c, in base order.
func (s gaSelection) Dropped(base Permit, c gaCategory) []string {
	if !s.Present[c] {
		return nil
	}
	return slices.DeleteFunc(gaBaseNames(base, c), func(n string) bool { return slices.Contains(s.Names[c], n) })
}

// gaSelKind classifies one category of an accepted document.
type gaSelKind int

const (
	gaSelAbsent  gaSelKind = iota // key absent: keep every base entry
	gaSelEmpty                    // empty list: keep none
	gaSelPartial                  // a non-empty proper subset of the base names
	gaSelAll                      // every base name (the base is non-empty)

	numGASelKinds
)

var gaSelKindNames = [numGASelKinds]string{"absent", "empty list", "proper subset", "every name"}

func (k gaSelKind) String() string {
	if k < 0 || k >= numGASelKinds {
		return "invalid-selection"
	}
	return gaSelKindNames[k]
}

// gaShape is a way an accepted document can be written.
type gaShape int

const (
	gaShapeKeyOrder       gaShape = iota // categories not in the order registries, agents, providers
	gaShapeNameOrder                     // a list of two or more names not in base order
	gaShapeBasic                         // a "basic" string
	gaShapeLiteral                       // a 'literal' string
	gaShapeMLBasic                       // a """multi-line basic""" string
	gaShapeMLLiteral                     // a '''multi-line literal''' string
	gaShapeEscaped                       // a basic string with a \u or \U escape
	gaShapeQuotedKey                     // a category key written quoted
	gaShapeMultilineArray                // an array over several lines
	gaShapeTrailingComma                 // an array with a trailing comma
	gaShapeComment                       // a TOML comment
	gaShapeCRLF                          // CRLF line ends
	gaShapeEmptyDoc                      // a zero-byte document
	gaShapeBlankDoc                      // a non-empty document with no keys (whitespace and comments only)
	gaShapeAtSizeLimit                   // a document of exactly 65,536 bytes

	numGAShapes
)

var gaShapeNames = [numGAShapes]string{
	gaShapeKeyOrder:       "reordered keys",
	gaShapeNameOrder:      "names out of base order",
	gaShapeBasic:          "basic string",
	gaShapeLiteral:        "literal string",
	gaShapeMLBasic:        "multi-line basic string",
	gaShapeMLLiteral:      "multi-line literal string",
	gaShapeEscaped:        "escaped basic string",
	gaShapeQuotedKey:      "quoted key",
	gaShapeMultilineArray: "multi-line array",
	gaShapeTrailingComma:  "trailing comma",
	gaShapeComment:        "comment",
	gaShapeCRLF:           "CRLF line ends",
	gaShapeEmptyDoc:       "empty document",
	gaShapeBlankDoc:       "whitespace and comment-only document",
	gaShapeAtSizeLimit:    "document of exactly 65,536 bytes",
}

func (s gaShape) String() string {
	if s < 0 || s >= numGAShapes {
		return "invalid-shape"
	}
	return gaShapeNames[s]
}

type gaShapeSet [numGAShapes]bool

func (s *gaShapeSet) set(f gaShape) { s[f] = true }

// gaRejectKind is the one fault of a rejected document.
type gaRejectKind int

const (
	gaRejUnknownName gaRejectKind = iota // a name not in the base category (byte for byte)
	gaRejCaseName                        // a case variant of a base name, ASCII or Unicode (K, ſ)
	gaRejDuplicate                       // a base name listed twice in one category
	gaRejUnknownKey                      // a key the schema does not define
	gaRejCaseKey                         // a case variant of a category key, such as Registries
	gaRejWrongType                       // a category key with a value that is not an array of strings
	gaRejOversize                        // an otherwise accepted document over 65,536 bytes

	numGARejectKinds
)

var gaRejectKindNames = [numGARejectKinds]string{
	"unknown name", "case-variant name", "duplicate name", "unknown key", "case-variant key", "wrong type", "oversize",
}

func (k gaRejectKind) String() string {
	if k < 0 || k >= numGARejectKinds {
		return "invalid-reject-kind"
	}
	return gaRejectKindNames[k]
}

// gaBase is a base Permit and the permit document it was parsed from.
type gaBase struct {
	Doc    []byte
	Model  gpDoc
	Permit Permit
}

// gaAccepted is an airlock.toml document Narrow must accept, and what it selects.
type gaAccepted struct {
	Doc    []byte
	Sel    gaSelection
	Kinds  [numGACategories]gaSelKind
	Shapes gaShapeSet
}

// gaRejected is an airlock.toml document Narrow must reject, and its fault.
type gaRejected struct {
	Doc      []byte
	Kind     gaRejectKind
	Category gaCategory // the category of a name fault, a case-variant key or a wrong type; else gaNoCategory
	Entry    string     // name faults: the offending name, as Narrow echoes it
	KeyPath  string     // key faults (unknown, case-variant, wrong type): the Key_Path Narrow names
}

// ErrorMention returns the strings Narrow's error must contain for r: the category and quoted entry for a name
// fault, the quoted Key_Path for a key fault, and nothing for an oversize document.
func (r gaRejected) ErrorMention() []string {
	switch r.Kind {
	case gaRejUnknownName, gaRejCaseName, gaRejDuplicate:
		return []string{r.Category.String() + ": ", `"` + r.Entry + `"`}
	case gaRejUnknownKey, gaRejCaseKey, gaRejWrongType:
		return []string{`"` + r.KeyPath + `"`}
	default:
		return nil
	}
}

// Base Permits.

// genAirlockBase generates base Permits that often have several entries per category.
func genAirlockBase() *rapid.Generator[gaBase] {
	return rapid.Custom(func(t *rapid.T) gaBase {
		m := genPermitDocAny().Draw(t, "permit").Model.clone()
		gaTopUp(t, &m)
		g := gpBuild(m)
		return gaBase{Doc: g.Doc, Model: g.Model, Permit: gpMustParse(t, g.Doc)}
	})
}

// gaNewName draws an entry name not in used.
func gaNewName(t *rapid.T, used []string) string {
	if n := gpDrawName(t); !slices.Contains(used, n) {
		return n
	}
	return gpFreshName(used)
}

// gaTopUp adds entries to d so that, two times in three per category, it has two to five of them.
func gaTopUp(t *rapid.T, d *gpDoc) {
	target := func(label string) int {
		if rapid.IntRange(0, 2).Draw(t, label+"TopUp?") == 0 {
			return 0
		}
		return rapid.IntRange(2, 5).Draw(t, label+"Target")
	}
	for n := target("registries"); len(d.Registries) < n; {
		name := gaNewName(t, gpEntryNames(d.Registries, func(r gpRegistry) string { return r.Name }))
		d.Registries = append(d.Registries, gpRegistry{Name: name, Credential: gpDrawOptCredential(t),
			Routes: []gpRoute{{Prefix: "/pkg/" + name + "/", Upstream: gpDrawURL(t, gpDrawHost(t), false)}}})
	}
	for n := target("agents"); len(d.Agents) < n; {
		d.Agents = append(d.Agents, gaNewName(t, d.Agents))
	}
	for n := target("providers"); len(d.Providers) < n; {
		name := gaNewName(t, gpEntryNames(d.Providers, func(p gpProvider) string { return p.Name }))
		d.Providers = append(d.Providers, gpProvider{Name: name, Prefix: "/provider/" + name + "/",
			Upstream:   gpDrawURL(t, gpDrawHost(t), false),
			AuthHeader: rapid.SampledFrom(gpAuthHeaders).Draw(t, "authHeader"),
			Credential: gpPtr(gpDrawCredential(t))})
	}
}

// Rendering.

// gaStyle is how one document is written. shapes collects what was actually written.
type gaStyle struct {
	nl         string
	strMode    int // 0 basic, 1 literal, 2 drawn per string
	comments   bool
	quotedKeys bool
	shapes     *gaShapeSet
}

func gaDrawStyle(t *rapid.T, shapes *gaShapeSet) gaStyle {
	st := gaStyle{nl: "\n", shapes: shapes}
	if rapid.IntRange(0, 3).Draw(t, "crlf?") == 0 {
		st.nl = "\r\n"
		shapes.set(gaShapeCRLF)
	}
	st.strMode = min(rapid.IntRange(0, 3).Draw(t, "strMode"), 2) // drawn per string half the time
	st.comments = rapid.Bool().Draw(t, "comments?")
	st.quotedKeys = rapid.Bool().Draw(t, "quotedKeys?")
	return st
}

var (
	gaComments = []string{"#", "# keep", "#\tnote", "# ünïcode — fine", `# registries = ["evil"]`, "## x = 1"}
	gaSpaces   = []string{"", " ", "  ", "\t"}
)

func (st gaStyle) comment(t *rapid.T) string {
	st.shapes.set(gaShapeComment)
	return rapid.SampledFrom(gaComments).Draw(t, "comment")
}

// gaStr renders s as a TOML string. A string a literal or multi-line form cannot hold exactly is written basic.
func gaStr(t *rapid.T, st gaStyle, s string) string {
	plain := s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return r == '\'' || r == '"' || r == '\\' || r < 0x20 || r == 0x7f
	})
	mode := 0
	if plain {
		mode = st.strMode
		if mode == 2 {
			mode = rapid.IntRange(0, 4).Draw(t, "strStyle")
		}
	}
	switch mode {
	case 1:
		st.shapes.set(gaShapeLiteral)
		return "'" + s + "'"
	case 2:
		st.shapes.set(gaShapeMLBasic)
		return `"""` + s + `"""`
	case 3:
		st.shapes.set(gaShapeMLLiteral)
		return "'''" + s + "'''"
	case 4:
		st.shapes.set(gaShapeEscaped)
		rs := []rune(s)
		i := rapid.IntRange(0, len(rs)-1).Draw(t, "escapeAt")
		esc := fmt.Sprintf(`\U%08X`, rs[i])
		if rs[i] <= 0xFFFF && rapid.Bool().Draw(t, "shortEscape") {
			esc = fmt.Sprintf(`\u%04X`, rs[i])
		}
		return `"` + string(rs[:i]) + esc + string(rs[i+1:]) + `"`
	default:
		st.shapes.set(gaShapeBasic)
		return gpBasicString(s)
	}
}

// gaArray renders names as a TOML array of strings.
func gaArray(t *rapid.T, st gaStyle, names []string) string {
	if len(names) == 0 {
		forms := []string{"[]", "[ ]", "[\t]", "[" + st.nl + "]"}
		if st.comments {
			forms = append(forms, "[ "+st.comment(t)+st.nl+"]")
		}
		return rapid.SampledFrom(forms).Draw(t, "emptyArray")
	}
	elems := make([]string, len(names))
	for i, n := range names {
		elems[i] = gaStr(t, st, n)
	}
	trailing := rapid.Bool().Draw(t, "trailingComma?")
	if trailing {
		st.shapes.set(gaShapeTrailingComma)
	}
	if !rapid.Bool().Draw(t, "multilineArray?") {
		s := "[" + rapid.SampledFrom(gaSpaces).Draw(t, "arrayPad") +
			strings.Join(elems, rapid.SampledFrom([]string{", ", ",", " , ", ",\t"}).Draw(t, "sep"))
		if trailing {
			s += ","
		}
		return s + "]"
	}
	st.shapes.set(gaShapeMultilineArray)
	var b strings.Builder
	b.WriteString("[" + st.nl)
	for i, e := range elems {
		b.WriteString(rapid.SampledFrom([]string{"", "  ", "\t"}).Draw(t, "indent"))
		b.WriteString(e)
		if i < len(elems)-1 || trailing {
			b.WriteByte(',')
		}
		if st.comments && rapid.Bool().Draw(t, "elemComment?") {
			b.WriteString(" " + st.comment(t))
		}
		b.WriteString(st.nl)
	}
	b.WriteString("]")
	return b.String()
}

// gaKey renders a key, quoted when the style asks for it or the key is not bare.
func gaKey(t *rapid.T, st gaStyle, k string) string {
	if st.quotedKeys && rapid.Bool().Draw(t, "quoteKey?") {
		st.shapes.set(gaShapeQuotedKey)
		if !strings.ContainsFunc(k, func(r rune) bool { return r == '\'' || r < 0x20 || r == 0x7f }) &&
			rapid.Bool().Draw(t, "literalKey?") {
			return "'" + k + "'"
		}
		return gpBasicString(k)
	}
	return gpKey(k)
}

// gaEntry is one root key-value line: the rendered key and value.
type gaEntry struct {
	Key, Raw string
}

// gaRender writes entries as root key-value lines, then the trailer lines (tables), with the style's comments,
// blank lines and whitespace. With no entries, no trailer and no comments it writes nothing or whitespace only.
func gaRender(t *rapid.T, st gaStyle, entries []gaEntry, trailer []string) []byte {
	nl := st.nl
	if len(entries) == 0 && len(trailer) == 0 && !st.comments {
		return []byte(rapid.SampledFrom([]string{"", "", nl, "  " + nl, "\t", nl + nl}).Draw(t, "blankDoc"))
	}
	var b strings.Builder
	if st.comments && rapid.Bool().Draw(t, "headComment?") {
		b.WriteString(st.comment(t) + nl)
	}
	for _, e := range entries {
		if rapid.IntRange(0, 3).Draw(t, "blankLine?") == 0 {
			b.WriteString(nl)
		}
		if st.comments && rapid.Bool().Draw(t, "lineComment?") {
			b.WriteString(st.comment(t) + nl)
		}
		b.WriteString(rapid.SampledFrom([]string{"", "", " ", "\t"}).Draw(t, "indent"))
		b.WriteString(e.Key)
		b.WriteString(rapid.SampledFrom(gaSpaces).Draw(t, "preEq") + "=" + rapid.SampledFrom(gaSpaces[1:]).Draw(t, "postEq"))
		b.WriteString(e.Raw)
		if st.comments && rapid.Bool().Draw(t, "trailComment?") {
			b.WriteString(rapid.SampledFrom(gaSpaces[1:]).Draw(t, "preComment") + st.comment(t))
		}
		b.WriteString(rapid.SampledFrom([]string{"", "", " ", "\t"}).Draw(t, "lineTail") + nl)
	}
	for _, line := range trailer {
		b.WriteString(line + nl)
	}
	if st.comments && rapid.Bool().Draw(t, "tailComment?") {
		b.WriteString(nl + st.comment(t))
		if rapid.Bool().Draw(t, "tailNewline?") {
			b.WriteString(nl)
		}
	}
	if b.Len() == 0 {
		// Only possible with comments drawn but none written.
		b.WriteString(st.comment(t))
	}
	return []byte(b.String())
}

// gaPadTo returns doc followed by a comment line that makes it exactly size bytes.
func gaPadTo(doc []byte, nl string, size int) []byte {
	b := slices.Clone(doc)
	if len(b) > 0 && !bytes.HasSuffix(b, []byte("\n")) {
		b = append(b, nl...)
	}
	n := size - len(b) - 1 - len(nl)
	if n < 0 {
		panic(fmt.Sprintf("gaPadTo: document of %d bytes does not fit in %d", len(doc), size))
	}
	b = append(b, '#')
	b = append(b, bytes.Repeat([]byte("x"), n)...)
	return append(b, nl...)
}

// Selections.

// gaDrawSelection draws, per category, absent, an empty list, a subset or every base name, each list in base order
// or shuffled.
func gaDrawSelection(t *rapid.T, base Permit) gaSelection {
	var s gaSelection
	for c := range numGACategories {
		b := gaBaseNames(base, c)
		var list []string
		switch rapid.IntRange(0, 3).Draw(t, c.String()+"Sel") {
		case 0:
			continue
		case 1:
			list = []string{}
		case 2:
			list = []string{}
			for _, n := range b {
				if rapid.Bool().Draw(t, "keep?") {
					list = append(list, n)
				}
			}
		default:
			list = b
		}
		if len(list) > 1 && rapid.Bool().Draw(t, "shuffle?") {
			list = rapid.Permutation(list).Draw(t, c.String()+"Order")
		}
		s.Present[c], s.Names[c] = true, list
	}
	return s
}

// gaDrawOrder draws the order in which categories are written.
func gaDrawOrder(t *rapid.T) []gaCategory {
	order := []gaCategory{gaRegistries, gaAgents, gaProviders}
	if rapid.Bool().Draw(t, "reorderKeys?") {
		order = rapid.Permutation(order).Draw(t, "keyOrder")
	}
	return order
}

func gaEntries(t *rapid.T, st gaStyle, s gaSelection, order []gaCategory, keys [numGACategories]string) []gaEntry {
	var out []gaEntry
	for _, c := range order {
		if s.Present[c] {
			out = append(out, gaEntry{Key: gaKey(t, st, keys[c]), Raw: gaArray(t, st, s.Names[c])})
		}
	}
	return out
}

// Accepted documents.

// genAirlockAccepted generates airlock.toml documents Narrow accepts for base.
func genAirlockAccepted(base Permit) *rapid.Generator[gaAccepted] {
	return rapid.Custom(func(t *rapid.T) gaAccepted { return gaDrawAccepted(t, base) })
}

func gaDrawAccepted(t *rapid.T, base Permit) gaAccepted {
	var a gaAccepted
	st := gaDrawStyle(t, &a.Shapes)
	// One document in ten is empty and one in ten has no keys; by chance alone both would be rare.
	docKind := rapid.IntRange(0, 9).Draw(t, "docKind")
	if docKind > 1 {
		a.Sel = gaDrawSelection(t, base)
	}
	order := gaDrawOrder(t)
	entries := gaEntries(t, st, a.Sel, order, gaCategoryKeys)
	a.Doc = gaRender(t, st, entries, nil)
	if docKind == 0 {
		a.Doc = []byte{}
	} else if rapid.IntRange(0, 9).Draw(t, "atSizeLimit?") == 0 {
		a.Doc = gaPadTo(a.Doc, st.nl, maxAirlockTomlBytes)
		a.Shapes.set(gaShapeAtSizeLimit)
		a.Shapes.set(gaShapeComment)
	}

	var written []gaCategory
	for _, c := range order {
		if a.Sel.Present[c] {
			written = append(written, c)
		}
	}
	if !slices.IsSorted(written) {
		a.Shapes.set(gaShapeKeyOrder)
	}
	for c := range numGACategories {
		b := gaBaseNames(base, c)
		names := a.Sel.Names[c]
		switch {
		case !a.Sel.Present[c]:
			a.Kinds[c] = gaSelAbsent
		case len(names) == 0:
			a.Kinds[c] = gaSelEmpty
		case len(names) == len(b):
			a.Kinds[c] = gaSelAll
		default:
			a.Kinds[c] = gaSelPartial
		}
		if !slices.IsSortedFunc(names, func(x, y string) int { return slices.Index(b, x) - slices.Index(b, y) }) {
			a.Shapes.set(gaShapeNameOrder)
		}
	}
	switch {
	case len(a.Doc) == 0:
		a.Shapes.set(gaShapeEmptyDoc)
	case len(entries) == 0:
		a.Shapes.set(gaShapeBlankDoc)
	}
	return a
}

// Rejected documents.

// genAirlockRejected generates airlock.toml documents Narrow rejects for base, each with one fault.
func genAirlockRejected(base Permit) *rapid.Generator[gaRejected] {
	return rapid.Custom(func(t *rapid.T) gaRejected { return gaDrawRejected(t, base) })
}

// gaFullwidth replaces the first ASCII lowercase letter of n with its fullwidth form, or returns "".
func gaFullwidth(n string) string {
	i := strings.IndexFunc(n, func(r rune) bool { return r >= 'a' && r <= 'z' })
	if i < 0 {
		return ""
	}
	return n[:i] + string(rune(0xFF41+int(n[i]-'a'))) + n[i+1:]
}

// gaCaseVariants returns case variants of n that are not n: all upper, first letter upper, and the Unicode letters
// K (Kelvin sign) and ſ (long s), which fold to k and s.
func gaCaseVariants(n string) []string {
	var out []string
	if u := strings.ToUpper(n); u != n {
		out = append(out, u)
		i := strings.IndexFunc(n, func(r rune) bool { return r >= 'a' && r <= 'z' })
		if first := n[:i] + strings.ToUpper(n[i:i+1]) + n[i+1:]; first != u {
			out = append(out, first)
		}
	}
	if strings.Contains(n, "k") {
		out = append(out, strings.Replace(n, "k", "\u212A", 1))
	}
	if strings.Contains(n, "s") {
		out = append(out, strings.Replace(n, "s", "\u017F", 1))
	}
	return out
}

// gaDrawUnknownName draws a name that is not byte-for-byte a base name of c: a name of another category, a pool
// name, a near miss of a base name (padded, truncated, extended, fullwidth), the empty string or a fresh name.
func gaDrawUnknownName(t *rapid.T, base Permit, c gaCategory) string {
	b := gaBaseNames(base, c)
	var cands []string
	for o := range numGACategories {
		if o != c {
			cands = append(cands, gaBaseNames(base, o)...)
		}
	}
	cands = append(cands, gpNamePool...)
	for _, n := range b {
		cands = append(cands, " "+n, n+" ", n+"\t", n+"-", "\n"+n, gaFullwidth(n))
		if len(n) > 1 {
			cands = append(cands, n[:len(n)-1])
		}
	}
	cands = append(cands, "", gpFreshName(b))
	cands = slices.DeleteFunc(cands, func(n string) bool { return slices.Contains(b, n) })
	return rapid.SampledFrom(cands).Draw(t, "unknownName")
}

func gaInsert(t *rapid.T, list []string, n string) []string {
	return slices.Insert(slices.Clone(list), rapid.IntRange(0, len(list)).Draw(t, "insertAt"), n)
}

var (
	gaUnknownKeys = []string{"registry", "agent", "provider", "mcp", "connect_hosts", "package_outputs", "phases",
		"egress", "limits", "writable", "x-extra", "registries_", "Ünknown key"}
	gaUnknownSubs = []string{"agents", "registries", "name", "x"}
	gaUnknownRaws = []string{"1", `"x"`, "true", "[]", `["npm"]`, "1.5"}
)

func gaDrawRejected(t *rapid.T, base Permit) gaRejected {
	var shapes gaShapeSet
	st := gaDrawStyle(t, &shapes)
	sel := gaDrawSelection(t, base)
	order := gaDrawOrder(t)
	keys := gaCategoryKeys

	var caseCands, dupCands []gaCategory
	for c := range numGACategories {
		b := gaBaseNames(base, c)
		if len(b) > 0 {
			dupCands = append(dupCands, c)
		}
		if slices.ContainsFunc(b, func(n string) bool { return len(gaCaseVariants(n)) > 0 }) {
			caseCands = append(caseCands, c)
		}
	}
	kind := gaRejectKind(rapid.IntRange(0, int(numGARejectKinds)-1).Draw(t, "rejectKind"))
	if kind == gaRejCaseName && len(caseCands) == 0 || kind == gaRejDuplicate && len(dupCands) == 0 {
		kind = gaRejUnknownName
	}
	r := gaRejected{Kind: kind, Category: gaNoCategory}
	list := func(c gaCategory) []string {
		sel.Present[c] = true
		return gpNonNil(sel.Names[c])
	}

	var extra []gaEntry
	var trailer []string
	switch kind {
	case gaRejUnknownName:
		c := gaCategory(rapid.IntRange(0, int(numGACategories)-1).Draw(t, "category"))
		r.Category, r.Entry = c, gaDrawUnknownName(t, base, c)
		sel.Names[c] = gaInsert(t, list(c), r.Entry)
	case gaRejCaseName:
		c := rapid.SampledFrom(caseCands).Draw(t, "category")
		names := slices.DeleteFunc(gaBaseNames(base, c), func(n string) bool { return len(gaCaseVariants(n)) == 0 })
		r.Category, r.Entry = c, rapid.SampledFrom(gaCaseVariants(rapid.SampledFrom(names).Draw(t, "caseOf"))).Draw(t, "caseName")
		sel.Names[c] = gaInsert(t, list(c), r.Entry)
	case gaRejDuplicate:
		c := rapid.SampledFrom(dupCands).Draw(t, "category")
		r.Category, r.Entry = c, rapid.SampledFrom(gaBaseNames(base, c)).Draw(t, "dupName")
		l := list(c)
		if !slices.Contains(l, r.Entry) {
			l = gaInsert(t, l, r.Entry)
		}
		sel.Names[c] = gaInsert(t, l, r.Entry)
	case gaRejUnknownKey:
		key := rapid.SampledFrom(gaUnknownKeys).Draw(t, "unknownKey")
		sub := gpKey(rapid.SampledFrom(gaUnknownSubs).Draw(t, "unknownSub"))
		raw := rapid.SampledFrom(gaUnknownRaws).Draw(t, "unknownRaw")
		r.KeyPath = key
		switch rapid.IntRange(0, 4).Draw(t, "unknownForm") {
		case 0:
			extra = append(extra, gaEntry{Key: gaKey(t, st, key), Raw: raw})
		case 1:
			extra = append(extra, gaEntry{Key: gaKey(t, st, key) + "." + sub, Raw: raw})
		case 2:
			extra = append(extra, gaEntry{Key: gaKey(t, st, key), Raw: "{ " + sub + " = " + raw + " }"})
		case 3:
			trailer = []string{"[" + gaKey(t, st, key) + "]", sub + " = " + raw}
		default:
			trailer = []string{"[[" + gaKey(t, st, key) + "]]", sub + " = " + raw}
		}
	case gaRejCaseKey:
		c := gaCategory(rapid.IntRange(0, int(numGACategories)-1).Draw(t, "category"))
		keys[c] = rapid.SampledFrom(gaCaseVariants(keys[c])).Draw(t, "caseKey")
		r.Category, r.KeyPath = c, keys[c]
		sel.Names[c] = list(c)
	case gaRejWrongType:
		c := gaCategory(rapid.IntRange(0, int(numGACategories)-1).Draw(t, "category"))
		sel.Present[c], sel.Names[c] = false, nil
		r.Category, r.KeyPath = c, keys[c]
		name := "npm"
		if b := gaBaseNames(base, c); len(b) > 0 {
			name = rapid.SampledFrom(b).Draw(t, "wrongTypeName")
		}
		q := gpBasicString(name)
		raws := []string{q, "1", "true", "1.5", "1979-05-27", "[1]", "[true]", "[" + q + ", 1]", "[[" + q + "]]",
			"[{ name = " + q + " }]", "{ " + gpKey(name) + " = true }"}
		k := gaKey(t, st, keys[c])
		switch form := rapid.IntRange(0, len(raws)+1).Draw(t, "wrongForm"); {
		case form < len(raws):
			extra = append(extra, gaEntry{Key: k, Raw: raws[form]})
		case form == len(raws):
			trailer = []string{"[" + k + "]", gpKey(name) + " = true"}
		default:
			trailer = []string{"[[" + k + "]]", "name = " + q}
		}
	case gaRejOversize:
	default:
		panic("gaDrawRejected: invalid kind " + kind.String())
	}

	entries := gaEntries(t, st, sel, order, keys)
	for _, e := range extra {
		entries = slices.Insert(entries, rapid.IntRange(0, len(entries)).Draw(t, "extraAt"), e)
	}
	r.Doc = gaRender(t, st, entries, trailer)
	if kind == gaRejOversize {
		over := rapid.SampledFrom([]int{1, 2, rapid.IntRange(1, maxAirlockTomlBytes).Draw(t, "overBy")}).Draw(t, "over")
		r.Doc = gaPadTo(r.Doc, st.nl, maxAirlockTomlBytes+over)
	}
	return r
}

// Coverage counting.

// gaCounts counts what one rapid.Check run reached.
type gaCounts struct {
	runs    int
	several [numGACategories]int // bases with two or more entries in the category
	kinds   [numGACategories][numGASelKinds]int
	shapes  [numGAShapes]int
	rejects [numGARejectKinds]int
}

func (c *gaCounts) addBase(p Permit) {
	c.runs++
	for cat := range numGACategories {
		if len(gaBaseNames(p, cat)) >= 2 {
			c.several[cat]++
		}
	}
}

func (c *gaCounts) addAccepted(a gaAccepted) {
	for cat, k := range a.Kinds {
		c.kinds[cat][k]++
	}
	for s, ok := range a.Shapes {
		if ok {
			c.shapes[s]++
		}
	}
}

func (c *gaCounts) addRejected(r gaRejected) { c.rejects[r.Kind]++ }

// requireReached fails t for every selection kind, shape and reject kind no document had, and when fewer than a
// quarter of the bases had several entries in some category.
func (c *gaCounts) requireReached(t testing.TB) {
	t.Helper()
	for cat := range numGACategories {
		if c.several[cat]*4 < c.runs {
			t.Errorf("only %d of %d base Permits had two or more %v", c.several[cat], c.runs, cat)
		}
		for k := range numGASelKinds {
			if c.kinds[cat][k] == 0 {
				t.Errorf("no accepted document had %v as %v", cat, k)
			}
		}
	}
	for s := range numGAShapes {
		if c.shapes[s] == 0 {
			t.Errorf("no accepted document had a %v", s)
		}
	}
	for k := range numGARejectKinds {
		if c.rejects[k] == 0 {
			t.Errorf("no rejected document had a %v", k)
		}
	}
	lo := gaShape(0)
	for s := range numGAShapes {
		if c.shapes[s] < c.shapes[lo] {
			lo = s
		}
	}
	t.Logf("least reached accepted shape: %v in %d of %d documents", lo, c.shapes[lo], c.runs)
}

// Sanity test for the generators.

// TestAirlockGenerators checks that Narrow accepts every accepted document and keeps exactly what its descriptor
// says, rejects every rejected document with ErrInvalidAirlockToml, the zero Permit and an error naming the fault,
// and that each advertised shape and fault occurs in one run.
func TestAirlockGenerators(t *testing.T) {
	var seen gaCounts
	rapid.Check(t, func(rt *rapid.T) {
		b := genAirlockBase().Draw(rt, "base")
		seen.addBase(b.Permit)

		a := genAirlockAccepted(b.Permit).Draw(rt, "accepted")
		n, err := Narrow(b.Permit, a.Doc)
		if err != nil {
			rt.Fatalf("Narrow rejected a generated document: %v\n--- airlock.toml (%d bytes) ---\n%s--- end ---", err, len(a.Doc), a.Doc)
		}
		for c := range numGACategories {
			if got, want := gaBaseNames(n, c), a.Sel.Kept(b.Permit, c); !slices.Equal(got, want) {
				rt.Fatalf("%v: narrowed to %q, descriptor expects %q\n--- airlock.toml ---\n%s--- end ---", c, got, want, a.Doc)
			}
		}
		seen.addAccepted(a)

		r := genAirlockRejected(b.Permit).Draw(rt, "rejected")
		p, err := Narrow(b.Permit, r.Doc)
		if !errors.Is(err, ErrInvalidAirlockToml) || !p.Equal(Permit{}) {
			rt.Fatalf("%v: Narrow = %v; want ErrInvalidAirlockToml and the zero Permit\n--- airlock.toml ---\n%s--- end ---", r.Kind, err, r.Doc)
		}
		for _, m := range r.ErrorMention() {
			if !strings.Contains(err.Error(), m) {
				rt.Fatalf("%v: error %q does not mention %q", r.Kind, err, m)
			}
		}
		seen.addRejected(r)
	})
	seen.requireReached(t)
}
