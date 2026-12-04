package journal

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 17 checks the shape of an undo line, one key at a time. For each (kind, type) shape of the design's table it
// writes the canonical line by hand, proves decodeUndo accepts it (the control), and then breaks the line in one of three
// ways, each of which decodeUndo must reject with an error that wraps errUndoDecode:
//
//	add    one key the shape does not define, put at its canonical position (a "defined elsewhere" key, such as mode on a
//	       create record, or type on a rename)
//	omit   one key the shape requires
//	mixed  one added and one omitted key together, so a decoder that only counts keys still fails
//
// The test builds its lines from a map of key to raw JSON in the on-disk key order, and holds its own copy of the table
// (schShapes). It calls neither encodeUndo nor undoWantKeys, so a change to the table or the encoder in undo.go cannot
// change what this test expects. Every helper here starts with "sch".
//
// A key is added or omitted in more than one form, because each form is caught by a different check of decodeUndo:
//
//	add, plausible value    an added key with a real value (a string, or a number) is caught by the table (checkUndo). A
//	                        table loosened to allow one more key for one shape accepts it.
//	add, empty or null      an added key written as "", 0 or null counts as no key to checkUndo, and is caught only by the
//	                        canonical re-encoding that follows it. A decoder without that comparison accepts it.
//	omit, absent            a required key that is not on the line, caught by the table. A key made optional accepts it.
//	omit, empty, null or 0  a required key written as "" or null, and pre written as 0, caught by the table and the
//	                        pre check.
//
// Coverage is counted across the run and the test fails on a zero. A pure add (no omission) is the only check that proves
// one added key is refused, and a pure omit the only one that proves one required key is needed, because in a mixed line
// either fault alone fails the line. So the per-key counts only take pure checks in their strong form (a plausible added
// value, an absent omitted key); the weak forms and the mixed lines are counted apart.
//
// Every free-text value (path, target, from, to) carries schMarker, and the error text of every rejection must hold
// neither the marker nor the whole line, because a line holds guest-chosen names (undo.go, errUndoDecode).

// schMarker starts every free-text value of a generated line. No fixed reason in undo.go contains it.
const schMarker = "SCH-MARKER-"

// schKeyOrder is the key order on disk: kind path type mode size pre target from to.
var schKeyOrder = []string{"kind", "path", "type", "mode", "size", "pre", "target", "from", "to"}

// schIsNumber reports whether the key holds a JSON number. The others hold a string.
func schIsNumber(key string) bool { return key == "mode" || key == "size" || key == "pre" }

// schShape is one (kind, type) combination and the keys it requires. Required and allowed are the same set. A rename has
// no type.
type schShape struct {
	kind, typ string
	required  []string
}

func (s schShape) String() string {
	if s.typ == "" {
		return s.kind
	}
	return s.kind + "/" + s.typ
}

// undefined returns the keys the shape does not allow, in canonical order.
func (s schShape) undefined() []string {
	var out []string
	for _, k := range schKeyOrder {
		if !slices.Contains(s.required, k) {
			out = append(out, k)
		}
	}
	return out
}

func schNames(s string) []string { return strings.Fields(s) }

// schShapes is this test's own copy of the per-kind and per-type table of the design (Data Models, Undo record), with
// modify and remove spelled out, so ten shapes stand for the five combinations of Requirement 12.
var schShapes = []schShape{
	{"modify", "file", schNames("kind path type mode size pre")},
	{"modify", "dir", schNames("kind path type mode")},
	{"modify", "symlink", schNames("kind path type target")},
	{"remove", "file", schNames("kind path type mode size pre")},
	{"remove", "dir", schNames("kind path type mode")},
	{"remove", "symlink", schNames("kind path type target")},
	{"create", "file", schNames("kind path type")},
	{"create", "dir", schNames("kind path type")},
	{"create", "symlink", schNames("kind path type")},
	{"rename", "", schNames("kind from to")},
}

// schValues are the values one check puts into its lines. The text values start with schMarker and use a small alphabet
// that needs no JSON escape, so a line is built by wrapping them in quotes.
type schValues struct {
	Path, Target, From, To string
	Mode                   uint32
	Size, Pre              uint64
	Type                   string // the value of an added type key, which only a rename lacks
}

func schStr(s string) string { return `"` + s + `"` }

// plausible returns the raw JSON of the key's value in a valid line, or the value an added key gets.
func (v schValues) plausible(shape schShape, key string) string {
	switch key {
	case "kind":
		return schStr(shape.kind)
	case "path":
		return schStr(v.Path)
	case "type":
		if shape.typ != "" {
			return schStr(shape.typ)
		}
		return schStr(v.Type)
	case "mode":
		return strconv.FormatUint(uint64(v.Mode), 10)
	case "size":
		return strconv.FormatUint(v.Size, 10)
	case "pre":
		return strconv.FormatUint(v.Pre, 10)
	case "target":
		return schStr(v.Target)
	case "from":
		return schStr(v.From)
	case "to":
		return schStr(v.To)
	}
	panic("schValues.plausible: unknown key " + key)
}

// added returns the raw JSON of an added key's value in the given form.
func (v schValues) added(shape schShape, key string, form schAddForm) string {
	switch form {
	case schAddZero:
		if schIsNumber(key) {
			return "0"
		}
		return `""`
	case schAddNull:
		return "null"
	}
	return v.plausible(shape, key)
}

// omitted returns the raw JSON a required key is replaced by, or false when the key is left off the line.
func (v schValues) omitted(key string, form schOmitForm) (string, bool) {
	switch form {
	case schOmitBlank:
		if schIsNumber(key) {
			return "null", true
		}
		return `""`, true
	case schOmitZero:
		return "0", true
	}
	return "", false
}

// want returns the record a valid line of the shape decodes to.
func (v schValues) want(shape schShape) undoRecord {
	rec := undoRecord{Kind: shape.kind, Type: shape.typ}
	for _, k := range shape.required {
		switch k {
		case "path":
			rec.Path = v.Path
		case "mode":
			m := v.Mode
			rec.Mode = &m
		case "size":
			s := v.Size
			rec.Size = &s
		case "pre":
			p := v.Pre
			rec.Pre = &p
		case "target":
			rec.Target = v.Target
		case "from":
			rec.From = v.From
		case "to":
			rec.To = v.To
		}
	}
	return rec
}

// schGenValues draws the values of one check. Numbers are weighted toward their edges: mode and size 0, pre 1.
func schGenValues() *rapid.Generator[schValues] {
	text := rapid.Custom(func(t *rapid.T) string {
		return schMarker + rapid.StringMatching(`[a-z0-9_-]{1,8}(/[a-z0-9_-]{1,8}){0,3}`).Draw(t, "text")
	})
	mode := rapid.OneOf(rapid.Just(uint32(0)), rapid.Just(uint32(0o644)), rapid.Uint32Range(0, 0o777))
	size := rapid.OneOf(rapid.Just(uint64(0)), rapid.Uint64Range(1, 1<<40))
	pre := rapid.OneOf(rapid.Just(uint64(1)), rapid.Uint64Range(1, 1<<40))
	typ := rapid.SampledFrom([]string{"file", "dir", "symlink"})
	return rapid.Custom(func(t *rapid.T) schValues {
		return schValues{
			Path:   text.Draw(t, "path"),
			Target: text.Draw(t, "target"),
			From:   text.Draw(t, "from"),
			To:     text.Draw(t, "to"),
			Mode:   mode.Draw(t, "mode"),
			Size:   size.Draw(t, "size"),
			Pre:    pre.Draw(t, "pre"),
			Type:   typ.Draw(t, "type"),
		}
	})
}

type schOp uint8

const (
	schAdd   schOp = iota // one undefined key added
	schOmit               // one required key omitted
	schMixed              // one added and one omitted
)

func (o schOp) String() string { return [...]string{"add", "omit", "mixed"}[o] }

// schAddForm is how an added key's value is written.
type schAddForm uint8

const (
	schAddPlausible schAddForm = iota // a real value of the key's type
	schAddZero                        // "" for a string key, 0 for a number key
	schAddNull                        // null
)

func (f schAddForm) String() string { return [...]string{"plausible", "zero", "null"}[f] }

// schOmitForm is how a required key is left out.
type schOmitForm uint8

const (
	schOmitAbsent schOmitForm = iota // the key is not on the line
	schOmitBlank                     // "" for a string key, null for a number key
	schOmitZero                      // 0, used for pre only
)

func (f schOmitForm) String() string { return [...]string{"absent", "blank", "zero"}[f] }

// schCase is one check: a shape, what to add and what to omit, and the values.
type schCase struct {
	Shape    int
	Op       schOp
	Added    string
	AddForm  schAddForm
	Omitted  string
	OmitForm schOmitForm
	Vals     schValues
}

// GoString is what rapid prints for a failed check, in place of the number codes of the fields.
func (c schCase) GoString() string {
	return fmt.Sprintf("{shape %v, %v, add %q (%v), omit %q (%v), values %+v}",
		schShapes[c.Shape], c.Op, c.Added, c.AddForm, c.Omitted, c.OmitForm, c.Vals)
}

// problem returns what is wrong with the case itself, or "" when it is well formed. It guards the test's own table: a
// key that is both added and required would make the "failing" line a valid one.
func (c schCase) problem() string {
	shape := schShapes[c.Shape]
	if c.Op != schOmit && (c.Added == "" || slices.Contains(shape.required, c.Added) || !slices.Contains(schKeyOrder, c.Added)) {
		return fmt.Sprintf("added key %q is not an undefined key of %v", c.Added, shape)
	}
	if c.Op == schOmit && c.Added != "" {
		return "an omit case adds a key"
	}
	if c.Op != schAdd && (c.Omitted == "" || !slices.Contains(shape.required, c.Omitted)) {
		return fmt.Sprintf("omitted key %q is not a required key of %v", c.Omitted, shape)
	}
	if c.Op == schAdd && c.Omitted != "" {
		return "an add case omits a key"
	}
	if c.OmitForm == schOmitZero && c.Omitted != "pre" {
		return "only pre is omitted as 0"
	}
	return ""
}

// schGenCase draws a case. The shape is uniform over the ten. The operation is weighted three to three to two toward add,
// omit and mixed. The key is uniform over the shape's undefined keys (add) or required keys (omit). The strong forms
// (plausible, absent) are six in eight draws, so the weak ones still come up in every run of 100 checks.
func schGenCase(vals *rapid.Generator[schValues]) *rapid.Generator[schCase] {
	shapes := rapid.IntRange(0, len(schShapes)-1)
	ops := rapid.SampledFrom([]schOp{schAdd, schAdd, schAdd, schOmit, schOmit, schOmit, schMixed, schMixed})
	addForms := rapid.SampledFrom([]schAddForm{
		schAddPlausible, schAddPlausible, schAddPlausible, schAddPlausible, schAddPlausible, schAddPlausible, schAddZero, schAddNull,
	})
	omitForms := rapid.SampledFrom([]schOmitForm{
		schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitBlank, schOmitBlank,
	})
	preForms := rapid.SampledFrom([]schOmitForm{
		schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitAbsent, schOmitBlank, schOmitBlank, schOmitZero, schOmitZero,
	})
	return rapid.Custom(func(t *rapid.T) schCase {
		c := schCase{Shape: shapes.Draw(t, "shape"), Op: ops.Draw(t, "op")}
		shape := schShapes[c.Shape]
		if c.Op != schOmit {
			c.Added = rapid.SampledFrom(shape.undefined()).Draw(t, "added key")
			c.AddForm = addForms.Draw(t, "add form")
		}
		if c.Op != schAdd {
			c.Omitted = rapid.SampledFrom(shape.required).Draw(t, "omitted key")
			if c.Omitted == "pre" {
				c.OmitForm = preForms.Draw(t, "omit form")
			} else {
				c.OmitForm = omitForms.Draw(t, "omit form")
			}
		}
		c.Vals = vals.Draw(t, "values")
		return c
	})
}

// The cases that top up a run which missed a count, one builder per kind of gap.

func schAddCase(shape int, key string, form schAddForm, v schValues) schCase {
	return schCase{Shape: shape, Op: schAdd, Added: key, AddForm: form, Vals: v}
}

func schOmitCase(shape int, key string, form schOmitForm, v schValues) schCase {
	return schCase{Shape: shape, Op: schOmit, Omitted: key, OmitForm: form, Vals: v}
}

func schMixedCase(shape int, v schValues) schCase {
	s := schShapes[shape]
	return schCase{
		Shape: shape, Op: schMixed, Added: s.undefined()[0], AddForm: schAddPlausible,
		Omitted: s.required[len(s.required)-1], OmitForm: schOmitAbsent, Vals: v,
	}
}

// The weak forms, each counted once by the kind of key it touches. Shape 0 is modify/file and shape 1 modify/dir.
const (
	schWeakAddEmptyString = "an added string key written as an empty string"
	schWeakAddZeroNumber  = "an added number key written as 0"
	schWeakAddNullString  = "an added string key written as null"
	schWeakAddNullNumber  = "an added number key written as null"
	schWeakOmitEmpty      = "an omitted string key written as an empty string"
	schWeakOmitNull       = "an omitted number key written as null"
	schWeakOmitZeroPre    = "an omitted pre written as 0"
)

var schWeakForms = []struct {
	name  string
	build func(schValues) schCase
}{
	{schWeakAddEmptyString, func(v schValues) schCase { return schAddCase(0, "target", schAddZero, v) }},
	{schWeakAddZeroNumber, func(v schValues) schCase { return schAddCase(1, "size", schAddZero, v) }},
	{schWeakAddNullString, func(v schValues) schCase { return schAddCase(0, "target", schAddNull, v) }},
	{schWeakAddNullNumber, func(v schValues) schCase { return schAddCase(1, "size", schAddNull, v) }},
	{schWeakOmitEmpty, func(v schValues) schCase { return schOmitCase(0, "path", schOmitBlank, v) }},
	{schWeakOmitNull, func(v schValues) schCase { return schOmitCase(0, "mode", schOmitBlank, v) }},
	{schWeakOmitZeroPre, func(v schValues) schCase { return schOmitCase(0, "pre", schOmitZero, v) }},
}

// schWeakName names the weak form a pure add or pure omit case uses, or "" for a strong form or a mixed case.
func schWeakName(c schCase) string {
	switch c.Op {
	case schAdd:
		num := schIsNumber(c.Added)
		switch {
		case c.AddForm == schAddZero && num:
			return schWeakAddZeroNumber
		case c.AddForm == schAddZero:
			return schWeakAddEmptyString
		case c.AddForm == schAddNull && num:
			return schWeakAddNullNumber
		case c.AddForm == schAddNull:
			return schWeakAddNullString
		}
	case schOmit:
		switch {
		case c.OmitForm == schOmitZero:
			return schWeakOmitZeroPre
		case c.OmitForm == schOmitBlank && schIsNumber(c.Omitted):
			return schWeakOmitNull
		case c.OmitForm == schOmitBlank:
			return schWeakOmitEmpty
		}
	}
	return ""
}

// schLeakGap names the gap of a run in which no rejected line held free text for the error-text check to find.
const schLeakGap = "a mutated line that holds free text"

// schCell is one key of one shape.
type schCell struct {
	shape int
	key   string
}

// schGap is a count of the run that stayed at zero, with the case that raises it.
type schGap struct {
	desc  string
	build func(schValues) schCase
}

// schCov counts what the checks of a run reached.
type schCov struct {
	shapes      map[int]int     // every check, by shape
	adds        map[schCell]int // pure add, plausible value
	omits       map[schCell]int // pure omit, key absent
	mixed       map[int]int     // mixed, by shape
	weak        map[string]int  // pure add or omit in a weak form
	leakChecked int             // mutated lines that held the marker, so the error-text check had text to find
}

func newSchCov() *schCov {
	return &schCov{
		shapes: map[int]int{},
		adds:   map[schCell]int{},
		omits:  map[schCell]int{},
		mixed:  map[int]int{},
		weak:   map[string]int{},
	}
}

func (v *schCov) note(c schCase) {
	v.shapes[c.Shape]++
	switch c.Op {
	case schAdd:
		if c.AddForm == schAddPlausible {
			v.adds[schCell{c.Shape, c.Added}]++
		}
	case schOmit:
		if c.OmitForm == schOmitAbsent {
			v.omits[schCell{c.Shape, c.Omitted}]++
		}
	case schMixed:
		v.mixed[c.Shape]++
	}
	if name := schWeakName(c); name != "" {
		v.weak[name]++
	}
}

// missing lists every count that is zero, in a fixed order, with the case that raises it.
func (v *schCov) missing() []schGap {
	var out []schGap
	for i, s := range schShapes {
		i, s := i, s
		if v.shapes[i] == 0 {
			out = append(out, schGap{fmt.Sprintf("shape %v", s), func(x schValues) schCase {
				return schAddCase(i, s.undefined()[0], schAddPlausible, x)
			}})
		}
		for _, k := range s.undefined() {
			k := k
			if v.adds[schCell{i, k}] == 0 {
				out = append(out, schGap{fmt.Sprintf("an added %s key on a %v record", k, s), func(x schValues) schCase {
					return schAddCase(i, k, schAddPlausible, x)
				}})
			}
		}
		for _, k := range s.required {
			k := k
			if v.omits[schCell{i, k}] == 0 {
				out = append(out, schGap{fmt.Sprintf("an omitted %s key on a %v record", k, s), func(x schValues) schCase {
					return schOmitCase(i, k, schOmitAbsent, x)
				}})
			}
		}
		if v.mixed[i] == 0 {
			out = append(out, schGap{fmt.Sprintf("a mixed add and omit on a %v record", s), func(x schValues) schCase {
				return schMixedCase(i, x)
			}})
		}
	}
	for _, w := range schWeakForms {
		if v.weak[w.name] == 0 {
			out = append(out, schGap{w.name, w.build})
		}
	}
	if v.leakChecked == 0 {
		out = append(out, schGap{schLeakGap, func(x schValues) schCase {
			return schAddCase(6, "target", schAddPlausible, x)
		}})
	}
	return out
}

// schLeak returns what the error text of a rejected line shows of the line, or "" when it shows nothing of it.
func schLeak(err error, line string) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, schMarker):
		return "a value of the line (the marker)"
	case strings.Contains(msg, line):
		return "the whole line"
	}
	return ""
}

// schLine writes the keys of raw as one JSON object in the on-disk key order, with no white space, and checks with the
// standard decoder that it is a JSON object with exactly those keys, so a rejection below is a rejection of the schema
// and never of broken JSON or a dropped key.
func schLine(tb rapid.TB, raw map[string]string) string {
	tb.Helper()
	var b strings.Builder
	b.WriteByte('{')
	n := 0
	for _, k := range schKeyOrder {
		r, ok := raw[k]
		if !ok {
			continue
		}
		if n > 0 {
			b.WriteByte(',')
		}
		b.WriteString(schStr(k) + ":" + r)
		n++
	}
	b.WriteByte('}')
	line := b.String()
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal([]byte(line), &parsed); err != nil || n != len(raw) || len(parsed) != n {
		tb.Fatalf("test bug: %s is not a JSON object with the %d keys of %v: %v", line, len(raw), slices.Sorted(maps.Keys(raw)), err)
	}
	return line
}

// schNewlines are the two forms of one line: as the reader hands it over, and as encodeUndo writes it.
var schNewlines = []string{"", "\n"}

// schCheck runs one case: the control line must decode to the expected record, and the broken line must be rejected with
// an error that wraps errUndoDecode and shows nothing of the line, with or without the trailing newline.
func schCheck(tb rapid.TB, c schCase, cov *schCov) {
	tb.Helper()
	cov.note(c)
	if p := c.problem(); p != "" {
		tb.Fatalf("test bug: %s: %#v", p, c)
	}
	shape := schShapes[c.Shape]

	raw := map[string]string{}
	for _, k := range shape.required {
		raw[k] = c.Vals.plausible(shape, k)
	}
	control := schLine(tb, raw)
	want := c.Vals.want(shape)
	for _, nl := range schNewlines {
		got, err := decodeUndo([]byte(control + nl))
		if err != nil {
			tb.Fatalf("the control line of a %v record was rejected (newline %q): %v\nline: %s", shape, nl, err, control)
		}
		if !reflect.DeepEqual(got, want) {
			gj, _ := json.Marshal(got)
			wj, _ := json.Marshal(want)
			tb.Fatalf("the control line of a %v record decoded to %s, want %s\nline: %s", shape, gj, wj, control)
		}
	}

	bad := maps.Clone(raw)
	if c.Added != "" {
		bad[c.Added] = c.Vals.added(shape, c.Added, c.AddForm)
	}
	if c.Omitted != "" {
		if r, ok := c.Vals.omitted(c.Omitted, c.OmitForm); ok {
			bad[c.Omitted] = r
		} else {
			delete(bad, c.Omitted)
		}
	}
	line := schLine(tb, bad)
	if line == control {
		tb.Fatalf("test bug: the %v change left the line as it was: %s", c.Op, line)
	}
	if strings.Contains(line, schMarker) {
		cov.leakChecked++
	}
	for _, nl := range schNewlines {
		_, err := decodeUndo([]byte(line + nl))
		if err == nil {
			tb.Fatalf("decodeUndo accepted a %v record after the %v change (newline %q)\nline: %s\ncase: %#v", shape, c.Op, nl, line, c)
		}
		if !errors.Is(err, errUndoDecode) {
			tb.Fatalf("decodeUndo returned %v for a %v record after the %v change, which does not wrap errUndoDecode\nline: %s", err, shape, c.Op, line)
		}
		if leak := schLeak(err, line); leak != "" {
			tb.Fatalf("the error for a rejected %v record shows %s: %v", shape, leak, err)
		}
	}
}

// Property 17 over the generator: for each of the ten shapes, a valid hand-built line decodes, and every line that adds one
// key the shape does not define, omits one it requires, or does both, is rejected. Counts are kept across the whole run
// and the test fails when a shape, an added key of a shape, an omitted key of a shape, a mixed line of a shape, or a weak
// form had no hit.
//
// rapid.Check draws 100 checks by default, and with so few a run can miss one of the 90 add and omit cells by chance,
// which would fail the test for no fault in decodeUndo. A miss is therefore made up from seeded examples
// (Generator.Example), each checked like any other. A case that no check can reach is still missed after them, and fails.
//
// **Validates: Requirements 12.2, 12.3, 12.7**
//
// Feature: quota-audit-journal, Property 17: Undo record schema is exact per kind and type
func TestProp17UndoSchemaIsExactPerKindAndType(t *testing.T) {
	vals := schGenValues()
	gen := schGenCase(vals)
	cov := newSchCov()

	rapid.Check(t, func(rt *rapid.T) {
		schCheck(rt, gen.Draw(rt, "case"), cov)
	})

	if gaps := cov.missing(); len(gaps) > 0 {
		t.Logf("the random run did not reach %d of the cases below; drawing seeded examples until it does", len(gaps))
		for i, g := range gaps {
			schCheck(t, g.build(vals.Example(i+1)), cov)
		}
	}
	for _, g := range cov.missing() {
		t.Errorf("no check reached %s", g.desc)
	}
	t.Logf("shapes: %v; mixed: %v; weak forms: %v; lines holding free text: %d", cov.shapes, cov.mixed, cov.weak, cov.leakChecked)
}

// TestProp17CoverageCheckCanFail shows the zero-count rule of Property 17 can fail. An empty tally misses every case; the
// case that each gap names raises its own count; a mixed case raises no per-key count; and the table's own totals match
// the design (50 undefined and 40 required key slots over the ten shapes).
func TestProp17CoverageCheckCanFail(t *testing.T) {
	undefined, required := 0, 0
	for _, s := range schShapes {
		undefined += len(s.undefined())
		required += len(s.required)
		if len(s.undefined())+len(s.required) != len(schKeyOrder) {
			t.Errorf("%v: %d undefined and %d required keys do not make the %d keys", s, len(s.undefined()), len(s.required), len(schKeyOrder))
		}
	}
	if undefined != 50 || required != 40 {
		t.Errorf("the table has %d undefined and %d required key slots, want 50 and 40", undefined, required)
	}

	empty := newSchCov().missing()
	if want := len(schShapes) + undefined + required + len(schShapes) + len(schWeakForms) + 1; len(empty) != want {
		t.Errorf("an empty tally misses %d cases, want %d", len(empty), want)
	}

	var v schValues
	for _, g := range empty {
		if g.desc == schLeakGap {
			continue // raised by schCheck, which sees the line, and not by note
		}
		cov := newSchCov()
		cov.leakChecked = 1
		cov.note(g.build(v))
		for _, still := range cov.missing() {
			if still.desc == g.desc {
				t.Errorf("after the case for %q, it is still missing", g.desc)
			}
		}
	}

	// Every gap filled leaves nothing missing, which is what the top-up in the property relies on.
	cov := newSchCov()
	for _, g := range empty {
		cov.note(g.build(v))
	}
	cov.leakChecked = 1
	if left := cov.missing(); len(left) != 0 {
		t.Errorf("after one case per gap, %d are still missing, first %q", len(left), left[0].desc)
	}

	// A mixed case, and a weak form inside a mixed case, raise no per-key or weak count.
	cov = newSchCov()
	cov.note(schCase{Shape: 1, Op: schMixed, Added: "size", AddForm: schAddZero, Omitted: "path", OmitForm: schOmitBlank})
	if len(cov.adds) != 0 || len(cov.omits) != 0 || len(cov.weak) != 0 || cov.mixed[1] != 1 || cov.shapes[1] != 1 {
		t.Errorf("a mixed case counted adds %v, omits %v, weak %v, mixed %v", cov.adds, cov.omits, cov.weak, cov.mixed)
	}
	// A pure add in a weak form raises the weak count and not the strong add cell.
	cov.note(schCase{Shape: 1, Op: schAdd, Added: "size", AddForm: schAddNull})
	if cov.adds[schCell{1, "size"}] != 0 || cov.weak[schWeakAddNullNumber] != 1 {
		t.Errorf("a pure add of null counted adds %v, weak %v", cov.adds, cov.weak)
	}
}

// TestProp17ErrorTextCheckCanFail shows the error-text rule of Property 17 can fail: an error that repeats a value of the
// line, or the line itself, is a leak, and the error decodeUndo returns for a real rejected line is not.
func TestProp17ErrorTextCheckCanFail(t *testing.T) {
	line := `{"kind":"create","path":"` + schMarker + `a","type":"file","mode":420}`
	if schLeak(fmt.Errorf("%w: path %s", errUndoDecode, schMarker+"a"), line) == "" {
		t.Error("an error holding a value of the line is not reported as a leak")
	}
	plain := `{"kind":"create","path":"a","type":"file","mode":420}`
	if schLeak(fmt.Errorf("%w: %s", errUndoDecode, plain), plain) == "" {
		t.Error("an error holding the whole line is not reported as a leak")
	}
	_, err := decodeUndo([]byte(line))
	if err == nil {
		t.Fatalf("decodeUndo accepted a create record with a mode: %s", line)
	}
	if leak := schLeak(err, line); leak != "" {
		t.Errorf("the error decodeUndo returns shows %s: %v", leak, err)
	}
}
