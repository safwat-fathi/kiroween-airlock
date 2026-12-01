package policy

import (
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// proplimRow is one limit as the design fixes it (D-35). The values are literals, not read from limitTable, so a
// change to limitTable's keys, ranges or defaults fails this property instead of moving its expectations with it.
type proplimRow struct {
	key              string
	min, max         int64 // inclusive
	defPkg, defAgent int64
	get              func(Limits) int64
}

var proplimRows = []proplimRow{
	{"write_budget_bytes", 0, 17179869184, 2147483648, 4294967296, func(l Limits) int64 { return l.WriteBudgetBytes }},
	{"session_seconds", 1, 86400, 1800, 7200, func(l Limits) int64 { return l.SessionSeconds }},
}

func (r proplimRow) defaultFor(ph Phase) int64 {
	if ph == PkgInstall {
		return r.defPkg
	}
	return r.defAgent
}

var proplimPhases = []struct {
	name string
	ph   Phase
}{{namePkgInstall, PkgInstall}, {nameAgentCode, AgentCode}}

// proplimField returns the limitField (the gpLimits index) for row r, failing t if limitTable has no such key.
func proplimField(t gpFatalfer, r proplimRow) limitField {
	f, ok := limitFieldByKey(r.key)
	if !ok {
		t.Fatalf("limitTable has no key %q", r.key)
	}
	return f
}

// proplimCheckTable fails t unless limitTable holds exactly the rows of proplimRows.
func proplimCheckTable(t *testing.T) {
	t.Helper()
	if len(limitTable) != len(proplimRows) {
		t.Fatalf("limitTable has %d rows; the design fixes %d", len(limitTable), len(proplimRows))
	}
	for _, r := range proplimRows {
		s := limitTable[proplimField(t, r)]
		if s.min != r.min || s.max != r.max || s.defPkgInstall != r.defPkg || s.defAgentCode != r.defAgent {
			t.Fatalf("limitTable %s = range %d..%d, defaults %d/%d; the design fixes %d..%d, %d/%d",
				r.key, s.min, s.max, s.defPkgInstall, s.defAgentCode, r.min, r.max, r.defPkg, r.defAgent)
		}
	}
}

// proplimWritten returns the value d writes for row f in the phase named name, and whether it writes one.
func proplimWritten(d gpDoc, name string, f limitField) (int64, bool) {
	for _, p := range d.Phases {
		if p.Name == name && p.Limits != nil && p.Limits[f] != nil {
			return *p.Limits[f], true
		}
	}
	return 0, false
}

// proplimCounts counts, per proplimRows index, the cases one run reached.
type proplimCounts struct {
	present, absent      [2]int // per phase, generated documents
	atMin, atMax         int    // accepted values at a range end (generated or edited)
	inRangeEdit          int    // accepted edits inside the range
	below, above         int    // rejected edits outside the range that fit in int64
	overflow, nonInteger int    // rejected edits outside int64, or not a TOML integer
}

// proplimCheckAccepted checks LimitsFor on p for both phases and every row against what the model d writes: the
// written value when present, the literal default when absent, and always within the literal range.
func proplimCheckAccepted(t *rapid.T, what string, d gpDoc, doc []byte, p Permit, c *[2]proplimCounts, generated bool) {
	for pi, ph := range proplimPhases {
		l, err := p.LimitsFor(ph.ph)
		if err != nil {
			t.Fatalf("%s: LimitsFor(%s) = %v", what, ph.name, err)
		}
		for ri, r := range proplimRows {
			got := r.get(l)
			want, present := proplimWritten(d, ph.name, proplimField(t, r))
			if !present {
				want = r.defaultFor(ph.ph)
			}
			if got < r.min || got > r.max {
				t.Fatalf("%s: LimitsFor(%s).%s = %d, outside %d..%d\n--- document ---\n%s--- end ---",
					what, ph.name, r.key, got, r.min, r.max, doc)
			}
			if got != want {
				t.Fatalf("%s: LimitsFor(%s).%s = %d, want %d (present in document: %v)\n--- document ---\n%s--- end ---",
					what, ph.name, r.key, got, want, present, doc)
			}
			if generated {
				if present {
					c[ri].present[pi]++
				} else {
					c[ri].absent[pi]++
				}
			}
			if present && got == r.min {
				c[ri].atMin++
			}
			if present && got == r.max {
				c[ri].atMax++
			}
		}
	}
}

// proplimInt renders v as a TOML integer in a drawn style: decimal, with underscores, with a '+' sign, or (for
// v >= 0) hexadecimal, octal or binary.
func proplimInt(t *rapid.T, v int64) string {
	dec := strconv.FormatInt(v, 10)
	style := rapid.IntRange(0, 5).Draw(t, "intStyle")
	if v < 0 && style > 1 {
		style = 0
	}
	switch style {
	case 1:
		sign, digits := "", dec
		if v < 0 {
			sign, digits = "-", dec[1:]
		}
		var b strings.Builder
		for i, ch := range digits {
			if i > 0 && (len(digits)-i)%3 == 0 {
				b.WriteByte('_')
			}
			b.WriteRune(ch)
		}
		return sign + b.String()
	case 2:
		return "+" + dec
	case 3:
		return "0x" + strconv.FormatInt(v, 16)
	case 4:
		return "0o" + strconv.FormatInt(v, 8)
	case 5:
		return "0b" + strconv.FormatInt(v, 2)
	default:
		return dec
	}
}

// proplimOverflowRaws are TOML integers outside int64; proplimNonIntRaws are values of other TOML types, some
// numerically equal to an in-range integer.
var (
	proplimOverflowRaws = []string{"9223372036854775808", "-9223372036854775809", "0x8000000000000000",
		"99999999999999999999", "9_223_372_036_854_775_808"}
	proplimNonIntRaws = []string{"1.5", "1800.0", "0.0", "1e3", "-1.0", "inf", "-inf", "nan", `"1800"`, "'7200'",
		`""`, "true", "false", "[1]", "[]", "{}", "1979-05-27", "07:32:00", "1979-05-27T07:32:00Z"}
)

// proplimEditKind is how one edit of a limits table's text was drawn.
type proplimEditKind int

const (
	proplimEditMin proplimEditKind = iota
	proplimEditMax
	proplimEditInRange
	proplimEditBelow
	proplimEditAbove
	proplimEditOverflow
	proplimEditNonInt

	numProplimEditKinds
)

// proplimEdit returns d with the limit of row r in one drawn phase set by editing the rendered limits table: the
// key's value text is replaced (or the key added) with a drawn value of kind k. For in-range kinds the returned
// model also holds the value, so the expectation is computed from it. It returns the document, the model, the
// edited phase's name and the written value text.
func proplimEdit(t *rapid.T, d gpDoc, r proplimRow, f limitField, k proplimEditKind) ([]byte, gpDoc, string, string) {
	c := d.clone()
	if len(c.Phases) == 0 || rapid.Bool().Draw(t, "addPhase?") && len(c.Phases) < len(proplimPhases) {
		var missing []string
		for _, ph := range proplimPhases {
			if !slices.ContainsFunc(c.Phases, func(p gpPhase) bool { return p.Name == ph.name }) {
				missing = append(missing, ph.name)
			}
		}
		c.Phases = append(c.Phases, gpPhase{Name: rapid.SampledFrom(missing).Draw(t, "editAddPhase")})
	}
	ph := &c.Phases[rapid.IntRange(0, len(c.Phases)-1).Draw(t, "editPhase")]
	if ph.Limits == nil {
		ph.Limits = &gpLimits{}
	}
	var raw string
	switch k {
	case proplimEditMin, proplimEditMax, proplimEditInRange:
		v := r.min
		switch k {
		case proplimEditMax:
			v = r.max
		case proplimEditInRange:
			v = rapid.Int64Range(r.min, r.max).Draw(t, "editInRange")
		}
		ph.Limits[f] = gpPtr(v)
		raw = proplimInt(t, v)
	case proplimEditBelow:
		v := r.min - 1
		if rapid.Bool().Draw(t, "farBelow?") {
			v = rapid.Int64Range(math.MinInt64, r.min-1).Draw(t, "editBelow")
		}
		ph.Limits[f] = gpPtr(r.min) // placeholder; the text below replaces it
		raw = proplimInt(t, v)
	case proplimEditAbove:
		v := r.max + 1
		if rapid.Bool().Draw(t, "farAbove?") {
			v = rapid.Int64Range(r.max+1, math.MaxInt64).Draw(t, "editAbove")
		}
		ph.Limits[f] = gpPtr(r.min)
		raw = proplimInt(t, v)
	case proplimEditOverflow:
		ph.Limits[f] = gpPtr(r.min)
		raw = rapid.SampledFrom(proplimOverflowRaws).Draw(t, "editOverflow")
	case proplimEditNonInt:
		ph.Limits[f] = gpPtr(r.min)
		raw = rapid.SampledFrom(proplimNonIntRaws).Draw(t, "editNonInt")
	default:
		t.Fatalf("proplimEdit: invalid edit kind %d", k)
	}
	name := ph.Name

	// Edit the text: render the model's tables, then put raw in place of the key's value in this phase's limits
	// table. The model wrote the key (set above), so the replacement always finds it.
	ts := c.tables()
	done := false
	for i := range ts {
		if ts[i].Kind != gpTableLimits || ts[i].Path[1] != name {
			continue
		}
		for j := range ts[i].KVs {
			if ts[i].KVs[j].Key == r.key {
				ts[i].KVs[j].Raw = raw
				done = true
			}
		}
	}
	if !done {
		t.Fatalf("proplimEdit: no %s key in the limits table of %s", r.key, name)
	}
	return gpRender(ts), c, name, raw
}

// proplimCheckEdit applies one edit of kind k to the limit of row r and checks Parse's answer: an in-range value is
// accepted and LimitsFor returns it (and everything else as before); any other value is rejected with
// ErrInvalidPermit, the zero Permit and an error naming the limit's Key_Path.
func proplimCheckEdit(t *rapid.T, d gpDoc, r proplimRow, f limitField, k proplimEditKind, all *[2]proplimCounts, c *proplimCounts) {
	doc, model, phase, raw := proplimEdit(t, d, r, f, k)
	what := r.key + " = " + raw + " in " + phase
	p, err := Parse(doc)
	switch k {
	case proplimEditMin, proplimEditMax, proplimEditInRange:
		if err != nil {
			t.Fatalf("%s: Parse rejected an in-range limit: %v\n--- document ---\n%s--- end ---", what, err, doc)
		}
		proplimCheckAccepted(t, what, model, doc, p, all, false)
		c.inRangeEdit++
		return
	}
	if !errors.Is(err, ErrInvalidPermit) || !p.Equal(Permit{}) {
		t.Fatalf("%s: Parse = %v; want ErrInvalidPermit and the zero Permit\n--- document ---\n%s--- end ---", what, err, doc)
	}
	if want := `"phases.` + phase + `.limits.` + r.key + `"`; !strings.Contains(err.Error(), want) {
		t.Fatalf("%s: error %q does not name the limit %s\n--- document ---\n%s--- end ---", what, err, want, doc)
	}
	switch k {
	case proplimEditBelow:
		c.below++
	case proplimEditAbove:
		c.above++
	case proplimEditOverflow:
		c.overflow++
	default:
		c.nonInteger++
	}
}

// Feature: policy-and-capfs, Property 22: Limits are always within range. For any document the Permit_Parser
// accepts and both valid Phases, every limit LimitsFor returns lies within the inclusive range the design defines
// (write_budget_bytes 0..17179869184, session_seconds 1..86400, written here as literals), equals the value the
// document wrote for that Phase when present, and equals the Phase's default when absent. Each check also makes
// every kind of edit below to the limits table text of the generated document, for each limit: values at either end
// and returned exactly; values one past or far past either end, integers outside int64 and values of any other
// TOML type are rejected with ErrInvalidPermit, the zero Permit and an error naming the limit's Key_Path
// (Requirement 3.14).
//
// **Validates: Requirements 13.5, 13.1, 13.2**
func TestPropLimitsRange(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	proplimCheckTable(t)
	var counts [2]proplimCounts
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		p := gpMustParse(rt, g.Doc)
		proplimCheckAccepted(rt, "generated document", g.Model, g.Doc, p, &counts, true)

		for ri, r := range proplimRows {
			f := proplimField(rt, r)
			for k := range numProplimEditKinds {
				proplimCheckEdit(rt, g.Model, r, f, k, &counts, &counts[ri])
			}
		}
	})
	for ri, r := range proplimRows {
		c := counts[ri]
		for pi, ph := range proplimPhases {
			if c.present[pi] == 0 || c.absent[pi] == 0 {
				t.Errorf("%s in %s: %d generated documents set it and %d left it unset; want both > 0",
					r.key, ph.name, c.present[pi], c.absent[pi])
			}
		}
		for _, n := range []struct {
			what string
			n    int
		}{
			{"accepted at minimum", c.atMin}, {"accepted at maximum", c.atMax}, {"in-range edit", c.inRangeEdit},
			{"below minimum", c.below}, {"above maximum", c.above}, {"outside int64", c.overflow},
			{"not an integer", c.nonInteger},
		} {
			if n.n == 0 {
				t.Errorf("%s: no %s case was reached", r.key, n.what)
			}
		}
		t.Logf("%s: %+v", r.key, c)
	}
}
