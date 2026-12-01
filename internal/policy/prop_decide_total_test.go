package policy

import (
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// propdtMaxInput is the longest path Property 13 generates: twice the 4,096-byte path limit.
const propdtMaxInput = 8192

// propdtDefinedOps are the defined Ops, written out rather than derived from Op.class, so a change to the
// classification cannot shrink what the property treats as defined.
var propdtDefinedOps = []Op{
	OpLookup, OpRead, OpReadlink,
	OpWrite, OpCreate, OpRemove, OpRename, OpSymlink, OpSetAttr,
	OpLink, OpMknod,
}

// propdtUndefinedOps are Op values outside the declared constants, including the zero value and the int extremes.
var propdtUndefinedOps = []Op{OpInvalid, -1, -2, OpMknod + 1, OpMknod + 2, 1 << 20, math.MinInt, math.MinInt + 1, math.MaxInt, math.MaxInt - 1}

// propdtValidPhases are both valid phases.
var propdtValidPhases = []Phase{PkgInstall, AgentCode}

// propdtInvalidPhases are Phase values that are not valid phases, including the zero value and the int extremes.
var propdtInvalidPhases = []Phase{PhaseInvalid, -1, -2, AgentCode + 1, AgentCode + 2, 1 << 20, math.MinInt, math.MinInt + 1, math.MaxInt, math.MaxInt - 1}

// propdtPhaseValid and propdtOpDefined restate which values are valid without calling the code under test.
func propdtPhaseValid(ph Phase) bool { return ph == PkgInstall || ph == AgentCode }
func propdtOpDefined(op Op) bool     { return slices.Contains(propdtDefinedOps, op) }

// propdtDecider is one Decider under test; doc is the generated document it was parsed from, if any.
type propdtDecider struct {
	name string
	d    *Decider
	doc  []byte
}

// propdtCounts are the cases a run reached.
type propdtCounts struct {
	invalidPhase int    // calls with an invalid Phase
	undefinedOp  int    // calls with an undefined Op
	rejectedPath int    // calls with a valid Phase, a defined Op and a path Canonical rejects
	verdicts     [3]int // calls per returned Verdict, indexed by Deny, Allow, Canary
	generated    int    // checks that built a Decider from a generated document
	longPaths    int    // swept paths over 4,096 bytes
	invalidUTF8  int    // swept paths that are not valid UTF-8
	emptyPaths   int    // swept empty paths
}

// propdtDecide calls d.Decide and recovers any panic into panicV.
func propdtDecide(d *Decider, ph Phase, op Op, path string) (v Verdict, panicV any) {
	defer func() {
		if r := recover(); r != nil {
			panicV = r
		}
	}()
	return d.Decide(ph, op, path), nil
}

// propdtCanonical calls Canonical and fails t if it panics.
func propdtCanonical(t *rapid.T, path string) error {
	var panicV any
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				panicV = r
			}
		}()
		_, err = Canonical(path)
		return err
	}()
	if panicV != nil {
		t.Fatalf("Canonical(%s) panicked: %v", propdtShow(path), panicV)
	}
	return err
}

// propdtShow quotes path for a failure message, cutting it to 256 bytes and giving its length.
func propdtShow(path string) string {
	if len(path) <= 256 {
		return fmt.Sprintf("%q (%d bytes)", path, len(path))
	}
	return fmt.Sprintf("%q... (%d bytes)", path[:256], len(path))
}

// propdtDrawPhase draws a valid Phase, a fixed invalid one or any int.
func propdtDrawPhase(t *rapid.T) Phase {
	switch rapid.IntRange(0, 2).Draw(t, "propdtPhaseKind") {
	case 0:
		return rapid.SampledFrom(propdtValidPhases).Draw(t, "propdtValidPhase")
	case 1:
		return rapid.SampledFrom(propdtInvalidPhases).Draw(t, "propdtInvalidPhase")
	default:
		return Phase(rapid.Int().Draw(t, "propdtPhaseInt"))
	}
}

// propdtDrawOp draws a defined Op, a fixed undefined one or any int.
func propdtDrawOp(t *rapid.T) Op {
	switch rapid.IntRange(0, 2).Draw(t, "propdtOpKind") {
	case 0:
		return rapid.SampledFrom(propdtDefinedOps).Draw(t, "propdtDefinedOp")
	case 1:
		return rapid.SampledFrom(propdtUndefinedOps).Draw(t, "propdtUndefinedOp")
	default:
		return Op(rapid.Int().Draw(t, "propdtOpInt"))
	}
}

// propdtRepeatTo repeats unit and cuts it to exactly n bytes; the cut may split a UTF-8 sequence.
func propdtRepeatTo(unit string, n int) string {
	if unit == "" {
		unit = "a"
	}
	return strings.Repeat(unit, n/len(unit)+1)[:n]
}

// propdtWithNUL returns 1 to 5 plain components with a NUL inserted at a rune boundary.
func propdtWithNUL(t *rapid.T) string {
	comps := drawPlainComponents(t, 1, 5)
	insertAtBoundary(t, comps, "\x00")
	return strings.Join(comps, "/")
}

// propdtGenPath generates arbitrary paths of 0 to propdtMaxInput bytes: shared shaped paths, the empty string, raw
// bytes, paths with a NUL, raw bytes repeated past 4,096 bytes, and well-formed paths near and over the limit.
func propdtGenPath() *rapid.Generator[string] {
	shaped := genShapedPath()
	return rapid.Custom(func(t *rapid.T) string {
		switch rapid.IntRange(0, 6).Draw(t, "propdtPathKind") {
		case 0:
			return shaped.Draw(t, "propdtShaped").Path
		case 1:
			return ""
		case 2:
			return string(rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "propdtBytes"))
		case 3:
			return propdtWithNUL(t)
		case 4:
			unit := rapid.SliceOfN(rapid.Byte(), 1, 32).Draw(t, "propdtUnit")
			return propdtRepeatTo(string(unit), rapid.IntRange(maxPathBytes-8, propdtMaxInput).Draw(t, "propdtLen"))
		case 5:
			return fillPath(t, drawSeed(t), rapid.IntRange(maxPathBytes-8, maxPathBytes).Draw(t, "propdtNear"))
		default:
			return fillPath(t, drawSeed(t), rapid.IntRange(maxPathBytes+1, propdtMaxInput).Draw(t, "propdtOver"))
		}
	})
}

// propdtGenRejected generates paths the Canonicalizer must reject: every rejected shared shape, a NUL, a leading
// invalid byte, and well-formed paths of 4,097 to propdtMaxInput bytes.
func propdtGenRejected() *rapid.Generator[string] {
	shapes := make([]pathShape, 0, numPathShapes-firstRejectedShape)
	for s := firstRejectedShape; s < numPathShapes; s++ {
		shapes = append(shapes, s)
	}
	return rapid.Custom(func(t *rapid.T) string {
		switch rapid.IntRange(0, 3).Draw(t, "propdtRejectedKind") {
		case 0:
			return genPathOfShape(rapid.SampledFrom(shapes).Draw(t, "propdtRejectedShape")).Draw(t, "propdtRejectedPath")
		case 1:
			return propdtWithNUL(t)
		case 2:
			// 0xff never appears in UTF-8.
			return "\xff" + string(rapid.SliceOfN(rapid.Byte(), 0, 64).Draw(t, "propdtTail"))
		default:
			return fillPath(t, drawSeed(t), rapid.IntRange(maxPathBytes+1, propdtMaxInput).Draw(t, "propdtLong"))
		}
	})
}

// propdtGenLong generates paths of 4,097 to propdtMaxInput bytes: well-formed components, or raw bytes repeated.
func propdtGenLong() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		n := rapid.IntRange(maxPathBytes+1, propdtMaxInput).Draw(t, "propdtLongLen")
		if rapid.Bool().Draw(t, "propdtLongRaw") {
			return propdtRepeatTo(string(rapid.SliceOfN(rapid.Byte(), 1, 32).Draw(t, "propdtLongUnit")), n)
		}
		return fillPath(t, drawSeed(t), n)
	})
}

// propdtASCIIComp draws a component of ASCII letters, digits, '-' and '_'. With no '.', it can match no built-in
// protection and no pattern of the default permit except "**".
func propdtASCIIComp(t *rapid.T) string {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	n := rapid.IntRange(1, 12).Draw(t, "propdtASCIILen")
	b := make([]byte, n)
	for i := range b {
		b[i] = alphabet[rapid.IntRange(0, len(alphabet)-1).Draw(t, "propdtASCIIByte")]
	}
	return string(b)
}

// propdtASCIIComps draws minN to maxN components with propdtASCIIComp.
func propdtASCIIComps(t *rapid.T, minN, maxN int) []string {
	comps := make([]string, rapid.IntRange(minN, maxN).Draw(t, "propdtASCIIComps"))
	for i := range comps {
		comps[i] = propdtASCIIComp(t)
	}
	return comps
}

// propdtGenAllowAnchor generates paths of one to four propdtASCIIComp components. Under the default permit every
// read-class Op on them is Allow in both phases, so the run reaches Allow on every check.
func propdtGenAllowAnchor() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		return strings.Join(propdtASCIIComps(t, 1, 4), "/")
	})
}

// propdtGenCanaryAnchor generates 0 to 3 propdtASCIIComp components followed by .env or .env.<suffix> in a drawn
// case. The default permit's canaries cover them in both phases, so the run reaches Canary on every check.
func propdtGenCanaryAnchor() *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		last := caseOf(t, ".env")
		if rapid.Bool().Draw(t, "propdtEnvSuffix") {
			last += "." + propdtASCIIComp(t)
		}
		return strings.Join(append(propdtASCIIComps(t, 0, 3), last), "/")
	})
}

// propdtSweep calls Decide on path for every Decider in ds, every Phase in the fixed lists plus ph, and every Op in
// the fixed lists plus op, and fails t unless each call returns without panicking, returns Deny, Allow or Canary,
// and returns Deny whenever the Phase is invalid, the Op is undefined, the path is rejected or the Decider is nil.
// It reports whether Canonical rejected path.
func propdtSweep(t *rapid.T, c *propdtCounts, ds []propdtDecider, path string, ph Phase, op Op) (rejected bool) {
	rejected = propdtCanonical(t, path) != nil
	if len(path) > maxPathBytes {
		c.longPaths++
	}
	if !utf8.ValidString(path) {
		c.invalidUTF8++
	}
	if path == "" {
		c.emptyPaths++
	}
	phases := append(slices.Concat(propdtValidPhases, propdtInvalidPhases), ph)
	ops := append(slices.Concat(propdtDefinedOps, propdtUndefinedOps), op)
	for _, dc := range ds {
		for _, p := range phases {
			for _, o := range ops {
				v, panicV := propdtDecide(dc.d, p, o, path)
				fail := func(why string) {
					t.Fatalf("%s Decider: Decide(Phase %d, Op %d, %s) %s (Canonical rejected: %v)\n--- document ---\n%s--- end ---",
						dc.name, int(p), int(o), propdtShow(path), why, rejected, dc.doc)
				}
				if panicV != nil {
					fail(fmt.Sprintf("panicked: %v", panicV))
				}
				switch v {
				case Deny, Allow, Canary:
					c.verdicts[v]++
				default:
					fail(fmt.Sprintf("= Verdict %d, want one of Deny, Allow, Canary", int(v)))
				}
				validPh, definedOp := propdtPhaseValid(p), propdtOpDefined(o)
				if !validPh {
					c.invalidPhase++
				}
				if !definedOp {
					c.undefinedOp++
				}
				if validPh && definedOp && rejected {
					c.rejectedPath++
				}
				switch {
				case v == Deny:
				case !validPh:
					fail(fmt.Sprintf("= %v, want Deny for an invalid Phase", v))
				case !definedOp:
					fail(fmt.Sprintf("= %v, want Deny for an undefined Op", v))
				case rejected:
					fail(fmt.Sprintf("= %v, want Deny for a path the Canonicalizer rejects", v))
				case dc.d == nil:
					fail(fmt.Sprintf("= %v, want Deny from a nil Decider", v))
				}
			}
		}
	}
	return rejected
}

// Feature: policy-and-capfs, Property 13: Decide totality and fail-closed. For any Phase value, Op value and path
// string (including the empty string, invalid UTF-8 and paths over 4,096 bytes), Decide returns exactly one of Deny,
// Allow or Canary without panicking; it returns Deny whenever the Phase is invalid, the Op is undefined, or the
// Canonicalizer rejects the path, and never matches an uncanonicalized path against any Pattern.
//
// **Validates: Requirements 10.1, 10.2, 10.3, 10.4, 10.5**
func TestPropDecideTotal(t *testing.T) {
	t.Parallel() // see "Parallel tests" in main_test.go
	// Requirement 10.2: the zero Verdict is Deny, and the three Verdicts are distinct.
	var zero Verdict
	if zero != Deny || Deny == Allow || Deny == Canary || Allow == Canary {
		t.Fatalf("Verdict values: zero=%d Deny=%d Allow=%d Canary=%d, want zero == Deny and three distinct values",
			int(zero), int(Deny), int(Allow), int(Canary))
	}

	def, err := gpMustParse(t, DefaultPermitBytes()).Decider()
	if err != nil {
		t.Fatalf("default permit Decider: %v", err)
	}
	zeroD, err := Permit{}.Decider()
	if err != nil {
		t.Fatalf("zero Permit Decider: %v", err)
	}
	// The default permit's agent:code phase has writable = ["**"], and every Op is read-class or write-class there,
	// so a rejected path matched against it uncanonicalized would come back Allow or Canary rather than Deny.
	fixed := []propdtDecider{{name: "default", d: def}, {name: "zero", d: zeroD}, {name: "nil", d: nil}}

	var c propdtCounts
	genDoc, genPath, genRejected := genPermitDocAny(), propdtGenPath(), propdtGenRejected()
	genAllow, genCanary := propdtGenAllowAnchor(), propdtGenCanaryAnchor()
	rapid.Check(t, func(t *rapid.T) {
		g := genDoc.Draw(t, "propdtDoc")
		gd, err := gpMustParse(t, g.Doc).Decider()
		if err != nil {
			t.Fatalf("generated Decider: %v\n--- document ---\n%s--- end ---", err, g.Doc)
		}
		c.generated++
		ds := append(slices.Clone(fixed), propdtDecider{name: "generated", d: gd, doc: g.Doc})

		ph, op := propdtDrawPhase(t), propdtDrawOp(t)
		propdtSweep(t, &c, ds, genPath.Draw(t, "propdtPath"), ph, op)

		r := genRejected.Draw(t, "propdtRejected")
		if !propdtSweep(t, &c, ds, r, ph, op) {
			t.Fatalf("Canonical accepted %s, which the generator draws only from must-reject forms", propdtShow(r))
		}

		propdtSweep(t, &c, ds, genAllow.Draw(t, "propdtAllow"), ph, op)
		propdtSweep(t, &c, ds, genCanary.Draw(t, "propdtCanary"), ph, op)
	})
	if t.Failed() {
		return
	}
	for _, r := range []struct {
		name string
		n    int
	}{
		{"calls with an invalid Phase", c.invalidPhase},
		{"calls with an undefined Op", c.undefinedOp},
		{"calls with a valid Phase and defined Op on a rejected path", c.rejectedPath},
		{"Deny verdicts", c.verdicts[Deny]},
		{"Allow verdicts", c.verdicts[Allow]},
		{"Canary verdicts", c.verdicts[Canary]},
		{"generated Deciders", c.generated},
		{"paths over 4,096 bytes", c.longPaths},
		{"paths that are not valid UTF-8", c.invalidUTF8},
		{"empty paths", c.emptyPaths},
	} {
		if r.n == 0 {
			t.Errorf("the run reached no %s", r.name)
		}
	}
}
