package policy

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// propdetGoroutines is how many goroutines parse each document concurrently, besides the two sequential calls on
// the test goroutine.
const propdetGoroutines = 4

// propdetKind is how a document for Property 6 was made.
type propdetKind int

const (
	propdetGenerated  propdetKind = iota // a genPermitDocAny document, meant to be accepted
	propdetUnknownKey                    // gpSpliceUnknownKey
	propdetWrongType                     // gpSpliceWrongType
	propdetBadCred                       // gpWithBadCredential
	propdetBadHost                       // gpWithHost with an invalid or banned host
	propdetTruncated                     // a generated document cut at a drawn byte
	propdetByteFlip                      // a generated document with one byte replaced
	propdetBadUTF8                       // a generated document with an invalid UTF-8 sequence inserted
	propdetDoubled                       // a generated document written twice (keys and tables defined twice)
	propdetAtLimit                       // a generated document padded with a comment to exactly maxPermitBytes
	propdetOverLimit                     // a generated document padded with a comment past maxPermitBytes
	propdetRandom                        // random bytes

	numPropdetKinds
)

var propdetKindNames = [numPropdetKinds]string{
	"generated", "unknown key", "wrong type", "bad credential", "bad host", "truncated", "byte flip",
	"invalid UTF-8", "doubled", "padded to the limit", "padded over the limit", "random bytes",
}

func (k propdetKind) String() string {
	if k < 0 || k >= numPropdetKinds {
		return "invalid-kind"
	}
	return propdetKindNames[k]
}

// propdetNoPad, drawn from propdetPadPool, means a check adds no padded document.
const propdetNoPad = numPropdetKinds

// propdetPadPool is the draw of a check's padded document: none, or one padded to or past the limit. rapid draws
// early entries more often, so the padded kinds come last.
var propdetPadPool = []propdetKind{
	propdetNoPad, propdetNoPad, propdetNoPad, propdetNoPad, propdetNoPad, propdetNoPad, propdetNoPad, propdetNoPad,
	propdetAtLimit, propdetOverLimit,
}

// propdetBadHosts are hosts Parse must reject in every host position: banned GitHub hosts, uppercase, a trailing
// dot, IP literals, an empty label, a label with a leading hyphen, and a 254-byte host.
var propdetBadHosts = []string{
	"github.com", "www.github.com", "Registry.example.com", "example.com.", "10.0.0.1", "a..example.com",
	"-a.example.com", strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." +
		strings.Repeat("d", 58) + ".com",
}

// propdetPad appends a comment to doc so the result is exactly n bytes long. It returns doc unchanged if doc is too
// long for the padding.
func propdetPad(doc []byte, n int) []byte {
	fill := n - len(doc) - 3 // "\n#" before the fill, "\n" after it
	if fill < 0 {
		return doc
	}
	out := make([]byte, 0, n)
	out = append(out, doc...)
	out = append(out, "\n#"...)
	out = append(out, bytes.Repeat([]byte{'x'}, fill)...)
	return append(out, '\n')
}

// propdetMakeDoc makes a document of the given kind from the generated document doc and its model. The mutators do
// not change the model, so one generated document serves every kind of a check.
func propdetMakeDoc(t *rapid.T, doc []byte, model gpDoc, kind propdetKind) []byte {
	switch kind {
	case propdetRandom:
		doc = rapid.SliceOfN(rapid.Byte(), 0, 256).Draw(t, "randomBytes")
	case propdetUnknownKey:
		doc = gpSpliceUnknownKey(t, model).Doc
	case propdetWrongType:
		doc = gpSpliceWrongType(t, model).Doc
	case propdetBadCred:
		doc = gpWithBadCredential(t, model).Model.render()
	case propdetBadHost:
		hk := gpHostKind(rapid.IntRange(0, int(numGPHostKinds)-1).Draw(t, "hostKind"))
		m, _ := gpWithHost(t, model, hk, rapid.SampledFrom(propdetBadHosts).Draw(t, "badHost"))
		doc = m.render()
	case propdetTruncated:
		doc = doc[:rapid.IntRange(0, len(doc)).Draw(t, "cutAt")]
	case propdetByteFlip:
		if len(doc) > 0 {
			doc = bytes.Clone(doc)
			doc[rapid.IntRange(0, len(doc)-1).Draw(t, "flipAt")] = rapid.Byte().Draw(t, "flipTo")
		}
	case propdetBadUTF8:
		i := rapid.IntRange(0, len(doc)).Draw(t, "insertAt")
		seq := rapid.SampledFrom(invalidUTF8Seqs).Draw(t, "invalidSeq")
		doc = append(append(append([]byte{}, doc[:i]...), seq...), doc[i:]...)
	case propdetDoubled:
		doc = append(append(bytes.Clone(doc), '\n'), doc...)
	case propdetAtLimit:
		doc = propdetPad(doc, maxPermitBytes)
	case propdetOverLimit:
		doc = propdetPad(doc, maxPermitBytes+rapid.IntRange(1, 64).Draw(t, "over"))
	}
	return doc
}

// propdetResult is one Parse outcome. A panic is recorded instead of propagated, so it can be reported with its
// document, including when it happens on another goroutine.
type propdetResult struct {
	p      Permit
	err    error
	panicV any
}

func propdetCall(doc []byte) (r propdetResult) {
	defer func() {
		if v := recover(); v != nil {
			r = propdetResult{panicV: v}
		}
	}()
	r.p, r.err = Parse(doc)
	return r
}

func (r propdetResult) String() string {
	switch {
	case r.panicV != nil:
		return fmt.Sprintf("panic(%v)", r.panicV)
	case r.err != nil:
		return fmt.Sprintf("error %q", r.err.Error())
	default:
		return "a Permit and a nil error"
	}
}

// propdetDiff returns "" if a and b are the same outcome: two Permit_Equal Permits with nil errors, or two errors
// with identical text that agree on wrapping ErrInvalidPermit. Otherwise it describes the difference.
func propdetDiff(a, b propdetResult) string {
	switch {
	case a.panicV != nil || b.panicV != nil:
		return fmt.Sprintf("%v, then %v", a, b)
	case (a.err == nil) != (b.err == nil):
		return fmt.Sprintf("%v, then %v", a, b)
	case a.err == nil && !a.p.Equal(b.p):
		return "two Permits that are not Permit_Equal"
	case a.err != nil && a.err.Error() != b.err.Error():
		return fmt.Sprintf("error %q, then error %q", a.err.Error(), b.err.Error())
	case a.err != nil && errors.Is(a.err, ErrInvalidPermit) != errors.Is(b.err, ErrInvalidPermit):
		return fmt.Sprintf("errors with the same text %q that disagree on wrapping ErrInvalidPermit", a.err.Error())
	}
	return ""
}

// propdetShow formats doc for a failure message, cutting long documents.
func propdetShow(doc []byte) string {
	const shown = 4096
	if len(doc) <= shown {
		return fmt.Sprintf("--- document (%d bytes) ---\n%q\n--- end ---", len(doc), doc)
	}
	return fmt.Sprintf("--- document (%d bytes, first %d shown) ---\n%q\n--- end ---", len(doc), shown, doc[:shown])
}

// propdetCheck parses doc twice on the calling goroutine and once on each of propdetGoroutines goroutines, and fails
// through fatalf unless every outcome matches the first one and doc is unchanged. It returns the first outcome.
func propdetCheck(fatalf func(format string, args ...any), doc []byte, kind propdetKind) propdetResult {
	orig := bytes.Clone(doc)

	first := propdetCall(doc)
	if first.panicV != nil {
		fatalf("Parse panicked on a %v document: %v\n%s", kind, first.panicV, propdetShow(orig))
		return first
	}
	if d := propdetDiff(first, propdetCall(doc)); d != "" {
		fatalf("two sequential Parse calls on a %v document returned %s\n%s", kind, d, propdetShow(orig))
		return first
	}

	var wg sync.WaitGroup
	results := make([]propdetResult, propdetGoroutines)
	for i := range results {
		wg.Go(func() { results[i] = propdetCall(doc) })
	}
	wg.Wait()
	for i, r := range results {
		if d := propdetDiff(first, r); d != "" {
			fatalf("Parse on a %v document returned %s on goroutine %d\n%s", kind, d, i, propdetShow(orig))
			return first
		}
	}
	if !bytes.Equal(doc, orig) {
		fatalf("Parse changed its input %v document\n%s", kind, propdetShow(orig))
	}
	return first
}

// propdetCounts tallies the documents Property 6 checked.
type propdetCounts struct {
	accepted, rejected, concurrent int
	drawn, rejectedBy              [numPropdetKinds]int
}

func (c *propdetCounts) add(kind propdetKind, r propdetResult) {
	c.concurrent++
	c.drawn[kind]++
	if r.err == nil {
		c.accepted++
	} else {
		c.rejected++
		c.rejectedBy[kind]++
	}
}

// Feature: policy-and-capfs, Property 6: For any byte document, two Parse calls return two Permit_Equal Permits or
// two errors with identical text. The documents are accepted permits, permits the schema mutators break, permits
// with byte-level damage, permits padded to and past the size limit, and random bytes. Each document is also parsed
// concurrently on several goroutines, and every outcome must match the first sequential one.
//
// Each check draws one generated document and checks a document of every unpadded kind made from it. The padded
// kinds build documents of about 1 MiB, which take most of a second under -race to parse six times, so a check
// adds a padded document only now and then (propdetPadPool). Each run then checks one document padded to exactly
// maxPermitBytes and one padded to maxPermitBytes+1, both made from a generated document Parse accepted during the
// run. So every kind is reached in every run whatever the check count, and the default run stays fast.
//
// **Validates: Requirements 3.2**
func TestPropParseDeterminism(t *testing.T) {
	var c propdetCounts
	var base []byte // a generated document Parse accepted, the base of the boundary documents

	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDocAny().Draw(rt, "permit")
		for kind := range numPropdetKinds {
			if kind == propdetAtLimit || kind == propdetOverLimit {
				continue
			}
			doc := propdetMakeDoc(rt, g.Doc, g.Model, kind)
			r := propdetCheck(rt.Fatalf, doc, kind)
			c.add(kind, r)
			if base == nil && kind == propdetGenerated && r.err == nil {
				base = bytes.Clone(doc)
			}
		}
		if kind := rapid.SampledFrom(propdetPadPool).Draw(rt, "padKind"); kind != propdetNoPad {
			c.add(kind, propdetCheck(rt.Fatalf, propdetMakeDoc(rt, g.Doc, g.Model, kind), kind))
		}
	})
	if t.Failed() {
		return
	}

	if base == nil {
		t.Fatalf("no generated document was accepted, so there is no base for the padded documents")
	}
	for _, b := range []struct {
		kind propdetKind
		size int
	}{
		{propdetAtLimit, maxPermitBytes},
		{propdetOverLimit, maxPermitBytes + 1},
	} {
		doc := propdetPad(base, b.size)
		if len(doc) != b.size {
			t.Fatalf("padding a %d-byte document to %d bytes made %d bytes", len(base), b.size, len(doc))
		}
		c.add(b.kind, propdetCheck(t.Fatalf, doc, b.kind))
	}

	accepted, rejected, concurrent, drawn, rejectedBy := c.accepted, c.rejected, c.concurrent, c.drawn, c.rejectedBy
	var by strings.Builder
	for k := range numPropdetKinds {
		fmt.Fprintf(&by, "; %v %d (%d rejected)", k, drawn[k], rejectedBy[k])
	}
	t.Logf("accepted %d, rejected %d, parsed concurrently %d%s", accepted, rejected, concurrent, by.String())
	if accepted == 0 {
		t.Errorf("no generated document was accepted")
	}
	if rejected == 0 {
		t.Errorf("no generated document was rejected")
	}
	if concurrent == 0 {
		t.Errorf("no document was parsed concurrently")
	}
	for k := range numPropdetKinds {
		if drawn[k] == 0 {
			t.Errorf("no %v document was generated", k)
		}
	}
}
