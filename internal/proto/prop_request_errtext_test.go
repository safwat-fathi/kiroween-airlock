package proto

import (
	"errors"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: proto, Property 13: DecodeRequest errors never carry guest content. For any malformed or out-of-range JSON
// document, including one whose argv, dir or env entries contain secret-looking or adversarial text, DecodeRequest's
// returned error names the offending JSON key and the kind of defect, but neither its text nor the text of any error
// reachable through errors.Unwrap contains any argv element, the value of dir, or any env name or value from the input.
//
// **Validates: Requirements 5.11**
//
// The documents come from genRequestBadDoc. Each carries unique markers as argv elements, as dir, as an env name and value
// and as the name of an unknown key, and sometimes as the value of a field of the wrong type. The error must wrap
// ErrInvalidRequest, hold no marker anywhere along its chain, and, for a defect in a field, hold that field's key.
func TestPropRequestErrText(t *testing.T) {
	var tr reachTracker
	gen := genRequestBadDoc()
	tr.check(t, func(rt *rapid.T) {
		d := gen.Draw(rt, "document")
		_, err := DecodeRequest(d.doc)
		if err == nil {
			rt.Fatalf("a %q document was accepted: %q", d.kind, d.doc)
		}
		if !errors.Is(err, ErrInvalidRequest) {
			rt.Fatalf("error %q for a %q document does not wrap ErrInvalidRequest", err, d.kind)
		}
		for e := error(err); e != nil; e = errors.Unwrap(e) {
			for _, m := range d.markers {
				if strings.Contains(e.Error(), m) {
					rt.Fatalf("error text %q for a %q document holds the guest string %q (document %q)", e, d.kind, m, d.doc)
				}
			}
		}
		if key := propRequestErrTextKey(d.kind); key != "" {
			if !strings.Contains(err.Error(), key) {
				rt.Fatalf("error %q for a %q document does not name the key %q", err, d.kind, key)
			}
			tr.seen("error names " + key)
		}
		tr.seen("kind " + d.kind)
	}, "error names rows", "error names clone.bytes", "error names argv", "error names env", "kind unknown key",
		"kind unknown key in clone", "kind second object", "kind cut short")
}

// propRequestErrTextKey returns the JSON key that the text of an error for a bad document of this kind must name: the key
// that the kind's name starts with. It is "" for the kinds that are not a defect of one field.
func propRequestErrTextKey(kind string) string {
	for _, k := range []string{"clone.bytes", "clone.entries", "clone", "seed_len", "rows", "cols", "argv", "env", "dir", "tty"} {
		if strings.HasPrefix(kind, k+" ") {
			return k
		}
	}
	return ""
}
