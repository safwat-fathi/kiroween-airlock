package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

// ErrInvalidAirlockToml is wrapped by every error Narrow returns (Requirement 14.12).
var ErrInvalidAirlockToml = errors.New("policy: invalid airlock.toml")

// maxAirlockTomlBytes is the largest airlock.toml document Narrow accepts (Requirement 14.2).
const maxAirlockTomlBytes = 64 << 10

// maxEchoBytes caps each airlock.toml name or key part echoed in a Narrow error (Requirement 14.15, D-40).
const maxEchoBytes = 128

// Narrow returns base restricted by the project's airlock.toml document. airlock.toml can only select a subset of
// the base Permit's registries, agents and providers; it can never add anything (Requirement 14).
//
// # Wire schema
//
// Every key is optional. Keys are case-sensitive and must be byte-identical to a key listed here (airlockSchema);
// any other key, at any level, is rejected with its Key_Path, as is a value of the wrong TOML type.
//
//	registries = ["npm", "packagist"]   # registry entry names in the base Permit
//	agents = ["claude"]                 # Agent_Names in the base Permit
//	providers = ["anthropic"]           # provider entry names in the base Permit
//
// For each category, an absent key keeps every base entry; a present key, even an empty list, keeps exactly the
// named entries (D-38). Names match the base entry names byte for byte, with no case folding, normalization or
// trimming. A name that is not in the base, or that appears twice in one category, is an error naming the category
// and the entry (D-37, D-38). Kept entries stay in base order. A dropped registry or provider takes all of its
// routes, and so their upstream hosts, with it (D-39). Path rules, canaries, canary actions, package outputs,
// limits, Connect_Hosts and MCP servers cannot be named and are never changed.
//
// # Errors and immutability
//
// On any failure Narrow returns the zero Permit and an error wrapping ErrInvalidAirlockToml. Echoed names and key
// parts are cut to at most 128 bytes at a UTF-8 boundary and marked with "..." (D-40); Narrow does not sanitize
// terminal escapes, which cmd/airlock does with proto.Sanitize before printing. Narrow works on a deep copy, so
// base is never changed and later changes to the result never reach base (Requirement 14.11). Narrowing the result
// again with the same document returns an Equal Permit (Requirement 14.10).
func Narrow(base Permit, airlockToml []byte) (Permit, error) {
	p, err := narrow(base, airlockToml)
	if err != nil {
		return Permit{}, err
	}
	return p, nil
}

// airlockSchema is the wire schema in Narrow's doc comment, as checkTOMLKeys enforces it. It must list the same
// keys as wireAirlock's toml tags.
var airlockSchema = tomlTable(map[string]*tomlSchema{
	"registries": tomlStringArray,
	"agents":     tomlStringArray,
	"providers":  tomlStringArray,
})

// wireAirlock mirrors airlockSchema. A nil pointer means the key is absent; a non-nil pointer to an empty slice
// means the key selects no entries.
type wireAirlock struct {
	Registries *[]string `toml:"registries"`
	Agents     *[]string `toml:"agents"`
	Providers  *[]string `toml:"providers"`
}

func narrow(base Permit, doc []byte) (Permit, error) {
	if len(doc) > maxAirlockTomlBytes {
		return Permit{}, fmt.Errorf("%w: document is %d bytes, over the limit of %d",
			ErrInvalidAirlockToml, len(doc), maxAirlockTomlBytes)
	}
	if !utf8.Valid(doc) {
		return Permit{}, fmt.Errorf("%w: document is not valid UTF-8 (first bad byte at offset %d)",
			ErrInvalidAirlockToml, firstInvalidUTF8(doc))
	}
	// Pass 1: exact keys and TOML types against airlockSchema. go-toml's struct decoding would accept `Registries`
	// for `registries`, so it only ever sees a document whose keys are already exact.
	tree, err := decodeAirlockTree(doc)
	if err != nil {
		return Permit{}, err
	}
	if ke := checkTOMLKeys(tree, airlockSchema); ke != nil {
		return Permit{}, fmt.Errorf("%w: %s", ErrInvalidAirlockToml, ke.Describe(maxEchoBytes))
	}
	// Pass 2: decode into the wire struct. Every key now matches a toml tag exactly.
	var w wireAirlock
	if err := decodeStrict(doc, &w, ErrInvalidAirlockToml); err != nil {
		return Permit{}, err
	}

	// Validate every category against the untouched base before building anything.
	regNames := make([]string, len(base.registries))
	for i, r := range base.registries {
		regNames[i] = r.name
	}
	provNames := make([]string, len(base.providers))
	for i, pr := range base.providers {
		provNames[i] = pr.Provider
	}
	keepReg, err := selection("registries", w.Registries, regNames)
	if err != nil {
		return Permit{}, err
	}
	keepAgent, err := selection("agents", w.Agents, base.agents)
	if err != nil {
		return Permit{}, err
	}
	keepProv, err := selection("providers", w.Providers, provNames)
	if err != nil {
		return Permit{}, err
	}

	p := base.clone()
	if keepReg != nil {
		// A registry owns its routes, so deleting the entry deletes its routes and their hosts (D-39).
		p.registries = slices.DeleteFunc(p.registries, func(r registry) bool { return !keepReg[r.name] })
	}
	if keepAgent != nil {
		p.agents = slices.DeleteFunc(p.agents, func(a string) bool { return !keepAgent[a] })
	}
	if keepProv != nil {
		// A provider is its one route; deleting it deletes the route and its host (D-39).
		p.providers = slices.DeleteFunc(p.providers, func(pr ProviderRoute) bool { return !keepProv[pr.Provider] })
	}
	return p, nil
}

// decodeAirlockTree is decodeStrict into a tomlTree, except that a decoder error naming a key (a duplicate key or
// table, an out-of-range number) echoes each key part cut to maxEchoBytes (D-40). Any key in the document can reach
// such an error before checkTOMLKeys runs, so decodeStrict's uncapped key path is not used here. Errors without a
// key go through translateDecodeError, which echoes no document text.
func decodeAirlockTree(doc []byte) (tree tomlTree, err error) {
	defer func() {
		if r := recover(); r != nil {
			tree, err = nil, fmt.Errorf("%w: the TOML decoder failed on this document", ErrInvalidAirlockToml)
		}
	}()
	derr := toml.NewDecoder(bytes.NewReader(doc)).DisallowUnknownFields().Decode(&tree)
	if derr == nil {
		return tree, nil
	}
	var de *toml.DecodeError
	if errors.As(derr, &de) && len(de.Key()) > 0 {
		parts := make([]string, len(de.Key()))
		for i, k := range de.Key() {
			parts[i] = capKeyPart(k, maxEchoBytes)
		}
		row, col := de.Position()
		return nil, fmt.Errorf("%w: key \"%s\" (line %d, column %d): %s", ErrInvalidAirlockToml,
			strings.Join(parts, "."), row, col, describeDecodeError(de.Error()))
	}
	return nil, translateDecodeError(derr, ErrInvalidAirlockToml)
}

// selection checks the names listed for one category against the base entry names. It returns nil when the
// category is absent (keep everything), and otherwise the set of names to keep, which is empty for an empty list.
// Names are checked in document order, so the reported entry is the first offending one.
func selection(category string, listed *[]string, baseNames []string) (map[string]bool, error) {
	if listed == nil {
		return nil, nil
	}
	keep := make(map[string]bool, len(*listed))
	for _, n := range *listed {
		if keep[n] {
			return nil, fmt.Errorf("%w: %s: entry \"%s\" appears more than once",
				ErrInvalidAirlockToml, category, capKeyPart(n, maxEchoBytes))
		}
		if !slices.Contains(baseNames, n) {
			return nil, fmt.Errorf("%w: %s: unknown entry \"%s\" (not in the base permit; names match byte for byte)",
				ErrInvalidAirlockToml, category, capKeyPart(n, maxEchoBytes))
		}
		keep[n] = true
	}
	return keep, nil
}
