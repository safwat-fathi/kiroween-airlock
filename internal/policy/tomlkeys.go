package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

// Strict TOML key checking, shared by Parse (permit.toml) and Narrow (airlock.toml).
//
// go-toml v2 matches document keys to struct fields case-insensitively when no exact match exists, and
// DisallowUnknownFields does not stop that, so `Writable` would land in the `writable` field. Its errors for keys
// inside inline tables also carry a shortened key path. The callers therefore decode the document twice: first into a
// generic tree (map[string]any), which checkTOMLKeys walks against an explicit tomlSchema that requires every key
// to be byte-identical to a schema key and every value to have the schema's TOML type; then, only once the tree
// passes, into the wire structs. After the walk, every document key matches a struct tag exactly, so go-toml's
// case-insensitive fallback never applies.
//
// Usage:
//
//	var tree tomlTree
//	if err := decodeStrict(doc, &tree, sentinel); err != nil { ... }
//	if ke := checkTOMLKeys(tree, schema); ke != nil {
//		return fmt.Errorf("%w: %s", sentinel, ke.Describe(maxPartBytes))
//	}
//	var w wireStruct
//	if err := decodeStrict(doc, &w, sentinel); err != nil { ... }

// tomlTree is the generic decode target for the first pass. It is a named type on purpose: go-toml v2.4.3 decodes a
// plain map[string]any (or any) through a fused fast path whose errors carry no key, so an out-of-range integer
// would be reported without its Key_Path. A named map type takes the general path, which attaches the key. Values
// inside are still decoded as map[string]any, []any and scalars.
type tomlTree map[string]any

// tomlKind is the TOML type a tomlSchema node accepts.
type tomlKind int

const (
	tomlKindInvalid     tomlKind = iota // the zero value accepts nothing (fail closed)
	tomlKindString                      // a string
	tomlKindInt                         // an integer
	tomlKindStringArray                 // an array whose elements are all strings (possibly empty)
	tomlKindTable                       // a table (standard or inline) with exactly the keys in fields
	tomlKindTableArray                  // an array of tables ([[x]] or an inline array of inline tables), each with keys in fields
	tomlKindMap                         // a table whose keys are dynamic (any name); every value matches elem
)

// tomlSchema describes the value one TOML key may hold.
type tomlSchema struct {
	kind   tomlKind
	fields map[string]*tomlSchema // tomlKindTable, tomlKindTableArray: the exact keys allowed, byte for byte
	elem   *tomlSchema            // tomlKindMap: the schema of the value under each dynamic key
}

var (
	tomlString      = &tomlSchema{kind: tomlKindString}
	tomlInt         = &tomlSchema{kind: tomlKindInt}
	tomlStringArray = &tomlSchema{kind: tomlKindStringArray}
)

// tomlTable returns a schema node for a table holding exactly fields.
func tomlTable(fields map[string]*tomlSchema) *tomlSchema {
	return &tomlSchema{kind: tomlKindTable, fields: fields}
}

// tomlTableArray returns a schema node for an array of tables, each holding exactly fields.
func tomlTableArray(fields map[string]*tomlSchema) *tomlSchema {
	return &tomlSchema{kind: tomlKindTableArray, fields: fields}
}

// tomlMap returns a schema node for a table with dynamic keys whose values all match elem. The caller validates the
// key names themselves (for example phase names) after decoding.
func tomlMap(elem *tomlSchema) *tomlSchema {
	return &tomlSchema{kind: tomlKindMap, elem: elem}
}

// tomlKeyError is the first schema violation checkTOMLKeys found. It holds no document value, only key names and
// fixed type descriptions, so formatting it never echoes a secret.
type tomlKeyError struct {
	// Path is the Key_Path as key parts from the document root. Entries of an array of tables add no index, so a
	// key in any [[egress.registries.routes]] entry is egress.registries.routes.<key>.
	Path []string
	// Unknown is true when the last part of Path is a key the schema does not define; otherwise the key is defined
	// but its value has the wrong TOML type, described by Want and Got.
	Unknown   bool
	Want, Got string
}

// Describe returns the error text without a sentinel prefix. If maxPartBytes > 0, each key part longer than that is
// cut to at most maxPartBytes bytes on a rune boundary and marked with "...", so a document cannot make the error
// text arbitrarily long (D-40).
func (e *tomlKeyError) Describe(maxPartBytes int) string {
	parts := make([]string, len(e.Path))
	for i, p := range e.Path {
		parts[i] = capKeyPart(p, maxPartBytes)
	}
	path := strings.Join(parts, ".")
	if e.Unknown {
		return fmt.Sprintf("unknown key \"%s\"", path)
	}
	return fmt.Sprintf("key \"%s\": value has the wrong TOML type for this key: want %s, got %s", path, e.Want, e.Got)
}

// capKeyPart cuts s to at most limit bytes on a rune boundary, adding "..." when it cuts. limit <= 0 means no cap.
func capKeyPart(s string, limit int) string {
	if limit <= 0 || len(s) <= limit {
		return s
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// checkTOMLKeys walks tree (a document decoded by decodeStrict into a tomlTree) against root, which must be a
// tomlKindTable node. It visits table keys in byte order and array entries in document order and returns the first
// violation, or nil. The result depends only on tree, never on map iteration order.
func checkTOMLKeys(tree tomlTree, root *tomlSchema) *tomlKeyError {
	if root == nil || root.kind != tomlKindTable {
		return &tomlKeyError{Want: "a table schema", Got: "a schema of another kind"}
	}
	return walkTOMLFields(nil, tree, root.fields)
}

// childPath returns path extended by k without sharing path's backing array.
func childPath(path []string, k string) []string {
	return append(path[:len(path):len(path)], k)
}

func walkTOMLFields(path []string, m map[string]any, fields map[string]*tomlSchema) *tomlKeyError {
	for _, k := range sortedKeys(m) {
		child := childPath(path, k)
		s, ok := fields[k]
		if !ok {
			return &tomlKeyError{Path: child, Unknown: true}
		}
		if e := walkTOML(child, m[k], s); e != nil {
			return e
		}
	}
	return nil
}

func walkTOML(path []string, v any, s *tomlSchema) *tomlKeyError {
	typeErr := func(want, got string) *tomlKeyError { return &tomlKeyError{Path: path, Want: want, Got: got} }
	if s == nil {
		return typeErr("nothing (the schema defines no type for this key)", tomlTypeName(v))
	}
	switch s.kind {
	case tomlKindString:
		if _, ok := v.(string); !ok {
			return typeErr("a string", tomlTypeName(v))
		}
		return nil
	case tomlKindInt:
		if _, ok := v.(int64); !ok {
			return typeErr("an integer", tomlTypeName(v))
		}
		return nil
	case tomlKindStringArray:
		a, ok := v.([]any)
		if !ok {
			return typeErr("an array of strings", tomlTypeName(v))
		}
		for _, el := range a {
			if _, ok := el.(string); !ok {
				return typeErr("an array of strings", "an array holding "+tomlTypeName(el))
			}
		}
		return nil
	case tomlKindTable:
		m, ok := v.(map[string]any)
		if !ok {
			return typeErr("a table", tomlTypeName(v))
		}
		return walkTOMLFields(path, m, s.fields)
	case tomlKindTableArray:
		a, ok := v.([]any)
		if !ok {
			return typeErr("an array of tables", tomlTypeName(v))
		}
		for _, el := range a {
			m, ok := el.(map[string]any)
			if !ok {
				return typeErr("an array of tables", "an array holding "+tomlTypeName(el))
			}
			if e := walkTOMLFields(path, m, s.fields); e != nil {
				return e
			}
		}
		return nil
	case tomlKindMap:
		m, ok := v.(map[string]any)
		if !ok {
			return typeErr("a table", tomlTypeName(v))
		}
		for _, k := range sortedKeys(m) {
			if e := walkTOML(childPath(path, k), m[k], s.elem); e != nil {
				return e
			}
		}
		return nil
	default:
		return typeErr("nothing (the schema defines no type for this key)", tomlTypeName(v))
	}
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

// tomlTypeName names the TOML type go-toml decoded v from. It never includes the value.
func tomlTypeName(v any) string {
	switch v.(type) {
	case string:
		return "a string"
	case int64:
		return "an integer"
	case float64:
		return "a float"
	case bool:
		return "a boolean"
	case []any:
		return "an array"
	case map[string]any:
		return "a table"
	case time.Time, toml.LocalDate, toml.LocalTime, toml.LocalDateTime:
		return "a date or time"
	default:
		return "a value of another type"
	}
}

// decodeStrict decodes doc into v with unknown fields disallowed and turns every decoder error into an error
// wrapping sentinel, built only from the key and position. A panic inside the decoder is reported as an error too, so
// callers fail closed on any input.
func decodeStrict(doc []byte, v any, sentinel error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%w: the TOML decoder failed on this document", sentinel)
		}
	}()
	derr := toml.NewDecoder(bytes.NewReader(doc)).DisallowUnknownFields().Decode(v)
	if derr == nil {
		return nil
	}
	return translateDecodeError(derr, sentinel)
}

// maxReportedKeys caps how many unknown keys one error lists.
const maxReportedKeys = 8

// translateDecodeError rebuilds a go-toml error without its message or document context, which can echo document
// text (D-14). The decoder's message is only inspected to choose one of a few fixed descriptions.
func translateDecodeError(err, sentinel error) error {
	var sme *toml.StrictMissingError
	if errors.As(err, &sme) && len(sme.Errors) > 0 {
		keys := make([]string, 0, min(len(sme.Errors), maxReportedKeys))
		for i := range sme.Errors {
			if i == maxReportedKeys {
				break
			}
			e := &sme.Errors[i]
			row, col := e.Position()
			keys = append(keys, fmt.Sprintf("\"%s\" (line %d, column %d)", keyPath(e.Key()), row, col))
		}
		extra := ""
		if n := len(sme.Errors) - len(keys); n > 0 {
			extra = fmt.Sprintf(" and %d more", n)
		}
		return fmt.Errorf("%w: unknown key %s%s", sentinel, strings.Join(keys, ", "), extra)
	}
	var de *toml.DecodeError
	if errors.As(err, &de) {
		row, col := de.Position()
		what := describeDecodeError(de.Error())
		if k := de.Key(); len(k) > 0 {
			return fmt.Errorf("%w: key \"%s\" (line %d, column %d): %s", sentinel, keyPath(k), row, col, what)
		}
		return fmt.Errorf("%w: line %d, column %d: %s", sentinel, row, col, what)
	}
	return fmt.Errorf("%w: the document could not be decoded", sentinel)
}

// describeDecodeError maps a decoder message to a fixed description. The message itself is never returned.
func describeDecodeError(msg string) string {
	switch {
	case strings.Contains(msg, "cannot decode TOML"), strings.Contains(msg, "cannot store"),
		strings.Contains(msg, "cannot be stored"), strings.Contains(msg, "cannot reach element"):
		return "value has the wrong TOML type for this key"
	case strings.Contains(msg, "already"), strings.Contains(msg, "should be a table"):
		return "key or table is defined more than once, or conflicts with an earlier definition"
	case strings.Contains(msg, "too large"):
		return "number is out of range"
	default:
		return "document is not valid TOML here"
	}
}

// keyPath joins TOML key parts with dots, as written, to form the Key_Path.
func keyPath(k toml.Key) string {
	return strings.Join(k, ".")
}
