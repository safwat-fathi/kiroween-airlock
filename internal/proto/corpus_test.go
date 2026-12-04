package proto

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

// Fuzz corpus helpers (Requirements 4.12, 5.13, 10.8, 11.10 and 16.6).
//
// `go test` replays every file under testdata/fuzz/<target>/ as a test case, but
// it does not notice a seed file that was deleted or edited. The fuzz tests of
// this package call assertCorpusContains with the entries that the requirements
// name, so a missing or changed seed fails a test instead of silently shrinking
// the replayed corpus. internal/fuzz is not importable, so this file carries its
// own reader and writer for the format.
//
// Corpus file format ("go test fuzz v1"): a header line, then one line per
// argument of the fuzz function. This file supports the argument types that the
// fuzz targets of this package use:
//
//	string("...")        Go string literal
//	[]byte("...")        Go string literal
//	int(-5), uint8(7)    int, int8..int64, uint, uint8..uint64; also byte('a')
//	                     and rune('x'), which the Go tool itself writes
//
// Floats and bool are rejected so that an unexpected type fails loudly.

// corpusHeader is the first line of every corpus file.
const corpusHeader = "go test fuzz v1"

// corpusReporter is the part of testing.TB that the helpers need. A narrow
// interface lets a test hand in a recorder and assert that a check fails.
type corpusReporter interface {
	Helper()
	Errorf(format string, args ...any)
}

var _ corpusReporter = (*testing.T)(nil)

// corpusEntry is one parsed corpus file.
type corpusEntry struct {
	name string // file name inside the target directory
	args []any  // the fuzz function's arguments, in order
}

// parseCorpusFile decodes one corpus file into the arguments of the fuzz
// function. The result holds string, []byte and integer values (byte is uint8,
// rune is int32). It accepts what the Go tool accepts for those types: a CR
// before the header's newline, blank lines, and surrounding white space on a
// value line. It is stricter in two ways: a file with no value line is an
// error, and a type outside the list above is an error.
func parseCorpusFile(data []byte) ([]any, error) {
	lines := bytes.Split(data, []byte("\n")) // an empty input gives one empty line, which fails the header check
	if strings.TrimSuffix(string(lines[0]), "\r") != corpusHeader {
		return nil, fmt.Errorf("first line is not the %q header", corpusHeader)
	}
	var args []any
	for i, line := range lines[1:] {
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		v, err := corpusParseValue(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+2, err)
		}
		args = append(args, v)
	}
	if len(args) == 0 {
		return nil, errors.New("no value line after the header")
	}
	return args, nil
}

// corpusParseValue decodes one value line, a conversion such as string("x").
func corpusParseValue(line []byte) (any, error) {
	expr, err := parser.ParseExprFrom(token.NewFileSet(), "corpus", line, 0)
	if err != nil {
		return nil, err
	}
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return nil, errors.New("want a conversion such as string(...)")
	}
	if len(call.Args) != 1 || call.Ellipsis.IsValid() {
		return nil, errors.New("want exactly one argument")
	}
	val, kind, err := corpusScalar(call.Args[0])
	if err != nil {
		return nil, err
	}
	switch fun := call.Fun.(type) {
	case *ast.ArrayType:
		elt, ok := fun.Elt.(*ast.Ident)
		if fun.Len != nil || !ok || elt.Name != "byte" {
			return nil, errors.New("the only supported slice type is []byte")
		}
		s, err := corpusUnquote(val, kind)
		if err != nil {
			return nil, err
		}
		return []byte(s), nil
	case *ast.Ident:
		return corpusParseNamed(fun.Name, val, kind)
	default:
		return nil, errors.New("unsupported conversion type")
	}
}

// corpusScalar returns the source text and kind of a literal, with a leading
// minus folded into the text. Anything else is an error.
func corpusScalar(arg ast.Expr) (string, token.Token, error) {
	if u, ok := arg.(*ast.UnaryExpr); ok {
		lit, ok := u.X.(*ast.BasicLit)
		if !ok || u.Op != token.SUB {
			return "", token.ILLEGAL, errors.New("want a literal, optionally negated")
		}
		return "-" + lit.Value, lit.Kind, nil
	}
	lit, ok := arg.(*ast.BasicLit)
	if !ok {
		return "", token.ILLEGAL, errors.New("want a literal")
	}
	return lit.Value, lit.Kind, nil
}

func corpusUnquote(val string, kind token.Token) (string, error) {
	if kind != token.STRING {
		return "", errors.New("string literal required")
	}
	return strconv.Unquote(val)
}

// corpusParseNamed decodes the argument of a conversion to a named type.
func corpusParseNamed(typ, val string, kind token.Token) (any, error) {
	switch typ {
	case "string":
		s, err := corpusUnquote(val, kind)
		if err != nil {
			return nil, err
		}
		return s, nil
	case "byte", "rune":
		if kind == token.CHAR {
			return corpusParseChar(typ, val)
		}
		if kind != token.INT {
			return nil, errors.New("character or integer literal required")
		}
		if typ == "rune" {
			return corpusParseInt("int32", val)
		}
		return corpusParseUint("uint8", val)
	case "int", "int8", "int16", "int32", "int64":
		if kind != token.INT {
			return nil, errors.New("integer literal required")
		}
		return corpusParseInt(typ, val)
	case "uint", "uint8", "uint16", "uint32", "uint64":
		if kind != token.INT {
			return nil, errors.New("integer literal required")
		}
		return corpusParseUint(typ, val)
	default:
		return nil, errors.New("unsupported type; want string, []byte or an integer type")
	}
}

// corpusParseChar decodes a character literal for byte or rune.
func corpusParseChar(typ, val string) (any, error) {
	if len(val) < 3 || val[0] != '\'' || val[len(val)-1] != '\'' {
		return nil, errors.New("malformed character literal")
	}
	code, _, tail, err := strconv.UnquoteChar(val[1:len(val)-1], '\'')
	if err != nil {
		return nil, err
	}
	if tail != "" {
		return nil, errors.New("malformed character literal")
	}
	if typ == "rune" {
		return int32(code), nil
	}
	if code >= 256 {
		return nil, errors.New("a byte literal must be below 256")
	}
	return uint8(code), nil
}

func corpusParseInt(typ, val string) (any, error) {
	bits := map[string]int{"int": 64, "int8": 8, "int16": 16, "int32": 32, "int64": 64}[typ]
	i, err := strconv.ParseInt(val, 0, bits)
	if err != nil {
		return nil, err
	}
	switch typ {
	case "int":
		return int(i), nil
	case "int8":
		return int8(i), nil
	case "int16":
		return int16(i), nil
	case "int32":
		return int32(i), nil
	}
	return i, nil
}

func corpusParseUint(typ, val string) (any, error) {
	bits := map[string]int{"uint": 64, "uint8": 8, "uint16": 16, "uint32": 32, "uint64": 64}[typ]
	u, err := strconv.ParseUint(val, 0, bits)
	if err != nil {
		return nil, err
	}
	switch typ {
	case "uint":
		return uint(u), nil
	case "uint8":
		return uint8(u), nil
	case "uint16":
		return uint16(u), nil
	case "uint32":
		return uint32(u), nil
	}
	return u, nil
}

// corpusEncode renders the arguments as a corpus file. It reports an error for
// no argument or for a type that parseCorpusFile does not read.
func corpusEncode(args []any) ([]byte, error) {
	if len(args) == 0 {
		return nil, errors.New("a corpus entry needs at least one argument")
	}
	var b bytes.Buffer
	b.WriteString(corpusHeader + "\n")
	for i, a := range args {
		switch v := a.(type) {
		case string:
			fmt.Fprintf(&b, "string(%q)\n", v)
		case []byte:
			fmt.Fprintf(&b, "[]byte(%q)\n", v)
		case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
			fmt.Fprintf(&b, "%T(%d)\n", v, v)
		default:
			return nil, fmt.Errorf("argument %d: unsupported type %T", i, a)
		}
	}
	return b.Bytes(), nil
}

// encodeCorpusEntry returns the bytes of a corpus file holding args, quoted so
// that no seed file needs hand-quoting. It panics when args is empty or holds a
// type other than string, []byte or an integer type, because that is a mistake
// in the test and not a runtime condition.
func encodeCorpusEntry(args ...any) []byte {
	data, err := corpusEncode(args)
	if err != nil {
		panic("encodeCorpusEntry: " + err.Error())
	}
	return data
}

// corpusDir returns the directory of a fuzz target relative to the package
// directory. The target must be a plain name, so it cannot leave testdata/fuzz.
func corpusDir(target string) (string, error) {
	if target == "" || target == "." || !fs.ValidPath(target) || strings.Contains(target, "/") || strings.Contains(target, `\`) {
		return "", fmt.Errorf("%q is not a fuzz target name", target)
	}
	return filepath.Join("testdata", "fuzz", target), nil
}

// loadCorpus reads and parses every file of testdata/fuzz/<target>/, in file
// name order. A problem (an unreadable directory, a file that is not a regular
// file, a file that does not parse) is reported through t, and that file is
// left out of the result. An empty directory is not a problem here.
func loadCorpus(t corpusReporter, target string) []corpusEntry {
	t.Helper()
	dir, err := corpusDir(target)
	if err != nil {
		t.Errorf("corpus: %v", err)
		return nil
	}
	dirEntries, err := os.ReadDir(dir)
	if err != nil {
		t.Errorf("corpus %q: %v", target, err)
		return nil
	}
	var entries []corpusEntry
	for _, de := range dirEntries {
		if !de.Type().IsRegular() {
			t.Errorf("corpus %q: %q is not a regular file", target, de.Name())
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, de.Name()))
		if err != nil {
			t.Errorf("corpus %q: %q: %v", target, de.Name(), err)
			continue
		}
		args, err := parseCorpusFile(data)
		if err != nil {
			t.Errorf("corpus %q: %q: %v", target, de.Name(), err)
			continue
		}
		entries = append(entries, corpusEntry{name: de.Name(), args: args})
	}
	return entries
}

// assertCorpusContains reports through t each wanted entry that no file of
// testdata/fuzz/<target>/ holds. A wanted entry is the argument list of one
// corpus file, for example []any{[]byte("x")} or []any{"s", 5}. A file matches
// when it has the same number of arguments of the same types and values, in
// the same order. Problems in the corpus itself are reported too (see
// loadCorpus), and an empty want list is an error, because a check that wants
// nothing cannot fail.
func assertCorpusContains(t corpusReporter, target string, want ...[]any) {
	t.Helper()
	if len(want) == 0 {
		t.Errorf("corpus %q: no wanted entry given", target)
		return
	}
	have := map[string]bool{}
	for _, e := range loadCorpus(t, target) {
		if key, err := corpusEncode(e.args); err == nil {
			have[string(key)] = true
		}
	}
	for i, w := range want {
		key, err := corpusEncode(w)
		if err != nil {
			t.Errorf("corpus %q: wanted entry %d: %v", target, i, err)
			continue
		}
		if !have[string(key)] {
			t.Errorf("corpus %q: missing entry %d: %s", target, i, corpusSummary(key))
		}
	}
}

// corpusSummary shortens an encoded entry for a failure message. The encoding
// is quoted, so it holds no raw control byte.
func corpusSummary(encoded []byte) string {
	s := strings.ReplaceAll(strings.TrimPrefix(string(encoded), corpusHeader+"\n"), "\n", "; ")
	if r := []rune(s); len(r) > 160 {
		s = string(r[:160]) + "..."
	}
	return s
}

// corpusRecorder is a corpusReporter that records failures instead of failing,
// so a test can assert that a check fails.
type corpusRecorder struct{ msgs []string }

func (r *corpusRecorder) Helper() {}
func (r *corpusRecorder) Errorf(format string, args ...any) {
	r.msgs = append(r.msgs, fmt.Sprintf(format, args...))
}

// corpusSameArgs compares argument lists by type and value. A nil and an empty
// []byte are equal.
func corpusSameArgs(a, b []any) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		ab, aIsBytes := a[i].([]byte)
		bb, bIsBytes := b[i].([]byte)
		if aIsBytes != bIsBytes {
			return false
		}
		if aIsBytes {
			if !bytes.Equal(ab, bb) {
				return false
			}
			continue
		}
		if !reflect.DeepEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

// corpusTempTarget creates testdata/fuzz/<target>/ with the given files in a
// fresh temporary directory and makes it the working directory for the rest of
// t, so the helpers (which read relative to the package directory) see it. The
// files are written as given, so a test can plant a malformed one.
func corpusTempTarget(t *testing.T, target string, files map[string]string) {
	t.Helper()
	isolateEnv(t)
	root := t.TempDir()
	dir := filepath.Join(root, "testdata", "fuzz", target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(root)
}

func TestCorpusEncodeFormat(t *testing.T) {
	// The expected text is written out by hand, so this does not depend on the
	// encoder it checks. It is the format the Go tool reads.
	tests := []struct {
		name string
		args []any
		want string
	}{
		{"string with quote", []any{`a"b`}, "go test fuzz v1\nstring(\"a\\\"b\")\n"},
		{"bytes with invalid UTF-8", []any{[]byte{0x52, 0xff, 0xff, 0xff, 0xff}}, "go test fuzz v1\n[]byte(\"R\\xff\\xff\\xff\\xff\")\n"},
		{"nil bytes", []any{[]byte(nil)}, "go test fuzz v1\n[]byte(\"\")\n"},
		{"newline and NUL", []any{"a\n\x00"}, "go test fuzz v1\nstring(\"a\\n\\x00\")\n"},
		{"mixed", []any{"s", 5, uint8(7), int64(-9)}, "go test fuzz v1\nstring(\"s\")\nint(5)\nuint8(7)\nint64(-9)\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := string(encodeCorpusEntry(tc.args...)); got != tc.want {
				t.Fatalf("encodeCorpusEntry = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCorpusEncodePanics(t *testing.T) {
	tests := []struct {
		name string
		args []any
	}{
		{"no argument", nil},
		{"float", []any{1.5}},
		{"bool", []any{true}},
		{"int slice", []any{[]int{1}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatalf("encodeCorpusEntry(%v) did not panic", tc.args)
				}
			}()
			encodeCorpusEntry(tc.args...)
		})
	}
}

func TestCorpusRoundTrip(t *testing.T) {
	tests := [][]any{
		{""},
		{"hello"},
		{"a\nb\r\n\x00\x1b[31m\"\\`'"},
		{"\xff\xfe invalid", "\u2028\u202e\ufeff", "é世🙂"},
		{[]byte{}},
		{[]byte(nil)},
		{[]byte{0x00, 0xff, '\n', '"', '\\'}},
		{int(0), int(-1), int(1 << 40)},
		{int8(-128), int8(127), int16(-32768), int16(32767)},
		{int32(-1 << 31), int32(1<<31 - 1), int64(-1 << 63), int64(1<<63 - 1)},
		{uint(1 << 63), uint8(0), uint8(255), uint16(65535), uint32(1<<32 - 1), uint64(1<<64 - 1)},
		{[]byte("x"), 7},
		{"s", int64(-9), uint16(65535)},
	}
	// Every byte value, as a one-byte slice and as a one-byte string.
	var all []any
	for b := 0; b < 256; b++ {
		all = append(all, []byte{byte(b)}, string([]byte{byte(b)}))
	}
	tests = append(tests, all)

	for i, args := range tests {
		got, err := parseCorpusFile(encodeCorpusEntry(args...))
		if err != nil {
			t.Fatalf("case %d: parseCorpusFile: %v", i, err)
		}
		if !corpusSameArgs(got, args) {
			t.Fatalf("case %d: parse(encode(%v)) = %v", i, args, got)
		}
	}
}

func TestCorpusParseAccepts(t *testing.T) {
	// Forms that the Go tool itself writes or reads.
	tests := []struct {
		name string
		in   string
		want []any
	}{
		{"CRLF", "go test fuzz v1\r\nstring(\"a\")\r\n", []any{"a"}},
		{"blank lines and no final newline", "go test fuzz v1\n\nstring(\"a\")\n\n\n[]byte(\"b\")", []any{"a", []byte("b")}},
		{"white space around a value", "go test fuzz v1\n  \tint(5) \n", []any{5}},
		{"byte char", "go test fuzz v1\nbyte('a')\nbyte('\\n')\nbyte('\\xff')\n", []any{uint8('a'), uint8('\n'), uint8(0xff)}},
		{"rune char", "go test fuzz v1\nrune('世')\nrune('\\u2028')\n", []any{int32('世'), int32(0x2028)}},
		{"byte and rune integers", "go test fuzz v1\nbyte(200)\nrune(65)\nrune(-5)\n", []any{uint8(200), int32(65), int32(-5)}},
		{"negative and hex", "go test fuzz v1\nint(-0x10)\nuint64(18446744073709551615)\nint8(-128)\n", []any{-16, uint64(1<<64 - 1), int8(-128)}},
		{"raw string", "go test fuzz v1\nstring(`raw\\n`)\n", []any{`raw\n`}},
		{"bytes escapes", "go test fuzz v1\n[]byte(\"\\x00\\xff\\\"\")\n", []any{[]byte{0x00, 0xff, '"'}}},
		{"empty values", "go test fuzz v1\nstring(\"\")\n[]byte(\"\")\n", []any{"", []byte{}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCorpusFile([]byte(tc.in))
			if err != nil {
				t.Fatalf("parseCorpusFile: %v", err)
			}
			if !corpusSameArgs(got, tc.want) {
				t.Fatalf("parseCorpusFile = %#v, want %#v", got, tc.want)
			}
		})
	}
}

func TestCorpusParseRejects(t *testing.T) {
	const h = "go test fuzz v1\n"
	tests := []struct{ name, in string }{
		{"empty", ""},
		{"header only", h},
		{"header only without newline", "go test fuzz v1"},
		{"blank lines only", h + "\n  \n"},
		{"other version", "go test fuzz v2\nstring(\"a\")\n"},
		{"no header", "string(\"a\")\n"},
		{"header with trailing space", "go test fuzz v1 \nstring(\"a\")\n"},
		{"unquoted string", h + "string(abc)\n"},
		{"string of integer", h + "string(5)\n"},
		{"string of char", h + "string('a')\n"},
		{"bytes of integer", h + "[]byte(5)\n"},
		{"bytes of char", h + "[]byte('a')\n"},
		{"int of string", h + "int(\"5\")\n"},
		{"int of fraction", h + "int(1.5)\n"},
		{"unclosed", h + "int(5\n"},
		{"uint8 above range", h + "uint8(256)\n"},
		{"uint8 negative", h + "uint8(-1)\n"},
		{"int8 above range", h + "int8(128)\n"},
		{"int8 below range", h + "int8(-129)\n"},
		{"uint64 above range", h + "uint64(18446744073709551616)\n"},
		{"int64 above range", h + "int64(9223372036854775808)\n"},
		{"byte char above 255", h + "byte('世')\n"},
		{"negated char", h + "byte(-'a')\n"},
		{"plus sign", h + "int(+5)\n"},
		{"double minus", h + "int(--5)\n"},
		{"float", h + "float64(1)\n"},
		{"bool", h + "bool(true)\n"},
		{"float bits", h + "math.Float64frombits(1)\n"},
		{"int slice", h + "[]int(\"a\")\n"},
		{"byte array", h + "[2]byte(\"ab\")\n"},
		{"unknown type", h + "foo(\"a\")\n"},
		{"bare literal", h + "\"a\"\n"},
		{"sum of conversions", h + "string(\"a\") + string(\"b\")\n"},
		{"trailing text", h + "string(\"a\") trailing\n"},
		{"two values on a line", h + "string(\"a\") string(\"b\")\n"},
		{"two arguments", h + "string(\"a\", \"b\")\n"},
		{"no argument", h + "string()\n"},
		{"spread argument", h + "string(\"a\"...)\n"},
		{"good line then bad line", h + "string(\"a\")\nint(\"x\")\n"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCorpusFile([]byte(tc.in))
			if err == nil {
				t.Fatalf("parseCorpusFile(%q) = %#v, want an error", tc.in, got)
			}
			if got != nil {
				t.Fatalf("parseCorpusFile(%q) returned %#v with an error", tc.in, got)
			}
		})
	}
}

func TestCorpusLoad(t *testing.T) {
	t.Run("entries in file name order", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", map[string]string{
			"b": string(encodeCorpusEntry("two")),
			"a": string(encodeCorpusEntry([]byte("one"), 1)),
		})
		var rec corpusRecorder
		got := loadCorpus(&rec, "FuzzT")
		if len(rec.msgs) != 0 {
			t.Fatalf("loadCorpus reported %q", rec.msgs)
		}
		if len(got) != 2 || got[0].name != "a" || got[1].name != "b" {
			t.Fatalf("loadCorpus = %+v, want entries a then b", got)
		}
		if !corpusSameArgs(got[0].args, []any{[]byte("one"), 1}) || !corpusSameArgs(got[1].args, []any{"two"}) {
			t.Fatalf("loadCorpus args = %v and %v", got[0].args, got[1].args)
		}
	})

	t.Run("a malformed file is reported and left out", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", map[string]string{
			"good": string(encodeCorpusEntry("ok")),
			"bad":  "go test fuzz v1\nstring(oops)\n",
		})
		var rec corpusRecorder
		got := loadCorpus(&rec, "FuzzT")
		if len(rec.msgs) != 1 || !strings.Contains(rec.msgs[0], `"bad"`) {
			t.Fatalf("loadCorpus reported %q, want one message naming bad", rec.msgs)
		}
		if len(got) != 1 || got[0].name != "good" {
			t.Fatalf("loadCorpus = %+v, want only the good file", got)
		}
	})

	t.Run("a directory and a symlink are not regular files", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", map[string]string{"real": string(encodeCorpusEntry("ok"))})
		dir := filepath.Join("testdata", "fuzz", "FuzzT")
		if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
			t.Fatal(err)
		}
		var rec corpusRecorder
		got := loadCorpus(&rec, "FuzzT")
		if len(rec.msgs) != 2 {
			t.Fatalf("loadCorpus reported %q, want one message for sub and one for link", rec.msgs)
		}
		if len(got) != 1 || got[0].name != "real" {
			t.Fatalf("loadCorpus = %+v, want only the regular file", got)
		}
	})

	t.Run("a missing directory is reported", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", nil)
		var rec corpusRecorder
		if got := loadCorpus(&rec, "FuzzOther"); len(got) != 0 || len(rec.msgs) != 1 {
			t.Fatalf("loadCorpus = %+v with messages %q, want no entries and one message", got, rec.msgs)
		}
	})

	t.Run("a target name that is not a plain name is refused", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", map[string]string{"a": string(encodeCorpusEntry("x"))})
		for _, target := range []string{"", ".", "..", "../FuzzT", "FuzzT/", "a/b", `a\b`, "/abs"} {
			var rec corpusRecorder
			if got := loadCorpus(&rec, target); len(got) != 0 || len(rec.msgs) != 1 {
				t.Errorf("loadCorpus(%q) = %+v with messages %q, want no entries and one message", target, got, rec.msgs)
			}
		}
	})
}

func TestCorpusAssertContains(t *testing.T) {
	files := map[string]string{
		"bytes": string(encodeCorpusEntry([]byte("x"))),
		"pair":  string(encodeCorpusEntry("s", 5)),
	}

	t.Run("present entries pass", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", files)
		// The real *testing.T, to show that it satisfies corpusReporter and
		// that a complete corpus reports nothing.
		assertCorpusContains(t, "FuzzT", []any{[]byte("x")}, []any{"s", 5})
	})

	// Each case plants a gap that assertCorpusContains must report. The check
	// runs against a recorder, so the gap fails here and not the test run.
	tests := []struct {
		name    string
		want    [][]any
		wantMsg string // text the one reported problem must contain
	}{
		{"missing entry", [][]any{{[]byte("x")}, {[]byte("y")}}, "missing entry 1"},
		{"value differs by one byte", [][]any{{[]byte("xx")}}, "missing entry 0"},
		{"type differs: string for []byte", [][]any{{"x"}}, "missing entry 0"},
		{"type differs: int64 for int", [][]any{{"s", int64(5)}}, "missing entry 0"},
		{"argument order differs", [][]any{{5, "s"}}, "missing entry 0"},
		{"fewer arguments", [][]any{{"s"}}, "missing entry 0"},
		{"more arguments", [][]any{{"s", 5, 6}}, "missing entry 0"},
		{"unsupported type", [][]any{{1.5}}, "unsupported type"},
		{"no argument", [][]any{{}}, "at least one argument"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			corpusTempTarget(t, "FuzzT", files)
			var rec corpusRecorder
			assertCorpusContains(&rec, "FuzzT", tc.want...)
			if len(rec.msgs) != 1 || !strings.Contains(rec.msgs[0], tc.wantMsg) {
				t.Fatalf("reported %q, want one message containing %q", rec.msgs, tc.wantMsg)
			}
		})
	}

	t.Run("the missing entry is shown quoted", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", files)
		var rec corpusRecorder
		assertCorpusContains(&rec, "FuzzT", []any{[]byte{0x1b, 0xff}})
		if len(rec.msgs) != 1 || !strings.Contains(rec.msgs[0], `[]byte("\x1b\xff")`) {
			t.Fatalf("reported %q, want the entry in quoted form", rec.msgs)
		}
	})

	t.Run("no wanted entry is an error", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", files)
		var rec corpusRecorder
		assertCorpusContains(&rec, "FuzzT")
		if len(rec.msgs) != 1 {
			t.Fatalf("reported %q, want one message", rec.msgs)
		}
	})

	t.Run("a malformed file fails even when every wanted entry is present", func(t *testing.T) {
		bad := map[string]string{"junk": "go test fuzz v1\nstring(oops)\n"}
		for k, v := range files {
			bad[k] = v
		}
		corpusTempTarget(t, "FuzzT", bad)
		var rec corpusRecorder
		assertCorpusContains(&rec, "FuzzT", []any{[]byte("x")}, []any{"s", 5})
		if len(rec.msgs) != 1 || !strings.Contains(rec.msgs[0], `"junk"`) {
			t.Fatalf("reported %q, want one message naming junk", rec.msgs)
		}
	})

	t.Run("a missing corpus fails", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", files)
		var rec corpusRecorder
		assertCorpusContains(&rec, "FuzzOther", []any{"s", 5})
		if len(rec.msgs) == 0 {
			t.Fatal("assertCorpusContains reported nothing for a target with no corpus directory")
		}
	})

	t.Run("an empty corpus fails", func(t *testing.T) {
		corpusTempTarget(t, "FuzzT", nil)
		var rec corpusRecorder
		assertCorpusContains(&rec, "FuzzT", []any{"s", 5})
		if len(rec.msgs) != 1 || !strings.Contains(rec.msgs[0], "missing entry 0") {
			t.Fatalf("reported %q, want one missing-entry message", rec.msgs)
		}
	})
}
