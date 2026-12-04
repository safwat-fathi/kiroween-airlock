package journal

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// This file carries no build constraint: it uses go/parser only and never type-checks, so it reads every .go file of
// the package, the darwin-only ones too, on any host. Every name it declares starts with "pur" (or is a Test function)
// so that it cannot collide with the other test files of the package.

var errPurNoNonTestFiles = errors.New("no non-test .go files found")

const (
	// purHostFSMarker is the comment that marks an os file call on a path outside the project (the Session_Dir and the
	// paths inside it). It must be followed by a reason (Requirement 22 criterion 2).
	purHostFSMarker = "airlock:allow-host-fs"

	// purBareNoFollow is the identifier that guards only the last path component. O_NOFOLLOW_ANY is a different
	// identifier and is not matched (Requirement 22 criterion 3).
	purBareNoFollow = "O_NOFOLLOW"

	// purDarwinTag is the build line every file that imports internal/capfs carries (Requirement 1 criterion 6).
	purDarwinTag = "//go:build darwin"

	// purDiffToolVar is the variable that holds the one host program the journal runs, and purDiffToolDefault is the
	// only value its declaration may have. purDiffToolFile is the only file that may import os/exec (Requirement 22
	// criterion 5).
	purDiffToolVar     = "diffToolPath"
	purDiffToolDefault = "/usr/bin/diff"
	purDiffToolFile    = "difftool.go"

	purImportOS       = "os"
	purImportFilepath = "path/filepath"
	purImportSyscall  = "syscall"
	purImportUnix     = "golang.org/x/sys/unix"
	purImportExec     = "os/exec"

	purCapfsSuffix = "internal/capfs"

	// purFixtureMod is the module path of the fixture packages, so no fixture depends on the real go.mod.
	purFixtureMod = "example.com/fixture/mod"
)

// purModuleAllowed are the only packages of the module that any file of the journal may import, as paths below the
// module path (Requirement 1 criterion 3). A subpackage of one of them is not on the list.
var purModuleAllowed = []string{purCapfsSuffix, "internal/quota", "internal/policy"}

// purWatchedImports are the imports whose local names the scan tracks, so a renamed import is treated like the
// package it renames and a dot import, which hides every call, is refused.
var purWatchedImports = purSetOf(purImportOS, purImportFilepath, purImportSyscall, purImportUnix, purImportExec)

// purNoTagStems are the file stems that carry no build constraint of any kind: undo.go, state.go and summary.go import
// no capfs, so their tables, round trips and fuzz targets run on any host (Requirement 1 criterion 6). A name such as
// undo_darwin.go has the stem "undo" and an implicit constraint, so it is refused too. A stem with no file is fine:
// the rule holds vacuously until the file appears.
var purNoTagStems = purSetOf("undo", "state", "summary")

// purOSFileFuncs are the functions of package os that open, create, change, remove, list or inspect a file or
// directory, or hand out a handle to the file system. A non-test file that calls or names one needs the marker on that
// line or the line above. The list is wider than the Confinement_Check pattern, which misses os.CreateTemp and
// os.Truncate (Requirement 22 criterion 2).
var purOSFileFuncs = purSetOf(
	"Chdir", "Chmod", "Chown", "Chtimes", "CopyFS", "Create", "CreateTemp", "DirFS", "Lchown", "Link", "Lstat",
	"Mkdir", "MkdirAll", "MkdirTemp", "NewFile", "Open", "OpenFile", "OpenInRoot", "OpenRoot", "Pipe", "ReadDir",
	"ReadFile", "Readlink", "Remove", "RemoveAll", "Rename", "SameFile", "Stat", "Symlink", "Truncate", "WriteFile",
)

// purOSHarmlessFuncs are the functions of package os that a non-test file may call with no marker, because they take
// no path and touch no file: they only classify an error. Any other call of a function of os that is not in
// purOSFileFuncs fails the test as unclassified, so a new os call is a decision and not an accident (the steering rule
// "fail closed"). The journal reads no environment variable and runs no program through os, so os.Getenv and
// os.StartProcess are not here.
var purOSHarmlessFuncs = purSetOf("IsExist", "IsNotExist", "IsPermission", "IsTimeout", "NewSyscallError")

// purFilepathBanned are the functions of package path/filepath that a non-test file may never use (Requirement 22
// criterion 3): they follow symlinks, or walk a tree without a descriptor to anchor it.
var purFilepathBanned = purSetOf("EvalSymlinks", "Walk", "WalkDir")

// purSysTypes are the names in package syscall and golang.org/x/sys/unix that are types and have no "_t" suffix. A
// call such as unix.Errno(x) is a conversion, not a call of a function. A name with the suffix "_t" (Stat_t) is a type
// too. Any other CamelCase name in call position is a function, and in any other position it is refused because
// the scan cannot tell a function value from a type without type checking. Adding a name here is a decision.
var purSysTypes = purSetOf("Errno", "Signal")

// purKnownGOOS and purKnownGOARCH are the names that Go reads as an implicit build constraint when a file name ends in
// _name.go (go help buildconstraint).
var (
	purKnownGOOS = purSetOf(
		"aix", "android", "darwin", "dragonfly", "freebsd", "hurd", "illumos", "ios", "js", "linux", "nacl", "netbsd",
		"openbsd", "plan9", "solaris", "wasip1", "windows", "zos",
	)
	purKnownGOARCH = purSetOf(
		"386", "amd64", "amd64p32", "arm", "armbe", "arm64", "arm64be", "loong64", "mips", "mipsle", "mips64",
		"mips64le", "mips64p32", "mips64p32le", "ppc", "ppc64", "ppc64le", "riscv", "riscv64", "s390", "s390x",
		"sparc", "sparc64", "wasm",
	)
)

func purSetOf(names ...string) map[string]bool {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		m[n] = true
	}
	return m
}

// purIsStdlibPath reports whether an import path looks like a standard-library package: its first element has no dot
// and is not "C". Every non-standard path that can compile either has a dotted first element or belongs to the main
// module, and purFileViolations handles the main module's paths first.
func purIsStdlibPath(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return first != "" && first != "C" && !strings.Contains(first, ".")
}

// purIsModuleImport reports whether the import path p is the module or a package inside it. A module path without a
// dot, such as "airlock", must not match an unrelated path that merely starts with the same letters.
func purIsModuleImport(p, modulePath string) bool {
	return p == modulePath || strings.HasPrefix(p, modulePath+"/")
}

// purAllowedModuleImport reports whether p is exactly one of the packages of purModuleAllowed below modulePath.
func purAllowedModuleImport(p, modulePath string) bool {
	for _, a := range purModuleAllowed {
		if p == modulePath+"/"+a {
			return true
		}
	}
	return false
}

// purSplitName splits a file name into its stem and its implicit build constraint. The constraint is the part of the
// name before ".go" that ends in _GOOS, _GOARCH or _GOOS_GOARCH, and the stem is what precedes it. The first element
// of the name is never a constraint, as in the go command. A name with no constraint gives an empty suffix.
func purSplitName(name string) (stem, suffix string) {
	base := strings.TrimSuffix(name, ".go")
	parts := strings.Split(base, "_")
	n := len(parts)
	switch {
	case n >= 3 && purKnownGOOS[parts[n-2]] && purKnownGOARCH[parts[n-1]]:
		return strings.Join(parts[:n-2], "_"), parts[n-2] + "_" + parts[n-1]
	case n >= 2 && (purKnownGOOS[parts[n-1]] || purKnownGOARCH[parts[n-1]]):
		return strings.Join(parts[:n-1], "_"), parts[n-1]
	}
	return base, ""
}

// purIsSysConst reports whether name looks like a constant of package syscall or golang.org/x/sys/unix: it starts with
// an upper-case letter and holds only upper-case letters, digits and underscores (O_RDONLY, EIO, S_IFMT, AT_FDCWD).
func purIsSysConst(name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// purIsSysType reports whether name is a type of package syscall or golang.org/x/sys/unix: a name with the suffix "_t"
// or a name of purSysTypes.
func purIsSysType(name string) bool {
	return strings.HasSuffix(name, "_t") || purSysTypes[name]
}

// purIsIdent reports whether x is the identifier name.
func purIsIdent(x ast.Expr, name string) bool {
	id, ok := x.(*ast.Ident)
	return ok && id.Name == name
}

// purIsStringLit reports whether x is a string literal whose value is exactly want. An expression such as
// "/usr/bin/" + "diff" or a named constant is not a literal.
func purIsStringLit(x ast.Expr, want string) bool {
	lit, ok := x.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	got, err := strconv.Unquote(lit.Value)
	return err == nil && got == want
}

// purViolations scans every .go file directly in dir, tests included, and returns one message per violation, each
// naming the file. The rules are listed on purFileViolations. go/parser does not evaluate build constraints, so files
// that the current GOOS/GOARCH would exclude are checked too. A rule about a file that does not exist holds vacuously.
//
// It returns errPurNoNonTestFiles when the directory holds no non-test .go file, so an empty or misplaced directory
// cannot pass vacuously. A file that cannot be read or parsed, or that is not a regular file, is a violation (fail
// closed).
func purViolations(dir, modulePath string) ([]string, error) {
	if modulePath == "" {
		return nil, errors.New("empty module path")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", dir, err)
	}
	var violations []string
	nonTest := 0
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") {
			continue
		}
		if !e.Type().IsRegular() {
			violations = append(violations, fmt.Sprintf("%s: not a regular file", name))
			continue
		}
		isTest := strings.HasSuffix(name, "_test.go")
		if !isTest {
			nonTest++
		}
		src, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: read: %v", name, err))
			continue
		}
		f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
		if err != nil {
			violations = append(violations, fmt.Sprintf("%s: parse: %v", name, err))
			continue
		}
		violations = append(violations, purFileViolations(fset, f, name, isTest, modulePath)...)
	}
	if nonTest == 0 {
		return violations, fmt.Errorf("%s: %w", dir, errPurNoNonTestFiles)
	}
	return violations, nil
}

// purFileViolations applies the rules of the journal purity test to one parsed file.
//
// In every file, tests included:
//   - an import of a path in the module that is not exactly internal/capfs, internal/quota or internal/policy
//     (Requirement 1 criterion 3); blank, dot and renamed imports count, since only the path is inspected;
//   - a file that imports internal/capfs and has no "//go:build darwin" line before the package clause, whatever its
//     name (Requirement 1 criterion 6).
//
// In non-test files only (test files may import any package outside the module, and use os, syscall and unix with
// no marker, because the Test_Suite builds fixtures under t.TempDir()):
//   - an import outside the standard library and golang.org/x/sys/unix (Requirement 1 criterion 4);
//   - undo.go, state.go and summary.go, or a name with one of those stems and a GOOS or GOARCH suffix, that carries a
//     //go:build line, a legacy // +build line before the package clause, or an implicit constraint in its name
//     (Requirement 1 criterion 6);
//   - a call of a function of syscall or golang.org/x/sys/unix, or a mention of a name there that is neither a
//     constant nor a type (Requirement 22 criterion 1); a type conversion such as unix.Errno(x) is allowed;
//   - a call or mention of filepath.EvalSymlinks, filepath.Walk or filepath.WalkDir, and any use of the identifier
//     O_NOFOLLOW, also through a renamed import (Requirement 22 criterion 3);
//   - a call or mention of a file function of os with no "airlock:allow-host-fs <reason>" comment on that line or the
//     line above, and a call of a function of os that is neither a file function nor known to be harmless
//     (Requirement 22 criterion 2);
//   - an import of os/exec in any file but difftool.go, and in difftool.go: a call of exec.Command or
//     exec.CommandContext whose command argument is not the identifier diffToolPath, a call of any other function of
//     os/exec, a mention of exec.Command or exec.CommandContext that is not a call, an exec.Cmd composite literal, a
//     missing declaration of diffToolPath, a declaration of it that is not a var with the string literal
//     "/usr/bin/diff", and an assignment or redeclaration of it in non-test code (Requirement 22 criterion 5);
//   - a dot import of os, path/filepath, syscall, golang.org/x/sys/unix or os/exec, which hides its calls.
func purFileViolations(fset *token.FileSet, f *ast.File, name string, isTest bool, modulePath string) []string {
	var out []string
	add := func(pos token.Pos, format string, args ...any) {
		out = append(out, fmt.Sprintf("%s: %s (line %d)", name, fmt.Sprintf(format, args...), fset.Position(pos).Line))
	}

	// localNames maps the path of an import that a rule watches to the names the file calls it by.
	localNames := map[string][]string{}
	importsCapfs, importsExec := false, false
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			add(imp.Pos(), "bad import literal %s", imp.Path.Value)
			continue
		}
		switch {
		case purIsModuleImport(p, modulePath):
			if !purAllowedModuleImport(p, modulePath) {
				add(imp.Pos(), "imports module package %q, which is not internal/capfs, internal/quota or internal/policy", p)
			}
			if p == modulePath+"/"+purCapfsSuffix {
				importsCapfs = true
			}
		case isTest:
			// Test files may import any package outside the module.
		case p == purImportUnix:
		case !purIsStdlibPath(p):
			add(imp.Pos(), "imports %q, which is outside the standard library and golang.org/x/sys/unix", p)
		}
		if isTest || !purWatchedImports[p] {
			continue
		}
		if p == purImportExec {
			if name != purDiffToolFile {
				add(imp.Pos(), "imports %q; only %s may", p, purDiffToolFile)
			} else {
				importsExec = true
			}
		}
		local := path.Base(p)
		if imp.Name != nil {
			local = imp.Name.Name
		}
		switch local {
		case ".":
			add(imp.Pos(), "dot-imports %q, which hides its calls from this check", p)
		case "_":
		default:
			localNames[p] = append(localNames[p], local)
		}
	}

	// Build constraints. A //go:build line counts wherever it is, so a misplaced one is reported by the rule that
	// forbids constraints; only a line before the package clause is in force, so only that one satisfies the capfs rule.
	var constraints []*ast.Comment
	hasDarwinTag := false
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			switch {
			case strings.HasPrefix(c.Text, "//go:build"):
				constraints = append(constraints, c)
				if c.Slash < f.Package && strings.TrimSpace(c.Text) == purDarwinTag {
					hasDarwinTag = true
				}
			case c.Slash < f.Package && strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(c.Text, "//")), "+build"):
				constraints = append(constraints, c)
			}
		}
	}
	if importsCapfs && !hasDarwinTag {
		add(f.Package, "imports %q without a %q line before the package clause", modulePath+"/"+purCapfsSuffix, purDarwinTag)
	}
	if isTest {
		return out
	}
	if stem, suffix := purSplitName(name); purNoTagStems[stem] {
		if suffix != "" {
			add(f.Package, "file name ends in %q, which is an implicit build constraint, but %s.go carries none", suffix, stem)
		}
		for _, c := range constraints {
			add(c.Slash, "carries a build constraint %q, but %s.go carries none", c.Text, stem)
		}
	}

	markers := purMarkerLines(fset, f)
	isPkg := func(x ast.Expr, importPath string) bool {
		id, ok := x.(*ast.Ident)
		if !ok {
			return false
		}
		for _, n := range localNames[importPath] {
			if id.Name == n {
				return true
			}
		}
		return false
	}
	// calls holds the selectors that are the function of a call, so a call is told apart from a mere mention.
	calls := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				calls[sel] = true
			}
		}
		return true
	})
	redeclared := func(id ast.Expr) {
		if purIsIdent(id, purDiffToolVar) {
			add(id.Pos(), "assigns or redeclares %s; it is set once, by its package-level declaration", purDiffToolVar)
		}
	}

	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.Ident:
			if n.Name == purBareNoFollow {
				add(n.Pos(), "uses %s, which guards only the last path component", purBareNoFollow)
			}
		case *ast.SelectorExpr:
			fn := n.Sel.Name
			verb := "names"
			if calls[n] {
				verb = "calls"
			}
			switch {
			case isPkg(n.X, purImportFilepath) && purFilepathBanned[fn]:
				add(n.Pos(), "%s filepath.%s", verb, fn)
			case isPkg(n.X, purImportOS) && purOSFileFuncs[fn]:
				line := fset.Position(n.Pos()).Line
				if !markers[line] && !markers[line-1] {
					add(n.Pos(), "%s os.%s without a %q comment with a reason on its line or the line above", verb, fn, purHostFSMarker)
				}
			case isPkg(n.X, purImportOS) && calls[n] && !purOSHarmlessFuncs[fn]:
				add(n.Pos(), "calls os.%s, which this check does not classify as harmless or as a file function", fn)
			case isPkg(n.X, purImportSyscall) || isPkg(n.X, purImportUnix):
				pkg := "unix"
				if isPkg(n.X, purImportSyscall) {
					pkg = "syscall"
				}
				switch {
				case calls[n] && !purIsSysType(fn):
					add(n.Pos(), "calls %s.%s, and the journal passes no path to syscall or unix", pkg, fn)
				case !calls[n] && !purIsSysConst(fn) && !purIsSysType(fn):
					add(n.Pos(), "names %s.%s, which is neither a constant nor a type", pkg, fn)
				}
			case isPkg(n.X, purImportExec):
				switch {
				case (fn == "Command" || fn == "CommandContext") && !calls[n]:
					add(n.Pos(), "names exec.%s without calling it", fn)
				case calls[n] && fn != "Command" && fn != "CommandContext":
					add(n.Pos(), "calls exec.%s, which is not exec.Command or exec.CommandContext", fn)
				}
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || !isPkg(sel.X, purImportExec) {
				break
			}
			idx := -1
			switch sel.Sel.Name {
			case "Command":
				idx = 0
			case "CommandContext":
				idx = 1
			}
			if idx >= 0 && (len(n.Args) <= idx || !purIsIdent(n.Args[idx], purDiffToolVar)) {
				add(n.Pos(), "calls exec.%s with a command argument other than the %s variable", sel.Sel.Name, purDiffToolVar)
			}
		case *ast.CompositeLit:
			if sel, ok := n.Type.(*ast.SelectorExpr); ok && isPkg(sel.X, purImportExec) && sel.Sel.Name == "Cmd" {
				add(n.Pos(), "builds exec.Cmd directly instead of calling exec.Command or exec.CommandContext with %s", purDiffToolVar)
			}
		case *ast.AssignStmt:
			for _, l := range n.Lhs {
				redeclared(l)
			}
		case *ast.RangeStmt:
			if n.Key != nil {
				redeclared(n.Key)
			}
			if n.Value != nil {
				redeclared(n.Value)
			}
		case *ast.DeclStmt: // a declaration inside a function; the package-level ones are in f.Decls
			if gd, ok := n.Decl.(*ast.GenDecl); ok {
				for _, s := range gd.Specs {
					if vs, ok := s.(*ast.ValueSpec); ok {
						for _, id := range vs.Names {
							redeclared(id)
						}
					}
				}
			}
		case *ast.FuncType:
			for _, fl := range []*ast.FieldList{n.Params, n.Results} {
				if fl == nil {
					continue
				}
				for _, fld := range fl.List {
					for _, id := range fld.Names {
						redeclared(id)
					}
				}
			}
		}
		return true
	})

	// The package-level declaration of diffToolPath: a var whose value is exactly the string literal "/usr/bin/diff".
	declared := false
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || (gd.Tok != token.VAR && gd.Tok != token.CONST) {
			continue
		}
		for _, s := range gd.Specs {
			vs, ok := s.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, id := range vs.Names {
				if id.Name != purDiffToolVar {
					continue
				}
				declared = true
				switch {
				case gd.Tok == token.CONST:
					add(id.Pos(), "declares %s as a const; it must be a var so that a test can inject a failing tool", purDiffToolVar)
				case len(vs.Values) != len(vs.Names) || !purIsStringLit(vs.Values[i], purDiffToolDefault):
					add(id.Pos(), "%s default is not exactly the string literal %q", purDiffToolVar, purDiffToolDefault)
				}
			}
		}
	}
	if importsExec && !declared {
		add(f.Package, "imports %q but declares no package-level var %s", purImportExec, purDiffToolVar)
	}
	return out
}

// purMarkerLines returns the lines on which a comment of f carries the marker with a reason: the comment, with its
// comment delimiters and surrounding white space removed, starts with the marker as a whole word and has at least one
// further word. A marker inside a string literal is not a comment and does not count. A block comment marks every line
// it spans.
func purMarkerLines(fset *token.FileSet, f *ast.File) map[int]bool {
	lines := map[int]bool{}
	for _, cg := range f.Comments {
		for _, c := range cg.List {
			body := c.Text
			switch {
			case strings.HasPrefix(body, "//"):
				body = body[2:]
			case strings.HasPrefix(body, "/*"):
				body = strings.TrimSuffix(body[2:], "*/")
			}
			words := strings.Fields(body)
			if len(words) < 2 || words[0] != purHostFSMarker {
				continue
			}
			for l := fset.Position(c.Pos()).Line; l <= fset.Position(c.End()).Line; l++ {
				lines[l] = true
			}
		}
	}
	return lines
}

// purModulePath finds the nearest go.mod at or above the working directory and returns its module path, so no test
// hard-codes it.
func purModulePath(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			sc := bufio.NewScanner(bytes.NewReader(data))
			for sc.Scan() {
				fields := strings.Fields(sc.Text())
				if len(fields) >= 2 && fields[0] == "module" {
					mod := fields[1]
					if u, err := strconv.Unquote(mod); err == nil {
						mod = u
					}
					return mod
				}
			}
			t.Fatalf("%s/go.mod has no module line", dir)
		}
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read go.mod: %v", err)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod found above the journal package")
		}
		dir = parent
	}
}

// TestImportPurity runs the journal purity scan against the real package directory (Requirements 1.3, 1.4, 1.6, 22.1,
// 22.2, 22.3, 22.5, 23.3). It holds today with only undo.go and state.go, and it bites as soon as summary.go,
// journal.go, hooks.go, rollback.go, diff.go or difftool.go appear.
func TestImportPurity(t *testing.T) {
	isolateEnv(t)
	violations, err := purViolations(".", purModulePath(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range violations {
		t.Error(v)
	}
}

func TestPurityStdlibPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"errors", true},
		{"os", true},
		{"os/exec", true},
		{"path/filepath", true},
		{"go/parser", true},
		{"golang.org/x/sys/unix", false},
		{"pgregory.net/rapid", false},
		{"example.com/x", false},
		{"C", false},
		{"", false},
		{"./x", false},
		{"../x", false},
	}
	for _, tc := range tests {
		if got := purIsStdlibPath(tc.path); got != tc.want {
			t.Errorf("purIsStdlibPath(%q) = %v, want %v", tc.path, got, tc.want)
		}
	}
}

func TestPurityModuleImport(t *testing.T) {
	tests := []struct {
		path, mod string
		isModule  bool
		allowed   bool
	}{
		{"airlock", "airlock", true, false},
		{"airlock/internal/capfs", "airlock", true, true},
		{"airlock/internal/quota", "airlock", true, true},
		{"airlock/internal/policy", "airlock", true, true},
		{"airlock/internal/audit", "airlock", true, false},
		{"airlock/internal/capfs/sub", "airlock", true, false},
		{"airlock/internal/capfsx", "airlock", true, false},
		{"airlock/cmd/airlock", "airlock", true, false},
		{"airlockx/internal/capfs", "airlock", false, false},
		{"airloc", "airlock", false, false},
		{"errors", "airlock", false, false},
		{"example.com/m/internal/quota", "example.com/m", true, true},
		{"example.com/mx/internal/quota", "example.com/m", false, false},
	}
	for _, tc := range tests {
		if got := purIsModuleImport(tc.path, tc.mod); got != tc.isModule {
			t.Errorf("purIsModuleImport(%q, %q) = %v, want %v", tc.path, tc.mod, got, tc.isModule)
		}
		if got := purAllowedModuleImport(tc.path, tc.mod); got != tc.allowed {
			t.Errorf("purAllowedModuleImport(%q, %q) = %v, want %v", tc.path, tc.mod, got, tc.allowed)
		}
	}
}

func TestPurityNameSplit(t *testing.T) {
	tests := []struct {
		name, stem, suffix string
	}{
		{"undo.go", "undo", ""},
		{"summary.go", "summary", ""},
		{"darwin.go", "darwin", ""},               // the first element is never a constraint
		{"my_file.go", "my_file", ""},             // "file" is not a GOOS or GOARCH
		{"x_linux_extra.go", "x_linux_extra", ""}, // GOOS in the middle is not a constraint
		{"undo_darwin.go", "undo", "darwin"},      // GOOS
		{"state_arm64.go", "state", "arm64"},      // GOARCH
		{"summary_linux_arm64.go", "summary", "linux_arm64"},
		{"linux_arm64.go", "linux", "arm64"}, // only the last element counts when the first is the stem
		{"a_b_windows.go", "a_b", "windows"},
	}
	for _, tc := range tests {
		stem, suffix := purSplitName(tc.name)
		if stem != tc.stem || suffix != tc.suffix {
			t.Errorf("purSplitName(%q) = (%q, %q), want (%q, %q)", tc.name, stem, suffix, tc.stem, tc.suffix)
		}
	}
}

func TestPurityNamesOfSyscallAndUnix(t *testing.T) {
	consts := []string{"EIO", "O_RDONLY", "S_IFMT", "AT_FDCWD", "O_NOFOLLOW_ANY", "ENOENT", "E2BIG"}
	for _, n := range consts {
		if !purIsSysConst(n) {
			t.Errorf("purIsSysConst(%q) = false, want true", n)
		}
	}
	notConsts := []string{"", "Fstat", "Open", "Errno", "Stat_t", "eio", "_EIO", "9P", "Syscall"}
	for _, n := range notConsts {
		if purIsSysConst(n) {
			t.Errorf("purIsSysConst(%q) = true, want false", n)
		}
	}
	types := []string{"Stat_t", "Statfs_t", "Errno", "Signal"}
	for _, n := range types {
		if !purIsSysType(n) {
			t.Errorf("purIsSysType(%q) = false, want true", n)
		}
	}
	notTypes := []string{"", "Fstat", "Open", "Syscall", "EIO", "Timespec", "t"}
	for _, n := range notTypes {
		if purIsSysType(n) {
			t.Errorf("purIsSysType(%q) = true, want false", n)
		}
	}
}

// purSource builds a source file that imports the given packages, each given as an import spec, and holds body.
func purSource(imports []string, body string) string {
	var b strings.Builder
	b.WriteString("package p\n\n")
	if len(imports) > 0 {
		b.WriteString("import (\n")
		for _, imp := range imports {
			b.WriteString("\t" + imp + "\n")
		}
		b.WriteString(")\n\n")
	}
	b.WriteString(body)
	b.WriteString("\n")
	return b.String()
}

// purTagged puts the darwin build line above a source file.
func purTagged(src string) string { return purDarwinTag + "\n\n" + src }

// purScanFixture writes the files under a fresh directory and scans it.
func purScanFixture(t *testing.T, files map[string]string) ([]string, error) {
	t.Helper()
	dir := t.TempDir()
	for name, src := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return purViolations(dir, purFixtureMod)
}

// purFixtures holds the fixture sources and builders that both tables use.
type purFixtures struct {
	clean   string // a compliant non-test file: an os call carrying the marker
	capfs   string // the import spec of internal/capfs
	quota   string
	policy  string
	audit   string
	unix    string
	osCall  func(call string) string            // a function whose body is the given statements, importing os
	sysCall func(imp, body string) string       // a function whose body is the given statements, importing imp
	diff    func(body string) map[string]string // difftool.go with the compliant declaration and then body
}

func purNewFixtures() purFixtures {
	const mod = purFixtureMod
	var fx purFixtures
	fx.clean = purSource([]string{`"errors"`, `"os"`}, `var _ = errors.New

func create(path string) (*os.File, error) {
	// airlock:allow-host-fs fixture path under the session directory
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
}`)
	fx.capfs = `"` + mod + `/internal/capfs"`
	fx.quota = `"` + mod + `/internal/quota"`
	fx.policy = `"` + mod + `/internal/policy"`
	fx.audit = `"` + mod + `/internal/audit"`
	fx.unix = `"golang.org/x/sys/unix"`
	fx.osCall = func(call string) string {
		return purSource([]string{`"os"`}, "func f(p string) {\n\t"+call+"\n}")
	}
	fx.sysCall = func(imp, body string) string {
		return purSource([]string{imp}, "func f(fd int) {\n\t"+body+"\n}")
	}
	fx.diff = func(body string) map[string]string {
		return map[string]string{"difftool.go": purSource([]string{`"context"`, `"os/exec"`},
			`var diffToolPath = "/usr/bin/diff"`+"\n\n"+body)}
	}
	return fx
}

// TestImportPurityDetects shows each rule can fail ("a passing test must be able to fail"). Fixtures live under
// t.TempDir(). Each row names the violations it must produce, as substrings that each appear in some violation.
func TestImportPurityDetects(t *testing.T) {
	isolateEnv(t)
	const mod = purFixtureMod
	fx := purNewFixtures()
	src := purSource
	one := func(name, body string) map[string]string { return map[string]string{name: body} }

	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		// Requirement 1 criterion 3: from the module, only capfs, quota and policy, in any file.
		{"non-test imports internal/audit", one("a.go", src([]string{`_ ` + fx.audit}, "")),
			[]string{`a.go: imports module package "` + mod + `/internal/audit"`}},
		{"non-test imports internal/proto", one("a.go", src([]string{`_ "` + mod + `/internal/proto"`}, "")),
			[]string{"a.go: imports module package"}},
		{"module root import", one("a.go", src([]string{`_ "` + mod + `"`}, "")),
			[]string{"a.go: imports module package"}},
		{"subpackage of an allowed package", one("a.go", src([]string{`_ "` + mod + `/internal/quota/sub"`}, "")),
			[]string{"a.go: imports module package"}},
		{"name that merely starts like an allowed package", one("a.go", src([]string{`_ "` + mod + `/internal/quotax"`}, "")),
			[]string{"a.go: imports module package"}},
		{"renamed import of a package outside the three", one("a.go", src([]string{`p ` + `"` + mod + `/internal/p9fs"`}, "var _ = p.X")),
			[]string{"a.go: imports module package"}},
		{"dot import of a package outside the three", one("a.go", src([]string{`. "` + mod + `/internal/gate"`}, "")),
			[]string{"a.go: imports module package"}},
		{"test file imports a package outside the three", map[string]string{
			"a.go":      fx.clean,
			"a_test.go": src([]string{`_ ` + fx.audit}, ""),
		}, []string{"a_test.go: imports module package"}},
		{"module package imported in a file a constraint would exclude", map[string]string{
			"a.go":       fx.clean,
			"b_linux.go": "//go:build linux && never\n\npackage p\n\nimport _ \"" + mod + "/internal/proto\"\n",
		}, []string{"b_linux.go: imports module package"}},
		{"lookalike module path is outside the standard library", one("a.go", src([]string{`_ "` + mod + `x/internal/quota"`}, "")),
			[]string{"a.go: imports \"" + mod + "x/internal/quota\", which is outside the standard library"}},

		// Requirement 1 criterion 4: standard library and golang.org/x/sys/unix only in non-test files.
		{"rapid in a non-test file", one("a.go", src([]string{`"pgregory.net/rapid"`}, "var _ = rapid.Check")),
			[]string{`a.go: imports "pgregory.net/rapid", which is outside the standard library`}},
		{"x/text in a non-test file", one("a.go", src([]string{`"golang.org/x/text/unicode/norm"`}, "var _ = norm.NFC")),
			[]string{"a.go: imports \"golang.org/x/text/unicode/norm\""}},
		{"another x/sys package", one("a.go", src([]string{`"golang.org/x/sys/windows"`}, "")),
			[]string{`a.go: imports "golang.org/x/sys/windows"`}},
		{"a package whose name starts like x/sys/unix", one("a.go", src([]string{`"golang.org/x/sys/unixx"`}, "")),
			[]string{`a.go: imports "golang.org/x/sys/unixx"`}},
		{"cgo import", one("a.go", src([]string{`"C"`}, "")),
			[]string{`a.go: imports "C", which is outside the standard library`}},
		{"relative import", one("a.go", src([]string{`"./x"`}, "")),
			[]string{`a.go: imports "./x"`}},

		// Requirement 1 criterion 6: a file that imports capfs carries //go:build darwin; undo, state and summary carry none.
		{"capfs import with no build line", one("a.go", src([]string{fx.capfs}, "var _ *capfs.Root")),
			[]string{`a.go: imports "` + mod + `/internal/capfs" without a "//go:build darwin" line`}},
		{"blank capfs import with no build line", one("a.go", src([]string{`_ ` + fx.capfs}, "")),
			[]string{"a.go: imports"}},
		{"renamed capfs import with no build line", one("a.go", src([]string{`c ` + fx.capfs}, "var _ *c.Root")),
			[]string{"a.go: imports"}},
		{"capfs import with another GOOS", one("a.go", "//go:build linux\n\n"+src([]string{fx.capfs}, "")),
			[]string{"a.go: imports"}},
		{"capfs import with a build line wider than darwin", one("a.go", "//go:build darwin && arm64\n\n"+src([]string{fx.capfs}, "")),
			[]string{"a.go: imports"}},
		{"capfs import with the negated build line", one("a.go", "//go:build !darwin\n\n"+src([]string{fx.capfs}, "")),
			[]string{"a.go: imports"}},
		{"capfs import with the build line after the package clause", one("a.go", "package p\n\n//go:build darwin\n\nimport _ "+fx.capfs+"\n"),
			[]string{"a.go: imports"}},
		{"capfs import with only a legacy +build line", one("a.go", "// +build darwin\n\n"+src([]string{fx.capfs}, "")),
			[]string{"a.go: imports"}},
		{"capfs import in a file whose name ends in darwin but has no build line", one("a_darwin.go", src([]string{fx.capfs}, "")),
			[]string{"a_darwin.go: imports"}},
		{"capfs import in a test file with no build line", map[string]string{
			"a.go":      fx.clean,
			"a_test.go": src([]string{fx.capfs}, "var _ *capfs.Root"),
		}, []string{"a_test.go: imports"}},
		{"undo.go with a build line", one("undo.go", purTagged("package p\n")),
			[]string{`undo.go: carries a build constraint "//go:build darwin", but undo.go carries none`}},
		{"state.go with a legacy +build line", one("state.go", "// +build linux\n\npackage p\n"),
			[]string{"state.go: carries a build constraint", "but state.go carries none"}},
		{"summary.go with a build line after the package clause", one("summary.go", "package p\n\n//go:build linux\n\nvar x int\n"),
			[]string{"summary.go: carries a build constraint"}},
		{"summary.go that imports capfs", one("summary.go", purTagged(src([]string{fx.capfs}, ""))),
			[]string{"summary.go: carries a build constraint"}},
		{"undo.go that imports capfs with no build line", one("undo.go", src([]string{fx.capfs}, "")),
			[]string{"undo.go: imports"}},
		{"summary file whose name ends in a GOOS", one("summary_darwin.go", "package p\n"),
			[]string{`summary_darwin.go: file name ends in "darwin"`}},
		{"undo file whose name ends in a GOOS and GOARCH", one("undo_linux_arm64.go", "package p\n"),
			[]string{`undo_linux_arm64.go: file name ends in "linux_arm64"`}},
		{"state file whose name ends in a GOARCH", one("state_arm64.go", "package p\n"),
			[]string{`state_arm64.go: file name ends in "arm64"`}},

		// Requirement 22 criterion 1: no call of a function of syscall or unix.
		{"unix function call", one("a.go", fx.sysCall(fx.unix, "var st unix.Stat_t\n\t_ = unix.Fstat(fd, &st)")),
			[]string{"a.go: calls unix.Fstat"}},
		{"unix function call in a closure", one("a.go", fx.sysCall(fx.unix, "_ = func() error { return unix.Fstatat(fd, \"x\", nil, 0) }")),
			[]string{"a.go: calls unix.Fstatat"}},
		{"unix Syscall", one("a.go", fx.sysCall(fx.unix, "_, _, _ = unix.Syscall(0, 0, 0, 0)")),
			[]string{"a.go: calls unix.Syscall"}},
		{"syscall function call", one("a.go", fx.sysCall(`"syscall"`, "_, _ = syscall.Open(\"x\", 0, 0)")),
			[]string{"a.go: calls syscall.Open"}},
		{"renamed unix import", one("a.go", fx.sysCall(`u `+fx.unix, "_, _ = u.Open(\"x\", 0, 0)")),
			[]string{"a.go: calls unix.Open"}},
		{"renamed syscall import", one("a.go", fx.sysCall(`sc "syscall"`, "_ = sc.Close(fd)")),
			[]string{"a.go: calls syscall.Close"}},
		{"unix function named and not called", one("a.go", purSource([]string{fx.unix}, "var stat = unix.Fstat")),
			[]string{"a.go: names unix.Fstat, which is neither a constant nor a type"}},
		{"syscall function passed as a value", one("a.go", fx.sysCall(`"syscall"`, "g(syscall.Close)")),
			[]string{"a.go: names syscall.Close"}},
		{"unix dot import", one("a.go", purSource([]string{`. ` + fx.unix}, "var _ = Fstat")),
			[]string{`a.go: dot-imports "golang.org/x/sys/unix"`}},
		{"syscall dot import", one("a.go", purSource([]string{`. "syscall"`}, "var _ = Open")),
			[]string{`a.go: dot-imports "syscall"`}},

		// Requirement 22 criterion 3: no filepath.EvalSymlinks, Walk or WalkDir, no bare O_NOFOLLOW.
		{"filepath.EvalSymlinks", one("a.go", purSource([]string{`"path/filepath"`}, "var _, _ = filepath.EvalSymlinks(\"x\")")),
			[]string{"a.go: calls filepath.EvalSymlinks"}},
		{"filepath.Walk", one("a.go", purSource([]string{`"path/filepath"`}, "var _ = filepath.Walk(\"x\", nil)")),
			[]string{"a.go: calls filepath.Walk"}},
		{"filepath.WalkDir", one("a.go", purSource([]string{`"path/filepath"`}, "var _ = filepath.WalkDir(\"x\", nil)")),
			[]string{"a.go: calls filepath.WalkDir"}},
		{"renamed filepath import", one("a.go", purSource([]string{`fp "path/filepath"`}, "var _ = fp.Walk(\"x\", nil)")),
			[]string{"a.go: calls filepath.Walk"}},
		{"filepath.Walk named and not called", one("a.go", purSource([]string{`"path/filepath"`}, "var w = filepath.Walk")),
			[]string{"a.go: names filepath.Walk"}},
		{"filepath dot import", one("a.go", purSource([]string{`. "path/filepath"`}, "var _ = Walk")),
			[]string{`a.go: dot-imports "path/filepath"`}},
		{"syscall.O_NOFOLLOW", one("a.go", purSource([]string{`"syscall"`}, "var _ = syscall.O_NOFOLLOW")),
			[]string{"a.go: uses O_NOFOLLOW"}},
		{"unix.O_NOFOLLOW", one("a.go", purSource([]string{fx.unix}, "var _ = unix.O_NOFOLLOW")),
			[]string{"a.go: uses O_NOFOLLOW"}},
		{"local O_NOFOLLOW constant", one("a.go", "package p\n\nconst O_NOFOLLOW = 0x100\n"),
			[]string{"a.go: uses O_NOFOLLOW"}},

		// Requirement 22 criterion 2: every os file call carries the marker on its line or the line above.
		{"os.OpenFile with no marker", one("a.go", fx.osCall(`_, _ = os.OpenFile(p, os.O_RDONLY, 0)`)),
			[]string{"a.go: calls os.OpenFile without"}},
		{"marker two lines above", one("a.go", fx.osCall("// airlock:allow-host-fs fixture\n\n\t_, _ = os.Open(p)")),
			[]string{"a.go: calls os.Open without"}},
		{"marker one line below", one("a.go", fx.osCall("_, _ = os.Open(p)\n\t// airlock:allow-host-fs fixture")),
			[]string{"a.go: calls os.Open without"}},
		{"marker with no reason", one("a.go", fx.osCall("// airlock:allow-host-fs\n\t_, _ = os.Open(p)")),
			[]string{"a.go: calls os.Open without"}},
		{"marker run into another word", one("a.go", fx.osCall("// airlock:allow-host-fsx fixture\n\t_, _ = os.Open(p)")),
			[]string{"a.go: calls os.Open without"}},
		{"marker in the middle of a comment", one("a.go", fx.osCall("// see airlock:allow-host-fs fixture\n\t_, _ = os.Open(p)")),
			[]string{"a.go: calls os.Open without"}},
		{"marker in a string literal is not a comment", one("a.go", fx.osCall("s := \"airlock:allow-host-fs fixture\"\n\t_ = s\n\t_, _ = os.Open(p)")),
			[]string{"a.go: calls os.Open without"}},
		{"os.CreateTemp, which the Confinement_Check misses", one("a.go", fx.osCall(`_, _ = os.CreateTemp(p, "x")`)),
			[]string{"a.go: calls os.CreateTemp without"}},
		{"os.Truncate, which the Confinement_Check misses", one("a.go", fx.osCall(`_ = os.Truncate(p, 0)`)),
			[]string{"a.go: calls os.Truncate without"}},
		{"os file function named and not called", one("a.go", purSource([]string{`"os"`}, "var open = os.Open")),
			[]string{"a.go: names os.Open without"}},
		{"renamed os import", one("a.go", purSource([]string{`o "os"`}, "func f(p string) { _ = o.Remove(p) }")),
			[]string{"a.go: calls os.Remove without"}},
		{"os dot import", one("a.go", purSource([]string{`. "os"`}, "func f(p string) { _ = Remove(p) }")),
			[]string{`a.go: dot-imports "os"`}},
		{"unclassified os call", one("a.go", fx.osCall(`_ = os.Getenv("X")`)),
			[]string{"a.go: calls os.Getenv, which this check does not classify"}},
		{"os.StartProcess is not harmless", one("a.go", fx.osCall(`_, _ = os.StartProcess("/bin/sh", nil, nil)`)),
			[]string{"a.go: calls os.StartProcess, which this check does not classify"}},

		// Requirement 22 criterion 5: os/exec in difftool.go only, run with diffToolPath, whose default is /usr/bin/diff.
		{"os/exec imported by journal.go", one("journal.go", purSource([]string{`"os/exec"`}, "var _ = exec.ErrNotFound")),
			[]string{`journal.go: imports "os/exec"; only difftool.go may`}},
		{"os/exec imported by a file named like difftool", one("difftool_extra.go", purSource([]string{`"os/exec"`}, "var _ = exec.ErrNotFound")),
			[]string{`difftool_extra.go: imports "os/exec"; only difftool.go may`}},
		{"os/exec renamed in another file", one("a.go", purSource([]string{`e "os/exec"`}, "var _ = e.ErrNotFound")),
			[]string{`a.go: imports "os/exec"; only difftool.go may`}},
		{"os/exec dot import in difftool.go", one("difftool.go", purSource([]string{`. "os/exec"`}, `var diffToolPath = "/usr/bin/diff"`)),
			[]string{`difftool.go: dot-imports "os/exec"`}},
		{"Command with the path as a literal", fx.diff(`func run() { _ = exec.Command("/usr/bin/diff", "a", "b") }`),
			[]string{"difftool.go: calls exec.Command with a command argument other than the diffToolPath variable"}},
		{"Command with another program", fx.diff(`func run() { _ = exec.Command("/bin/sh", "-c", "x") }`),
			[]string{"difftool.go: calls exec.Command with a command argument other"}},
		{"Command with another variable", fx.diff(`func run(other string) { _ = exec.Command(other) }`),
			[]string{"difftool.go: calls exec.Command with a command argument other"}},
		{"Command with no argument", fx.diff(`func run() { _ = exec.Command() }`),
			[]string{"difftool.go: calls exec.Command with a command argument other"}},
		{"CommandContext with the path as a literal", fx.diff(`func run(ctx context.Context) { _ = exec.CommandContext(ctx, "/usr/bin/diff") }`),
			[]string{"difftool.go: calls exec.CommandContext with a command argument other"}},
		{"CommandContext with the variable in the context slot", fx.diff(`func run(ctx context.Context) { _ = exec.CommandContext(diffToolPath, "x") }`),
			[]string{"difftool.go: calls exec.CommandContext with a command argument other"}},
		{"CommandContext with only the context", fx.diff(`func run(ctx context.Context) { _ = exec.CommandContext(ctx) }`),
			[]string{"difftool.go: calls exec.CommandContext with a command argument other"}},
		{"exec.LookPath searches PATH", fx.diff(`func run() { _, _ = exec.LookPath("diff") }`),
			[]string{"difftool.go: calls exec.LookPath, which is not exec.Command or exec.CommandContext"}},
		{"exec.Cmd composite literal", fx.diff(`func run() { _ = &exec.Cmd{Path: "/bin/sh"} }`),
			[]string{"difftool.go: builds exec.Cmd directly"}},
		{"exec.Command named and not called", fx.diff(`var mk = exec.Command`),
			[]string{"difftool.go: names exec.Command without calling it"}},
		{"renamed os/exec import in difftool.go", map[string]string{"difftool.go": purSource([]string{`e "os/exec"`},
			`var diffToolPath = "/usr/bin/diff"`+"\n\n"+`func run() { _ = e.Command("sh") }`)},
			[]string{"difftool.go: calls exec.Command with a command argument other"}},
		{"difftool.go with no declaration of diffToolPath", one("difftool.go", purSource([]string{`"os/exec"`}, `func run(p string) { _ = exec.Command(diffToolPath) }`)),
			[]string{`difftool.go: imports "os/exec" but declares no package-level var diffToolPath`}},
		{"diffToolPath default is another path", one("difftool.go", purSource([]string{`"os/exec"`}, `var diffToolPath = "/usr/bin/diff2"`)),
			[]string{`difftool.go: diffToolPath default is not exactly the string literal "/usr/bin/diff"`}},
		{"diffToolPath default is a bare name", one("difftool.go", purSource([]string{`"os/exec"`}, `var diffToolPath = "diff"`)),
			[]string{"difftool.go: diffToolPath default is not exactly"}},
		{"diffToolPath default is /bin/diff", one("difftool.go", purSource([]string{`"os/exec"`}, `var diffToolPath = "/bin/diff"`)),
			[]string{"difftool.go: diffToolPath default is not exactly"}},
		{"diffToolPath default is a concatenation", one("difftool.go", purSource([]string{`"os/exec"`}, `var diffToolPath = "/usr/bin/" + "diff"`)),
			[]string{"difftool.go: diffToolPath default is not exactly"}},
		{"diffToolPath default is another variable", one("difftool.go", purSource([]string{`"os/exec"`}, "const base = \"/usr/bin/diff\"\n\nvar diffToolPath = base")),
			[]string{"difftool.go: diffToolPath default is not exactly"}},
		{"diffToolPath with no value", one("difftool.go", purSource([]string{`"os/exec"`}, `var diffToolPath string`)),
			[]string{"difftool.go: diffToolPath default is not exactly"}},
		{"diffToolPath is a const", one("difftool.go", purSource([]string{`"os/exec"`}, `const diffToolPath = "/usr/bin/diff"`)),
			[]string{"difftool.go: declares diffToolPath as a const"}},
		{"wrong default in a file other than difftool.go", map[string]string{
			"a.go": purSource(nil, `var diffToolPath = "/bin/sh"`),
		}, []string{"a.go: diffToolPath default is not exactly"}},
		{"diffToolPath assigned in non-test code", fx.diff(`func set() { diffToolPath = "/bin/sh" }`),
			[]string{"difftool.go: assigns or redeclares diffToolPath"}},
		{"diffToolPath shadowed with :=", fx.diff(`func run() { diffToolPath := "/bin/sh"; _ = exec.Command(diffToolPath) }`),
			[]string{"difftool.go: assigns or redeclares diffToolPath"}},
		{"diffToolPath shadowed with a local var", fx.diff(`func run() { var diffToolPath = "/bin/sh"; _ = exec.Command(diffToolPath) }`),
			[]string{"difftool.go: assigns or redeclares diffToolPath"}},
		{"diffToolPath shadowed by a parameter", fx.diff(`func run(diffToolPath string) { _ = exec.Command(diffToolPath) }`),
			[]string{"difftool.go: assigns or redeclares diffToolPath"}},
		{"diffToolPath shadowed by a range variable", fx.diff(`func run(xs []string) { for _, diffToolPath := range xs { _ = exec.Command(diffToolPath) } }`),
			[]string{"difftool.go: assigns or redeclares diffToolPath"}},

		{"unparsable fails closed", one("a.go", "package p\n\nimport \"os\n"),
			[]string{"a.go: parse"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := purScanFixture(t, tc.files)
			if err != nil {
				t.Fatalf("purViolations error = %v", err)
			}
			joined := strings.Join(got, "\n")
			if len(got) == 0 {
				t.Fatalf("no violations, want one containing each of %q", tc.want)
			}
			for _, w := range tc.want {
				if !strings.Contains(joined, w) {
					t.Errorf("violations = %q, want one containing %q", got, w)
				}
			}
		})
	}

	t.Run("every os file function is flagged without a marker", func(t *testing.T) {
		for fn := range purOSFileFuncs {
			got, err := purScanFixture(t, one("a.go", purSource([]string{`"os"`}, "var _ = os."+fn)))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(strings.Join(got, "\n"), "names os."+fn+" without") {
				t.Errorf("os.%s was not flagged: violations = %q", fn, got)
			}
		}
	})

	t.Run("the Confinement_Check pattern is a subset of purOSFileFuncs", func(t *testing.T) {
		// The calls scripts/kiro-confinement-check.py flags. A call the script flags must need the marker here too.
		for _, fn := range strings.Split("Open|OpenFile|Stat|Lstat|ReadFile|ReadDir|WriteFile|Create|Mkdir|MkdirAll|Remove|RemoveAll|Rename|Symlink|Readlink|Chmod|Chtimes", "|") {
			if !purOSFileFuncs[fn] {
				t.Errorf("os.%s is flagged by the Confinement_Check but not by purOSFileFuncs", fn)
			}
		}
	})

	t.Run("non-regular go file fails closed", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte(fx.clean), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(dir, "b.go"), 0o700); err != nil {
			t.Fatal(err)
		}
		got, err := purViolations(dir, mod)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(got, "\n"), "b.go: not a regular file") {
			t.Fatalf("violations = %q, want b.go reported as not a regular file", got)
		}
	})

	// Each mutation breaks one rule of an otherwise compliant package and is reverted: the scan must pass, fail and
	// pass again, so a scan that always passes, or always fails, is caught.
	t.Run("mutation reverted passes again", func(t *testing.T) {
		const diffFile = purDiffToolFile
		files := map[string]string{
			"a.go":     fx.clean,
			"undo.go":  "package p\n",
			"state.go": "package p\n",
			"journal.go": purTagged(purSource([]string{fx.capfs, fx.quota, fx.policy, fx.unix},
				"var _ *capfs.Root\n\nvar _ = unix.EIO")),
			diffFile: purSource([]string{`"os/exec"`}, "var diffToolPath = \"/usr/bin/diff\"\n\nfunc run() { _ = exec.Command(diffToolPath) }"),
		}
		mutations := []struct{ file, from, to string }{
			{"a.go", "\t// airlock:allow-host-fs fixture path under the session directory\n", ""},
			{"journal.go", purDarwinTag + "\n\n", ""},
			{"journal.go", "unix.EIO", "unix.Fstat"},
			{"journal.go", fx.quota, `"` + mod + `/internal/audit"`},
			{"undo.go", "package p\n", purDarwinTag + "\n\npackage p\n"},
			{diffFile, "exec.Command(diffToolPath)", `exec.Command("/usr/bin/diff")`},
			{diffFile, `"/usr/bin/diff"` + "\n", `"/usr/bin/other"` + "\n"},
		}
		dir := t.TempDir()
		write := func(m map[string]string) {
			for name, s := range m {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(s), 0o600); err != nil {
					t.Fatal(err)
				}
			}
		}
		scan := func() []string {
			got, err := purViolations(dir, mod)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		write(files)
		if got := scan(); len(got) != 0 {
			t.Fatalf("the unmutated fixture has violations %q, want none", got)
		}
		for _, m := range mutations {
			mutated := strings.Replace(files[m.file], m.from, m.to, 1)
			if mutated == files[m.file] {
				t.Fatalf("the mutation of %s (%q) did not change the fixture", m.file, m.from)
			}
			write(map[string]string{m.file: mutated})
			if got := scan(); len(got) == 0 {
				t.Errorf("mutation of %s (%q -> %q) was not detected", m.file, m.from, m.to)
			}
			write(map[string]string{m.file: files[m.file]})
			if got := scan(); len(got) != 0 {
				t.Errorf("after reverting the mutation of %s the violations are %q, want none", m.file, got)
			}
		}
	})

	t.Run("empty module path", func(t *testing.T) {
		if _, err := purViolations(t.TempDir(), ""); err == nil {
			t.Fatal("purViolations with empty module path = nil error, want error")
		}
	})

	t.Run("unreadable directory", func(t *testing.T) {
		if _, err := purViolations(filepath.Join(t.TempDir(), "missing"), mod); err == nil {
			t.Fatal("purViolations on a missing directory = nil error, want error")
		}
	})

	for _, tc := range []struct {
		name  string
		files []string
	}{
		{"empty dir", nil},
		{"only tests", []string{"a_test.go", "undo_test.go"}},
		{"only non-go files", []string{"notes.txt"}},
	} {
		t.Run("zero non-test files: "+tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range tc.files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("package p\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := purViolations(dir, mod); !errors.Is(err, errPurNoNonTestFiles) {
				t.Fatalf("purViolations error = %v, want %v", err, errPurNoNonTestFiles)
			}
		})
	}
}

// TestImportPurityAccepts shows the compliant shapes pass: the package as it stands today, the package as the later
// tasks will add to it, and the uses that each rule must still allow. Without it a scan that rejects everything would
// pass the table of violations.
func TestImportPurityAccepts(t *testing.T) {
	isolateEnv(t)
	fx := purNewFixtures()
	src := purSource
	one := func(name, body string) map[string]string { return map[string]string{name: body} }
	merge := func(ms ...map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range ms {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}

	undo := src([]string{`"bytes"`, `"encoding/json"`, `"errors"`}, "var _ = bytes.Equal\n\nvar _ = json.Valid\n\nvar _ = errors.New")
	state := src([]string{`"strings"`}, "var _ = strings.Cut")
	summary := src([]string{`"sort"`, `"strings"`}, "var _ = sort.Strings\n\nvar _ = strings.Cut")
	journalGo := purTagged(src(
		[]string{`"errors"`, `"os"`, "", fx.capfs, fx.policy, fx.quota, fx.unix},
		`var (
	_ *capfs.Root
	_ *quota.Budget
	_ = policy.Canonical
)

func f(err error, st *unix.Stat_t, p string) (*os.File, error) {
	if errors.Is(err, unix.EIO) || st.Mode&unix.S_IFMT == unix.S_IFREG {
		return nil, unix.Errno(unix.EIO)
	}
	if os.IsNotExist(err) || os.IsExist(err) {
		return nil, os.ErrNotExist
	}
	// airlock:allow-host-fs fixture path inside the session directory
	return os.OpenFile(p, os.O_RDONLY, 0)
}`))
	diffGo := purTagged(src([]string{`"context"`, `"os/exec"`}, `var diffToolPath = "/usr/bin/diff"

func run(ctx context.Context, a, b string) *exec.Cmd {
	return exec.CommandContext(ctx, diffToolPath, "-u", a, b)
}

func run2(a, b string) *exec.Cmd { return exec.Command(diffToolPath, "-u", a, b) }

func isNotFound(err error) bool { return err == exec.ErrNotFound }`))

	tests := []struct {
		name  string
		files map[string]string
	}{
		{"the package today: undo.go and state.go only", map[string]string{"undo.go": undo, "state.go": state}},
		{"the package once every file of the design exists", map[string]string{
			"undo.go": undo, "state.go": state, "summary.go": summary,
			"journal.go":  journalGo,
			"hooks.go":    purTagged(src([]string{fx.capfs}, "var _ *capfs.Root")),
			"rollback.go": purTagged(src([]string{fx.capfs, fx.policy}, "var _ *capfs.Root\n\nvar _ = policy.Canonical")),
			"diff.go":     purTagged(src([]string{fx.capfs, fx.quota}, "var _ *capfs.Root\n\nvar _ *quota.Budget")),
			"difftool.go": diffGo,
		}},
		{"a package with one compliant file", one("a.go", fx.clean)},
		{"a file that imports capfs and carries the darwin line", one("a.go", purTagged(src([]string{fx.capfs}, "var _ *capfs.Root")))},
		{"a darwin line below a leading comment", one("a.go", "// Package p is a fixture.\n\n"+purTagged(src([]string{fx.capfs}, "")))},
		{"a capfs file whose name ends in darwin, with the line", one("a_darwin.go", purTagged(src([]string{fx.capfs}, "")))},
		{"a blank capfs import with the line", one("a.go", purTagged(src([]string{`_ ` + fx.capfs}, "")))},
		{"a file outside the none list may carry a build line", one("helpers_darwin.go", purTagged("package p\n"))},
		{"a name that only starts like a none-list stem", map[string]string{"undo_extra.go": purTagged("package p\n"), "state_helpers.go": purTagged("package p\n")}},
		{"+build after the package clause is only a comment", one("summary.go", "package p\n\n// +build is not a constraint here\nvar _ int\n")},
		{"test files carry a darwin line", map[string]string{
			"a.go":         fx.clean,
			"a_test.go":    purTagged(src([]string{fx.capfs}, "var _ *capfs.Root")),
			"undo_test.go": purTagged("package p\n"),
		}},
		{"test file imports quota and policy with no line", map[string]string{
			"a.go":      fx.clean,
			"a_test.go": src([]string{fx.quota, fx.policy}, "var _ *quota.Budget\n\nvar _ = policy.Canonical"),
		}},
		{"test files may import rapid, sync and unix, and use os, syscall, unix, filepath and exec freely", map[string]string{
			"a.go": fx.clean,
			"a_test.go": src([]string{`"os"`, `"os/exec"`, `"path/filepath"`, `"sync"`, `"syscall"`, fx.unix, `"pgregory.net/rapid"`},
				`var mu sync.Mutex

var _ = rapid.Check

func f(p string) {
	_, _ = os.Open(p)
	_ = unix.Fstat(0, nil)
	_ = syscall.Open
	_ = syscall.O_NOFOLLOW
	_ = filepath.Walk(p, nil)
	_ = exec.Command("sh")
	diffToolPath = "/x"
}`),
		}},
		{"os/exec in a test file of any name", map[string]string{"a.go": fx.clean, "difftool_test.go": src([]string{`"os/exec"`}, `var _ = exec.Command`)}},
		{"//go:build in a test file with no capfs import", map[string]string{"a.go": fx.clean, "a_test.go": "//go:build darwin\n\npackage p\n"}},
		{"file names with a GOOS in a test file", map[string]string{"a.go": fx.clean, "a_darwin_test.go": "package p\n"}},

		// Requirement 22 criterion 1: types and constants of syscall and unix are allowed.
		{"unix types and constants", one("a.go", purSource([]string{fx.unix},
			"var st unix.Stat_t\n\nvar _ = unix.S_IFMT | unix.O_RDONLY | unix.O_NOFOLLOW_ANY\n\nvar _ = unix.EIO\n\nvar _ = &unix.Stat_t{}"))},
		{"unix.Errno conversion and errors.Is", one("a.go", purSource([]string{`"errors"`, fx.unix},
			"func f(err error) bool { return errors.Is(err, unix.Errno(5)) || errors.Is(err, unix.ENOENT) }"))},
		{"syscall.Errno conversion", one("a.go", purSource([]string{`"syscall"`}, "var _ = syscall.Errno(5)\n\nvar _ = syscall.EINTR"))},
		{"unix constants through a renamed import", one("a.go", purSource([]string{`u ` + fx.unix}, "var _ = u.EIO\n\nvar _ u.Stat_t"))},
		{"type assertion to *unix.Stat_t", one("a.go", purSource([]string{fx.unix}, "func f(x any) bool { _, ok := x.(*unix.Stat_t); return ok }"))},

		// Requirement 22 criterion 3.
		{"filepath.Join and filepath.Dir", one("a.go", purSource([]string{`"path/filepath"`}, "var _ = filepath.Join(\"a\", \"b\")\n\nvar _ = filepath.Dir(\"a\")"))},
		{"renamed filepath import with Join", one("a.go", purSource([]string{`fp "path/filepath"`}, "var _ = fp.Join(\"a\", \"b\")"))},
		{"O_NOFOLLOW_ANY is a different name", one("a.go", "package p\n\nconst O_NOFOLLOW_ANY = 0x20000000\n")},
		{"O_NOFOLLOW in a comment or a string is only text", one("a.go", "package p\n\n// O_NOFOLLOW guards only the last component.\nvar _ = \"O_NOFOLLOW\"\n")},

		// Requirement 22 criterion 2.
		{"marker on the same line", one("a.go", fx.osCall(`_, _ = os.OpenFile(p, os.O_RDONLY, 0) // airlock:allow-host-fs fixture`))},
		{"marker on the line above", one("a.go", fx.osCall("// airlock:allow-host-fs fixture\n\t_, _ = os.Open(p)"))},
		{"marker in a block comment", one("a.go", fx.osCall("/* airlock:allow-host-fs fixture */\n\t_, _ = os.Open(p)"))},
		{"marked os.CreateTemp and os.Truncate", one("a.go", fx.osCall("// airlock:allow-host-fs fixture\n\t_, _ = os.CreateTemp(p, \"x\")\n\t// airlock:allow-host-fs fixture\n\t_ = os.Truncate(p, 0)"))},
		{"harmless os calls need no marker", one("a.go", fx.osCall("_ = os.IsNotExist(nil)\n\t_ = os.IsExist(nil)\n\t_ = os.IsPermission(nil)"))},
		{"os constants, types and variables need no marker", one("a.go", purSource([]string{`"os"`},
			"var _ = os.O_WRONLY | os.O_APPEND\n\nvar _ os.FileMode\n\nvar _ = os.ErrNotExist\n\nvar _ *os.File"))},
		{"a method named Open on another value is not os", one("a.go", purSource(nil, "type t struct{}\n\nfunc (t) Open() {}\n\nfunc f(x t) { x.Open() }"))},

		// Requirement 22 criterion 5.
		{"difftool.go with the compliant declaration and Command", fx.diff(`func run() { _ = exec.Command(diffToolPath, "a") }`)},
		{"diffToolPath in a var block with an explicit type", one("difftool.go", purSource([]string{`"os/exec"`},
			"var (\n\tdiffToolPath string = \"/usr/bin/diff\"\n)\n\nfunc run() { _ = exec.Command(diffToolPath) }"))},
		{"diffToolPath default as a raw string", one("difftool.go", purSource([]string{`"os/exec"`}, "var diffToolPath = `/usr/bin/diff`"))},
		{"difftool.go that does not import os/exec", one("difftool.go", purSource(nil, "func run() {}"))},
		{"exec types and errors in difftool.go", fx.diff("func run(c *exec.Cmd) error { var ee *exec.ExitError; _ = ee; return c.Run() }")},
		{"a struct field named diffToolPath is not the variable", fx.diff("type s struct{ diffToolPath string }")},
		{"a diffToolPath that is only read", fx.diff("func get() string { return diffToolPath }")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			files := tc.files
			hasNonTest := false
			for name := range files {
				if !strings.HasSuffix(name, "_test.go") {
					hasNonTest = true
				}
			}
			if !hasNonTest {
				files = merge(files, one("a.go", fx.clean))
			}
			got, err := purScanFixture(t, files)
			if err != nil {
				t.Fatalf("purViolations error = %v", err)
			}
			if len(got) != 0 {
				t.Fatalf("violations = %q, want none", got)
			}
		})
	}
}
