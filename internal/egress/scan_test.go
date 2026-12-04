package egress

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// This file holds the source scans of Requirements 2.12, 7.2, 7.5 and 29.1 to 29.6. Each rule is a function of one parsed
// file; the production test runs every rule over every non-test file of the package, and the fixture test runs every rule
// over a small synthetic source that violates it, and over one that does not. A rule that no fixture can make fail proves
// nothing, so a rule with no violating fixture fails the test.

// scanFile is the unit that a rule sees.
type scanFile struct {
	name string
	fset *token.FileSet
	ast  *ast.File
	pkgs map[string]string // local import name to import path
}

func parseScanFile(name, src string) (*scanFile, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.ParseComments)
	if err != nil {
		return nil, err
	}
	sf := &scanFile{name: name, fset: fset, ast: f, pkgs: map[string]string{}}
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		local := path[strings.LastIndex(path, "/")+1:]
		if imp.Name != nil {
			local = imp.Name.Name
		}
		sf.pkgs[local] = path
	}
	return sf, nil
}

func (s *scanFile) line(n ast.Node) int { return s.fset.Position(n.Pos()).Line }

func (s *scanFile) at(n ast.Node, msg string) string {
	return s.name + ":" + strconv.Itoa(s.line(n)) + ": " + msg
}

// qualified returns the import path and member of a selector such as http.Get, or "" when x is not an imported package.
func (s *scanFile) qualified(e ast.Expr) (path, member string) {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return "", ""
	}
	id, ok := sel.X.(*ast.Ident)
	if !ok || id.Obj != nil { // a local variable or field of the same name is not a package
		return "", ""
	}
	return s.pkgs[id.Name], sel.Sel.Name
}

// scanRule is one rule with its fixtures.
type scanRule struct {
	name      string
	req       string
	check     func(s *scanFile) []string
	violating string // a source that the rule must report
	control   string // a source that the rule must accept
}

// inspect walks the file and calls fn for every node.
func (s *scanFile) inspect(fn func(n ast.Node)) {
	ast.Inspect(s.ast, func(n ast.Node) bool { fn(n); return true })
}

// osFileFuncs are the functions of package os that touch the file system (Requirement 29.1).
var osFileFuncs = map[string]bool{
	"Open": true, "OpenFile": true, "Stat": true, "Lstat": true, "ReadFile": true, "ReadDir": true, "WriteFile": true,
	"Create": true, "CreateTemp": true, "Mkdir": true, "MkdirAll": true, "MkdirTemp": true, "Remove": true, "RemoveAll": true,
	"Rename": true, "Symlink": true, "Readlink": true, "Chmod": true, "Chtimes": true, "Truncate": true, "Link": true, "Chown": true,
}

// cacheFiles are the only files that may call an os file function (Requirement 29.1).
var cacheFiles = map[string]bool{"pkgstore.go": true, "pkgstream.go": true}

// hostFSMarker is the marker that a host file call needs, on its line or the line above.
const hostFSMarker = "airlock:allow-host-fs"

// decisionCalls are the calls whose error result must never be discarded (Requirement 29.6): the secret lookups, the
// dial check and the redaction of an error body.
var decisionCalls = map[string]bool{"get": true, "defaultSecret": true, "safeDialControl": true, "redactErrorBody": true}

var scanRules = []scanRule{
	{
		name: "no dial outside SafeDial", req: "7.2",
		check: func(s *scanFile) []string {
			var out []string
			for _, decl := range s.ast.Decls {
				if gd, ok := decl.(*ast.GenDecl); ok && gd.Tok == token.VAR {
					skip := false
					for _, sp := range gd.Specs {
						if vs, ok := sp.(*ast.ValueSpec); ok {
							for i, n := range vs.Names {
								skip = skip || n.Name == "SafeDial" // the dialer
								if n.Name == "dial" {               // the seam must be exactly SafeDial.DialContext
									skip = true
									sel, ok := ast.Expr(nil), false
									if i < len(vs.Values) {
										sel, ok = vs.Values[i], true
									}
									if !ok || !isSelector(sel, "SafeDial", "DialContext") {
										out = append(out, s.at(vs, "the seam dial is not SafeDial.DialContext"))
									}
								}
							}
						}
					}
					if skip {
						continue
					}
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok {
						if p, m := s.qualified(sel); p == "net" && m == "Dialer" {
							out = append(out, s.at(sel, "net.Dialer outside SafeDial"))
						} else if strings.HasPrefix(sel.Sel.Name, "Dial") {
							out = append(out, s.at(sel, "use of "+sel.Sel.Name+" outside SafeDial"))
						}
					}
					return true
				})
			}
			return out
		},
		violating: "package p\nimport \"net\"\nfunc f() { net.Dial(\"tcp\", \"x:1\") }\nfunc g(d *net.Dialer) { d.DialContext(nil, \"tcp\", \"x:1\") }\n",
		control:   "package p\nimport \"net\"\nvar SafeDial = &net.Dialer{}\nvar dial = SafeDial.DialContext\nfunc f() { dial(nil, \"tcp\", \"x:1\") }\n",
	},
	{
		name: "no default http client", req: "7.2",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if p, m := s.qualified(sel); p == "net/http" {
						switch m {
						case "DefaultTransport", "DefaultClient", "Get", "Head", "Post", "PostForm":
							out = append(out, s.at(n, "use of http."+m))
						}
					}
				}
			})
			return out
		},
		violating: "package p\nimport \"net/http\"\nvar _ = http.DefaultClient\nfunc f() { http.Get(\"x\") }\n",
		control:   "package p\nimport \"net/http\"\nfunc f(c *http.Client) { c.Get(\"x\"); _ = http.MethodGet }\n",
	},
	{
		name: "no InsecureSkipVerify", req: "7.5",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				if id, ok := n.(*ast.Ident); ok && id.Name == "InsecureSkipVerify" {
					out = append(out, s.at(n, "InsecureSkipVerify"))
				}
			})
			return out
		},
		violating: "package p\nimport \"crypto/tls\"\nvar c = tls.Config{InsecureSkipVerify: true}\n",
		control:   "package p\nimport \"crypto/tls\"\nvar c = tls.Config{MinVersion: tls.VersionTLS12}\n",
	},
	{
		name: "no process output", req: "2.12",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				switch n := n.(type) {
				case *ast.CallExpr:
					if id, ok := n.Fun.(*ast.Ident); ok && id.Obj == nil && (id.Name == "println" || id.Name == "print") {
						out = append(out, s.at(n, "call of builtin "+id.Name))
					}
				case *ast.SelectorExpr:
					p, m := s.qualified(n)
					switch {
					case p == "fmt" && strings.HasPrefix(m, "Print"):
						out = append(out, s.at(n, "use of fmt."+m))
					case p == "os" && (m == "Stdout" || m == "Stderr"):
						out = append(out, s.at(n, "use of os."+m))
					case p == "log" && (strings.HasPrefix(m, "Print") || strings.HasPrefix(m, "Fatal") || strings.HasPrefix(m, "Panic")):
						out = append(out, s.at(n, "use of log."+m))
					}
				}
			})
			return out
		},
		violating: "package p\nimport (\"fmt\"; \"os\"; \"log\")\nfunc f() { fmt.Println(1); println(2); _ = os.Stderr; log.Printf(\"x\") }\n",
		control:   "package p\nimport (\"fmt\"; \"log\"; \"io\")\nvar l = log.New(io.Discard, \"\", 0)\nfunc f() string { return fmt.Sprintf(\"%d\", 1) }\n",
	},
	{
		name: "ReverseProxy has an ErrorLog", req: "2.12",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				lit, ok := n.(*ast.CompositeLit)
				if !ok {
					return
				}
				if p, m := s.qualified(lit.Type); p != "net/http/httputil" || m != "ReverseProxy" {
					return
				}
				for _, e := range lit.Elts {
					if kv, ok := e.(*ast.KeyValueExpr); ok {
						if id, ok := kv.Key.(*ast.Ident); ok && id.Name == "ErrorLog" {
							return
						}
					}
				}
				out = append(out, s.at(n, "httputil.ReverseProxy literal without ErrorLog"))
			})
			return out
		},
		violating: "package p\nimport \"net/http/httputil\"\nvar r = &httputil.ReverseProxy{}\n",
		control:   "package p\nimport \"net/http/httputil\"\nvar r = &httputil.ReverseProxy{ErrorLog: nil}\n",
	},
	{
		name: "no host path helpers and no capfs", req: "29.2",
		check: func(s *scanFile) []string {
			var out []string
			for _, imp := range s.ast.Imports {
				if p, _ := strconv.Unquote(imp.Path.Value); strings.HasSuffix(p, "internal/capfs") || strings.Contains(p, "internal/capfs/") {
					out = append(out, s.at(imp, "import of "+p))
				}
			}
			s.inspect(func(n ast.Node) {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					p, m := s.qualified(n)
					switch {
					case p == "path/filepath" && (m == "EvalSymlinks" || m == "Walk" || m == "WalkDir"):
						out = append(out, s.at(n, "use of filepath."+m))
					case m == "O_NOFOLLOW" && (p == "os" || p == "syscall" || p == "golang.org/x/sys/unix"):
						out = append(out, s.at(n, "use of O_NOFOLLOW"))
					}
				case *ast.Ident:
					if n.Name == "O_NOFOLLOW" {
						out = append(out, s.at(n, "use of O_NOFOLLOW"))
					}
				}
			})
			return dedupe(out)
		},
		violating: "package p\nimport (\"path/filepath\"; \"os\"; \"airlock/internal/capfs\")\nvar _ = filepath.Walk\nvar _ = os.O_NOFOLLOW\nvar _ = capfs.X\n",
		control:   "package p\nimport \"path/filepath\"\nvar _ = filepath.Join\n",
	},
	{
		name: "os file calls only in the cache files and marked", req: "29.1",
		check: func(s *scanFile) []string {
			markers := map[int]bool{}
			for _, cg := range s.ast.Comments {
				for _, c := range cg.List {
					if strings.Contains(c.Text, hostFSMarker) {
						markers[s.fset.Position(c.Pos()).Line] = true
					}
				}
			}
			var out []string
			s.inspect(func(n ast.Node) {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return
				}
				p, m := s.qualified(call.Fun)
				if p != "os" || !osFileFuncs[m] {
					return
				}
				line := s.line(call)
				switch {
				case !cacheFiles[filepath.Base(s.name)]:
					out = append(out, s.at(call, "os."+m+" outside pkgstore.go and pkgstream.go"))
				case !markers[line] && !markers[line-1]:
					out = append(out, s.at(call, "os."+m+" without the "+hostFSMarker+" marker"))
				}
			})
			return out
		},
		violating: "package p\nimport \"os\"\nfunc f() { os.Remove(\"x\") }\n",
		control:   "package p\nimport \"os\"\nfunc f() { _ = os.Getenv(\"X\") }\n",
	},
	{
		name: "exec only for the Keychain_Tool", req: "29.3",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return
				}
				p, m := s.qualified(call.Fun)
				if p != "os/exec" {
					return
				}
				switch m {
				case "Command", "CommandContext":
					args := call.Args
					if m == "CommandContext" && len(args) > 0 {
						args = args[1:]
					}
					okPath := false
					if len(args) > 0 {
						switch a := args[0].(type) {
						case *ast.Ident:
							okPath = a.Name == "securityTool"
						case *ast.BasicLit:
							v, _ := strconv.Unquote(a.Value)
							okPath = v == keychainTool
						}
					}
					if !okPath {
						out = append(out, s.at(call, "exec."+m+" of something other than the Keychain_Tool"))
					}
				default:
					out = append(out, s.at(call, "use of exec."+m))
				}
			})
			s.inspect(func(n ast.Node) {
				if id, ok := n.(*ast.Ident); ok && id.Name == "LookPath" {
					out = append(out, s.at(n, "LookPath"))
				}
			})
			return dedupe(out)
		},
		violating: "package p\nimport \"os/exec\"\nfunc f() { exec.Command(\"ls\"); exec.LookPath(\"ls\") }\n",
		control:   "package p\nimport \"os/exec\"\nconst securityTool = \"" + keychainTool + "\"\nfunc f() { exec.Command(securityTool, \"x\") }\n",
	},
	{
		name: "every expression switch has a default", req: "29.5",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				sw, ok := n.(*ast.SwitchStmt)
				if !ok || sw.Tag == nil {
					return
				}
				for _, st := range sw.Body.List {
					if cc, ok := st.(*ast.CaseClause); ok && cc.List == nil {
						return
					}
				}
				out = append(out, s.at(n, "switch with no default"))
			})
			return out
		},
		violating: "package p\nfunc f(x int) { switch x { case 1: } }\n",
		control:   "package p\nfunc f(x int) { switch x { case 1: default: } }\n",
	},
	{
		name: "no discarded decision error", req: "29.6",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				as, ok := n.(*ast.AssignStmt)
				if !ok || len(as.Rhs) != 1 {
					return
				}
				for _, l := range as.Lhs {
					if id, ok := l.(*ast.Ident); !ok || id.Name != "_" {
						return
					}
				}
				call, ok := as.Rhs[0].(*ast.CallExpr)
				if !ok {
					return
				}
				name := ""
				switch f := call.Fun.(type) {
				case *ast.Ident:
					name = f.Name
				case *ast.SelectorExpr:
					name = f.Sel.Name
				}
				if decisionCalls[name] {
					out = append(out, s.at(n, "the result of "+name+" is discarded"))
				}
			})
			return out
		},
		violating: "package p\nfunc f(c *C) { _, _ = c.get(nil, \"x\"); _ = defaultSecret() }\n",
		control:   "package p\nfunc f(c *C) { v, err := c.get(nil, \"x\"); _ = v; _ = err; _ = c.close() }\n",
	},
	{
		name: "Errorf wraps with %w", req: "29.4",
		check: func(s *scanFile) []string {
			var out []string
			s.inspect(func(n ast.Node) {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return
				}
				if p, m := s.qualified(call.Fun); p != "fmt" || m != "Errorf" || len(call.Args) < 2 {
					return
				}
				format, ok := call.Args[0].(*ast.BasicLit)
				if !ok {
					return
				}
				text, _ := strconv.Unquote(format.Value)
				for _, a := range call.Args[1:] {
					if id, ok := a.(*ast.Ident); ok && (id.Name == "err" || strings.HasSuffix(id.Name, "Err")) && !strings.Contains(text, "%w") {
						out = append(out, s.at(call, "fmt.Errorf wraps "+id.Name+" without %w"))
					}
				}
			})
			return out
		},
		violating: "package p\nimport \"fmt\"\nfunc f(err error) error { return fmt.Errorf(\"x: %v\", err) }\n",
		control:   "package p\nimport \"fmt\"\nfunc f(err error) error { return fmt.Errorf(\"x: %w\", err) }\n",
	},
}

// isSelector reports whether e is the expression x.sel.
func isSelector(e ast.Expr, x, sel string) bool {
	se, ok := e.(*ast.SelectorExpr)
	if !ok || se.Sel.Name != sel {
		return false
	}
	id, ok := se.X.(*ast.Ident)
	return ok && id.Name == x
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// productionFiles returns the non-test .go files of the package.
func productionFiles(t *testing.T) map[string]string {
	t.Helper()
	names, findings, err := listGoFiles(".")
	if err != nil {
		t.Fatal(err)
	}
	reportFindings(t, findings)
	out := map[string]string{}
	for _, n := range names {
		if strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		out[n] = string(b)
	}
	if len(out) < 10 {
		t.Fatalf("only %d production files found; the scan would prove nothing", len(out))
	}
	return out
}

// TestSourceScans runs every rule over every non-test file of the package.
func TestSourceScans(t *testing.T) {
	files := productionFiles(t)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, rule := range scanRules {
		t.Run(rule.name, func(t *testing.T) {
			var findings []string
			for _, n := range names {
				sf, err := parseScanFile(n, files[n])
				if err != nil {
					t.Fatalf("%s: %v", n, err)
				}
				findings = append(findings, rule.check(sf)...)
			}
			reportFindings(t, findings)
		})
	}
}

// TestSourceScanFixtures is the vacuity check of Requirement 31.8: every rule reports its violating source, and accepts its
// control.
func TestSourceScanFixtures(t *testing.T) {
	for _, rule := range scanRules {
		t.Run(rule.name, func(t *testing.T) {
			if rule.violating == "" || rule.control == "" {
				t.Fatal("a rule needs a violating fixture and a control")
			}
			bad, err := parseScanFile("other.go", rule.violating)
			if err != nil {
				t.Fatalf("violating fixture: %v", err)
			}
			if got := rule.check(bad); len(got) == 0 {
				t.Error("the rule found nothing in the source that violates it")
			}
			good, err := parseScanFile("other.go", rule.control)
			if err != nil {
				t.Fatalf("control fixture: %v", err)
			}
			if got := rule.check(good); len(got) != 0 {
				t.Errorf("the rule reports the control: %v", got)
			}
		})
	}
}

// TestSourceScanHostFSMarker shows the three states of the marker rule on the cache files: marked on the line, marked on the
// line above, and not marked.
func TestSourceScanHostFSMarker(t *testing.T) {
	var rule scanRule
	for _, r := range scanRules {
		if r.req == "29.1" {
			rule = r
		}
	}
	for _, tc := range []struct {
		name, file, src string
		findings        int
	}{
		{"same line", "pkgstore.go", "package p\nimport \"os\"\nfunc f() { os.Remove(\"x\") } // airlock:allow-host-fs reason\n", 0},
		{"line above", "pkgstore.go", "package p\nimport \"os\"\nfunc f() {\n\t// airlock:allow-host-fs reason\n\tos.Remove(\"x\")\n}\n", 0},
		{"unmarked", "pkgstore.go", "package p\nimport \"os\"\nfunc f() {\n\tos.Remove(\"x\")\n}\n", 1},
		{"marker two lines above", "pkgstream.go", "package p\nimport \"os\"\nfunc f() {\n\t// airlock:allow-host-fs reason\n\n\tos.Remove(\"x\")\n}\n", 1},
		{"another file, marked", "pkgproxy.go", "package p\nimport \"os\"\nfunc f() {\n\t// airlock:allow-host-fs reason\n\tos.Remove(\"x\")\n}\n", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sf, err := parseScanFile(tc.file, tc.src)
			if err != nil {
				t.Fatal(err)
			}
			if got := rule.check(sf); len(got) != tc.findings {
				t.Errorf("%d findings %v, want %d", len(got), got, tc.findings)
			}
		})
	}
}
