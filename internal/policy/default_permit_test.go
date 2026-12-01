package policy

import (
	"bytes"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// defpermParse parses the embedded default permit and fails the test on any error (Requirement 15.1).
func defpermParse(t *testing.T) Permit {
	t.Helper()
	p, err := Parse(DefaultPermitBytes())
	if err != nil {
		t.Fatalf("Parse(DefaultPermitBytes()) = %v, want nil error", err)
	}
	return p
}

// defpermDecider builds a Decider with no options from the default permit.
func defpermDecider(t *testing.T) *Decider {
	t.Helper()
	d, err := defpermParse(t).Decider()
	if err != nil {
		t.Fatalf("Decider() = %v, want nil error", err)
	}
	if d == nil {
		t.Fatal("Decider() = nil, want a Decider")
	}
	return d
}

// defpermFirstDiff returns the zero-based offset of the first byte where a and b differ and false, or len(a) and
// true when they are identical. When one is a strict prefix of the other, the offset is the shorter length.
func defpermFirstDiff(a, b []byte) (int, bool) {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i, false
		}
	}
	if len(a) == len(b) {
		return n, true
	}
	return n, false
}

// defpermDriftMessage returns "" when root and embedded are byte-identical, and otherwise a message naming the first
// differing offset and both lengths (Requirement 15.3).
func defpermDriftMessage(root, embedded []byte) string {
	off, same := defpermFirstDiff(root, embedded)
	if same {
		return ""
	}
	return fmt.Sprintf("root permit.toml differs from internal/policy/default-permit.toml at byte offset %d "+
		"(root permit.toml is %d bytes, embedded default is %d bytes); copy default-permit.toml over permit.toml",
		off, len(root), len(embedded))
}

// defpermRepoRoot walks up from the working directory to the first directory holding a regular go.mod file.
func defpermRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("os.Getwd() = %v", err)
	}
	for {
		fi, err := os.Stat(filepath.Join(dir, "go.mod"))
		if err == nil && fi.Mode().IsRegular() {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod found in the working directory or any parent; cannot locate the root permit.toml")
		}
		dir = parent
	}
}

// Validates: Requirements 15.2, 15.3
func TestDefaultPermitRootDrift(t *testing.T) {
	path := filepath.Join(defpermRepoRoot(t), "permit.toml")
	root, err := os.ReadFile(path)
	if err != nil {
		// A missing or unreadable root permit fails the suite; it is never skipped.
		t.Fatalf("reading root permit.toml at %s: %v", path, err)
	}
	if msg := defpermDriftMessage(root, DefaultPermitBytes()); msg != "" {
		t.Fatal(msg)
	}
}

// Validates: Requirement 15.3 (the drift report itself)
func TestDefaultPermitDriftMessage(t *testing.T) {
	tests := []struct {
		name     string
		root     string
		embedded string
		wantOff  int // -1: identical
	}{
		{"both empty", "", "", -1},
		{"identical", "abc\n", "abc\n", -1},
		{"first byte", "xbc", "abc", 0},
		{"middle byte", "abXd", "abcd", 2},
		{"last byte", "abc\n", "abc\r", 3},
		{"root is a prefix", "ab", "abcd", 2},
		{"embedded is a prefix", "abc\n", "abc", 3},
		{"root empty", "", "abc", 0},
		{"embedded empty", "abc", "", 0},
		{"missing final newline", "a = 1", "a = 1\n", 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root, emb := []byte(tc.root), []byte(tc.embedded)
			off, same := defpermFirstDiff(root, emb)
			msg := defpermDriftMessage(root, emb)
			if tc.wantOff < 0 {
				if !same || msg != "" {
					t.Fatalf("identical inputs: same=%v, message %q; want same and no message", same, msg)
				}
				return
			}
			if same || off != tc.wantOff {
				t.Fatalf("defpermFirstDiff = (%d, %v), want (%d, false)", off, same, tc.wantOff)
			}
			for _, want := range []string{
				"offset " + strconv.Itoa(tc.wantOff) + " ",
				"is " + strconv.Itoa(len(root)) + " bytes",
				"is " + strconv.Itoa(len(emb)) + " bytes",
			} {
				if !strings.Contains(msg, want) {
					t.Errorf("message %q does not contain %q", msg, want)
				}
			}
		})
	}
}

// Validates: Requirements 15.1, 4.4
func TestDefaultPermitParsesAndPrintsBack(t *testing.T) {
	p := defpermParse(t)
	out, err := Print(p)
	if err != nil {
		t.Fatalf("Print(default) = %v, want nil error", err)
	}
	back, err := Parse(out)
	if err != nil {
		t.Fatalf("Parse(Print(default)) = %v, want nil error", err)
	}
	if !back.Equal(p) {
		t.Fatal("Parse(Print(default)) is not Equal to the default permit")
	}
}

// Validates: Requirement 4.7
func TestDefaultPermitPrinterRejectsUnparseable(t *testing.T) {
	undefined := CanaryAction(7)
	tests := map[string]Permit{
		"zero-value phase key": {phases: map[Phase]phaseRules{PhaseInvalid: {}}},
		"undefined canary action": {phases: map[Phase]phaseRules{
			PkgInstall: {canaryAction: &undefined},
		}},
	}
	for name, p := range tests {
		t.Run(name, func(t *testing.T) {
			out, err := Print(p)
			if !errors.Is(err, ErrInvalidPermit) {
				t.Errorf("Print error = %v, want one wrapping ErrInvalidPermit", err)
			}
			if out != nil {
				t.Errorf("Print returned %d bytes, want nil", len(out))
			}
		})
	}
}

// Validates: Requirements 15.4, 15.5, 15.8
func TestDefaultPermitCanaries(t *testing.T) {
	p := defpermParse(t)
	d := defpermDecider(t)
	paths := []string{".env", "sub/.env", "a/b/.env", ".env.local", "a/b/.env.production"}
	for _, ph := range []Phase{PkgInstall, AgentCode} {
		for _, path := range paths {
			if got := d.Decide(ph, OpRead, path); got != Canary {
				t.Errorf("Decide(%d, OpRead, %q) = %d, want Canary", ph, path, got)
			}
		}
		if got := p.ExactCanaries(ph); !slices.Contains(got, ".env") {
			t.Errorf("ExactCanaries(%d) = %q, want it to contain .env", ph, got)
		}
	}
	if got := p.CanaryAction(PkgInstall); got != CanaryKill {
		t.Errorf("CanaryAction(pkg:install) = %d, want CanaryKill", got)
	}
	if got := p.CanaryAction(AgentCode); got != CanaryAlert {
		t.Errorf("CanaryAction(agent:code) = %d, want CanaryAlert", got)
	}
}

// Validates: Requirements 15.4 (D-24), 8, 10.6
func TestDefaultPermitDecisions(t *testing.T) {
	d := defpermDecider(t)
	type check struct {
		ph   Phase
		op   Op
		path string
		want Verdict
	}
	var checks []check
	// agent:code denies files that would run code on the host later, for reads and writes alike.
	for _, path := range []string{
		".github/workflows/ci.yml",
		".gitlab-ci.yml",
		".circleci/config.yml",
		".vscode/tasks.json",
		".idea/workspace.xml",
		".husky/pre-commit",
		".envrc",
		".gitmodules",
		"vendor/x/.git/config",
	} {
		checks = append(checks, check{AgentCode, OpRead, path, Deny}, check{AgentCode, OpWrite, path, Deny})
	}
	checks = append(checks,
		// The root .git stays readable and is never writable.
		check{AgentCode, OpRead, ".git/config", Allow},
		check{AgentCode, OpWrite, ".git/config", Deny},
		check{AgentCode, OpWrite, "src/main.go", Allow},
		check{AgentCode, OpRead, "src/main.go", Allow},
		// pkg:install writes only package outputs, manifests and lockfiles.
		check{PkgInstall, OpWrite, "src/main.go", Deny},
		check{PkgInstall, OpWrite, "node_modules/x/index.js", Allow},
		check{PkgInstall, OpWrite, "package-lock.json", Allow},
		check{PkgInstall, OpRead, "src/main.go", Allow},
		check{PkgInstall, OpWrite, ".git/config", Deny},
	)
	for _, c := range checks {
		if got := d.Decide(c.ph, c.op, c.path); got != c.want {
			t.Errorf("Decide(%d, %d, %q) = %d, want %d", c.ph, c.op, c.path, got, c.want)
		}
	}
}

// defpermIsBannedGitHub reports whether host is github.com or any *.github.com host.
func defpermIsBannedGitHub(host string) bool {
	return host == "github.com" || strings.HasSuffix(host, ".github.com")
}

// defpermURLHost returns the lowercase host of an https URL, without a port.
func defpermURLHost(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("url.Parse(%q) = %v", raw, err)
	}
	return strings.ToLower(u.Hostname())
}

// Validates: Requirement 15.6
func TestDefaultPermitGitHubHosts(t *testing.T) {
	p := defpermParse(t)
	for _, ph := range []Phase{PkgInstall, AgentCode} {
		hosts, err := p.ConnectHosts(ph)
		if err != nil {
			t.Fatalf("ConnectHosts(%d) = %v", ph, err)
		}
		for _, h := range hosts {
			if defpermIsBannedGitHub(h) {
				t.Errorf("Connect_Host %q in phase %d is a GitHub host", h, ph)
			}
		}
	}
	for _, r := range p.ProviderRoutes() {
		for _, h := range []string{r.Host, defpermURLHost(t, r.Upstream)} {
			if defpermIsBannedGitHub(h) {
				t.Errorf("provider %q upstream host %q is a GitHub host", r.Provider, h)
			}
		}
	}
	for _, m := range p.MCPServers() {
		if h := defpermURLHost(t, m.URL); defpermIsBannedGitHub(h) {
			t.Errorf("MCP server %q URL host %q is a GitHub host", m.Name, h)
		}
	}
	archive := map[string]bool{"api.github.com": true, "codeload.github.com": true}
	for _, r := range p.RegistryRoutes() {
		for _, h := range []string{r.Host, defpermURLHost(t, r.Upstream)} {
			if !defpermIsBannedGitHub(h) {
				continue
			}
			if !archive[h] || r.Registry != "packagist" || !strings.HasPrefix(r.Prefix, "/pkg/") {
				t.Errorf("registry %q route %q has GitHub upstream host %q; only api.github.com and "+
					"codeload.github.com on packagist /pkg/ routes are allowed", r.Registry, r.Prefix, h)
			}
		}
	}

	// Byte-level: github.com never appears as a host on its own, and every *.github.com mention is an archive host
	// on an upstream line.
	doc := string(DefaultPermitBytes())
	bare := regexp.MustCompile(`(?i)(^|[^a-z0-9.-])github\.com`)
	if loc := bare.FindStringIndex(doc); loc != nil {
		t.Errorf("default permit names github.com at byte offset %d", loc[0])
	}
	sub := regexp.MustCompile(`(?i)[a-z0-9-]+(\.[a-z0-9-]+)*\.github\.com`)
	for i, line := range strings.Split(doc, "\n") {
		for _, h := range sub.FindAllString(line, -1) {
			h = strings.ToLower(h)
			if !archive[h] {
				t.Errorf("line %d names GitHub host %q", i+1, h)
				continue
			}
			if !strings.HasPrefix(strings.TrimSpace(line), "upstream = ") {
				t.Errorf("line %d names archive host %q outside an upstream value", i+1, h)
			}
		}
	}
}

// defpermCredRef is the Credential_Reference grammar (D-10), written independently of the parser.
var defpermCredRef = regexp.MustCompile(`^(keychain:airlock-[a-z0-9-]{1,64}|env:AIRLOCK_[A-Z0-9_]{1,64})$`)

// Validates: Requirement 15.7
func TestDefaultPermitCredentialsAreReferences(t *testing.T) {
	p := defpermParse(t)
	providers := p.ProviderRoutes()
	if len(providers) == 0 {
		t.Fatal("default permit has no provider, so no credential field is checked")
	}
	for _, r := range providers {
		if !defpermCredRef.MatchString(r.Credential) {
			t.Errorf("provider %q credential is not a Credential_Reference", r.Provider)
		}
	}
	for _, r := range p.RegistryRoutes() {
		if r.Credential != "" && !defpermCredRef.MatchString(r.Credential) {
			t.Errorf("registry %q credential is not a Credential_Reference", r.Registry)
		}
	}
	for _, m := range p.MCPServers() {
		if m.Credential != "" && !defpermCredRef.MatchString(m.Credential) {
			t.Errorf("MCP server %q credential is not a Credential_Reference", m.Name)
		}
	}

	// Byte-level: every credential key in the document holds a quoted Credential_Reference.
	key := regexp.MustCompile(`^\s*credential\s*=\s*(.*?)\s*$`)
	n := 0
	for i, line := range strings.Split(string(DefaultPermitBytes()), "\n") {
		m := key.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		n++
		v, err := strconv.Unquote(m[1])
		if err != nil || !defpermCredRef.MatchString(v) {
			t.Errorf("line %d: credential value is not a quoted Credential_Reference", i+1)
		}
	}
	if n == 0 {
		t.Error("found no credential line in the default permit document")
	}
}

// Validates: Requirements 15.9, 13.4
func TestDefaultPermitLimits(t *testing.T) {
	p := defpermParse(t)
	for _, ph := range []Phase{PkgInstall, AgentCode} {
		rules, ok := p.phases[ph]
		if !ok {
			t.Fatalf("default permit has no table for phase %d", ph)
		}
		for f := range limitTable {
			spec := &limitTable[f]
			v, set := rules.limits.get(limitField(f))
			if !set {
				t.Errorf("phase %d: %s is not set explicitly", ph, spec.key)
				continue
			}
			if !spec.inRange(v) {
				t.Errorf("phase %d: %s = %d, outside [%d, %d]", ph, spec.key, v, spec.min, spec.max)
			}
		}
		l, err := p.LimitsFor(ph)
		if err != nil {
			t.Fatalf("LimitsFor(%d) = %v", ph, err)
		}
		if l.WriteBudgetBytes <= 0 || l.SessionSeconds <= 0 {
			t.Errorf("LimitsFor(%d) = %+v, want positive limits", ph, l)
		}
	}
}

// Validates: Requirement 15.10
func TestDefaultPermitNoAllowSecretMarker(t *testing.T) {
	// Built from pieces so this file never carries the marker itself.
	marker := "airlock" + ":" + "allow-" + "secret"
	if i := bytes.Index(DefaultPermitBytes(), []byte(marker)); i >= 0 {
		t.Errorf("default permit contains the secret-scan marker at byte offset %d", i)
	}
}

// Validates: Requirement 2.5
func TestDefaultPermitSingleEmbed(t *testing.T) {
	directive := "//" + "go:embed"
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no .go files found in the package directory")
	}
	var found []string
	fset := token.NewFileSet()
	for _, name := range files {
		f, err := parser.ParseFile(fset, name, nil, parser.ParseComments)
		if err != nil {
			t.Fatalf("parsing %s: %v", name, err)
		}
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				if !strings.HasPrefix(c.Text, directive) {
					continue
				}
				args := strings.Fields(strings.TrimPrefix(c.Text, directive))
				found = append(found, name)
				if !slices.Equal(args, []string{"default-permit.toml"}) {
					t.Errorf("%s: embed directive names %q, want only default-permit.toml", name, args)
				}
			}
		}
	}
	if len(found) != 1 {
		t.Errorf("found %d embed directives (in %q), want exactly one", len(found), found)
	}
}
