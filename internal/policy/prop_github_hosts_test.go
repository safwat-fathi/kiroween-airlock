package policy

import (
	"errors"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Property 33 (Requirements 3.11, 3.12, 15.6): the GitHub host rule by position.
//
// Each case takes a valid genPermitDoc document and, for every host position, puts one drawn host there with
// gpWithHost. Parse must accept the result exactly when propghWant does, and on rejection return ErrInvalidPermit,
// the zero Permit, and an error that names the field and the host. propghWant restates the design's host-rules table
// and the host syntax rule on its own, without calling the parser's helpers.

// propghClass is the kind of host a case draws.
type propghClass int

const (
	propghGitHub    propghClass = iota // exactly github.com
	propghArchive                      // api.github.com or codeload.github.com
	propghSubdomain                    // any other name under github.com, one or more labels deep
	propghLookalike                    // a valid host that only looks like it is under github.com
	propghCase                         // a GitHub host or look-alike with at least one uppercase letter
	propghOrdinary                     // an ordinary host from gpDrawHost

	numPropghClasses
)

var propghClassNames = [numPropghClasses]string{"github.com", "archive", "github.com subdomain", "look-alike", "case variant", "ordinary"}

func (c propghClass) String() string {
	if c < 0 || c >= numPropghClasses {
		return "invalid-class"
	}
	return propghClassNames[c]
}

// propghLabelRE is a DNS label as Requirement 3.11 states it.
var propghLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// propghSyntaxOK restates Requirement 3.11 for the hosts this test draws: at most 253 bytes, no uppercase letter,
// no trailing dot, every label a DNS label, and a top-level label that is not all digits (so not an IP literal).
func propghSyntaxOK(host string) bool {
	if host == "" || len(host) > 253 || strings.ToLower(host) != host || strings.HasSuffix(host, ".") {
		return false
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if !propghLabelRE.MatchString(l) {
			return false
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// propghWant is the oracle: whether Parse should accept host in position kind. It compares labels rather than
// suffixes so it does not share the parser's formulation.
func propghWant(kind gpHostKind, host string) bool {
	if !propghSyntaxOK(host) {
		return false
	}
	labels := strings.Split(host, ".")
	n := len(labels)
	underGitHub := n >= 2 && labels[n-2] == "github" && labels[n-1] == "com"
	if !underGitHub {
		return true
	}
	archive := n == 3 && (labels[0] == "api" || labels[0] == "codeload")
	return kind == gpHostRegistry && archive
}

var (
	propghArchives      = []string{"api.github.com", "codeload.github.com"}
	propghSubLabels     = []string{"www", "gist", "raw", "api", "codeload", "objects", "uploads", "pages", "x", "a1", "0", "xn--bcher-kva"}
	propghLookalikePool = []string{
		"notgithub.com", "github.com.example", "github.co", "githubusercontent.com", "github.com.evil.example",
		"api.github.com.evil.example", "codeload.github.co", "github-com.io", "githubcom.dev", "api-github.com",
		"objects.githubusercontent.com", "github.org", "www.github.com.test", "codeload.github.comx", "api.githubcom",
	}
	propghTLDs = []string{"com", "co", "org", "io", "example", "test", "comx"}
)

func propghDrawLabel(t *rapid.T) string {
	switch rapid.IntRange(0, 9).Draw(t, "subLabelKind") {
	case 0:
		return rapid.StringMatching(`[a-z0-9][a-z0-9-]{61}[a-z0-9]`).Draw(t, "subLabel")
	case 1, 2, 3:
		return rapid.StringMatching(`[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?`).Draw(t, "subLabel")
	default:
		return rapid.SampledFrom(propghSubLabels).Draw(t, "subLabel")
	}
}

// propghDrawSubdomain draws one to four labels under github.com that do not form a GitHub_Archive_Host.
func propghDrawSubdomain(t *rapid.T) string {
	n := rapid.IntRange(1, 4).Draw(t, "subLabels")
	labels := make([]string, 0, n+2)
	for range n {
		labels = append(labels, propghDrawLabel(t))
	}
	host := strings.Join(append(labels, "github", "com"), ".")
	if len(host) > 253 { // four 63-byte labels; drop the first to stay within the host length limit
		host = host[strings.IndexByte(host, '.')+1:]
	}
	if host == "api.github.com" || host == "codeload.github.com" {
		host = "x." + host
	}
	return host
}

// propghDrawLookalike draws a valid host that is not github.com and not under it, built to resemble one.
func propghDrawLookalike(t *rapid.T) string {
	var host string
	switch rapid.IntRange(0, 4).Draw(t, "lookalikeKind") {
	case 0, 1:
		host = rapid.SampledFrom(propghLookalikePool).Draw(t, "lookalike")
	case 2: // xgithub.com, x-github.com
		sep := rapid.SampledFrom([]string{"", "-"}).Draw(t, "lookalikeSep")
		host = rapid.StringMatching(`[a-z0-9]([a-z0-9-]{0,10}[a-z0-9])?`).Draw(t, "lookalikePrefix") + sep + "github.com"
	case 3: // github.com.<label>.<tld>, api.github.com.<tld>
		head := rapid.SampledFrom([]string{"github.com", "api.github.com", "codeload.github.com"}).Draw(t, "lookalikeHead")
		if rapid.Bool().Draw(t, "lookalikeMid?") {
			head += "." + propghDrawLabel(t)
		}
		host = head + "." + rapid.SampledFrom(propghTLDs).Draw(t, "lookalikeTLD")
	default: // <sub>.github.<tld other than com>
		tld := rapid.SampledFrom(propghTLDs[1:]).Draw(t, "lookalikeTLD")
		host = propghDrawLabel(t) + ".github." + tld
	}
	return host
}

// propghDrawCaseVariant draws a GitHub host or look-alike and uppercases at least one of its letters.
func propghDrawCaseVariant(t *rapid.T) string {
	var base string
	switch rapid.IntRange(0, 3).Draw(t, "caseBase") {
	case 0:
		base = "github.com"
	case 1:
		base = rapid.SampledFrom(propghArchives).Draw(t, "caseArchive")
	case 2:
		base = propghDrawSubdomain(t)
	default:
		base = propghDrawLookalike(t)
	}
	b := []byte(base)
	var letters []int
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			letters = append(letters, i)
		}
	}
	forced := rapid.SampledFrom(letters).Draw(t, "upperAt")
	for _, i := range letters {
		if i == forced || rapid.IntRange(0, 3).Draw(t, "upper?") == 0 {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

func propghDrawHost(t *rapid.T, class propghClass) string {
	switch class {
	case propghGitHub:
		return "github.com"
	case propghArchive:
		return rapid.SampledFrom(propghArchives).Draw(t, "archive")
	case propghSubdomain:
		return propghDrawSubdomain(t)
	case propghLookalike:
		return propghDrawLookalike(t)
	case propghCase:
		return propghDrawCaseVariant(t)
	case propghOrdinary:
		return gpDrawHost(t)
	default:
		panic("propghDrawHost: invalid class " + class.String())
	}
}

// propghClassOK checks that a drawn host has the shape its class promises, so a generator bug cannot hide behind
// the oracle.
func propghClassOK(class propghClass, host string) bool {
	under := host == "github.com" || strings.HasSuffix(host, ".github.com")
	archive := host == "api.github.com" || host == "codeload.github.com"
	switch class {
	case propghGitHub:
		return host == "github.com"
	case propghArchive:
		return archive
	case propghSubdomain:
		return under && !archive && host != "github.com" && propghSyntaxOK(host)
	case propghLookalike:
		return !under && strings.Contains(host, "github") && propghSyntaxOK(host)
	case propghCase:
		return strings.ToLower(host) != host
	case propghOrdinary:
		return !under && propghSyntaxOK(host)
	default:
		return false
	}
}

// Feature: policy-and-capfs, Property 33: For any generated host (including github.com, api.github.com,
// codeload.github.com, other *.github.com hosts, look-alikes such as github.com.evil.example and notgithub.com, and
// ordinary hosts) placed in each host position (general and per-phase Connect_Host, Registry_Route upstream,
// Provider_Route upstream, MCP URL) of an otherwise valid document, Parse accepts the document if and only if the
// host-rules table allows that host in that position, and on rejection returns ErrInvalidPermit with an error naming
// the field and the host.
//
// Every (position, host class) cell must be reached at least once, including a GitHub_Archive_Host in a registry
// position.
//
// **Validates: Requirements 3.11, 3.12, 15.6**
func TestPropGitHubHostRule(t *testing.T) {
	var cells [numGPHostKinds][numPropghClasses]int
	var accepted, rejected [numGPHostKinds]int
	rapid.Check(t, func(rt *rapid.T) {
		g := genPermitDoc().Draw(rt, "permit")
		gpMustParse(rt, g.Doc)
		for kind := range numGPHostKinds {
			class := propghClass(rapid.IntRange(0, int(numPropghClasses)-1).Draw(rt, "class"))
			host := propghDrawHost(rt, class)
			if !propghClassOK(class, host) {
				rt.Fatalf("test bug: drew %q as a %v host", host, class)
			}
			m, field := gpWithHost(rt, g.Model, kind, host)
			doc := m.render()
			want := propghWant(kind, host)
			p, err := Parse(doc)
			switch {
			case want && err != nil:
				rt.Fatalf("%v host %q in %v (%s): Parse rejected it, the host rules allow it: %v\n--- document ---\n%s--- end ---",
					class, host, kind, field, err, doc)
			case !want && err == nil:
				rt.Fatalf("%v host %q in %v (%s): Parse accepted it, the host rules forbid it\n--- document ---\n%s--- end ---",
					class, host, kind, field, doc)
			case !want:
				if !errors.Is(err, ErrInvalidPermit) {
					rt.Fatalf("%v host %q in %v: errors.Is(err, ErrInvalidPermit) = false for %q", class, host, kind, err)
				}
				if !p.Equal(Permit{}) || !reflect.DeepEqual(p, Permit{}) {
					rt.Fatalf("%v host %q in %v: Parse returned a non-zero Permit with error %q", class, host, kind, err)
				}
				if msg := err.Error(); !strings.Contains(msg, field) || !strings.Contains(msg, host) {
					rt.Fatalf("%v host %q in %v: error %q does not name the field %s and the host", class, host, kind, msg, field)
				}
				rejected[kind]++
			default:
				accepted[kind]++
			}
			cells[kind][class]++
		}
	})
	if t.Failed() {
		return
	}
	for kind := range numGPHostKinds {
		for class := range numPropghClasses {
			if cells[kind][class] == 0 {
				t.Errorf("no %v host was placed in a %v position", class, kind)
			}
		}
	}
	t.Logf("cases per position (rows: connect, phase-connect, registry, provider, mcp; columns: %v): %v; accepted %v, rejected %v",
		propghClassNames, cells, accepted, rejected)
}

// TestPropghOracle checks the oracle of Property 33 against the design's host-rules table, so a wrong oracle cannot
// make the property agree with a wrong parser.
func TestPropghOracle(t *testing.T) {
	cases := []struct {
		host     string
		registry bool // accepted as a Registry_Route upstream host
		other    bool // accepted in every other position
	}{
		{"github.com", false, false},
		{"api.github.com", true, false},
		{"codeload.github.com", true, false},
		{"www.github.com", false, false},
		{"x.api.github.com", false, false},
		{"a.b.c.github.com", false, false},
		{"notgithub.com", true, true},
		{"github.com.example", true, true},
		{"github.co", true, true},
		{"githubusercontent.com", true, true},
		{"registry.npmjs.org", true, true},
		{"GitHub.com", false, false},
		{"API.github.com", false, false},
		{"NotGitHub.com", false, false},
		{"github.com.", false, false},
		{"1.2.3.4", false, false},
	}
	for _, tc := range cases {
		for kind := range numGPHostKinds {
			want := tc.other
			if kind == gpHostRegistry {
				want = tc.registry
			}
			if got := propghWant(kind, tc.host); got != want {
				t.Errorf("propghWant(%v, %q) = %v, want %v", kind, tc.host, got, want)
			}
		}
	}
}
