package egress

import (
	"testing"

	"airlock/internal/policy"
)

// Tests of hostmatch.go: the host classifier that CONNECT (Requirement 8) and plain HTTP (Requirement 10) share. The
// classifier is a pure function, so the tables here hand it synthetic lists that hold an IP literal or github.com,
// which no parsed Permit can hold. The Handler-level tests of both branches are in connect_test.go and
// httpproxy_test.go, and the model-based property is in prop_admission_test.go.

// hostmatchSets is the host lists that most rows use: one Connect_Host, one Registry_Host that is also a
// Connect_Host, and the package proxy off.
func hostmatchSets(connect []string, registry []string, pkgActive bool) hostSets {
	return hostSets{connect: connect, registry: registry, pkgActive: pkgActive}
}

// TestAdmitHostRefusals is the decision table of the classifier. Each row is a host that is refused with a fixed
// reason, and a control row that removes the one refusing condition and is admitted.
func TestAdmitHostRefusals(t *testing.T) {
	const good = "tunnel.test.example"
	goodSets := hostmatchSets([]string{good}, nil, false)

	// listed returns sets whose Connect_Host list holds exactly host, so only the classifier's own rules can refuse it.
	listed := func(host string) hostSets { return hostmatchSets([]string{host, good}, nil, false) }

	tests := []struct {
		name    string
		host    string
		sets    hostSets
		reason  string
		control string // an admitted host under controlSets
		cSets   hostSets
	}{
		// IP literals in every accepted syntax, refused even when listed (Requirement 8.4).
		{"IPv4 dotted", "1.2.3.4", listed("1.2.3.4"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 with hexadecimal parts", "0x7f.1", listed("0x7f.1"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 with octal parts", "0177.0.0.1", listed("0177.0.0.1"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 as one decimal number", "2130706433", listed("2130706433"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 with three parts", "1.2.3", listed("1.2.3"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 with two parts", "127.1", listed("127.1"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 with a part that is not valid octal", "09.1.1.1", listed("09.1.1.1"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 with a hexadecimal last part", "1.2.3.0xff", listed("1.2.3.0xff"), reasonHostIPLiteral, good, goodSets},
		{"IPv4 with four hexadecimal parts", "0x1.0x2.0x3.0x4", listed("0x1.0x2.0x3.0x4"), reasonHostIPLiteral, good, goodSets},
		{"bare hexadecimal prefix", "0x", listed("0x"), reasonHostIPLiteral, good, goodSets},
		{"IPv6 in brackets", "[::1]", listed("[::1]"), reasonHostIPLiteral, good, goodSets},
		{"IPv6 without brackets", "::1", listed("::1"), reasonHostIPLiteral, good, goodSets},
		{"IPv6 with a zone", "fe80::1%eth0", listed("fe80::1%eth0"), reasonHostIPLiteral, good, goodSets},
		{"IPv4-mapped IPv6", "::ffff:1.2.3.4", listed("::ffff:1.2.3.4"), reasonHostIPLiteral, good, goodSets},
		{"name whose last label is all digits", "host.123", listed("host.123"), reasonHostIPLiteral, good, goodSets},
		{"five numeric parts", "1.2.3.4.5", listed("1.2.3.4.5"), reasonHostIPLiteral, good, goodSets},
		{"opening bracket only", "[tunnel.test.example", listed("[tunnel.test.example"), reasonHostIPLiteral, good, goodSets},

		// Banned_GitHub_Host, refused even when listed (Requirement 8.5).
		{"github.com", "github.com", listed("github.com"), reasonHostGitHub, good, goodSets},
		{"api.github.com", "api.github.com", listed("api.github.com"), reasonHostGitHub, good, goodSets},
		{"x.y.github.com", "x.y.github.com", listed("x.y.github.com"), reasonHostGitHub, good, goodSets},
		{"github.com in upper case", "GitHub.Com", listed("github.com"), reasonHostGitHub, good, goodSets},
		{"codeload.github.com", "codeload.github.com", listed("codeload.github.com"), reasonHostGitHub, good, goodSets},

		// A host that is not a Connect_Host (Requirement 8.6).
		{"not listed", "other.test.example", goodSets, reasonHostNotAllowed, good, goodSets},
		{"empty list", good, hostmatchSets(nil, nil, false), reasonHostNotAllowed, good, goodSets},
		{"suffix of a listed host", "example", goodSets, reasonHostNotAllowed, good, goodSets},
		{"listed host as a suffix of a longer name", "evil." + good, goodSets, reasonHostNotAllowed, good, goodSets},
		{"trailing dot", good + ".", goodSets, reasonHostNotAllowed, good, goodSets},
		{"leading dot", "." + good, goodSets, reasonHostNotAllowed, good, goodSets},
		{"surrounding space", " " + good, goodSets, reasonHostNotAllowed, good, goodSets},
		{"Kelvin sign for k", "\u212aubernetes.test.example", hostmatchSets([]string{"kubernetes.test.example"}, nil, false), reasonHostNotAllowed, "kubernetes.test.example", hostmatchSets([]string{"kubernetes.test.example"}, nil, false)},
		{"non-ASCII look-alike", "tunnel.test.examplé", goodSets, reasonHostNotAllowed, good, goodSets},
		{"empty host", "", goodSets, reasonHostEmpty, good, goodSets},

		// A Registry_Host while the package proxy is active, even when it is a Connect_Host (Requirement 8.7).
		{
			"registry host while the package proxy is on", "registry.test.example",
			hostmatchSets([]string{"registry.test.example"}, []string{"registry.test.example"}, true), reasonHostRegistry,
			"registry.test.example", hostmatchSets([]string{"registry.test.example"}, []string{"registry.test.example"}, false),
		},
		{
			"registry host in upper case while the package proxy is on", "Registry.TEST.example",
			hostmatchSets([]string{"registry.test.example"}, []string{"registry.test.example"}, true), reasonHostRegistry,
			"Registry.TEST.example", hostmatchSets([]string{"registry.test.example"}, []string{"registry.test.example"}, false),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := admitHost(tc.host, tc.sets)
			if ok || reason != tc.reason {
				t.Fatalf("admitHost(%q) = %v, %q; want refused with %q", tc.host, ok, reason, tc.reason)
			}
			fixed := []string{reasonHostEmpty, reasonHostIPLiteral, reasonHostGitHub, reasonHostNotAllowed, reasonHostRegistry}
			if !containsString(fixed, reason) {
				t.Errorf("the reason %q is not one of the fixed reasons", reason)
			}
			// The control: the refusing condition is removed and the host is admitted.
			if ok, reason := admitHost(tc.control, tc.cSets); !ok || reason != "" {
				t.Fatalf("control: admitHost(%q) = %v, %q; want admitted", tc.control, ok, reason)
			}
		})
	}
}

// TestAdmitHostAdmits is the table of hosts the classifier admits: ASCII case variants of a listed host, names that
// only look like GitHub, and names with digits that are not an IP literal.
func TestAdmitHostAdmits(t *testing.T) {
	tests := []struct {
		name string
		host string
		list []string
	}{
		{"exact match", "tunnel.test.example", []string{"tunnel.test.example"}},
		{"upper case variant", "TUNNEL.TEST.EXAMPLE", []string{"tunnel.test.example"}},
		{"mixed case variant", "TuNnEl.Test.ExAmPlE", []string{"tunnel.test.example"}},
		{"second of two listed hosts", "b.test.example", []string{"a.test.example", "b.test.example"}},
		{"notgithub.com is not a GitHub host", "notgithub.com", []string{"notgithub.com"}},
		{"github.com.evil.test is not a GitHub host", "github.com.evil.test", []string{"github.com.evil.test"}},
		{"github-com.test.example", "github-com.test.example", []string{"github-com.test.example"}},
		{"digits in the middle label", "a.123.example", []string{"a.123.example"}},
		{"digits at the end of the first label", "host1.example", []string{"host1.example"}},
		{"hexadecimal-looking name", "0xdead.beef.example", []string{"0xdead.beef.example"}},
		{"five labels with a name last", "1.2.3.4.example", []string{"1.2.3.4.example"}},
		{"one label", "localhost", []string{"localhost"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := admitHost(tc.host, hostmatchSets(tc.list, nil, false))
			if !ok || reason != "" {
				t.Fatalf("admitHost(%q) = %v, %q; want admitted", tc.host, ok, reason)
			}
			// The control: the same host with an empty list is refused, so the list is what admitted it.
			if ok, _ := admitHost(tc.host, hostmatchSets(nil, nil, false)); ok {
				t.Fatalf("control: admitHost(%q) with no Connect_Hosts was admitted", tc.host)
			}
		})
	}
}

// TestAdmitHostRegistryOnlyWhilePkgActive shows that a Registry_Host is refused exactly while pkgActive is true, and
// that a registry host that is not a Connect_Host is refused as not allowed either way.
func TestAdmitHostRegistryOnlyWhilePkgActive(t *testing.T) {
	const reg = "registry.test.example"
	for _, tc := range []struct {
		name      string
		connect   []string
		pkgActive bool
		want      string
	}{
		{"connect host and registry, proxy on", []string{reg}, true, reasonHostRegistry},
		{"connect host and registry, proxy off", []string{reg}, false, ""},
		{"registry only, proxy on", nil, true, reasonHostNotAllowed},
		{"registry only, proxy off", nil, false, reasonHostNotAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ok, reason := admitHost(reg, hostmatchSets(tc.connect, []string{reg}, tc.pkgActive))
			if ok != (tc.want == "") || reason != tc.want {
				t.Fatalf("admitHost = %v, %q; want reason %q", ok, reason, tc.want)
			}
		})
	}
}

// TestAdmitHostOrder shows the order in which the rules decide, for a host that several rules would refuse.
func TestAdmitHostOrder(t *testing.T) {
	// An empty host is refused first, an IP literal before GitHub, GitHub before the list, the list before the registry.
	if _, reason := admitHost("", hostmatchSets([]string{""}, nil, false)); reason != reasonHostEmpty {
		t.Errorf("empty host: reason %q, want %q", reason, reasonHostEmpty)
	}
	if _, reason := admitHost("1.2.3.4", hostmatchSets([]string{"1.2.3.4"}, []string{"1.2.3.4"}, true)); reason != reasonHostIPLiteral {
		t.Errorf("IP literal that is also a registry host: reason %q, want %q", reason, reasonHostIPLiteral)
	}
	if _, reason := admitHost("github.com", hostmatchSets([]string{"github.com"}, []string{"github.com"}, true)); reason != reasonHostGitHub {
		t.Errorf("GitHub host that is also a registry host: reason %q, want %q", reason, reasonHostGitHub)
	}
	if _, reason := admitHost("registry.test.example", hostmatchSets(nil, []string{"registry.test.example"}, true)); reason != reasonHostNotAllowed {
		t.Errorf("registry host that is not a Connect_Host: reason %q, want %q", reason, reasonHostNotAllowed)
	}
}

func TestAsciiLower(t *testing.T) {
	tests := []struct{ in, want string }{
		{"", ""},
		{"abc", "abc"},
		{"ABC", "abc"},
		{"AbC.Example.COM", "abc.example.com"},
		{"x-Y_Z.9", "x-y_z.9"},
		{"K", "K"},         // the Kelvin sign is not folded to k
		{"ÉCOLE", "École"}, // a non-ASCII capital stays
		{"İ", "i̇"},       // only the ASCII letter changes
		{"\xffA", "\xffa"}, // invalid UTF-8 passes through
		{"@[`{", "@[`{"},   // the bytes next to A-Z and a-z stay
		{"Z", "z"},
		{"A", "a"},
	}
	for _, tc := range tests {
		if got := asciiLower(tc.in); got != tc.want {
			t.Errorf("asciiLower(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestHostSetsFromHandler shows that the lists the Handler builds come from the Permit getters, and that a Handler
// whose phase is invalid has an empty Connect_Host list and so admits nothing.
func TestHostSetsFromHandler(t *testing.T) {
	permit := testPermit(t)

	h := newHandler(Config{Permit: permit, Phase: policy.PkgInstall, PkgProxy: true})
	sets := h.hostSets()
	if !sets.pkgActive {
		t.Error("pkgActive is false for PkgProxy with the pkg:install phase")
	}
	if !containsString(sets.connect, testHostConnect) || !containsString(sets.connect, testHostInstallOnly) || containsString(sets.connect, testHostAgentOnly) {
		t.Errorf("Connect_Hosts of pkg:install = %v", sets.connect)
	}
	for _, host := range []string{testHostNPM, testHostPyPI, testHostPackagist, testHostGitHubAPI, testHostGitHubCodeload} {
		if !containsString(sets.registry, host) {
			t.Errorf("registry hosts %v lack %q", sets.registry, host)
		}
	}

	agent := newHandler(Config{Permit: permit, Phase: policy.AgentCode, PkgProxy: true}).hostSets()
	if agent.pkgActive {
		t.Error("pkgActive is true in the agent phase")
	}
	if !containsString(agent.connect, testHostAgentOnly) || containsString(agent.connect, testHostInstallOnly) {
		t.Errorf("Connect_Hosts of agent:code = %v", agent.connect)
	}

	for _, ph := range []policy.Phase{policy.PhaseInvalid, policy.Phase(99), policy.Phase(-1)} {
		bad := newHandler(Config{Permit: permit, Phase: ph}).hostSets()
		if len(bad.connect) != 0 {
			t.Errorf("phase %d: Connect_Hosts %v, want none", int(ph), bad.connect)
		}
		if ok, _ := admitHost(testHostConnect, bad); ok {
			t.Errorf("phase %d: %q was admitted", int(ph), testHostConnect)
		}
	}
	if ok, _ := admitHost(testHostConnect, sets); !ok {
		t.Error("control: the Connect_Host of a valid phase was refused")
	}
}

// TestIsIPLiteralHostEdges shows the classifier on the names that sit next to the literal forms.
func TestIsIPLiteralHostEdges(t *testing.T) {
	literals := []string{"1.2.3.4", "0", "0x0", "0X7F.0.0.1", "00.00.00.00", "4294967295", "1.1", "a:b", "[x]", "x.1", "x.y.123", "::", "1::2"}
	names := []string{"a", "a.b", "a1.b2", "a.b.c.d.e", "1.2.3.4.0xff", "1a.b", "x.0x.y", "0xg.example", "a.1b", "tunnel.test.example", "a-1.example"}
	for _, h := range literals {
		if !isIPLiteralHost(h) {
			t.Errorf("isIPLiteralHost(%q) = false, want true", h)
		}
	}
	for _, h := range names {
		if isIPLiteralHost(h) {
			t.Errorf("isIPLiteralHost(%q) = true, want false", h)
		}
	}
	for _, h := range []string{"github.com", "x.github.com", "a.b.github.com"} {
		if !isBannedGitHubHost(h) {
			t.Errorf("isBannedGitHubHost(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"notgithub.com", "github.com.evil.test", "github.comx", "xgithub.com", "github.co", ""} {
		if isBannedGitHubHost(h) {
			t.Errorf("isBannedGitHubHost(%q) = true, want false", h)
		}
	}
}
