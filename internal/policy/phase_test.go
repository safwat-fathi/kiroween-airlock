package policy

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"testing"
)

// TestParsePhase checks that only the two exact phase names parse, and that every other string returns the zero
// Phase and an error wrapping ErrUnknownPhase.
//
// Validates: Requirements 7.1, 7.2
func TestParsePhase(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want Phase
		ok   bool
	}{
		{"pkg:install", "pkg:install", PkgInstall, true},
		{"agent:code", "agent:code", AgentCode, true},

		{"empty", "", PhaseInvalid, false},
		{"case variant", "PKG:install", PhaseInvalid, false},
		{"upper agent", "AGENT:CODE", PhaseInvalid, false},
		{"leading space", " pkg:install", PhaseInvalid, false},
		{"trailing space", "agent:code ", PhaseInvalid, false},
		{"trailing tab", "pkg:install\t", PhaseInvalid, false},
		{"trailing newline", "agent:code\n", PhaseInvalid, false},
		{"trailing NUL", "pkg:install\x00", PhaseInvalid, false},
		// U+0430 CYRILLIC SMALL LETTER A in place of the Latin "a".
		{"cyrillic lookalike", "\u0430gent:code", PhaseInvalid, false},
		// U+FF1A FULLWIDTH COLON; NFKC maps it to ":", so this is a differently normalized form of a valid name.
		{"fullwidth colon", "pkg\uFF1Ainstall", PhaseInvalid, false},
		// "i" followed by U+0307 COMBINING DOT ABOVE: a decomposed sequence that renders like the plain name.
		{"combining mark", "pkg:i\u0307nstall", PhaseInvalid, false},
		// U+200B ZERO WIDTH SPACE inside the name.
		{"zero width space", "agent:\u200Bcode", PhaseInvalid, false},
		{"prefix", "pkg", PhaseInvalid, false},
		{"prefix agent", "agent", PhaseInvalid, false},
		{"extension", "agent:code:x", PhaseInvalid, false},
		{"extension pkg", "pkg:install2", PhaseInvalid, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePhase(tc.in)
			if got != tc.want {
				t.Errorf("ParsePhase(%q) phase = %d, want %d", tc.in, got, tc.want)
			}
			if tc.ok {
				if err != nil {
					t.Errorf("ParsePhase(%q) err = %v, want nil", tc.in, err)
				}
				return
			}
			if !errors.Is(err, ErrUnknownPhase) {
				t.Errorf("ParsePhase(%q) err = %v, want errors.Is(err, ErrUnknownPhase)", tc.in, err)
			}
		})
	}
}

// TestPhaseZeroValueIsInvalid checks that the zero Phase is PhaseInvalid and not a valid phase.
//
// Validates: Requirements 7.2
func TestPhaseZeroValueIsInvalid(t *testing.T) {
	var p Phase
	if p != PhaseInvalid {
		t.Fatalf("zero Phase = %d, want PhaseInvalid", p)
	}
	if p == PkgInstall || p == AgentCode {
		t.Fatalf("zero Phase equals a valid phase")
	}
}

// TestCanaryContent checks that the decoy is exactly "# placeholder\n" (14 bytes, one trailing LF, no CR).
//
// Validates: Requirements 7.7
func TestCanaryContent(t *testing.T) {
	got := CanaryContent()
	want := []byte("# placeholder\n")
	if !bytes.Equal(got, want) {
		t.Fatalf("CanaryContent() = %q, want %q", got, want)
	}
	if len(got) != 14 {
		t.Fatalf("len(CanaryContent()) = %d, want 14", len(got))
	}
	if got[len(got)-1] != 0x0A {
		t.Fatalf("last byte = %#x, want 0x0a", got[len(got)-1])
	}
	if bytes.Count(got, []byte{0x0A}) != 1 {
		t.Fatalf("CanaryContent() has %d line feeds, want 1", bytes.Count(got, []byte{0x0A}))
	}
	if bytes.IndexByte(got, 0x0D) >= 0 {
		t.Fatalf("CanaryContent() contains a carriage return")
	}
}

// TestCanaryContentFreshCopy checks that mutating a returned slice does not change later results.
//
// Validates: Requirements 7.8
func TestCanaryContentFreshCopy(t *testing.T) {
	first := CanaryContent()
	for i := range first {
		first[i] = 'X'
	}

	second := CanaryContent()
	if string(second) != "# placeholder\n" {
		t.Fatalf("after mutation, CanaryContent() = %q, want %q", second, "# placeholder\n")
	}
	second[0] = 'Y'
	if third := CanaryContent(); string(third) != "# placeholder\n" {
		t.Fatalf("after second mutation, CanaryContent() = %q, want %q", third, "# placeholder\n")
	}
}

// phaseCanaryParse parses doc and fails the test on error.
func phaseCanaryParse(t *testing.T, doc string) Permit {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse:\n%s\nerr = %v", doc, err)
	}
	return p
}

// phaseCanaryActionDoc returns a permit document that sets canary_action to pkg for pkg:install and to agent for
// agent:code. An empty value leaves that phase's canary_action unset.
func phaseCanaryActionDoc(pkg, agent string) string {
	doc := "[phases.\"pkg:install\"]\ncanaries = [\".env\"]\n"
	if pkg != "" {
		doc += fmt.Sprintf("canary_action = %q\n", pkg)
	}
	doc += "[phases.\"agent:code\"]\ncanaries = [\".env\"]\n"
	if agent != "" {
		doc += fmt.Sprintf("canary_action = %q\n", agent)
	}
	return doc
}

// phaseCanaryOutOfRange are Phase values outside the two valid phases, including the zero Phase.
var phaseCanaryOutOfRange = []Phase{PhaseInvalid, Phase(99)}

// TestCanaryActionFromParse checks Canary_Actions on Permits built by Parse: the Zero_Permit (an empty document) and
// a permit that leaves canary_action unset give kill for pkg:install and alert for agent:code; each of "kill" and
// "alert" written for each phase is reported for that phase alone; and an out-of-range Phase gets kill whatever the
// document sets.
//
// Validates: Requirements 7.3, 7.4, 7.5, 7.6
func TestCanaryActionFromParse(t *testing.T) {
	t.Run("unset gives phase defaults", func(t *testing.T) {
		docs := map[string]string{
			"zero permit":            "",
			"phases without action":  phaseCanaryActionDoc("", ""),
			"default permit":         string(DefaultPermitBytes()),
			"only pkg:install set":   phaseCanaryActionDoc("kill", ""),
			"only agent:code set":    phaseCanaryActionDoc("", "alert"),
			"phase tables are empty": "[phases.\"pkg:install\"]\n[phases.\"agent:code\"]\n",
		}
		for name, doc := range docs {
			t.Run(name, func(t *testing.T) {
				p := phaseCanaryParse(t, doc)
				if got := p.CanaryAction(PkgInstall); got != CanaryKill {
					t.Errorf("CanaryAction(PkgInstall) = %v, want CanaryKill", got)
				}
				if got := p.CanaryAction(AgentCode); got != CanaryAlert {
					t.Errorf("CanaryAction(AgentCode) = %v, want CanaryAlert", got)
				}
			})
		}
	})

	actions := map[string]CanaryAction{"kill": CanaryKill, "alert": CanaryAlert}
	for pkgName, pkgWant := range actions {
		for agentName, agentWant := range actions {
			t.Run(fmt.Sprintf("pkg=%s,agent=%s", pkgName, agentName), func(t *testing.T) {
				p := phaseCanaryParse(t, phaseCanaryActionDoc(pkgName, agentName))
				if got := p.CanaryAction(PkgInstall); got != pkgWant {
					t.Errorf("CanaryAction(PkgInstall) = %v, want %v", got, pkgWant)
				}
				if got := p.CanaryAction(AgentCode); got != agentWant {
					t.Errorf("CanaryAction(AgentCode) = %v, want %v", got, agentWant)
				}
				for _, ph := range phaseCanaryOutOfRange {
					if got := p.CanaryAction(ph); got != CanaryKill {
						t.Errorf("CanaryAction(Phase(%d)) = %v, want CanaryKill", int(ph), got)
					}
				}
			})
		}
	}

	// Both phases set alert, so an out-of-range phase that fell back to either phase's rules would report alert.
	t.Run("out-of-range phase with alert everywhere", func(t *testing.T) {
		p := phaseCanaryParse(t, phaseCanaryActionDoc("alert", "alert"))
		for _, ph := range phaseCanaryOutOfRange {
			if got := p.CanaryAction(ph); got != CanaryKill {
				t.Errorf("CanaryAction(Phase(%d)) = %v, want CanaryKill", int(ph), got)
			}
		}
	})
}

// TestExactCanariesFromParse checks the Exact_Canary list on Permits built by Parse. With the Default_Permit
// (".env", "**/.env", "**/.env.*" in both phases) only ".env" is an Exact_Canary; a repeated ".env" gives one entry;
// ".ENV" cannot enter a Permit because Parse rejects non-canonical patterns; a phase with only wildcard canaries, an
// absent phase and an out-of-range Phase give an empty list; and mutating a returned list leaves the next call
// unchanged.
//
// Validates: Requirements 7.9, 7.10, 7.11
func TestExactCanariesFromParse(t *testing.T) {
	def := phaseCanaryParse(t, string(DefaultPermitBytes()))

	t.Run("default permit keeps only .env", func(t *testing.T) {
		for _, ph := range []Phase{PkgInstall, AgentCode} {
			got := def.ExactCanaries(ph)
			if !slices.Equal(got, []string{".env"}) {
				t.Errorf("ExactCanaries(%d) = %#v, want [\".env\"]", int(ph), got)
			}
			for _, wild := range []string{"**/.env", "**/.env.*", "sub/.env"} {
				if slices.Contains(got, wild) {
					t.Errorf("ExactCanaries(%d) contains %q, which is not an Exact_Canary", int(ph), wild)
				}
			}
		}
	})

	t.Run("repeated .env gives one entry", func(t *testing.T) {
		p := phaseCanaryParse(t, "[phases.\"pkg:install\"]\ncanaries = [\".env\", \"**/.env\", \".env\"]\n")
		if got := p.ExactCanaries(PkgInstall); !slices.Equal(got, []string{".env"}) {
			t.Errorf("ExactCanaries(PkgInstall) = %#v, want [\".env\"]", got)
		}
	})

	t.Run(".ENV is rejected by Parse", func(t *testing.T) {
		doc := "[phases.\"pkg:install\"]\ncanaries = [\".ENV\", \".env\"]\n"
		p, err := Parse([]byte(doc))
		if !errors.Is(err, ErrInvalidPermit) {
			t.Fatalf("Parse(%q) err = %v, want errors.Is(err, ErrInvalidPermit)", doc, err)
		}
		if got := p.ExactCanaries(PkgInstall); got == nil || len(got) != 0 {
			t.Errorf("ExactCanaries on the returned Permit = %#v, want an empty list", got)
		}
	})

	t.Run("empty lists", func(t *testing.T) {
		p := phaseCanaryParse(t, "[phases.\"agent:code\"]\ncanaries = [\"**/.env\", \"**/.env.*\", \"*.pem\"]\n")
		cases := []struct {
			name string
			p    Permit
			ph   Phase
		}{
			{"only wildcard canaries", p, AgentCode},
			{"phase absent", p, PkgInstall},
			{"zero permit", phaseCanaryParse(t, ""), PkgInstall},
		}
		for _, ph := range phaseCanaryOutOfRange {
			cases = append(cases, struct {
				name string
				p    Permit
				ph   Phase
			}{fmt.Sprintf("default permit, Phase(%d)", int(ph)), def, ph})
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if got := tc.p.ExactCanaries(tc.ph); got == nil || len(got) != 0 {
					t.Errorf("ExactCanaries(%d) = %#v, want an empty list", int(tc.ph), got)
				}
			})
		}
	})

	t.Run("mutating the result does not change the next call", func(t *testing.T) {
		first := def.ExactCanaries(AgentCode)
		first[0] = "mutated"
		_ = append(first, "appended")
		if got := def.ExactCanaries(AgentCode); !slices.Equal(got, []string{".env"}) {
			t.Errorf("after mutating an earlier result, ExactCanaries(AgentCode) = %#v, want [\".env\"]", got)
		}
		if got := def.ExactCanaries(PkgInstall); !slices.Equal(got, []string{".env"}) {
			t.Errorf("after mutating an AgentCode result, ExactCanaries(PkgInstall) = %#v, want [\".env\"]", got)
		}
	})
}
