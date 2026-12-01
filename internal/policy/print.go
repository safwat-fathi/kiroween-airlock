package policy

import (
	"bytes"
	"fmt"
	"slices"
	"strconv"
)

// Print renders p as a permit.toml document that Parse accepts and that parses back to a Permit Equal to p
// (Requirement 4 criteria 1 to 4). The output depends only on the value of p, never on map iteration order, so Equal
// Permits print to the same bytes and print → parse → print is byte-identical (criterion 5).
//
// Layout, in this fixed order: package_outputs; [egress] with connect_hosts and agents; every [[egress.registries]]
// with its [[egress.registries.routes]]; every [[egress.providers]]; every [[mcp]]; then one [phases."<name>"] table
// per phase in byte order of the name, with its [phases."<name>".limits] subtable. Lists keep document order (D-15).
// Empty lists, unset canary actions, an empty auth_scheme and absent credentials are left out, since the parser
// reads an absent key as exactly that value. A phase table is written even when it holds nothing, because the phase
// key itself is part of the Permit. Each limit the document set is written as an explicit integer, a present 0
// included; a limit the document left out stays out, so it keeps its per-phase default (D-36, Requirement 13
// criterion 2). Credential fields hold only Credential_References, never secrets.
//
// Print fails closed (D-16, Requirement 4 criterion 7): for a Permit whose printed form Parse would reject, such as
// a rule keyed by an invalid Phase or an undefined CanaryAction, or whose printed form would not parse back to an
// Equal Permit, it returns nil bytes and an error wrapping ErrInvalidPermit. Every output is re-parsed before it is
// returned, so Print never returns bytes Parse rejects.
func Print(p Permit) ([]byte, error) {
	out, err := render(p)
	if err != nil {
		return nil, err
	}
	if len(out) > maxPermitBytes {
		return nil, fmt.Errorf("%w: printed permit is %d bytes, over the limit of %d", ErrInvalidPermit, len(out), maxPermitBytes)
	}
	back, err := Parse(out)
	if err != nil {
		return nil, fmt.Errorf("%w (in the printed form)", err)
	}
	if !back.Equal(p) {
		return nil, fmt.Errorf("%w: printed permit does not parse back to an equal permit", ErrInvalidPermit)
	}
	return out, nil
}

// printedPhase pairs a phase's document name with its rules.
type printedPhase struct {
	name  string
	rules phaseRules
}

// render writes the document. It checks what the text form cannot express (phase keys, canary actions); Print's
// re-parse catches everything else.
func render(p Permit) ([]byte, error) {
	phases, err := sortedPhases(p.phases)
	if err != nil {
		return nil, err
	}
	var w tomlWriter
	if len(p.pkgOut) > 0 {
		w.list("package_outputs", p.pkgOut)
	}
	if len(p.connect) > 0 || len(p.agents) > 0 {
		w.header("[egress]")
		if len(p.connect) > 0 {
			w.list("connect_hosts", p.connect)
		}
		if len(p.agents) > 0 {
			w.list("agents", p.agents)
		}
	}
	for _, r := range p.registries {
		w.header("[[egress.registries]]")
		w.str("name", r.name)
		if r.credential != "" {
			w.str("credential", r.credential)
		}
		for _, rt := range r.routes {
			w.header("[[egress.registries.routes]]")
			w.str("prefix", rt.Prefix)
			w.str("upstream", rt.Upstream)
		}
	}
	for _, pr := range p.providers {
		w.header("[[egress.providers]]")
		w.str("name", pr.Provider)
		w.str("prefix", pr.Prefix)
		w.str("upstream", pr.Upstream)
		w.str("auth_header", pr.AuthHeader)
		if pr.AuthScheme != "" {
			w.str("auth_scheme", pr.AuthScheme)
		}
		w.str("credential", pr.Credential)
	}
	for _, m := range p.mcp {
		w.header("[[mcp]]")
		w.str("name", m.Name)
		w.str("url", m.URL)
		w.list("tools", m.Tools)
		if m.Credential != "" {
			w.str("credential", m.Credential)
		}
	}
	for _, ph := range phases {
		if err := w.phase(ph); err != nil {
			return nil, err
		}
	}
	return w.buf.Bytes(), nil
}

// sortedPhases returns p's phase tables in byte order of their names. Any key that is not a valid Phase fails the
// whole print; the error lists every such value in ascending order, so its text is deterministic.
func sortedPhases(m map[Phase]phaseRules) ([]printedPhase, error) {
	var bad []int
	out := make([]printedPhase, 0, len(m))
	for ph, r := range m {
		name, ok := phaseName(ph)
		if !ok {
			bad = append(bad, int(ph))
			continue
		}
		out = append(out, printedPhase{name: name, rules: r})
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		return nil, fmt.Errorf("%w: phases: cannot print rules keyed by invalid phase value(s) %v", ErrInvalidPermit, bad)
	}
	slices.SortFunc(out, func(a, b printedPhase) int {
		switch {
		case a.name < b.name:
			return -1
		case a.name > b.name:
			return 1
		default:
			return 0
		}
	})
	return out, nil
}

// phaseName returns the document name of a valid phase.
func phaseName(ph Phase) (string, bool) {
	switch ph {
	case PkgInstall:
		return namePkgInstall, true
	case AgentCode:
		return nameAgentCode, true
	default:
		return "", false
	}
}

// canaryActionName returns the document value of a defined CanaryAction.
func canaryActionName(a CanaryAction) (string, bool) {
	switch a {
	case CanaryKill:
		return "kill", true
	case CanaryAlert:
		return "alert", true
	default:
		return "", false
	}
}

// tomlWriter accumulates the document. Its methods write one line each, or one blank line and a header.
type tomlWriter struct {
	buf bytes.Buffer
}

// header writes a table or array-of-tables header, separated from earlier content by one blank line.
func (w *tomlWriter) header(h string) {
	if w.buf.Len() > 0 {
		w.buf.WriteByte('\n')
	}
	w.buf.WriteString(h)
	w.buf.WriteByte('\n')
}

// str writes key = "value". key is always one of the fixed bare keys of the wire schema.
func (w *tomlWriter) str(key, v string) {
	w.buf.WriteString(key)
	w.buf.WriteString(" = ")
	writeBasicString(&w.buf, v)
	w.buf.WriteByte('\n')
}

// list writes key = ["a", "b"] on one line; an empty list is written as [].
func (w *tomlWriter) list(key string, vs []string) {
	w.buf.WriteString(key)
	w.buf.WriteString(" = [")
	for i, v := range vs {
		if i > 0 {
			w.buf.WriteString(", ")
		}
		writeBasicString(&w.buf, v)
	}
	w.buf.WriteString("]\n")
}

// integer writes key = <decimal integer>.
func (w *tomlWriter) integer(key string, v int64) {
	w.buf.WriteString(key)
	w.buf.WriteString(" = ")
	w.buf.WriteString(strconv.FormatInt(v, 10))
	w.buf.WriteByte('\n')
}

// phase writes one [phases."<name>"] table and, when the document set any limit, its limits subtable.
func (w *tomlWriter) phase(ph printedPhase) error {
	r := ph.rules
	var key bytes.Buffer
	key.WriteString("phases.")
	writeBasicString(&key, ph.name)
	w.header("[" + key.String() + "]")
	if len(r.writable) > 0 {
		w.list("writable", patternSources(r.writable))
	}
	if len(r.deny) > 0 {
		w.list("deny", patternSources(r.deny))
	}
	if len(r.canaries) > 0 {
		w.list("canaries", patternSources(r.canaries))
	}
	if r.canaryAction != nil {
		name, ok := canaryActionName(*r.canaryAction)
		if !ok {
			return fmt.Errorf("%w: phases.%s.canary_action: cannot print undefined canary action value %d",
				ErrInvalidPermit, ph.name, int(*r.canaryAction))
		}
		w.str("canary_action", name)
	}
	if len(r.connect) > 0 {
		w.list("connect_hosts", r.connect)
	}
	header := false
	for f := range limitTable {
		v, ok := r.limits.get(limitField(f))
		if !ok {
			continue
		}
		if !header {
			w.header("[" + key.String() + ".limits]")
			header = true
		}
		w.integer(limitTable[f].key, v)
	}
	return nil
}

// patternSources returns the canonical source text of each pattern, in order.
func patternSources(ps []pattern) []string {
	out := make([]string, len(ps))
	for i := range ps {
		out[i] = ps[i].src
	}
	return out
}

// writeBasicString writes s as a TOML basic string. Quote, backslash and every control character (U+0000 to U+001F
// and U+007F) are escaped; other runes are written as UTF-8. A byte that is not valid UTF-8 is written as U+FFFD,
// which changes the value, so Print's round-trip check rejects such a Permit instead of printing it.
func writeBasicString(b *bytes.Buffer, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\f':
			b.WriteString(`\f`)
		case '\r':
			b.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(b, `\u%04X`, r)
				continue
			}
			b.WriteRune(r) // an invalid byte arrives here as utf8.RuneError and is written as U+FFFD
		}
	}
	b.WriteByte('"')
}
