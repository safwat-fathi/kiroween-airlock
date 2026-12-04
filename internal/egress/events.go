package egress

import (
	"io"
	"log"
	"net/http"
	"unicode/utf8"

	"airlock/internal/policy"
)

// Event is one audit fact that the Handler hands to Config.Emit. This spec emits no decision other than deny
// (Q-3), so Decision is always "deny". It is a plain string, and not a new exported type, so that the exported
// surface stays at exactly Config, Event, New, SafeDial and ErrNonPublicIP (Requirement 1.9).
//
// An Event never carries a secret, a header value, a query string, a request body, a tool argument or an upstream
// reply byte. The one exception is the redacted error-body snippet of Requirement 16 (Requirements 2.11, 22.2, 22.3).
type Event struct {
	// Component is the part of the Handler that produced the event: "connect", "http", "factotum", "mcp" or "pkg".
	Component string
	// Phase is Config.Phase.
	Phase policy.Phase
	// Target names what was refused: host and port, a path, a server name or a tool name. Each guest-chosen string
	// in it is at most maxEventFieldBytes long (Requirement 2.10).
	Target string
	// Decision is always "deny".
	Decision string
	// Detail is a fixed reason text, or the redacted snippet of Requirement 16.
	Detail string
}

// decisionDeny is the only Event.Decision value this package emits.
const decisionDeny = "deny"

// discardLog is the ErrorLog of every httputil.ReverseProxy, so that the standard library never writes to the
// default logger or to standard error on the Handler's behalf (Requirement 2.12).
var discardLog = log.New(io.Discard, "", 0)

// truncateField returns s cut to at most maxEventFieldBytes bytes. The cut falls on a UTF-8 boundary, so a rune is
// never split. Apply it to every guest-chosen string (host, path, server name, tool name) before the string enters
// an Event or a JSON-RPC error message (Requirements 2.10, 20.6).
//
// When the bytes around the cut are not valid UTF-8 there is no boundary to respect, and the cut is a plain byte cut.
func truncateField(s string) string {
	if len(s) <= maxEventFieldBytes {
		return s
	}
	// s[cut] is the first byte that the result leaves out. When it is a continuation byte, the rune that holds it
	// would be split, so move the cut back to that rune's lead byte. A rune has at most utf8.UTFMax-1 continuation
	// bytes, so a longer run of them is invalid UTF-8.
	cut := maxEventFieldBytes
	for back := 0; back < utf8.UTFMax-1 && !utf8.RuneStart(s[cut]); back++ {
		cut--
	}
	if !utf8.RuneStart(s[cut]) {
		cut = maxEventFieldBytes
	}
	return s[:cut]
}

// emitDeny hands ev to emit as a Deny_Event. It sets Decision to "deny" and truncates Target. It does nothing when
// emit is nil, so a nil Config.Emit discards events (Requirement 2.5). Detail is passed through unchanged, so that
// the Requirement 16 snippet, which is longer than maxEventFieldBytes, can use this function. Every other caller
// builds Detail from fixed text.
func emitDeny(emit func(Event), ev Event) {
	if emit == nil {
		return
	}
	ev.Decision = decisionDeny
	ev.Target = truncateField(ev.Target)
	emit(ev)
}

// refuse is the one way a branch of the Handler writes a refusal status. It calls emit exactly once with a
// Deny_Event, on the calling goroutine, and only then calls w.WriteHeader(status), so the event always precedes the
// status (Requirement 2.9). It does nothing else with w: a caller that has a body to send sets its headers before
// calling refuse and writes the body after it returns.
//
// refuse bounds Detail to maxEventFieldBytes as well as Target. The halt response (503) is not a refusal and does
// not use refuse, because it emits no event (Requirement 3.3).
func refuse(w http.ResponseWriter, emit func(Event), status int, ev Event) {
	ev.Detail = truncateField(ev.Detail)
	emitDeny(emit, ev)
	w.WriteHeader(status)
}
