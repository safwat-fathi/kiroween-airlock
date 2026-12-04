package egress

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// This file holds the MCP gateway (Requirements 17 and 18): the endpoint, the checks of a guest message, and the
// answers that the gateway gives on its own. mcp_tools.go holds tools/list and tools/call, and mcp_client.go holds the
// upstream half.
//
// The gateway is a JSON-RPC server for the guest and a JSON-RPC client for the MCP server, and it is neither a
// forwarder nor a proxy. It decodes only as much of a guest message as it needs to classify it, and every message that
// leaves the host is built by the gateway from named fields, so that no guest field, `_meta` included, can reach a
// server (Requirement 22.1).

// jsonrpcMessage is the gateway's wire struct for the messages that it builds. The id, params and result are raw
// bytes, so that a guest id keeps the exact bytes that the guest wrote (Requirement 17.7: 1 and 1.0 stay as they are).
type jsonrpcMessage struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *jsonrpcError   `json:"error,omitempty"`
}

type jsonrpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// The JSON-RPC error codes that the gateway uses.
const (
	rpcParseError     = -32700
	rpcInvalidRequest = -32600
	rpcMethodNotFound = -32601
	rpcInvalidParams  = -32602
)

// The fixed reasons that the gateway puts in Event.Detail for its own refusals.
const (
	reasonMCPNoServer      = "no MCP server of this name"
	reasonMCPMethod        = "method is not POST"
	reasonMCPTooBig        = "request body is over the request cap"
	reasonMCPNotJSON       = "request body is not valid JSON"
	reasonMCPEnvelope      = "request is not a JSON-RPC 2.0 request object"
	reasonMCPUnknownMethod = "JSON-RPC method is not supported"
	reasonMCPParams        = "tools/call params are not valid"
	reasonMCPArguments     = "tools/call arguments are not an object"
	reasonMCPToolDenied    = "tool is not allowed: "
)

// mcpGateway is the state that the MCP branch shares between requests.
type mcpGateway struct {
	h        *handler
	client   *http.Client
	sessions map[string]*mcpSession // by server name; built once and never changed
}

// newMCPBranch builds the handler for /mcp and /mcp/<name> requests (Requirements 17 to 22). It makes one
// Upstream_Session entry for each MCP_Server of the Permit, and one HTTP client whose transport dials through the
// Dial_Seam and whose redirect policy returns the redirect response itself, so that a 3xx is an upstream failure
// (Requirement 21.1).
func newMCPBranch(h *handler) http.HandlerFunc {
	g := &mcpGateway{
		h: h,
		client: &http.Client{
			Transport:     newTransport(),
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sessions: make(map[string]*mcpSession, len(h.mcpServers)),
	}
	for _, srv := range h.mcpServers {
		g.sessions[srv.Name] = newMCPSession(srv)
	}
	return g.serve
}

// encodeJSON returns the JSON of v without the HTML escaping that json.Marshal adds, so that a raw value of the guest
// or of an upstream keeps its bytes.
func encodeJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

// deny writes a refusal that has no JSON-RPC body: one Deny_Event, and then the status. target is the server name or,
// when there is no server, the request path.
func (g *mcpGateway) deny(w http.ResponseWriter, status int, target, detail string) {
	refuse(w, g.h.emit, status, Event{Component: componentMCP, Phase: g.h.phase, Target: target, Detail: detail})
}

// rpcError answers with a JSON-RPC error that the gateway builds: one Deny_Event, then the status and the body. id is
// the raw id of the guest request, or nil for a message that has no usable id, which is answered with null.
func (g *mcpGateway) rpcError(w http.ResponseWriter, status int, server string, id json.RawMessage, code int, message, detail string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	body, err := encodeJSON(jsonrpcMessage{JSONRPC: "2.0", ID: id, Error: &jsonrpcError{Code: code, Message: message}})
	w.Header().Set("Content-Type", "application/json")
	refuse(w, g.h.emit, status, Event{Component: componentMCP, Phase: g.h.phase, Target: server, Detail: detail})
	if err == nil {
		_, _ = w.Write(body)
	}
}

// rpcAnswer writes a successful HTTP answer that holds msg. It is used for a result and for the error object of an
// upstream, neither of which is a refusal by the gateway, so no Event is emitted.
func (g *mcpGateway) rpcAnswer(w http.ResponseWriter, server string, msg jsonrpcMessage) {
	body, err := encodeJSON(msg)
	if err != nil {
		g.deny(w, http.StatusBadGateway, server, reasonMCPReply)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// serve runs the checks of Requirement 17 in this order, and the first that fails decides:
//
//  1. the decoded path is /mcp/<name> with no further "/" and a name that a configured server has, byte for byte: 404;
//  2. the method is POST: 405;
//  3. the body is at most mcpRequestCap bytes: 413, with nothing sent upstream and no secret read;
//  4. the body is valid JSON: 400, code -32700, id null;
//  5. the JSON is one object with "jsonrpc":"2.0" and a string "method", and an id, when there is one, that is a string
//     or a number: 400, code -32600, id null;
//  6. there is no id, so it is a notification: 202 and an empty body, with nothing sent upstream;
//  7. the method is one of initialize, ping, tools/list and tools/call: otherwise 200, code -32601, with the id.
func (g *mcpGateway) serve(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	name, ok := strings.CutPrefix(path, mcpPath+"/")
	var sess *mcpSession
	if ok && !strings.Contains(name, "/") {
		sess = g.sessions[name]
	}
	if sess == nil {
		g.deny(w, http.StatusNotFound, path, reasonMCPNoServer)
		return
	}
	server := sess.server.Name

	if r.Method != http.MethodPost {
		g.deny(w, http.StatusMethodNotAllowed, server, reasonMCPMethod)
		return
	}

	body, tooBig := g.readBody(r)
	if tooBig {
		g.deny(w, http.StatusRequestEntityTooLarge, server, reasonMCPTooBig)
		return
	}
	if !json.Valid(body) {
		g.rpcError(w, http.StatusBadRequest, server, nil, rpcParseError, "parse error", reasonMCPNotJSON)
		return
	}

	// The keys are matched exactly and not case-insensitively, as a struct decode would do.
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		g.rpcError(w, http.StatusBadRequest, server, nil, rpcInvalidRequest, "invalid request", reasonMCPEnvelope)
		return
	}
	var version, method string
	if json.Unmarshal(obj["jsonrpc"], &version) != nil || version != "2.0" ||
		firstByte(obj["method"]) != '"' || json.Unmarshal(obj["method"], &method) != nil {
		g.rpcError(w, http.StatusBadRequest, server, nil, rpcInvalidRequest, "invalid request", reasonMCPEnvelope)
		return
	}
	id, hasID := obj["id"]
	if hasID {
		if c := firstByte(id); c != '"' && c != '-' && (c < '0' || c > '9') {
			g.rpcError(w, http.StatusBadRequest, server, nil, rpcInvalidRequest, "invalid request", reasonMCPEnvelope)
			return
		}
		id = bytes.TrimSpace(id)
	}
	if !hasID {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	switch method {
	case "initialize":
		g.initialize(w, server, id, obj["params"])
	case "ping":
		g.rpcAnswer(w, server, jsonrpcMessage{JSONRPC: "2.0", ID: id, Result: json.RawMessage("{}")})
	case "tools/list":
		g.toolsList(w, r, sess, id)
	case "tools/call":
		g.toolsCall(w, r, sess, id, obj["params"])
	default:
		g.rpcError(w, http.StatusOK, server, id, rpcMethodNotFound, "method not found", reasonMCPUnknownMethod)
	}
}

// firstByte returns the first byte of raw after white space, or 0 for an empty value.
func firstByte(raw json.RawMessage) byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	return raw[0]
}

// readBody reads at most mcpRequestCap bytes of the request body, and reports whether the body is longer.
func (g *mcpGateway) readBody(r *http.Request) (body []byte, tooBig bool) {
	if r.Body == nil {
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, mcpRequestCap+1))
	if err != nil {
		// A body that fails to arrive is not valid JSON; the empty text gets -32700.
		return nil, false
	}
	return body, int64(len(body)) > mcpRequestCap
}

// initialize answers locally (Requirements 18.2, 18.3): the version that the guest asked for when it is one of
// MCP_Versions, and mcpLatestVersion otherwise; the capability tools and no other; a serverInfo that the gateway built.
// Nothing is sent upstream.
func (g *mcpGateway) initialize(w http.ResponseWriter, server string, id, rawParams json.RawMessage) {
	version := mcpLatestVersion
	var params map[string]json.RawMessage
	if json.Unmarshal(rawParams, &params) == nil {
		var asked string
		if json.Unmarshal(params["protocolVersion"], &asked) == nil && mcpKnownVersion(asked) {
			version = asked
		}
	}
	result := `{"protocolVersion":"` + version + `","capabilities":{"tools":{}},"serverInfo":{"name":"airlock-mcp-gateway","version":"1"}}`
	g.rpcAnswer(w, server, jsonrpcMessage{JSONRPC: "2.0", ID: id, Result: json.RawMessage(result)})
}

// upstreamCall is the part of tools/list and tools/call that they share. It takes a place of the concurrency limit,
// resolves the secret of the server when it has a credential, and sends one gateway-built request under the call
// timeout, which covers the setup of the session as well (Requirements 21.3, 21.7, 21.8). On a failure it writes the
// refusal, with one Deny_Event, and returns false.
func (g *mcpGateway) upstreamCall(w http.ResponseWriter, r *http.Request, sess *mcpSession, method string, params json.RawMessage) (mcpInbound, bool) {
	srv := sess.server
	if !sess.acquire() {
		g.deny(w, http.StatusTooManyRequests, srv.Name, reasonMCPBusy)
		return mcpInbound{}, false
	}
	defer sess.release()

	ctx, cancel := context.WithTimeout(r.Context(), mcpCallTimeout)
	defer cancel()

	secret := ""
	if srv.Credential != "" {
		var err error
		if secret, err = g.h.secrets.get(ctx, srv.Credential); err != nil {
			// The reference is a name from the Permit. The error text is not copied (Requirement 14.5).
			g.deny(w, http.StatusBadGateway, srv.Name, reasonMCPCredential+srv.Credential)
			return mcpInbound{}, false
		}
	}

	reply, f := g.call(ctx, sess, secret, method, params)
	if f != nil {
		g.deny(w, f.status, srv.Name, f.detail)
		return mcpInbound{}, false
	}
	return reply, true
}
