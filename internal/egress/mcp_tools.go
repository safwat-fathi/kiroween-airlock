package egress

import (
	"encoding/json"
	"net/http"
)

// This file holds the two MCP methods that need the upstream (Requirements 19 and 20). Both build the message that
// leaves the host from named fields, and neither copies a field of the guest message.

// toolsList answers a tools/list request. It sends the upstream a tools/list request that has no params, so a guest
// cursor, or any other guest param, goes nowhere (Requirement 19.1). The answer holds only the tools array, and in it,
// in the upstream order, exactly the entries that are JSON objects with a string name for which the Permit allows the
// tool (Requirements 19.2, 19.6). The entries are passed on as the upstream wrote them. nextCursor and every other
// field of the upstream result are dropped.
func (g *mcpGateway) toolsList(w http.ResponseWriter, r *http.Request, sess *mcpSession, id json.RawMessage) {
	server := sess.server.Name
	reply, ok := g.upstreamCall(w, r, sess, "tools/list", nil)
	if !ok {
		return
	}

	var result map[string]json.RawMessage
	var entries []json.RawMessage
	if reply.Error != nil || json.Unmarshal(reply.Result, &result) != nil ||
		firstByte(result["tools"]) != '[' || json.Unmarshal(result["tools"], &entries) != nil {
		g.deny(w, http.StatusBadGateway, server, reasonMCPNoTools)
		return
	}

	kept := make([]json.RawMessage, 0, len(entries))
	for _, entry := range entries {
		var obj map[string]json.RawMessage
		var name string
		if json.Unmarshal(entry, &obj) != nil || obj == nil || firstByte(obj["name"]) != '"' || json.Unmarshal(obj["name"], &name) != nil {
			continue
		}
		if g.h.permit.MCPToolAllowed(server, name) {
			kept = append(kept, entry)
		}
	}
	answer, err := encodeJSON(struct {
		Tools []json.RawMessage `json:"tools"`
	}{kept})
	if err != nil {
		g.deny(w, http.StatusBadGateway, server, reasonMCPNoTools)
		return
	}
	g.rpcAnswer(w, server, jsonrpcMessage{JSONRPC: "2.0", ID: id, Result: answer})
}

// toolsCall answers a tools/call request. The checks run in this order, and each failure is a JSON-RPC error with code
// -32602 and the request id, with nothing sent upstream, no secret resolved and no budget spent (Requirement 20):
//
//  1. params is an object and params.name is a string;
//  2. the Permit allows the tool, compared byte for byte;
//  3. params.arguments, when the key is there, is an object: null, an array, a string and a number are not.
//
// Then the gateway builds a tools/call request from the name and the arguments and from nothing else, so _meta and
// every other guest field stay behind (Requirement 20.4). The answer is the upstream result or error with the id of
// the guest request (Requirement 20.5). No byte of the arguments goes into an Event or an error message, and a tool
// name that the gateway echoes is cut to maxEventFieldBytes (Requirements 20.6, 22.2).
func (g *mcpGateway) toolsCall(w http.ResponseWriter, r *http.Request, sess *mcpSession, id, rawParams json.RawMessage) {
	server := sess.server.Name

	var params map[string]json.RawMessage
	var name string
	if firstByte(rawParams) != '{' || json.Unmarshal(rawParams, &params) != nil ||
		firstByte(params["name"]) != '"' || json.Unmarshal(params["name"], &name) != nil {
		g.rpcError(w, http.StatusOK, server, id, rpcInvalidParams, "invalid params", reasonMCPParams)
		return
	}
	if !g.h.permit.MCPToolAllowed(server, name) {
		g.rpcError(w, http.StatusOK, server, id, rpcInvalidParams, "tool is not allowed: "+truncateField(name), reasonMCPToolDenied+truncateField(name))
		return
	}
	args, hasArgs := params["arguments"]
	if hasArgs && firstByte(args) != '{' {
		g.rpcError(w, http.StatusOK, server, id, rpcInvalidParams, "invalid params", reasonMCPArguments)
		return
	}

	built := struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments,omitempty"`
	}{Name: name}
	if hasArgs {
		built.Arguments = args
	}
	outgoing, err := encodeJSON(built)
	if err != nil {
		g.rpcError(w, http.StatusOK, server, id, rpcInvalidParams, "invalid params", reasonMCPParams)
		return
	}

	reply, ok := g.upstreamCall(w, r, sess, "tools/call", outgoing)
	if !ok {
		return
	}
	g.rpcAnswer(w, server, jsonrpcMessage{JSONRPC: "2.0", ID: id, Result: reply.Result, Error: reply.Error})
}
