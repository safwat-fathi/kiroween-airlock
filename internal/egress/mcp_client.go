package egress

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"airlock/internal/policy"
)

// This file holds the upstream half of the MCP gateway (Requirements 18.5 to 18.8, 21, 22.1): the Upstream_Session of
// each server, and the client that sends the messages the gateway built. Nothing here reads a guest header or a guest
// byte. The messages are built by mcp.go and mcp_tools.go from named fields, and this file only sends them.

// The MCP protocol versions that the gateway speaks, newest last (MCP_Versions, Requirement 18.1).
var mcpVersions = []string{"2025-03-26", "2025-06-18", "2025-11-25"}

// mcpLatestVersion is the version that the gateway asks an upstream for and answers a guest with when the guest asks
// for none that it knows (Requirements 18.3, 18.5).
const mcpLatestVersion = "2025-11-25"

func mcpKnownVersion(v string) bool {
	for _, known := range mcpVersions {
		if v == known {
			return true
		}
	}
	return false
}

// The fixed reasons that the MCP gateway puts in Event.Detail. They hold no guest text, no argument and no upstream
// byte (Requirements 22.2, 22.3).
const (
	reasonMCPBusy       = "too many calls in flight to this server"
	reasonMCPBudget     = "request budget of this server is spent"
	reasonMCPTimeout    = "upstream call timed out"
	reasonMCPUpstream   = "upstream request failed"
	reasonMCPNonPublic  = "upstream address is not a public IP"
	reasonMCPStatus     = "upstream answered with a status that is not 2xx"
	reasonMCPReply      = "upstream reply is not a JSON-RPC response"
	reasonMCPReplyCap   = "upstream reply is over the reply cap"
	reasonMCPVersion    = "upstream protocol version is not supported"
	reasonMCPSessionID  = "upstream session id is not valid"
	reasonMCPNoTools    = "upstream result has no tools array"
	reasonMCPCredential = "credential unavailable: "
)

// mcpFailure is a failed call and the HTTP status that the guest gets for it.
type mcpFailure struct {
	status int
	detail string
}

func mcpFail(status int, detail string) *mcpFailure {
	return &mcpFailure{status: status, detail: detail}
}

// mcpSession is the state of one MCP_Server: its Upstream_Session, its concurrency count and its request budget.
// There is exactly one per server, built once by newMCPBranch (Requirement 18.8).
type mcpSession struct {
	server policy.MCPServer

	// boot is a lock with room for one holder. It is a channel, and not a sync.Mutex, so that a caller that waits for
	// another caller's bootstrap still honours its own deadline.
	boot chan struct{}

	mu        sync.Mutex // guards version, sessionID and gen
	version   string     // the negotiated version; "" while there is no Upstream_Session
	sessionID string     // Mcp-Session-Id, or ""
	gen       uint64     // counts the sessions that were opened, so a stale failure cannot discard a newer session

	nextID   atomic.Int64 // the last id that the gateway gave to an upstream request
	inflight atomic.Int64 // calls in flight (Requirement 21.8)
	spent    atomic.Int64 // JSON-RPC requests sent so far (Requirement 21.9)
}

func newMCPSession(srv policy.MCPServer) *mcpSession {
	return &mcpSession{server: srv, boot: make(chan struct{}, 1)}
}

// acquire takes one place of the concurrency limit, and reports false when all places are taken. The limit is read at
// this moment, so a test that lowers it takes effect (limits.go).
func (s *mcpSession) acquire() bool {
	for {
		n := s.inflight.Load()
		if n >= int64(mcpConcurrencyLimit) {
			return false
		}
		if s.inflight.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

func (s *mcpSession) release() { s.inflight.Add(-1) }

// spend counts one JSON-RPC request against the budget, and reports false, without counting, when the budget is spent.
func (s *mcpSession) spend() bool {
	for {
		n := s.spent.Load()
		if n >= mcpRequestBudget {
			return false
		}
		if s.spent.CompareAndSwap(n, n+1) {
			return true
		}
	}
}

// discard drops the Upstream_Session of generation gen, so that the next call opens a new one (Requirement 18.8). A
// session that a later call has already replaced is left alone.
func (s *mcpSession) discard(gen uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gen == gen {
		s.version, s.sessionID = "", ""
	}
}

// mcpInbound is a message that an upstream sent. The fields are read leniently here and checked by the callers.
type mcpInbound struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  json.RawMessage `json:"method"`
	Result  json.RawMessage `json:"result"`
	Error   *jsonrpcError   `json:"error"`
}

// parseMCPResponse decodes data as one JSON-RPC response whose id is wantID, and reports false for anything else: a
// batch, a request, a notification, a response with another id, or text that is not JSON.
func parseMCPResponse(data []byte, wantID string) (mcpInbound, bool) {
	var in mcpInbound
	if json.Unmarshal(data, &in) != nil || in.JSONRPC != "2.0" {
		return mcpInbound{}, false
	}
	if in.Method != nil || string(bytes.TrimSpace(in.ID)) != wantID {
		return mcpInbound{}, false
	}
	if (in.Result == nil) == (in.Error == nil) {
		return mcpInbound{}, false
	}
	return in, true
}

// post sends msg to the server of sess and reads the reply. version and sessionID are put in the headers when they are
// not empty. A message with no id is a notification: any 2xx status is success and the reply is not read. A request
// gives the one JSON-RPC response that carries its id.
//
// The headers are exactly those of Requirement 21.2. The request carries no guest header, and the client does not
// follow a redirect.
func (g *mcpGateway) post(ctx context.Context, sess *mcpSession, secret string, msg jsonrpcMessage, version, sessionID string) (mcpInbound, http.Header, *mcpFailure) {
	body, err := encodeJSON(msg)
	if err != nil {
		return mcpInbound{}, nil, mcpFail(http.StatusBadGateway, reasonMCPUpstream)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, sess.server.URL, bytes.NewReader(body))
	if err != nil {
		return mcpInbound{}, nil, mcpFail(http.StatusBadGateway, reasonMCPUpstream)
	}
	req.Header["Content-Type"] = []string{"application/json"}
	req.Header["Accept"] = []string{"application/json, text/event-stream"}
	req.Header["User-Agent"] = []string{""} // an empty value stops the transport from adding its own User-Agent
	if version != "" {
		req.Header["MCP-Protocol-Version"] = []string{version}
	}
	if sessionID != "" {
		req.Header["Mcp-Session-Id"] = []string{sessionID}
	}
	if secret != "" {
		req.Header["Authorization"] = []string{"Bearer " + secret}
	}

	resp, err := g.client.Do(req)
	if err != nil {
		return mcpInbound{}, nil, g.transportFailure(ctx, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The body is neither read nor relayed nor logged (Requirement 21.10).
		return mcpInbound{}, nil, mcpFail(http.StatusBadGateway, reasonMCPStatus)
	}
	if len(msg.ID) == 0 {
		return mcpInbound{}, resp.Header, nil
	}

	wantID := string(msg.ID)
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	var in mcpInbound
	var f *mcpFailure
	switch mediaType {
	case "application/json":
		in, f = g.readJSON(ctx, resp.Body, wantID)
	case "text/event-stream":
		in, f = g.readSSE(ctx, resp.Body, wantID)
	default:
		return mcpInbound{}, nil, mcpFail(http.StatusBadGateway, reasonMCPReply)
	}
	return in, resp.Header, f
}

// transportFailure maps an error of the HTTP client to a failure: 504 when the call ran past its deadline, and 502 for
// everything else, a refused address included.
func (g *mcpGateway) transportFailure(ctx context.Context, err error) *mcpFailure {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded):
		return mcpFail(http.StatusGatewayTimeout, reasonMCPTimeout)
	case errors.Is(err, ErrNonPublicIP):
		return mcpFail(http.StatusBadGateway, reasonMCPNonPublic)
	default:
		return mcpFail(http.StatusBadGateway, reasonMCPUpstream)
	}
}

// readJSON reads a reply of media type application/json: one JSON-RPC response, at most mcpReplyCap bytes.
func (g *mcpGateway) readJSON(ctx context.Context, body io.Reader, wantID string) (mcpInbound, *mcpFailure) {
	data, err := io.ReadAll(io.LimitReader(body, mcpReplyCap+1))
	if err != nil {
		return mcpInbound{}, g.transportFailure(ctx, err)
	}
	if int64(len(data)) > mcpReplyCap {
		return mcpInbound{}, mcpFail(http.StatusBadGateway, reasonMCPReplyCap)
	}
	in, ok := parseMCPResponse(data, wantID)
	if !ok {
		return mcpInbound{}, mcpFail(http.StatusBadGateway, reasonMCPReply)
	}
	return in, nil
}

// readSSE reads a reply of media type text/event-stream. It reads line by line, takes the data of each event, and stops
// at the first event that is a JSON-RPC response with the id wantID. Every other event is ignored: a notification, a
// request that the server sends to the client, a response with another id, a comment, and text that is not JSON. The
// gateway never answers a server request and never passes one to the guest (Requirement 21.6). At most mcpReplyCap
// bytes are read; a reply that runs past the cap before the response arrives is a failure.
func (g *mcpGateway) readSSE(ctx context.Context, body io.Reader, wantID string) (mcpInbound, *mcpFailure) {
	br := bufio.NewReader(io.LimitReader(body, mcpReplyCap+1))
	var read int64
	var data []string
	flush := func() (mcpInbound, bool) {
		if len(data) == 0 {
			return mcpInbound{}, false
		}
		text := strings.Join(data, "\n")
		data = data[:0]
		return parseMCPResponse([]byte(text), wantID)
	}
	for {
		line, err := br.ReadString('\n')
		read += int64(len(line))
		if read > mcpReplyCap {
			return mcpInbound{}, mcpFail(http.StatusBadGateway, reasonMCPReplyCap)
		}
		line = strings.TrimRight(line, "\r\n")
		switch {
		case line == "" && (err == nil || len(data) > 0):
			if in, ok := flush(); ok {
				return in, nil
			}
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if in, ok := flush(); ok {
					return in, nil
				}
				return mcpInbound{}, mcpFail(http.StatusBadGateway, reasonMCPReply)
			}
			return mcpInbound{}, g.transportFailure(ctx, err)
		}
	}
}

// ensure returns the negotiated version and session id of the Upstream_Session of sess, and opens the session first
// when there is none: an initialize request that asks for mcpLatestVersion, and then the notification that the client
// is initialized. Both messages are built here (Requirement 18.5). Only one caller opens the session when several
// arrive together; the others wait and then find it (Requirement 18.8). Every failure leaves no session behind.
func (g *mcpGateway) ensure(ctx context.Context, sess *mcpSession, secret string) (version, sessionID string, gen uint64, f *mcpFailure) {
	select {
	case sess.boot <- struct{}{}:
		defer func() { <-sess.boot }()
	case <-ctx.Done():
		return "", "", 0, g.transportFailure(ctx, ctx.Err())
	}

	sess.mu.Lock()
	if sess.version != "" {
		version, sessionID, gen = sess.version, sess.sessionID, sess.gen
		sess.mu.Unlock()
		return version, sessionID, gen, nil
	}
	sess.mu.Unlock()

	if !sess.spend() {
		return "", "", 0, mcpFail(http.StatusForbidden, reasonMCPBudget)
	}
	id := strconv.FormatInt(sess.nextID.Add(1), 10)
	init := jsonrpcMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage(id),
		Method:  "initialize",
		Params:  json.RawMessage(`{"protocolVersion":"` + mcpLatestVersion + `","capabilities":{},"clientInfo":{"name":"airlock","version":"1"}}`),
	}
	reply, hdr, f := g.post(ctx, sess, secret, init, "", "")
	if f != nil {
		return "", "", 0, f
	}
	if reply.Error != nil {
		return "", "", 0, mcpFail(http.StatusBadGateway, reasonMCPReply)
	}
	var result struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if json.Unmarshal(reply.Result, &result) != nil || !mcpKnownVersion(result.ProtocolVersion) {
		return "", "", 0, mcpFail(http.StatusBadGateway, reasonMCPVersion)
	}
	version = result.ProtocolVersion
	sessionID = hdr.Get("Mcp-Session-Id")
	if !validSessionID(sessionID) {
		return "", "", 0, mcpFail(http.StatusBadGateway, reasonMCPSessionID)
	}

	note := jsonrpcMessage{JSONRPC: "2.0", Method: "notifications/initialized"}
	if _, _, f := g.post(ctx, sess, secret, note, version, sessionID); f != nil {
		return "", "", 0, f
	}

	sess.mu.Lock()
	sess.version, sess.sessionID = version, sessionID
	sess.gen++
	gen = sess.gen
	sess.mu.Unlock()
	return version, sessionID, gen, nil
}

// validSessionID reports whether s may be sent back as a header value: empty, or visible ASCII only.
func validSessionID(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return len(s) <= 256
}

// call sends one gateway-built request (method and params) to the server of sess, opening the Upstream_Session first
// when there is none, and returns the JSON-RPC response. The caller holds a place of the concurrency limit and has
// resolved the secret. A failure of the upstream discards the session, so that the next call opens a new one
// (Requirement 18.8); a refusal by the gateway itself does not.
func (g *mcpGateway) call(ctx context.Context, sess *mcpSession, secret, method string, params json.RawMessage) (mcpInbound, *mcpFailure) {
	version, sessionID, gen, f := g.ensure(ctx, sess, secret)
	if f != nil {
		return mcpInbound{}, f
	}
	if !sess.spend() {
		return mcpInbound{}, mcpFail(http.StatusForbidden, reasonMCPBudget)
	}
	msg := jsonrpcMessage{
		JSONRPC: "2.0",
		ID:      json.RawMessage(strconv.FormatInt(sess.nextID.Add(1), 10)),
		Method:  method,
		Params:  params,
	}
	reply, _, f := g.post(ctx, sess, secret, msg, version, sessionID)
	if f != nil {
		sess.discard(gen)
		return mcpInbound{}, f
	}
	return reply, nil
}
