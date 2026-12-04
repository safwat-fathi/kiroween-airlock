package egress

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

// FuzzMCPDecode sends arbitrary bytes as the body of a request to /mcp/open, with the request cap lowered to 64 bytes so
// that the boundary seeds stay small. For every input it asserts, with a model written here that shares no code with the
// gateway: the Handler never panics; a body over the cap gets 413 and sends nothing upstream; a body that is not valid
// JSON gets 400 with code -32700; a notification (an object without "id") gets 202 and sends nothing upstream; and any
// message that does reach the upstream implies that the envelope checks of Requirements 17.4 and 17.5 passed, which means a
// body that is one JSON object with the key "jsonrpc" equal to "2.0", a string "method" that is tools/list or tools/call,
// and an "id" that is a string or a number. Every message that the upstream receives is one of the four shapes of
// the gateway, by its method.
//
// The seed corpus is in testdata/fuzz/FuzzMCPDecode: a batch array, a scalar, a notification, a null id, a body at the
// cap and one byte over it, a tools/call with "_meta" and nested "arguments" (over the cap, so a 413), a tools/call whose
// params are not an object, and an unknown method.
func FuzzMCPDecode(f *testing.F) {
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`))

	rig := newMCPRig(f)
	permit := testPermit(f)
	oldCap := mcpRequestCap
	mcpRequestCap = 64
	f.Cleanup(func() { mcpRequestCap = oldCap })

	f.Fuzz(func(t *testing.T, body []byte) {
		h, handler := rig.fresh(t, permit)
		res := mcpPost(handler, "open", string(body), nil)

		over := len(body) > 64
		valid := json.Valid(body)
		var obj map[string]json.RawMessage
		isObject := valid && json.Unmarshal(body, &obj) == nil && obj != nil
		envelope := false
		if isObject {
			var version, method string
			id, hasID := obj["id"]
			idOK := hasID && len(bytes.TrimSpace(id)) > 0 && (bytes.TrimSpace(id)[0] == '"' || bytes.TrimSpace(id)[0] == '-' || (bytes.TrimSpace(id)[0] >= '0' && bytes.TrimSpace(id)[0] <= '9'))
			envelope = json.Unmarshal(obj["jsonrpc"], &version) == nil && version == "2.0" &&
				json.Unmarshal(obj["method"], &method) == nil && (!hasID || idOK)
		}

		switch {
		case over:
			if res.Code != http.StatusRequestEntityTooLarge || rig.Mock.Count() != 0 {
				t.Fatalf("%d bytes: status %d, upstream requests %d; want 413 and none", len(body), res.Code, rig.Mock.Count())
			}
		case !valid:
			if res.Code != http.StatusBadRequest || !bytes.Contains(res.Body.Bytes(), []byte("-32700")) || rig.Mock.Count() != 0 {
				t.Fatalf("%q: status %d body %q, upstream requests %d; want 400, -32700 and none", body, res.Code, res.Body.String(), rig.Mock.Count())
			}
		case !envelope:
			if res.Code != http.StatusBadRequest || !bytes.Contains(res.Body.Bytes(), []byte("-32600")) || rig.Mock.Count() != 0 {
				t.Fatalf("%q: status %d body %q, upstream requests %d; want 400, -32600 and none", body, res.Code, res.Body.String(), rig.Mock.Count())
			}
		}
		if !over && envelope && obj["id"] == nil && (res.Code != http.StatusAccepted || rig.Mock.Count() != 0) {
			t.Fatalf("%q: a notification got status %d with %d upstream requests; want 202 and none", body, res.Code, rig.Mock.Count())
		}
		if rig.Mock.Count() > 0 {
			var method string
			if !envelope || obj["id"] == nil || json.Unmarshal(obj["method"], &method) != nil || (method != "tools/list" && method != "tools/call") {
				t.Fatalf("%q: reached the upstream without passing the envelope checks", body)
			}
			for _, m := range rig.Mock.Messages() {
				switch m.Method {
				case "initialize", "notifications/initialized", "tools/list", "tools/call":
				default:
					t.Fatalf("%q: a message of the method %q reached the upstream", body, m.Method)
				}
			}
		}
		if len(h.Events.Events()) > 1 {
			t.Fatalf("%q: %d events, want at most one", body, h.Events.Len())
		}
	})
}
