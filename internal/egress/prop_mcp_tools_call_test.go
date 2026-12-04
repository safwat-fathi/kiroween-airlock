package egress

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 33: tools/call parameter validation is total
//
// For any JSON value for params and, when params is an object, any JSON value for arguments, the MCP_Gateway answers with
// a JSON-RPC error of code -32602 and sends nothing upstream exactly when params is not an object, params.name is not a
// string, or arguments is present and is not a JSON object (including null, an array, a string and a number).
//
// Each iteration draws a params value: any JSON value (null, booleans, numbers, strings, arrays, objects, nested to depth
// 3), or an object built from a name (an allowed tool name, another JSON value, or absent), an arguments value (absent,
// an object, or another JSON value), and extra keys such as _meta. The tool name is allowed whenever it is a string, so the allowlist
// never decides and only the shape does. The model is written here from the three conditions. A shape error must
// give 200 with code -32602 and the guest's id (kept byte for byte), one Deny_Event, no secret call, no dial and no
// upstream message. A valid shape must reach the upstream as a tools/call whose params hold the name and the arguments
// and nothing else. Counters fail the run unless each kind of shape error and valid calls with and without arguments all
// occurred.
//
// **Validates: Requirements 20.1, 20.3**

// jsonValue draws any JSON value as a Go value, nested to the given depth.
func jsonValue(rt *rapid.T, depth int, label string) any {
	leaf := rapid.OneOf(
		rapid.Just[any](nil), rapid.Bool().AsAny(), rapid.IntRange(-5, 5).AsAny(), rapid.Float64Range(-1, 1).AsAny(),
		rapid.SampledFrom([]string{"", "search", "x", "é"}).AsAny(),
	)
	if depth <= 0 {
		return leaf.Draw(rt, label)
	}
	switch rapid.IntRange(0, 4).Draw(rt, label+" kind") {
	case 0:
		n := rapid.IntRange(0, 3).Draw(rt, label+" length")
		out := make([]any, n)
		for i := range out {
			out[i] = jsonValue(rt, depth-1, label+" element")
		}
		return out
	case 1:
		n := rapid.IntRange(0, 3).Draw(rt, label+" size")
		out := map[string]any{}
		for range n {
			out[rapid.SampledFrom([]string{"a", "name", "arguments", "_meta", "k"}).Draw(rt, label+" key")] = jsonValue(rt, depth-1, label+" member")
		}
		return out
	default:
		return leaf.Draw(rt, label)
	}
}

func TestProp33MCPToolsCallParams(t *testing.T) {
	rig := newMCPRig(t)
	permit := testPermit(t)
	seen := map[string]int{}

	check := func(f fataler, params any, id string) {
		paramsJSON, _ := json.Marshal(params)
		body := `{"jsonrpc":"2.0","id":` + id + `,"method":"tools/call","params":` + string(paramsJSON) + `}`

		// The model.
		valid := false
		var wantName string
		var wantArgs *json.RawMessage
		if obj, ok := params.(map[string]any); ok {
			if name, ok := obj["name"].(string); ok {
				valid = true
				wantName = name
				if args, has := obj["arguments"]; has {
					if _, isObj := args.(map[string]any); isObj {
						b, _ := json.Marshal(args)
						raw := json.RawMessage(b)
						wantArgs = &raw
					} else {
						valid = false
						seen["bad arguments"]++
					}
				}
			} else {
				seen["bad name"]++
			}
		} else {
			seen["params not an object"]++
		}
		// The allowlist must not decide: a valid shape with a name outside it is a different error, so keep to the pool.
		if valid && wantName != "search" && wantName != "fetch" {
			return
		}

		h, handler := rig.fresh(t, permit)
		res := mcpPost(handler, "docs", body, nil)
		if !valid {
			if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"code":-32602`) || !strings.Contains(res.Body.String(), `"id":`+id+`,`) {
				f.Fatalf("params %s: status %d body %q; want 200, -32602 and the id %s", paramsJSON, res.Code, res.Body.String(), id)
			}
			oneDeny(f, h, componentMCP, "docs")
			if rig.Mock.Count() != 0 || rig.Dial.Count() != 0 || h.Secrets.Count() != 0 {
				f.Fatalf("params %s: refused, but upstream requests %d, dials %d, secret calls %d", paramsJSON, rig.Mock.Count(), rig.Dial.Count(), h.Secrets.Count())
			}
			return
		}
		if wantArgs == nil {
			seen["valid without arguments"]++
		} else {
			seen["valid with arguments"]++
		}
		msgs := rig.Mock.Messages()
		if res.Code != http.StatusOK || strings.Contains(res.Body.String(), `"error"`) || len(msgs) == 0 || msgs[len(msgs)-1].Method != "tools/call" {
			f.Fatalf("params %s: status %d body %q, upstream messages %v; want a forwarded call", paramsJSON, res.Code, res.Body.String(), rig.Mock.Methods())
		}
		var got struct {
			Name      string
			Arguments *json.RawMessage
		}
		var keys map[string]json.RawMessage
		_ = json.Unmarshal(msgs[len(msgs)-1].Params, &got)
		_ = json.Unmarshal(msgs[len(msgs)-1].Params, &keys)
		if got.Name != wantName || len(keys) != map[bool]int{true: 2, false: 1}[wantArgs != nil] {
			f.Fatalf("params %s: upstream params %s", paramsJSON, msgs[len(msgs)-1].Params)
		}
		if wantArgs != nil && string(*got.Arguments) != string(*wantArgs) {
			f.Fatalf("params %s: upstream arguments %s, want %s", paramsJSON, *got.Arguments, *wantArgs)
		}

	}

	rapid.Check(t, func(rt *rapid.T) {
		var params any
		if rapid.Bool().Draw(rt, "any value") {
			params = jsonValue(rt, 3, "params")
		} else {
			obj := map[string]any{}
			switch rapid.IntRange(0, 2).Draw(rt, "name kind") {
			case 0:
				obj["name"] = rapid.SampledFrom([]string{"search", "fetch"}).Draw(rt, "tool")
			case 1:
				obj["name"] = jsonValue(rt, 2, "name")
			}
			switch rapid.IntRange(0, 2).Draw(rt, "arguments kind") {
			case 0:
				obj["arguments"] = map[string]any{"q": rapid.StringN(0, 6, -1).Draw(rt, "q"), "n": jsonValue(rt, 2, "nested")}
			case 1:
				obj["arguments"] = jsonValue(rt, 2, "arguments")
			}
			if rapid.Bool().Draw(rt, "extra") {
				obj["_meta"] = map[string]any{"progressToken": "p"}
			}
			params = obj
		}
		check(rt, params, rapid.SampledFrom([]string{`1`, `"c"`, `2.50`, `-0`}).Draw(rt, "id"))
	})
	// The shapes that matter most run on every run: each value that is not an object, as arguments and as params, and a
	// name of every other type.
	for _, v := range []any{nil, []any{}, []any{1}, "q", 5, true, 1.5} {
		check(t, map[string]any{"name": "search", "arguments": v}, "1")
		check(t, v, "2")
		check(t, map[string]any{"name": v, "arguments": map[string]any{}}, "3")
	}
	check(t, map[string]any{"name": "search", "arguments": map[string]any{}}, "4")
	check(t, map[string]any{"name": "fetch"}, "5")

	for _, k := range []string{"params not an object", "bad name", "bad arguments", "valid with arguments", "valid without arguments"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no case %q", k)
		}
	}
}
