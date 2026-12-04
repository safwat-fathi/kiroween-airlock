package egress

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"pgregory.net/rapid"
)

// Feature: egress, Property 32: tools/list filtering is a complete, order-preserving subsequence
//
// For any upstream tools array and any tool allowlist, including names that differ from an allowlist entry only by case,
// Unicode normalization, trailing whitespace, or the literal entry "*", the answer's tools array holds exactly the
// upstream entries whose name equals an allowlist entry byte for byte, in upstream order, and no other field of the
// upstream result is present.
//
// Each iteration draws an allowlist of 0 to 3 names from a pool (search, fetch, "*", a name with a dot, a
// non-ASCII name) and writes a permit with that list for the "docs" server. It then draws 0 to 8 upstream entries: a name
// from the allowlist, a near miss of one (another case, a trailing or leading space, a trailing NUL or zero-width space,
// a fullwidth or combining variant, the name of another pool entry, "*" itself, the empty string), an object whose
// "name" is not a string, an object without a name, and values that are not objects. Entries carry extra fields. The
// upstream may also add nextCursor and another field to its result. The model, written here, keeps an entry when it is an
// object whose name is a string that is in the allowlist as a Go string compare. The answer must be
// {"tools":[...kept entries as the upstream wrote them...]} and nothing else. Counters fail the run unless kept
// entries, dropped near misses, non-object entries, an empty answer, a "*" allowlist and a drawn nextCursor all occurred.
//
// **Validates: Requirements 19.2, 19.4, 19.5, 19.6**

func TestProp32MCPToolsList(t *testing.T) {
	rig := newMCPRig(t)
	pool := []string{"search", "fetch", "*", "get.item", "café"}
	var kept, droppedNear, nonObject, emptyAnswer, star, cursors int

	rapid.Check(t, func(rt *rapid.T) {
		allow := rapid.SliceOfNDistinct(rapid.SampledFrom(pool), 0, 3, rapid.ID[string]).Draw(rt, "allowlist")
		allowSet := map[string]bool{}
		quoted := make([]string, len(allow))
		for i, a := range allow {
			allowSet[a] = true
			b, _ := json.Marshal(a)
			quoted[i] = string(b)
			if a == "*" {
				star++
			}
		}
		doc := strings.Replace(testPermitTOML, `tools = ["search", "fetch"]`, "tools = ["+strings.Join(quoted, ", ")+"]", 1)
		permit, err := policyParse(doc)
		if err != nil {
			rt.Fatalf("permit: %v", err)
		}

		n := rapid.IntRange(0, 8).Draw(rt, "entry count")
		entries := []any{}
		var want []string
		for i := range n {
			var entry any
			switch rapid.IntRange(0, 5).Draw(rt, "entry kind") {
			case 0: // an allowed name, when there is one
				if len(allow) == 0 {
					entry = map[string]any{"name": "other"}
					break
				}
				entry = map[string]any{"name": rapid.SampledFrom(allow).Draw(rt, "allowed"), "description": "d", "n": i}
			case 1: // a near miss of a pool name
				base := rapid.SampledFrom(pool).Draw(rt, "near base")
				name := rapid.SampledFrom([]string{
					strings.ToUpper(base) + "x", base + " ", " " + base, base + "\x00", base + "​", "ｓ" + base, base + "́", base + "s", "", "**",
				}).Draw(rt, "near miss")
				entry = map[string]any{"name": name}
			case 2:
				entry = map[string]any{"name": rapid.SampledFrom([]any{5, nil, true, []string{"search"}, map[string]any{"a": 1}}).Draw(rt, "bad name")}
			case 3:
				entry = map[string]any{"description": "no name", "inputSchema": map[string]any{"type": "object"}}
			case 4:
				entry = rapid.SampledFrom([]any{5, nil, "search", []any{}, true, 1.5}).Draw(rt, "not an object")
			default:
				entry = map[string]any{"name": rapid.SampledFrom(pool).Draw(rt, "pool name"), "inputSchema": map[string]any{"type": "object", "x": []int{1, 2}}}
			}
			b, _ := json.Marshal(entry)
			entries = append(entries, json.RawMessage(b))
			if m, ok := entry.(map[string]any); ok {
				if name, ok := m["name"].(string); ok && allowSet[name] {
					want = append(want, string(b))
					kept++
					continue
				}
				if _, ok := m["name"].(string); ok {
					droppedNear++
				}
			} else {
				nonObject++
			}
		}
		toolsJSON, _ := json.Marshal(entries)
		cursor := rapid.Bool().Draw(rt, "nextCursor")
		if cursor {
			cursors++
		}

		h, handler := rig.fresh(t, permit)
		rig.Mock.Configure(func(c *mcpMockConfig) {
			c.Tools = toolsJSON
			if cursor {
				c.NextCursor = "next"
			}
		})
		res := mcpPost(handler, "docs", `{"jsonrpc":"2.0","id":"L","method":"tools/list","params":{"cursor":"guest"}}`, nil)
		if res.Code != http.StatusOK || h.Events.Len() != 0 {
			rt.Fatalf("status %d, events %+v, body %q", res.Code, h.Events.Events(), res.Body.String())
		}
		wantBody := `{"jsonrpc":"2.0","id":"L","result":{"tools":[` + strings.Join(want, ",") + `]}}`
		if res.Body.String() != wantBody {
			rt.Fatalf("allowlist %q, upstream %s\nanswer %s\nwant   %s", allow, toolsJSON, res.Body.String(), wantBody)
		}
		if len(want) == 0 {
			emptyAnswer++
		}
	})
	if kept == 0 || droppedNear == 0 || nonObject == 0 || emptyAnswer == 0 || star == 0 || cursors == 0 {
		vacuous(t, "vacuous run: kept %d, dropped named entries %d, non-object entries %d, empty answers %d, '*' allowlists %d, nextCursor %d",
			kept, droppedNear, nonObject, emptyAnswer, star, cursors)
	}
}
