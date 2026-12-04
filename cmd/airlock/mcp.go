package main

import (
	"encoding/json"
	"fmt"

	"airlock/internal/policy"
	"airlock/internal/proto"
)

func buildMCPConfigJSON(servers []policy.MCPServer) (string, error) {
	type entry struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	payload := struct {
		MCPServers map[string]entry `json:"mcpServers"`
	}{
		MCPServers: make(map[string]entry, len(servers)),
	}
	for _, s := range servers {
		payload.MCPServers[s.Name] = entry{
			Type: "http",
			URL:  "http://" + proto.ProxyListen + "/mcp/" + s.Name,
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func buildOpenCodeMCPJSON(servers []policy.MCPServer) (string, error) {
	type entry struct {
		Type    string `json:"type"`
		URL     string `json:"url"`
		Enabled bool   `json:"enabled"`
		OAuth   bool   `json:"oauth"`
		Timeout int    `json:"timeout"`
	}
	payload := struct {
		MCP map[string]entry `json:"mcp"`
	}{
		MCP: make(map[string]entry, len(servers)),
	}
	for _, s := range servers {
		payload.MCP[s.Name] = entry{
			Type:    "remote",
			URL:     "http://" + proto.ProxyListen + "/mcp/" + s.Name,
			Enabled: true,
			OAuth:   false,
			Timeout: 30000,
		}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func wireMCP(argv []string, env map[string]string, servers []policy.MCPServer) ([]string, []string, error) {
	if len(servers) == 0 {
		return argv, nil, nil
	}
	claudeJSON, err := buildMCPConfigJSON(servers)
	if err != nil {
		return nil, nil, err
	}
	ocJSON, err := buildOpenCodeMCPJSON(servers)
	if err != nil {
		return nil, nil, err
	}
	if _, exists := env["AIRLOCK_MCP_CONFIG"]; !exists {
		env["AIRLOCK_MCP_CONFIG"] = claudeJSON
	}
	if _, exists := env["OPENCODE_CONFIG_CONTENT"]; !exists {
		env["OPENCODE_CONFIG_CONTENT"] = ocJSON
	}
	if len(argv) > 0 && baseName(argv[0]) == "claude" {
		out := make([]string, 0, len(argv)+1)
		out = append(out, argv[0], "--mcp-config="+claudeJSON)
		out = append(out, argv[1:]...)
		argv = out
	}
	var notices []string
	for _, s := range servers {
		notices = append(notices, "airlock: MCP server "+s.Name+" ("+fmtToolsCount(len(s.Tools))+")")
	}
	return argv, notices, nil
}

func fmtToolsCount(n int) string {
	if n == 1 {
		return "1 tool"
	}
	return fmt.Sprintf("%d tools", n)
}
