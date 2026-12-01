package policy

// MCP_Rules (Requirement 12). Server and tool names compare byte for byte: no case folding, Unicode normalization,
// trimming, prefix matching or wildcards. Both lookups are total over arbitrary bytes and never modify p.

// MCPServer returns a deep copy of the configuration of the MCP server whose name equals name byte for byte, and
// true. For any other name, including "" and every name in a Permit with no MCP servers (the Zero_Permit), it returns
// the zero MCPServer and false. Changing the returned Tools slice does not affect p.
func (p Permit) MCPServer(name string) (MCPServer, bool) {
	m, ok := p.mcpServer(name)
	if !ok {
		return MCPServer{}, false
	}
	return m.clone(), true
}

// MCPToolAllowed reports whether tool is non-empty, server names an MCP server in p (byte-exact), and that server's
// allowlist holds an entry equal to tool byte for byte. An empty or missing allowlist allows nothing. `*`, `**` and
// `?` are literal names, so the entry `*` allows only a tool named exactly `*`.
func (p Permit) MCPToolAllowed(server, tool string) bool {
	if tool == "" {
		return false
	}
	m, ok := p.mcpServer(server)
	if !ok {
		return false
	}
	for _, t := range m.Tools {
		if t == tool {
			return true
		}
	}
	return false
}

// mcpServer finds the entry named name without copying it. Callers must not let the result's Tools escape.
func (p Permit) mcpServer(name string) (MCPServer, bool) {
	for _, m := range p.mcp {
		if m.Name == name {
			return m, true
		}
	}
	return MCPServer{}, false
}
