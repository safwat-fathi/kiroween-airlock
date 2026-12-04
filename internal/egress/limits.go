package egress

import "time"

// This file holds every size, time and count limit of the package.
//
// The limits that a test needs to lower are package vars. Each is initialised to its production value, and only
// _test.go files assign them. Production code reads a var at the moment it enforces the limit, never into a
// long-lived copy, so a lowered value takes effect. The one exception is pkgMetaSlots, which sizes the metadata
// semaphore that New builds: it is read once per New, so a test lowers it before calling New.
//
// The two values that no test needs to change are constants.

const (
	// safeDialTimeout is the Timeout of SafeDial (Requirement 5.1).
	safeDialTimeout = 20 * time.Second

	// maxEventFieldBytes is the longest guest-chosen string (host, path, server name, tool name) that the Handler
	// places in an Event, or echoes in a JSON-RPC error message (Requirements 2.10, 20.6).
	maxEventFieldBytes = 128
)

var (
	// maxPkgMetaBytes is the most bytes of one package metadata response that the Pkg_Proxy reads (Requirement 26.2).
	maxPkgMetaBytes int64 = 32 << 20 // 33,554,432

	// pkgMetaSlots is the number of metadata fetch-and-rewrite operations that may run at the same time
	// (Requirement 26.1). It is read once per New.
	pkgMetaSlots = 4

	// maxPkgCacheBytes is the largest artifact body that the Pkg_Proxy stores in the cache (Requirement 27.2).
	maxPkgCacheBytes int64 = 256 << 20 // 268,435,456

	// mcpRequestCap is the most bytes of a guest request body that the MCP_Gateway reads (Requirement 17.3).
	mcpRequestCap int64 = 1 << 20 // 1,048,576

	// mcpReplyCap is the most bytes that the MCP_Gateway reads from one upstream reply (Requirement 21.5).
	mcpReplyCap int64 = 4 << 20 // 4,194,304

	// mcpCallTimeout bounds one upstream MCP call, session setup included (Requirement 21.7).
	mcpCallTimeout = 2 * time.Minute

	// mcpConcurrencyLimit is the number of calls that may be in flight to one MCP_Server (Requirement 21.8).
	mcpConcurrencyLimit = 4

	// mcpRequestBudget is the number of JSON-RPC requests the gateway may send to one MCP_Server during one Session
	// (Requirement 21.9).
	mcpRequestBudget int64 = 1000

	// redirectHopLimit is the number of GitHub redirects that the Pkg_Proxy follows (Requirement 25.1).
	redirectHopLimit = 2

	// errorPeekLimit is the most bytes of an upstream error body that Factotum reads for redaction
	// (Requirement 16.1).
	errorPeekLimit = 300
)
