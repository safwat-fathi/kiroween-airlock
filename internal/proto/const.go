// Package proto is the wire contract between the macOS host and the Linux guest. It sits at layer 4 and is the only
// package that both host packages (cmd/airlock, internal/gate) and the guest PID 1 (cmd/airlock-init) import.
//
// It imports nothing from this module and nothing outside the Go standard library, and its non-test files carry no
// build constraint, no GOOS or GOARCH file-name suffix and no cgo, so the same source builds for
// GOOS=darwin GOARCH=arm64 and for GOOS=linux GOARCH=arm64 CGO_ENABLED=0.
//
// The package provides vsock ports and size caps, length-prefixed frames and the streams built on them, the Request
// message, three sanitizers for guest-derived text (Sanitize, SanitizeReview, OneLine), and TermFilter with TermReset
// for guest output that reaches a real terminal. Everything the guest sends is untrusted input.
package proto

// Vsock ports. The guest reaches the host on these ports; the host never dials the guest.
const (
	// PortFS carries the 9P2000.L policy filesystem served by internal/p9fs.
	PortFS = 1024

	// PortS3 is vsock port 1025. This package fixes only the value and the name; nothing here listens on it.
	PortS3 = 1025

	// PortCtl carries the control protocol between cmd/airlock and cmd/airlock-init.
	PortCtl = 1026

	// PortProxy carries the guest's egress proxy traffic to internal/egress.
	PortProxy = 1027
)

// ProxyListen is the guest-local address the egress bridge listens on. It is bridged to vsock PortProxy.
const ProxyListen = "127.0.0.1:8080"

// Size caps. All are untyped constants, so each converts to whatever integer type a caller needs.
const (
	// MaxFrame is the largest valid Frame payload in bytes (1 MiB). The five-byte Frame header is not counted.
	MaxFrame = 1 << 20

	// MaxSeedHost is the cap, in bytes, on host-to-guest seed data. This package declares it and the Request decoder
	// bounds seed_len by it; enforcing it on a live stream belongs to the callers.
	MaxSeedHost = 32 << 20

	// MaxSeedGuest is the cap, in bytes, on guest-to-host seed data. This package only declares it; callers enforce it.
	MaxSeedGuest = 64 << 20
)

// RemovedRecord is the tar entry name that clone mode uses to record a path removed in the guest. This package fixes
// only the name; internal/gate gives it meaning.
const RemovedRecord = "AIRLOCK.removed"
