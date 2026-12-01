package policy

import (
	_ "embed"
	"slices"
)

// defaultPermit holds the embedded default permit. It is never handed out directly, so callers cannot change it.
//
//go:embed default-permit.toml
var defaultPermit []byte

// DefaultPermitBytes returns a fresh copy of the embedded default permit document (Requirement 2.5, 15.1). The
// repository's root permit.toml is byte-identical to it (Requirement 15.2). Changing the returned slice never
// affects a later call.
func DefaultPermitBytes() []byte {
	return slices.Clone(defaultPermit)
}
