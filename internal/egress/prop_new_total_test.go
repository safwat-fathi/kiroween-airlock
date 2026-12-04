package egress

import (
	"net/http"
	"testing"

	"airlock/internal/policy"

	"pgregory.net/rapid"
)

// Feature: egress, Property 1: Construction totality
//
// For any Config, including the zero Config, New returns a non-nil Handler, and building it calls no callback. Each
// iteration draws a Permit (empty or the test Permit), a Phase (the two valid phases and numbers that are none), PkgProxy,
// nil or set callbacks, a cache directory and size, and nil, empty and filled maps.
//
// **Validates: Requirements 2.1**
func TestProp1ConstructionTotality(t *testing.T) {
	permit := testPermit(t)
	seen := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		var calls int
		cfg := Config{PkgProxy: rapid.Bool().Draw(rt, "PkgProxy")}
		if rapid.Bool().Draw(rt, "permit") {
			cfg.Permit = permit
			seen["permit"]++
		}
		cfg.Phase = policy.Phase(rapid.IntRange(-2, 6).Draw(rt, "phase"))
		if rapid.Bool().Draw(rt, "Halted") {
			cfg.Halted = func() bool { calls++; return false }
		}
		if rapid.Bool().Draw(rt, "Secret") {
			cfg.Secret = func(string) (string, error) { calls++; return "", nil }
		}
		if rapid.Bool().Draw(rt, "Emit") {
			cfg.Emit = func(Event) { calls++ }
		}
		cfg.PkgCacheDir = rapid.SampledFrom([]string{"", "relative/dir", "/nonexistent/airlock-cache"}).Draw(rt, "dir")
		cfg.PkgCacheMax = rapid.SampledFrom([]int64{-1, 0, 1, 1 << 20}).Draw(rt, "max")
		switch rapid.IntRange(0, 2).Draw(rt, "prefixes") {
		case 1:
			cfg.ProviderPathPrefixes = map[string][]string{}
		case 2:
			cfg.ProviderPathPrefixes = map[string][]string{"modelco": {"/v1/"}, "": nil}
			seen["prefixes"]++
		}
		switch rapid.IntRange(0, 2).Draw(rt, "aliases") {
		case 1:
			cfg.PkgKindAliases = map[string]string{}
		case 2:
			cfg.PkgKindAliases = map[string]string{"mirror": "npm", "": ""}
			seen["aliases"]++
		}

		var h http.Handler = New(cfg)
		if h == nil {
			rt.Fatalf("New(%+v) returned nil", cfg)
		}
		if calls != 0 {
			rt.Fatalf("New called a callback %d times", calls)
		}
	})
	for _, k := range []string{"permit", "prefixes", "aliases"} {
		if seen[k] == 0 {
			vacuous(t, "vacuous run: no %s Config", k)
		}
	}
}
