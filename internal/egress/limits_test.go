package egress

import (
	"testing"
	"time"
)

// withLimit sets *p to v for the rest of the test and restores the previous value with t.Cleanup. A test that lowers
// a limit from limits.go uses it, and never calls t.Parallel, because the limits are package-level vars.
func withLimit[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// TestProductionLimits asserts every limit against the literal numbers of Requirement 31.7. The literals are written
// out in full, not as shifts or products, so that a slip in limits.go cannot be repeated here.
func TestProductionLimits(t *testing.T) {
	t.Run("int64 limits", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			got  int64
			want int64
		}{
			{"maxPkgMetaBytes", maxPkgMetaBytes, 33554432},
			{"maxPkgCacheBytes", maxPkgCacheBytes, 268435456},
			{"mcpRequestCap", mcpRequestCap, 1048576},
			{"mcpReplyCap", mcpReplyCap, 4194304},
			{"mcpRequestBudget", mcpRequestBudget, 1000},
		} {
			if tc.got != tc.want {
				t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
			}
		}
	})

	t.Run("int limits", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			got  int
			want int
		}{
			{"pkgMetaSlots", pkgMetaSlots, 4},
			{"mcpConcurrencyLimit", mcpConcurrencyLimit, 4},
			{"redirectHopLimit", redirectHopLimit, 2},
			{"errorPeekLimit", errorPeekLimit, 300},
			{"maxEventFieldBytes", maxEventFieldBytes, 128},
		} {
			if tc.got != tc.want {
				t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
			}
		}
	})

	t.Run("durations", func(t *testing.T) {
		// safeDialTimeout is a constant, so it is copied to a variable before the comparison.
		dialTimeout := safeDialTimeout
		if dialTimeout != 20*time.Second {
			t.Errorf("safeDialTimeout = %v, want 20s", dialTimeout)
		}
		if mcpCallTimeout != 2*time.Minute {
			t.Errorf("mcpCallTimeout = %v, want 2m0s", mcpCallTimeout)
		}
	})
}

// TestWithLimitRestores shows that withLimit assigns the new value for the life of the subtest and that the original
// value is back once the subtest has ended. It covers each type that limits.go uses, and a double assignment of one
// variable, which must unwind to the original and not to the intermediate value.
func TestWithLimitRestores(t *testing.T) {
	t.Run("int", func(t *testing.T) {
		before := errorPeekLimit
		t.Run("lowered", func(t *testing.T) {
			withLimit(t, &errorPeekLimit, 7)
			if errorPeekLimit != 7 {
				t.Fatalf("errorPeekLimit = %d inside the subtest, want 7", errorPeekLimit)
			}
		})
		if errorPeekLimit != before || errorPeekLimit != 300 {
			t.Fatalf("errorPeekLimit = %d after the subtest, want %d (300)", errorPeekLimit, before)
		}
	})

	t.Run("int64", func(t *testing.T) {
		before := mcpRequestCap
		t.Run("lowered", func(t *testing.T) {
			withLimit(t, &mcpRequestCap, 64)
			if mcpRequestCap != 64 {
				t.Fatalf("mcpRequestCap = %d inside the subtest, want 64", mcpRequestCap)
			}
		})
		if mcpRequestCap != before || mcpRequestCap != 1048576 {
			t.Fatalf("mcpRequestCap = %d after the subtest, want %d (1048576)", mcpRequestCap, before)
		}
	})

	t.Run("duration", func(t *testing.T) {
		before := mcpCallTimeout
		t.Run("lowered", func(t *testing.T) {
			withLimit(t, &mcpCallTimeout, 10*time.Millisecond)
			if mcpCallTimeout != 10*time.Millisecond {
				t.Fatalf("mcpCallTimeout = %v inside the subtest, want 10ms", mcpCallTimeout)
			}
		})
		if mcpCallTimeout != before || mcpCallTimeout != 2*time.Minute {
			t.Fatalf("mcpCallTimeout = %v after the subtest, want %v (2m0s)", mcpCallTimeout, before)
		}
	})

	t.Run("nested assignment unwinds to the original", func(t *testing.T) {
		before := redirectHopLimit
		t.Run("lowered twice", func(t *testing.T) {
			withLimit(t, &redirectHopLimit, 1)
			withLimit(t, &redirectHopLimit, 0)
			if redirectHopLimit != 0 {
				t.Fatalf("redirectHopLimit = %d inside the subtest, want 0", redirectHopLimit)
			}
		})
		if redirectHopLimit != before || redirectHopLimit != 2 {
			t.Fatalf("redirectHopLimit = %d after the subtest, want %d (2)", redirectHopLimit, before)
		}
	})

	t.Run("an early exit still restores", func(t *testing.T) {
		// t.SkipNow ends the subtest through runtime.Goexit, the same path t.Fatal takes, and cleanups still run.
		// A real t.Fatal would fail the enclosing test, so SkipNow stands in for it.
		before := pkgMetaSlots
		t.Run("lowered then skipped", func(t *testing.T) {
			withLimit(t, &pkgMetaSlots, 1)
			t.SkipNow()
		})
		if pkgMetaSlots != before || pkgMetaSlots != 4 {
			t.Fatalf("pkgMetaSlots = %d after a skipped subtest, want %d (4)", pkgMetaSlots, before)
		}
	})
}
