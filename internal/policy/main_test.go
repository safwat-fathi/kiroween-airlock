package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// isolatedEnvVars are the variables that point airlock at real host state.
// HOME is deliberately absent: it is always set and excluded from the abort
// rule (D-53).
var isolatedEnvVars = [...]string{"AIRLOCK_STATE", "AIRLOCK_HOME", "AIRLOCK_CACHE"}

// TestMain aborts before any test runs when the invoking environment points
// one of isolatedEnvVars at an existing path (Requirement 23.10). Unset,
// empty and non-existent values run the suite normally (Requirement 23.7).
func TestMain(m *testing.M) {
	if err := checkPresetEnv(os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "internal/policy tests: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// checkPresetEnv returns an error naming the first of isolatedEnvVars whose
// value is non-empty and names a path that os.Lstat finds. Lstat does not
// follow symlinks, so a dangling symlink counts as existing.
func checkPresetEnv(getenv func(string) string) error {
	for _, name := range isolatedEnvVars {
		v := getenv(name)
		if v == "" {
			continue
		}
		if _, err := os.Lstat(v); err == nil {
			return fmt.Errorf("%s=%q names an existing path; unset it or set it to a path that does not exist", name, v)
		}
	}
	return nil
}

// Parallel tests. The heaviest rapid properties call t.Parallel() as their first
// statement so that the suite meets the 120 s limit of Requirement 23.2 under
// -race. Go runs every serial top-level test to completion before it resumes
// any parallel one, so a parallel test never overlaps a serial test, including
// the timing test in pattern_test.go and TestPropDecideConcurrent. A test may
// call t.Parallel() only if it:
//
//   - calls neither isolateEnv nor t.Setenv, and never touches the working
//     directory, the file system or the clock;
//   - writes to no package-level variable and to no slice, map or struct that a
//     package-level variable holds (read-only tables, such as pools, op lists
//     and propladFixtureModel, are fine);
//   - builds its own rapid generators and counters inside the test function.
//
// rapid.Check is safe to call from parallel tests: each call seeds its own
// random stream, and the package keeps only read-only flags and sync.Once and
// sync.Map caches.

// isolateEnv sets AIRLOCK_STATE, AIRLOCK_HOME and AIRLOCK_CACHE to distinct
// subpaths of a fresh t.TempDir() for the duration of t only (Requirement
// 23.4). The subpaths are not created. t.Setenv restores the previous values
// at cleanup and panics if t is parallel, so callers must not call t.Parallel.
func isolateEnv(t *testing.T) {
	t.Helper()
	base := t.TempDir()
	for _, name := range isolatedEnvVars {
		t.Setenv(name, filepath.Join(base, strings.ToLower(strings.TrimPrefix(name, "AIRLOCK_"))))
	}
}

func TestCheckPresetEnv(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	dangling := filepath.Join(dir, "dangling")
	if err := os.Symlink(filepath.Join(dir, "missing-target"), dangling); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	tests := []struct {
		name    string
		env     map[string]string
		wantVar string // "" means no error
	}{
		{"all unset", map[string]string{}, ""},
		{"all empty", map[string]string{"AIRLOCK_STATE": "", "AIRLOCK_HOME": "", "AIRLOCK_CACHE": ""}, ""},
		{"all missing", map[string]string{"AIRLOCK_STATE": missing + "1", "AIRLOCK_HOME": missing + "2", "AIRLOCK_CACHE": missing + "3"}, ""},
		{"HOME ignored", map[string]string{"HOME": dir}, ""},
		{"state is dir", map[string]string{"AIRLOCK_STATE": dir}, "AIRLOCK_STATE"},
		{"home is file", map[string]string{"AIRLOCK_HOME": file}, "AIRLOCK_HOME"},
		{"cache is dangling symlink", map[string]string{"AIRLOCK_CACHE": dangling}, "AIRLOCK_CACHE"},
		{"one existing among missing", map[string]string{"AIRLOCK_STATE": missing, "AIRLOCK_HOME": dir, "AIRLOCK_CACHE": missing}, "AIRLOCK_HOME"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkPresetEnv(func(k string) string { return tc.env[k] })
			if tc.wantVar == "" {
				if err != nil {
					t.Fatalf("checkPresetEnv() = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("checkPresetEnv() = nil, want error naming %s", tc.wantVar)
			}
			if !strings.Contains(err.Error(), tc.wantVar) {
				t.Fatalf("checkPresetEnv() = %q, want it to name %s", err, tc.wantVar)
			}
		})
	}
}

func TestIsolateEnv(t *testing.T) {
	isolateEnv(t)
	seen := map[string]bool{}
	for _, name := range isolatedEnvVars {
		v := os.Getenv(name)
		if !filepath.IsAbs(v) {
			t.Fatalf("%s=%q, want an absolute path", name, v)
		}
		if seen[v] {
			t.Fatalf("%s=%q duplicates another variable", name, v)
		}
		seen[v] = true
		if _, err := os.Lstat(v); err == nil {
			t.Fatalf("%s=%q exists, want a path that is not yet created", name, v)
		}
	}
	if err := checkPresetEnv(os.Getenv); err != nil {
		t.Fatalf("checkPresetEnv after isolateEnv = %v, want nil", err)
	}
}
