package egress

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// isolatedEnvVars are the variables that point airlock at real host state. HOME is deliberately absent: it is always
// set, and the abort rule never inspects it (Requirement 30.1).
var isolatedEnvVars = [...]string{"AIRLOCK_STATE", "AIRLOCK_HOME", "AIRLOCK_CACHE"}

// TestMain aborts before any test runs when the invoking environment points one of isolatedEnvVars at an existing
// path (Requirement 30.1). Unset, empty and non-existent values run the suite normally.
func TestMain(m *testing.M) {
	if err := checkPresetEnv(os.Getenv); err != nil {
		fmt.Fprintf(os.Stderr, "internal/egress tests: %v\n", err)
		os.Exit(1)
	}
	os.Exit(m.Run())
}

// checkPresetEnv returns an error naming the first of isolatedEnvVars whose value is non-empty and names a path that
// os.Lstat finds. Lstat does not follow symlinks, so a dangling symlink counts as existing.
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

// isolateEnv sets AIRLOCK_STATE, AIRLOCK_HOME and AIRLOCK_CACHE to distinct subpaths of a fresh t.TempDir() for the
// duration of t only (Requirement 30.1). The subpaths are not created. t.Setenv restores the previous values at
// cleanup and panics if t is parallel, so callers must not call t.Parallel.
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

// runTestBinary starts this package's own test binary with no tests selected and exactly the environment env, and
// returns its standard error and exit code. With no tests selected only TestMain's own logic can decide the outcome.
func runTestBinary(t *testing.T, env []string) (stderr string, exitCode int) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-test.run=^$")
	cmd.Env = env
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	err = cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return errBuf.String(), 0
	case errors.As(err, &exitErr):
		return errBuf.String(), exitErr.ExitCode()
	default:
		t.Fatalf("run test binary: %v", err)
		return "", 0
	}
}

// envWithout returns the current environment minus every AIRLOCK_* variable, plus extra.
func envWithout(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "AIRLOCK_") {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

// TestMainAbortsOnPresetEnv runs the real TestMain in a child process. It fails if TestMain stops aborting, which
// the table test of checkPresetEnv cannot see (Requirement 30.1).
func TestMainAbortsOnPresetEnv(t *testing.T) {
	existing := t.TempDir()
	missing := filepath.Join(existing, "missing")

	for _, name := range isolatedEnvVars {
		t.Run("aborts on "+name, func(t *testing.T) {
			stderr, code := runTestBinary(t, envWithout(name+"="+existing))
			if code != 1 {
				t.Fatalf("exit code = %d, want 1; stderr: %q", code, stderr)
			}
			if !strings.Contains(stderr, name) {
				t.Fatalf("stderr = %q, want it to name %s", stderr, name)
			}
		})
	}

	// Controls: the child runs normally when nothing refuses it, so the aborts above are caused by the variable.
	controls := []struct {
		name string
		env  []string
	}{
		{"nothing set", envWithout()},
		{"HOME is never inspected", envWithout("HOME=" + existing)},
		{"non-existent path", envWithout("AIRLOCK_STATE=" + missing)},
		{"empty value", envWithout("AIRLOCK_CACHE=")},
	}
	for _, tc := range controls {
		t.Run("control: "+tc.name, func(t *testing.T) {
			stderr, code := runTestBinary(t, tc.env)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0; stderr: %q", code, stderr)
			}
		})
	}
}
