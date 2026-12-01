//go:build darwin

package capfs

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These tests replace package-level injection variables and set TMPDIR, so none of them may run in parallel.

var errSelftestInjected = errors.New("selftest: injected failure")

// selftestNames are the step and check names a SelfTest error may contain (Requirement 20 criteria 6, 9 and 10).
var selftestNames = [...]string{
	"fixture setup",
	"middle-component symlink check",
	"swap race check",
	"fixture removal",
}

// selftestReplace sets *p to v for the duration of t and restores the previous value at cleanup.
func selftestReplace[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

// selftestRun records where SelfTest put its fixture.
type selftestRun struct {
	base    string   // the temp directory TMPDIR points at for this test
	created []string // fixture directories created by selfTestMkdirTemp
}

// selftestPrepare isolates the environment, points TMPDIR at a fresh t.TempDir() and wraps selfTestMkdirTemp so the
// test can observe the fixture directory SelfTest creates there.
func selftestPrepare(t *testing.T) *selftestRun {
	t.Helper()
	isolateEnv(t)
	run := &selftestRun{base: t.TempDir()}
	t.Setenv("TMPDIR", run.base)
	mkdir := selfTestMkdirTemp
	selftestReplace(t, &selfTestMkdirTemp, func(dir, pattern string) (string, error) {
		d, err := mkdir(dir, pattern)
		if err == nil {
			run.created = append(run.created, d)
		}
		return d, err
	})
	return run
}

// selftestFixtureDir returns the single fixture directory SelfTest created and checks that it was a fresh
// airlock-selftest-* entry directly under the test's temp directory.
func (run *selftestRun) selftestFixtureDir(t *testing.T) string {
	t.Helper()
	if len(run.created) != 1 {
		t.Fatalf("SelfTest created %d fixture directories %q, want 1", len(run.created), run.created)
	}
	d := run.created[0]
	if filepath.Dir(d) != run.base {
		t.Fatalf("fixture directory %q is not directly under TMPDIR %q", d, run.base)
	}
	if !strings.HasPrefix(filepath.Base(d), "airlock-selftest-") {
		t.Fatalf("fixture directory %q does not match airlock-selftest-*", d)
	}
	return d
}

// selftestAssertClean fails unless every fixture directory is gone and the temp directory holds only keep.
func (run *selftestRun) selftestAssertClean(t *testing.T, keep ...string) {
	t.Helper()
	for _, d := range run.created {
		if _, err := os.Lstat(d); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("fixture directory %q still present after SelfTest (Lstat error %v)", d, err)
		}
	}
	entries, err := os.ReadDir(run.base)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if strings.Join(names, "\n") != strings.Join(keep, "\n") {
		t.Errorf("temp directory holds %q after SelfTest, want %q", names, keep)
	}
}

// selftestAssertError checks that err is an ErrSelfTest error that names exactly the steps and checks in want.
func selftestAssertError(t *testing.T, err error, want ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("SelfTest() = nil, want an ErrSelfTest error naming %q", want)
	}
	if !errors.Is(err, ErrSelfTest) {
		t.Errorf("errors.Is(%v, ErrSelfTest) = false", err)
	}
	for _, name := range selftestNames {
		wanted := false
		for _, w := range want {
			wanted = wanted || w == name
		}
		if got := strings.Contains(err.Error(), name); got != wanted {
			t.Errorf("SelfTest() error %q: names %q = %v, want %v", err, name, got, wanted)
		}
	}
}

func TestSelfTestPasses(t *testing.T) {
	run := selftestPrepare(t)
	// An entry outside the fixture that SelfTest must not create, change or remove.
	untouched := filepath.Join(run.base, "untouched")
	content := []byte("not part of the fixture\n")
	if err := os.WriteFile(untouched, content, 0o640); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(untouched, old, old); err != nil {
		t.Fatal(err)
	}
	before, err := os.Lstat(untouched)
	if err != nil {
		t.Fatal(err)
	}

	start := time.Now()
	err = SelfTest()
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("SelfTest() = %v, want nil", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("SelfTest took %v, want at most 2s", elapsed)
	}
	run.selftestFixtureDir(t)
	run.selftestAssertClean(t, "untouched")

	after, err := os.Lstat(untouched)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(untouched)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, content) || after.Mode() != before.Mode() || !after.ModTime().Equal(before.ModTime()) {
		t.Errorf("entry outside the fixture changed: content %q mode %v mtime %v, was %q %v %v",
			got, after.Mode(), after.ModTime(), content, before.Mode(), before.ModTime())
	}
}

// TestSelfTestInjectedFailures injects a failure at each fixture step and check. Checks that are not injected run
// for real, so the removal case shows that a removal failure overrides two passing checks.
func TestSelfTestInjectedFailures(t *testing.T) {
	tests := []struct {
		name                 string
		mkdirErr, setupErr   bool
		middleErr, swapErr   bool
		removeErr            bool
		want                 []string
		checksRun, createdOK bool
	}{
		{name: "create fixture directory", mkdirErr: true, want: []string{"fixture setup"}},
		{name: "setup", setupErr: true, want: []string{"fixture setup"}, createdOK: true},
		{name: "middle check", middleErr: true, want: []string{"middle-component symlink check"},
			checksRun: true, createdOK: true},
		{name: "swap check", swapErr: true, want: []string{"swap race check"}, checksRun: true, createdOK: true},
		{name: "both checks", middleErr: true, swapErr: true,
			want: []string{"middle-component symlink check", "swap race check"}, checksRun: true, createdOK: true},
		{name: "removal", removeErr: true, want: []string{"fixture removal"}, checksRun: true, createdOK: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			run := selftestPrepare(t)
			if tc.mkdirErr {
				selftestReplace(t, &selfTestMkdirTemp, func(string, string) (string, error) {
					return "", errSelftestInjected
				})
			}
			if tc.setupErr {
				selftestReplace(t, &selfTestSetup, func(string) (*selfTestFixture, *Root, error) {
					return nil, nil, errSelftestInjected
				})
			}
			var middleCalls, swapCalls int
			var middleReal, swapReal error
			realMiddle, realSwap := selfTestMiddleCheck, selfTestSwapCheck
			selftestReplace(t, &selfTestMiddleCheck, func(r *Root, fx *selfTestFixture) error {
				middleCalls++
				if tc.middleErr {
					return errSelftestInjected
				}
				middleReal = realMiddle(r, fx)
				return middleReal
			})
			selftestReplace(t, &selfTestSwapCheck, func(r *Root, fx *selfTestFixture) error {
				swapCalls++
				if tc.swapErr {
					return errSelftestInjected
				}
				swapReal = realSwap(r, fx)
				return swapReal
			})
			if tc.removeErr {
				realRemove := selfTestRemoveAll
				selftestReplace(t, &selfTestRemoveAll, func(dir string) error {
					if err := realRemove(dir); err != nil {
						return err
					}
					return errSelftestInjected
				})
			}

			err := SelfTest()
			selftestAssertError(t, err, tc.want...)
			if !errors.Is(err, errSelftestInjected) {
				t.Errorf("errors.Is(%v, injected failure) = false", err)
			}
			if middleReal != nil || swapReal != nil {
				t.Fatalf("a real check failed on this host: middle %v, swap %v", middleReal, swapReal)
			}
			wantCalls := 0
			if tc.checksRun {
				wantCalls = 1
			}
			if middleCalls != wantCalls || swapCalls != wantCalls {
				t.Errorf("checks ran middle=%d swap=%d times, want %d each", middleCalls, swapCalls, wantCalls)
			}
			if tc.createdOK {
				run.selftestFixtureDir(t)
			} else if len(run.created) != 0 {
				t.Errorf("fixture directories %q created, want none", run.created)
			}
			run.selftestAssertClean(t)
		})
	}
}

// TestSelfTestSetupFailureFromFixture makes a real fixture step fail: an entry already occupies outside/.
func TestSelfTestSetupFailureFromFixture(t *testing.T) {
	run := selftestPrepare(t)
	mkdir := selfTestMkdirTemp
	selftestReplace(t, &selfTestMkdirTemp, func(dir, pattern string) (string, error) {
		d, err := mkdir(dir, pattern)
		if err != nil {
			return d, err
		}
		return d, os.WriteFile(filepath.Join(d, "outside"), nil, 0o600)
	})
	var checks int
	selftestReplace(t, &selfTestMiddleCheck, func(*Root, *selfTestFixture) error { checks++; return nil })
	selftestReplace(t, &selfTestSwapCheck, func(*Root, *selfTestFixture) error { checks++; return nil })

	err := SelfTest()
	selftestAssertError(t, err, "fixture setup")
	if !errors.Is(err, fs.ErrExist) {
		t.Errorf("errors.Is(%v, fs.ErrExist) = false, want the Mkdir errno kept", err)
	}
	if checks != 0 {
		t.Errorf("%d checks ran after a fixture setup failure, want 0", checks)
	}
	run.selftestFixtureDir(t)
	run.selftestAssertClean(t)
}

// TestSelfTestRealChecksCanFail sabotages the fixture after setup so each real check sees a confinement breach,
// showing the checks are not vacuous and that SelfTest names only the check that failed.
func TestSelfTestRealChecksCanFail(t *testing.T) {
	tests := []struct {
		name     string
		replace  func(fx *selfTestFixture) string // entry under root/ to replace with a real directory
		contents string                           // content of data inside the replacement directory
		want     string
	}{
		// root/link becomes a real directory, so link/data opens without any symlink in the way.
		{"middle check", func(fx *selfTestFixture) string { return filepath.Join(fx.rootDir, "link") },
			insideContent, "middle-component symlink check"},
		// root/spare becomes a real directory holding sentinel bytes, so the swapped-in swap/data returns them.
		{"swap check", func(fx *selfTestFixture) string { return fx.spare }, sentinelContent, "swap race check"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			run := selftestPrepare(t)
			var sabotageErr error
			realSetup := selfTestSetup
			selftestReplace(t, &selfTestSetup, func(dir string) (*selfTestFixture, *Root, error) {
				fx, r, err := realSetup(dir)
				if err != nil {
					return fx, r, err
				}
				p := tc.replace(fx)
				if sabotageErr = os.Remove(p); sabotageErr == nil {
					if sabotageErr = os.Mkdir(p, 0o700); sabotageErr == nil {
						sabotageErr = os.WriteFile(filepath.Join(p, "data"), []byte(tc.contents), 0o600)
					}
				}
				return fx, r, nil
			})

			err := SelfTest()
			if sabotageErr != nil {
				t.Fatalf("sabotage fixture: %v", sabotageErr)
			}
			selftestAssertError(t, err, tc.want)
			run.selftestFixtureDir(t)
			run.selftestAssertClean(t)
		})
	}
}
