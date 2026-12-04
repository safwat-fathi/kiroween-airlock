package egress

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"airlock/internal/policy"
)

// Tests of secret.go: the shared secret cache and Default_Secret_Func (Requirements 2.6, 14.1, 14.2, 14.4 to 14.9,
// 30.3, 30.4).
//
// No test in this package may start the Keychain tool (Requirement 30.3). The init function below makes that a rule
// that fails loudly: it replaces keychainRunner with a function that panics. A test that has to get past the runner
// installs its own for the length of the test:
//
//	spy := installKeychainRunner(t, func(cmd *exec.Cmd) ([]byte, error) {
//		return []byte("tsv-secret\n"), nil // what the tool would have written to standard output
//	})
//	// ... run code that resolves a keychain: reference ...
//	spy.Count() // how many times the runner was called
//	spy.Cmds()  // the commands it was given; they were built and never started
//
// A nil answer function makes every call fail with an error. The spy records the call in both cases, so a test that
// expects the runner never to run asserts spy.Count() == 0 and fails with a message and not with a panic. The
// previous runner (the panic) is put back when the test ends.
//
// Names that begin with "secrettest" or "secrettest" belong to this file. A test that sets an environment variable
// uses t.Setenv, and never t.Parallel.

// secrettestMarker is a fixed text that tests plant in a secret value and then look for in error text. The value
// matches no pattern of the secret scan.
const secrettestMarker = "tsv-marker"

// secrettestProductionRunner is the real keychainRunner, which runs a command and returns its standard output. It is
// read by a variable initializer, and a package's variable initializers all run before any init function, so it holds
// the production value and not the panic of init below. Tests run it only on harmless stand-in commands, never on the
// command that buildSecurityCmd builds.
var secrettestProductionRunner = keychainRunner

func init() {
	keychainRunner = func(cmd *exec.Cmd) ([]byte, error) {
		panic(fmt.Sprintf("egress test: keychainRunner was called for %q and no runner is installed; "+
			"call installKeychainRunner(t, fn) first (Requirement 30.3)", cmd.Args))
	}
}

// errSecrettestNoAnswer is what an installed runner without an answer function returns.
var errSecrettestNoAnswer = errors.New("egress test: installKeychainRunner was given no answer function")

// secrettestSpy records every command that an installed keychainRunner is given.
//
//	func (s *secrettestSpy) Count() int           // number of calls
//	func (s *secrettestSpy) Cmds() []*exec.Cmd    // copy of the commands, in call order
type secrettestSpy struct {
	mu   sync.Mutex
	cmds []*exec.Cmd
}

func (s *secrettestSpy) record(cmd *exec.Cmd) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cmds = append(s.cmds, cmd)
}

func (s *secrettestSpy) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.cmds)
}

func (s *secrettestSpy) Cmds() []*exec.Cmd {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.cmds)
}

// installKeychainRunner replaces keychainRunner for the rest of t. The new runner records each command it is given,
// without starting it, and answers with fn. A nil fn makes it return errSecrettestNoAnswer. The cleanup puts back the
// runner that was in place before, which outside such a call is the panic of init. It returns the spy.
//
//	func installKeychainRunner(t testing.TB, fn func(cmd *exec.Cmd) ([]byte, error)) *secrettestSpy
func installKeychainRunner(t testing.TB, fn func(cmd *exec.Cmd) ([]byte, error)) *secrettestSpy {
	t.Helper()
	spy := &secrettestSpy{}
	prev := keychainRunner
	keychainRunner = func(cmd *exec.Cmd) ([]byte, error) {
		spy.record(cmd)
		if fn == nil {
			return nil, errSecrettestNoAnswer
		}
		return fn(cmd)
	}
	t.Cleanup(func() { keychainRunner = prev })
	return spy
}

// secrettestContext returns a context that ends after thirty seconds, so that no resolution waits forever.
func secrettestContext(t testing.TB) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// secrettestResult is the outcome of one secretCache.get that a goroutine ran.
type secrettestResult struct {
	value string
	err   error
}

// secrettestRunnerAnswer returns a runner function that answers every call with out and no error.
func secrettestRunnerAnswer(out string) func(*exec.Cmd) ([]byte, error) {
	return func(*exec.Cmd) ([]byte, error) { return []byte(out), nil }
}

// ---------------------------------------------------------------------------------------------------------------
// The guard of Requirement 30.3
// ---------------------------------------------------------------------------------------------------------------

// TestKeychainRunnerGuardPanicsUntilARunnerIsInstalled shows that no runner is in place unless a test installs one.
// The probe command cannot start, so even if the guard were gone and the production runner ran, no process would
// start and the test would only fail.
func TestKeychainRunnerGuardPanicsUntilARunnerIsInstalled(t *testing.T) {
	probe := func() (recovered any) {
		defer func() { recovered = recover() }()
		_, _ = keychainRunner(exec.Command("/nonexistent/airlock-secrettest-probe"))
		return nil
	}

	if r := probe(); r == nil {
		t.Fatal("keychainRunner returned without a panic and no runner was installed; the guard of init is missing (Requirement 30.3)")
	} else if msg, ok := r.(string); !ok || !strings.Contains(msg, "installKeychainRunner") {
		t.Fatalf("keychainRunner panicked with %v, want a message that names installKeychainRunner", r)
	}

	t.Run("installed", func(t *testing.T) {
		spy := installKeychainRunner(t, secrettestRunnerAnswer("tsv-out\n"))
		if r := probe(); r != nil {
			t.Fatalf("keychainRunner panicked with %v after installKeychainRunner", r)
		}
		if spy.Count() != 1 {
			t.Fatalf("spy.Count() = %d, want 1", spy.Count())
		}
	})

	if r := probe(); r == nil {
		t.Fatal("keychainRunner returned without a panic after the test that installed a runner ended; the cleanup did not restore the guard")
	}

	t.Run("a nil answer function fails the call and is still recorded", func(t *testing.T) {
		spy := installKeychainRunner(t, nil)
		out, err := keychainRunner(exec.Command("/nonexistent/airlock-secrettest-probe"))
		if !errors.Is(err, errSecrettestNoAnswer) || out != nil {
			t.Fatalf("keychainRunner = %q, %v; want nil and errSecrettestNoAnswer", out, err)
		}
		if spy.Count() != 1 {
			t.Fatalf("spy.Count() = %d, want 1", spy.Count())
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// validSecretValue (Requirement 14.5)
// ---------------------------------------------------------------------------------------------------------------

// TestValidSecretValueEveryByte tries every byte value at the start, in the middle and at the end of a value. A byte
// below 0x20 and the byte 0x7f are refused, because they could end a header value and start a header line. Every
// other byte, including 0x20 and 0x80 and above, is allowed.
func TestValidSecretValueEveryByte(t *testing.T) {
	for b := 0; b < 256; b++ {
		c := string([]byte{byte(b)})
		want := b >= 0x20 && b != 0x7f
		for _, v := range []string{c + "ab", "a" + c + "b", "ab" + c} {
			if got := validSecretValue(v); got != want {
				t.Errorf("validSecretValue(%q) = %v, want %v", v, got, want)
			}
		}
	}
	if validSecretValue("") {
		t.Error(`validSecretValue("") = true, want false`)
	}
	if !validSecretValue("tsv-plain") {
		t.Error(`validSecretValue("tsv-plain") = false, want true`)
	}
}

// ---------------------------------------------------------------------------------------------------------------
// The cache (Requirements 14.1, 14.4, 14.5, I-3)
// ---------------------------------------------------------------------------------------------------------------

// TestSecretCacheReusesResolvedValue shows that a value that resolved is returned again without calling the resolver,
// and that each Credential_Reference has its own slot.
func TestSecretCacheReusesResolvedValue(t *testing.T) {
	const one, two = "env:AIRLOCK_SECRETTEST_ONE", "env:AIRLOCK_SECRETTEST_TWO"
	stub := newSecretStub(policy.Permit{})
	stub.Set(one, "tsv-value-one")
	stub.Set(two, "tsv-value-two")
	cache := newSecretCache(stub.Resolve)
	ctx := secrettestContext(t)

	for i := 0; i < 3; i++ {
		got, err := cache.get(ctx, one)
		if err != nil || got != "tsv-value-one" {
			t.Fatalf("get(%q) #%d = %q, %v; want %q", one, i+1, got, err, "tsv-value-one")
		}
	}
	if n := stub.CountFor(one); n != 1 {
		t.Fatalf("Secret_Func calls for %q = %d after three requests, want 1", one, n)
	}

	// The second reference is a different slot: it resolves once, and its value is not the first one.
	for i := 0; i < 2; i++ {
		got, err := cache.get(ctx, two)
		if err != nil || got != "tsv-value-two" {
			t.Fatalf("get(%q) #%d = %q, %v; want %q", two, i+1, got, err, "tsv-value-two")
		}
	}
	if n := stub.CountFor(two); n != 1 {
		t.Fatalf("Secret_Func calls for %q = %d after two requests, want 1", two, n)
	}

	// Control: the resolver now answers differently, and the cache still returns the first answer. The value
	// therefore came from the cache and not from a second call that happened to answer the same.
	stub.Set(one, "tsv-changed")
	if got, err := cache.get(ctx, one); err != nil || got != "tsv-value-one" {
		t.Fatalf("get(%q) after the resolver changed = %q, %v; want the cached %q", one, got, err, "tsv-value-one")
	}
	if n := stub.Count(); n != 2 {
		t.Fatalf("Secret_Func calls in all = %d, want 2 (one per reference)", n)
	}
}

// TestSecretCacheSharedReferenceResolvesOnce shows design decision I-3: two routes that name one
// Credential_Reference share one cache slot, so the resolver runs once for both. The control permit gives the two
// routes different references, and the resolver then runs once for each, so the single call above is caused by the
// shared reference and not by a cache that ignores the reference.
func TestSecretCacheSharedReferenceResolvesOnce(t *testing.T) {
	ctx := secrettestContext(t)

	shared := strings.ReplaceAll(testPermitTOML, testCredBearerCo, testCredModelCo)
	if shared == testPermitTOML {
		t.Fatalf("the test permit no longer holds %q; the fixture must be rebuilt", testCredBearerCo)
	}

	t.Run("two provider routes with one reference", func(t *testing.T) {
		e := newEgressTestConfig(t, mustPermit(t, shared))
		h := e.Concrete()
		if len(h.providers) != 2 {
			t.Fatalf("the permit holds %d provider routes, want 2", len(h.providers))
		}
		for _, p := range h.providers {
			if p.Credential != testCredModelCo {
				t.Fatalf("provider %q has credential %q, want the shared %q", p.Provider, p.Credential, testCredModelCo)
			}
			got, err := h.secrets.get(ctx, p.Credential)
			if want := testSecretValue(testCredModelCo); err != nil || got != want {
				t.Fatalf("get for provider %q = %q, %v; want %q", p.Provider, got, err, want)
			}
		}
		if n := e.Secrets.CountFor(testCredModelCo); n != 1 {
			t.Fatalf("Secret_Func calls for the shared reference = %d, want 1", n)
		}
	})

	t.Run("control: two provider routes with two references", func(t *testing.T) {
		e := newEgressTestConfig(t, testPermit(t))
		h := e.Concrete()
		refs := map[string]bool{}
		for _, p := range h.providers {
			refs[p.Credential] = true
			if _, err := h.secrets.get(ctx, p.Credential); err != nil {
				t.Fatalf("get for provider %q: %v", p.Provider, err)
			}
		}
		if len(refs) != 2 {
			t.Fatalf("the test permit holds %d distinct provider references, want 2", len(refs))
		}
		if n := e.Secrets.Count(); n != 2 {
			t.Fatalf("Secret_Func calls = %d, want 2 (%q)", n, e.Secrets.Calls())
		}
	})
}

// TestSecretCacheFailureIsRetried shows that an error from the resolver is never cached: every request after a
// failure calls the resolver again, the first success is cached, and the failure keeps its cause (Requirement 14.4).
func TestSecretCacheFailureIsRetried(t *testing.T) {
	const ref = "env:AIRLOCK_SECRETTEST_RETRY"
	boom := errors.New("tsv-boom")
	stub := newSecretStub(policy.Permit{})
	stub.SetErr(ref, boom)
	cache := newSecretCache(stub.Resolve)
	ctx := secrettestContext(t)

	for i := 0; i < 2; i++ {
		got, err := cache.get(ctx, ref)
		if got != "" || !errors.Is(err, boom) {
			t.Fatalf("get #%d = %q, %v; want an empty value and an error that wraps the resolver error", i+1, got, err)
		}
		if !strings.Contains(err.Error(), ref) {
			t.Fatalf("get #%d error %q does not name the reference", i+1, err)
		}
	}
	if n := stub.Count(); n != 2 {
		t.Fatalf("Secret_Func calls after two failures = %d, want 2: a failure was cached", n)
	}

	stub.Set(ref, "tsv-recovered")
	for i := 0; i < 2; i++ {
		got, err := cache.get(ctx, ref)
		if err != nil || got != "tsv-recovered" {
			t.Fatalf("get after recovery #%d = %q, %v; want %q", i+1, got, err, "tsv-recovered")
		}
	}
	if n := stub.Count(); n != 3 {
		t.Fatalf("Secret_Func calls in all = %d, want 3 (two failures, one success)", n)
	}
}

// TestSecretCacheRefusesBadValues shows that a value that is empty or holds a byte below 0x20 or the byte 0x7f is a
// failure: it is refused, never cached, and not named in the error (Requirements 14.2, 14.4, 14.5). The good rows
// are the controls: the cache accepts and keeps every other kind of value.
func TestSecretCacheRefusesBadValues(t *testing.T) {
	const ref = "env:AIRLOCK_SECRETTEST_VALUE"
	ctx := secrettestContext(t)

	bad := []struct{ name, value string }{
		{"empty", ""},
		{"newline inside", secrettestMarker + "\nb"},
		{"trailing newline", secrettestMarker + "\n"},
		{"carriage return", secrettestMarker + "\rb"},
		{"DEL", secrettestMarker + "\x7f"},
		{"NUL", secrettestMarker + "\x00b"},
		{"tab", secrettestMarker + "\tb"},
		{"0x1f", secrettestMarker + "\x1fb"},
		{"leading control byte", "\x01" + secrettestMarker},
	}
	for _, tc := range bad {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			stub := newSecretStub(policy.Permit{})
			stub.Set(ref, tc.value)
			cache := newSecretCache(stub.Resolve)

			for i := 0; i < 2; i++ {
				got, err := cache.get(ctx, ref)
				if got != "" || !errors.Is(err, errSecretValue) {
					t.Fatalf("get #%d = %q, %v; want an empty value and errSecretValue", i+1, got, err)
				}
				if strings.Contains(err.Error(), secrettestMarker) {
					t.Fatalf("get #%d error %q holds the refused value", i+1, err)
				}
			}
			if n := stub.Count(); n != 2 {
				t.Fatalf("Secret_Func calls after two refusals = %d, want 2: a refused value was cached", n)
			}

			// A refused value leaves nothing behind: the next good answer is returned and is the one that stays.
			stub.Set(ref, "tsv-good")
			for i := 0; i < 2; i++ {
				if got, err := cache.get(ctx, ref); err != nil || got != "tsv-good" {
					t.Fatalf("get after the resolver recovered #%d = %q, %v; want %q", i+1, got, err, "tsv-good")
				}
			}
			if n := stub.Count(); n != 3 {
				t.Fatalf("Secret_Func calls in all = %d, want 3", n)
			}
		})
	}

	good := []struct{ name, value string }{
		{"plain", "tsv-plain"},
		{"space", "tsv plain"},
		{"tilde 0x7e", "tsv~"},
		{"byte 0x80", "tsv\x80"},
		{"byte 0xff", "tsv\xff"},
		{"UTF-8", "tsv-caf\u00e9"},
	}
	for _, tc := range good {
		t.Run("accepted: "+tc.name, func(t *testing.T) {
			stub := newSecretStub(policy.Permit{})
			stub.Set(ref, tc.value)
			cache := newSecretCache(stub.Resolve)
			for i := 0; i < 2; i++ {
				if got, err := cache.get(ctx, ref); err != nil || got != tc.value {
					t.Fatalf("get #%d = %q, %v; want %q", i+1, got, err, tc.value)
				}
			}
			if n := stub.Count(); n != 1 {
				t.Fatalf("Secret_Func calls = %d, want 1", n)
			}
		})
	}
}

// TestSecretCacheEmptyReferenceCallsNothing shows that a route without a credential is a failure that reaches no
// resolver (Requirement 14.5), for a Config.Secret function and for Default_Secret_Func.
func TestSecretCacheEmptyReferenceCallsNothing(t *testing.T) {
	ctx := secrettestContext(t)

	stub := newSecretStub(policy.Permit{})
	got, err := newSecretCache(stub.Resolve).get(ctx, "")
	if got != "" || !errors.Is(err, errNoCredential) {
		t.Fatalf("get(\"\") = %q, %v; want an empty value and errNoCredential", got, err)
	}
	if n := stub.Count(); n != 0 {
		t.Fatalf("Secret_Func calls = %d, want 0", n)
	}

	spy := installKeychainRunner(t, nil)
	got, err = newSecretCache(nil).get(ctx, "")
	if got != "" || !errors.Is(err, errNoCredential) {
		t.Fatalf("default get(\"\") = %q, %v; want an empty value and errNoCredential", got, err)
	}
	if spy.Count() != 0 {
		t.Fatalf("keychain runner calls = %d, want 0", spy.Count())
	}
}

// TestSecretCacheContext covers the two ways that the request context limits a resolution: an ended context starts
// none, and a request that waits behind a slow resolution stops waiting when its own context ends.
func TestSecretCacheContext(t *testing.T) {
	const ref = "env:AIRLOCK_SECRETTEST_CTX"

	t.Run("an ended context resolves nothing", func(t *testing.T) {
		stub := newSecretStub(policy.Permit{})
		stub.Set(ref, "tsv-ctx")
		cache := newSecretCache(stub.Resolve)

		ended, cancel := context.WithCancel(secrettestContext(t))
		cancel()
		got, err := cache.get(ended, ref)
		if got != "" || !errors.Is(err, context.Canceled) {
			t.Fatalf("get with an ended context = %q, %v; want an empty value and context.Canceled", got, err)
		}
		if n := stub.Count(); n != 0 {
			t.Fatalf("Secret_Func calls = %d, want 0", n)
		}

		// Control: the same cache resolves for a live context.
		if got, err := cache.get(secrettestContext(t), ref); err != nil || got != "tsv-ctx" {
			t.Fatalf("get with a live context = %q, %v; want %q", got, err, "tsv-ctx")
		}
	})

	t.Run("a waiter stops waiting when its context ends", func(t *testing.T) {
		stub := newSecretStub(policy.Permit{})
		cache := newSecretCache(stub.Resolve)
		ctx := secrettestContext(t)

		started := make(chan struct{})
		release := make(chan struct{})
		var startOnce, releaseOnce sync.Once
		closeRelease := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(closeRelease)
		stub.SetFunc(func(string) (string, error) {
			startOnce.Do(func() { close(started) })
			select {
			case <-release:
			case <-time.After(30 * time.Second):
			}
			return "tsv-slow", nil
		})

		first := make(chan secrettestResult, 1)
		go func() {
			v, err := cache.get(ctx, ref)
			first <- secrettestResult{v, err}
		}()
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("the first resolution did not start within 5s")
		}

		waiterCtx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		second := make(chan secrettestResult, 1)
		go func() {
			v, err := cache.get(waiterCtx, ref)
			second <- secrettestResult{v, err}
		}()
		select {
		case r := <-second:
			if r.value != "" || !errors.Is(r.err, context.DeadlineExceeded) {
				t.Fatalf("the waiter got %q, %v; want an empty value and context.DeadlineExceeded", r.value, r.err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("a request behind a slow resolution did not stop waiting when its context ended")
		}
		if n := stub.Count(); n != 1 {
			t.Fatalf("Secret_Func calls = %d, want 1: the waiter must not resolve", n)
		}

		closeRelease()
		select {
		case r := <-first:
			if r.err != nil || r.value != "tsv-slow" {
				t.Fatalf("the first request got %q, %v; want %q", r.value, r.err, "tsv-slow")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the first resolution did not finish within 5s of its release")
		}
		if got, err := cache.get(ctx, ref); err != nil || got != "tsv-slow" {
			t.Fatalf("get after the resolution = %q, %v; want the cached %q", got, err, "tsv-slow")
		}
		if n := stub.Count(); n != 1 {
			t.Fatalf("Secret_Func calls in all = %d, want 1", n)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// Config.Secret nil selects Default_Secret_Func (Requirement 2.6)
// ---------------------------------------------------------------------------------------------------------------

func TestSecretNilConfigSecretSelectsDefaultResolver(t *testing.T) {
	const name = "AIRLOCK_SECRETTEST_NILCFG"
	const envRefText, keychainRefText = "env:" + name, "keychain:airlock-secrettest-nilcfg"
	ctx := secrettestContext(t)

	t.Run("a nil Secret reads the environment and the keychain through the default", func(t *testing.T) {
		t.Setenv(name, "tsv-from-environment")
		spy := installKeychainRunner(t, secrettestRunnerAnswer("tsv-from-keychain\n"))
		e := newEgressTestConfig(t, testPermit(t), withConfig(func(c *Config) { c.Secret = nil }))
		h := e.Concrete()

		if got, err := h.secrets.get(ctx, envRefText); err != nil || got != "tsv-from-environment" {
			t.Fatalf("get(%q) = %q, %v; want the environment value", envRefText, got, err)
		}
		if spy.Count() != 0 {
			t.Fatalf("keychain runner calls after an env: reference = %d, want 0", spy.Count())
		}
		if got, err := h.secrets.get(ctx, keychainRefText); err != nil || got != "tsv-from-keychain" {
			t.Fatalf("get(%q) = %q, %v; want the keychain value without its newline", keychainRefText, got, err)
		}
		if spy.Count() != 1 {
			t.Fatalf("keychain runner calls after a keychain: reference = %d, want 1", spy.Count())
		}
		if n := e.Secrets.Count(); n != 0 {
			t.Fatalf("the test stub was called %d times although Config.Secret is nil", n)
		}
	})

	t.Run("the zero Config selects the default too", func(t *testing.T) {
		t.Setenv(name, "tsv-from-environment")
		got, err := newHandler(Config{}).secrets.get(ctx, envRefText)
		if err != nil || got != "tsv-from-environment" {
			t.Fatalf("get(%q) = %q, %v; want the environment value", envRefText, got, err)
		}
	})

	t.Run("control: a Config.Secret function replaces the default", func(t *testing.T) {
		t.Setenv(name, "tsv-from-environment")
		spy := installKeychainRunner(t, secrettestRunnerAnswer("tsv-from-keychain\n"))
		e := newEgressTestConfig(t, testPermit(t))
		e.Secrets.Set(envRefText, "tsv-from-stub")
		h := e.Concrete()

		if got, err := h.secrets.get(ctx, envRefText); err != nil || got != "tsv-from-stub" {
			t.Fatalf("get(%q) = %q, %v; want the stub value and not the environment value", envRefText, got, err)
		}
		// The stub has no answer for the keychain reference, and the keychain is not asked in its place.
		if got, err := h.secrets.get(ctx, keychainRefText); got != "" || !errors.Is(err, errSecretNotStubbed) {
			t.Fatalf("get(%q) = %q, %v; want errSecretNotStubbed", keychainRefText, got, err)
		}
		if spy.Count() != 0 {
			t.Fatalf("keychain runner calls = %d, want 0", spy.Count())
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// Default_Secret_Func: env: references (Requirement 14.6)
// ---------------------------------------------------------------------------------------------------------------

func TestDefaultSecretEnvironment(t *testing.T) {
	const name = "AIRLOCK_SECRETTEST_ENV"
	const ref = "env:" + name
	spy := installKeychainRunner(t, nil)
	ctx := secrettestContext(t)

	// unset removes a variable for the length of the test. t.Setenv first, so that its cleanup restores the state
	// that the process had before.
	unset := func(t *testing.T, n string) {
		t.Helper()
		t.Setenv(n, "tsv-restored-by-cleanup")
		if err := os.Unsetenv(n); err != nil {
			t.Fatal(err)
		}
	}

	tests := []struct {
		name    string
		setup   func(t *testing.T)
		want    string
		wantErr error
	}{
		{"set", func(t *testing.T) { t.Setenv(name, "tsv-env-value") }, "tsv-env-value", nil},
		{"the value is returned unchanged", func(t *testing.T) { t.Setenv(name, " tsv env value\n") }, " tsv env value\n", nil},
		{"unset", func(t *testing.T) { unset(t, name) }, "", errSecretUnset},
		{"empty", func(t *testing.T) { t.Setenv(name, "") }, "", errSecretUnset},
		{"only the name without the AIRLOCK_ prefix is set", func(t *testing.T) {
			unset(t, name)
			t.Setenv("SECRETTEST_ENV", "tsv-unprefixed")
		}, "", errSecretUnset},
		{"only another AIRLOCK variable is set", func(t *testing.T) {
			unset(t, name)
			t.Setenv(name+"_OTHER", "tsv-other")
		}, "", errSecretUnset},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t)
			got, err := defaultSecret(ctx, ref)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) || got != "" {
					t.Fatalf("defaultSecret(%q) = %q, %v; want an empty value and %v", ref, got, err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("defaultSecret(%q) = %q, %v; want %q", ref, got, err, tc.want)
			}
		})
	}
	if spy.Count() != 0 {
		t.Fatalf("keychain runner calls = %d, want 0: an env: reference must not start the keychain tool", spy.Count())
	}

	t.Run("through the cache: reused although the variable changes", func(t *testing.T) {
		t.Setenv(name, "tsv-first")
		cache := newSecretCache(nil)
		if got, err := cache.get(ctx, ref); err != nil || got != "tsv-first" {
			t.Fatalf("get = %q, %v; want %q", got, err, "tsv-first")
		}
		t.Setenv(name, "tsv-second")
		if got, err := cache.get(ctx, ref); err != nil || got != "tsv-first" {
			t.Fatalf("get after the variable changed = %q, %v; want the cached %q", got, err, "tsv-first")
		}
	})

	t.Run("through the cache: an unset variable is retried", func(t *testing.T) {
		unset(t, name)
		cache := newSecretCache(nil)
		if got, err := cache.get(ctx, ref); got != "" || !errors.Is(err, errSecretUnset) {
			t.Fatalf("get with the variable unset = %q, %v; want errSecretUnset", got, err)
		}
		t.Setenv(name, "tsv-now-set")
		if got, err := cache.get(ctx, ref); err != nil || got != "tsv-now-set" {
			t.Fatalf("get after the variable was set = %q, %v; want %q", got, err, "tsv-now-set")
		}
	})

	t.Run("through the cache: a value with a control byte is refused", func(t *testing.T) {
		t.Setenv(name, secrettestMarker+"\n")
		got, err := newSecretCache(nil).get(ctx, ref)
		if got != "" || !errors.Is(err, errSecretValue) {
			t.Fatalf("get = %q, %v; want errSecretValue", got, err)
		}
		if strings.Contains(err.Error(), secrettestMarker) {
			t.Fatalf("error %q holds the refused value", err)
		}
	})
}

// ---------------------------------------------------------------------------------------------------------------
// Default_Secret_Func: keychain: references (Requirements 14.7, 14.9, 30.4)
// ---------------------------------------------------------------------------------------------------------------

// secrettestCheckSecurityCmd fails t unless cmd is the command of Requirements 14.7 and 14.9 for the name x of
// keychain:airlock-<x>, built and not started. The path is written out here and not read from secret.go, so that a
// slip in the constant is not repeated in the test.
func secrettestCheckSecurityCmd(t testing.TB, cmd *exec.Cmd, x string) {
	t.Helper()
	if cmd == nil {
		t.Fatal("no command")
		return
	}
	const tool = "/usr/bin/security"
	if cmd.Path != tool {
		t.Errorf("cmd.Path = %q, want %q (an absolute path, never a search of PATH)", cmd.Path, tool)
	}
	wantArgs := []string{tool, "find-generic-password", "-s", "airlock-" + x, "-w"}
	if !slices.Equal(cmd.Args, wantArgs) {
		t.Errorf("cmd.Args = %q, want %q", cmd.Args, wantArgs)
	}
	if cmd.Err != nil {
		t.Errorf("cmd.Err = %v, want nil", cmd.Err)
	}
	if cmd.Cancel == nil {
		t.Error("cmd.Cancel is nil: the command is not bound to the request context (exec.CommandContext)")
	}
	if cmd.Env == nil {
		t.Error("cmd.Env is nil, which means the command inherits the whole host environment")
	}
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, "AIRLOCK_") {
			name, _, _ := strings.Cut(kv, "=")
			t.Errorf("cmd.Env holds %s; no AIRLOCK_ variable may reach the keychain tool (Requirement 14.9)", name)
		}
	}
	if cmd.Dir != "" || cmd.Stdin != nil || cmd.Stdout != nil || cmd.Stderr != nil {
		t.Errorf("cmd has Dir %q, Stdin %v, Stdout %v, Stderr %v; want none of them set so that Output captures both streams",
			cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr)
	}
	if cmd.Process != nil {
		t.Error("cmd.Process is set: the command was started")
	}
}

// TestBuildSecurityCmd checks the command line without starting it (Requirement 30.4).
func TestBuildSecurityCmd(t *testing.T) {
	ctx := secrettestContext(t)
	for _, x := range []string{"api-key", "a", "0-9--z", strings.Repeat("a", 64)} {
		t.Run(x, func(t *testing.T) {
			secrettestCheckSecurityCmd(t, buildSecurityCmd(ctx, x), x)
		})
	}

	// Cancel is how the test sees that a command is bound to a context: exec.CommandContext sets it and exec.Command
	// leaves it nil. This control shows that the check can tell the two apart. Neither command is started.
	t.Run("control: a plain command has no Cancel", func(t *testing.T) {
		if cmd := exec.Command("/nonexistent/airlock-secrettest-probe"); cmd.Cancel != nil {
			t.Fatal("exec.Command set Cancel; the context check above proves nothing")
		}
	})
}

// TestBuildSecurityCmdEnvironment plants AIRLOCK_ variables, among them the three that isolateEnv sets, and shows that
// none of them is in the command's environment while every other variable is (Requirement 14.9).
func TestBuildSecurityCmdEnvironment(t *testing.T) {
	isolateEnv(t)
	t.Setenv("AIRLOCK_SECRETTEST_LEAK", "tsv-planted")
	t.Setenv("SECRETTEST_KEEP", "tsv-keep")
	t.Setenv("NOT_AIRLOCK_SECRETTEST", "tsv-keep-too")

	cmd := buildSecurityCmd(secrettestContext(t), "api-key")

	var want []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "AIRLOCK_") {
			want = append(want, kv)
		}
	}
	if !slices.Equal(cmd.Env, want) {
		t.Errorf("cmd.Env = %d entries, want the %d entries of the host environment without AIRLOCK_ variables", len(cmd.Env), len(want))
	}
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, "AIRLOCK_") {
			t.Errorf("cmd.Env holds %q", strings.SplitN(kv, "=", 2)[0])
		}
	}
	// Control: the filter keeps what it should keep, so an empty environment would not pass.
	for _, kv := range []string{"SECRETTEST_KEEP=tsv-keep", "NOT_AIRLOCK_SECRETTEST=tsv-keep-too"} {
		if !slices.Contains(cmd.Env, kv) {
			t.Errorf("cmd.Env lost %q", strings.SplitN(kv, "=", 2)[0])
		}
	}
	if !slices.ContainsFunc(os.Environ(), func(kv string) bool { return strings.HasPrefix(kv, "AIRLOCK_SECRETTEST_LEAK=") }) {
		t.Fatal("the planted variable is not in the host environment; the test proves nothing")
	}
}

func TestEnvironWithoutAirlock(t *testing.T) {
	tests := []struct {
		name string
		env  []string
		want []string
	}{
		{"nil", nil, nil},
		{"empty", []string{}, nil},
		{"only AIRLOCK variables", []string{"AIRLOCK_A=1", "AIRLOCK_B="}, nil},
		{"the bare prefix", []string{"AIRLOCK_=1"}, nil},
		{"others keep their order", []string{"B=2", "AIRLOCK_A=1", "A=1"}, []string{"B=2", "A=1"}},
		{"a prefix and not a substring", []string{"NOT_AIRLOCK_A=1", "XAIRLOCK_B=1"}, []string{"NOT_AIRLOCK_A=1", "XAIRLOCK_B=1"}},
		{"case sensitive", []string{"airlock_a=1", "Airlock_B=1"}, []string{"airlock_a=1", "Airlock_B=1"}},
		{"no underscore", []string{"AIRLOCK=1"}, []string{"AIRLOCK=1"}},
		{"in the value only", []string{"X=AIRLOCK_A"}, []string{"X=AIRLOCK_A"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := environWithoutAirlock(tc.env)
			// A nil result would mean "inherit everything" to exec, so it must be an empty slice and never nil.
			if got == nil {
				t.Fatal("environWithoutAirlock returned nil")
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("environWithoutAirlock(%q) = %q, want %q", tc.env, got, tc.want)
			}
		})
	}
}

// TestDefaultSecretKeychainCommand shows that Default_Secret_Func builds the command for the name in the reference,
// hands it to the runner, and starts nothing itself.
func TestDefaultSecretKeychainCommand(t *testing.T) {
	ctx := secrettestContext(t)
	tests := []struct{ name, x string }{
		{"typical", "api-key"},
		{"one character", "a"},
		{"digits and dashes", "0-9--z"},
		{"the longest name", strings.Repeat("a", 64)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spy := installKeychainRunner(t, secrettestRunnerAnswer("tsv-keychain\n"))
			got, err := defaultSecret(ctx, "keychain:airlock-"+tc.x)
			if err != nil || got != "tsv-keychain" {
				t.Fatalf("defaultSecret = %q, %v; want %q", got, err, "tsv-keychain")
			}
			if spy.Count() != 1 {
				t.Fatalf("keychain runner calls = %d, want 1", spy.Count())
			}
			secrettestCheckSecurityCmd(t, spy.Cmds()[0], tc.x)
		})
	}
}

// TestDefaultSecretKeychainOutput shows that exactly one trailing newline is removed from the tool's output, and that
// the cache then judges the result like any other value.
func TestDefaultSecretKeychainOutput(t *testing.T) {
	const ref = "keychain:airlock-secrettest-output"
	ctx := secrettestContext(t)

	tests := []struct {
		name     string
		out      string
		want     string // what Default_Secret_Func returns
		cacheErr error  // what the cache makes of it
	}{
		{"one trailing newline is removed", "v\n", "v", nil},
		{"only one newline is removed", "v\n\n", "v\n", errSecretValue},
		{"no newline", "v", "v", nil},
		{"a carriage return stays", "v\r\n", "v\r", errSecretValue},
		{"an inner newline stays", "a\nb\n", "a\nb", errSecretValue},
		{"a newline alone", "\n", "", errSecretValue},
		{"no output", "", "", errSecretValue},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			installKeychainRunner(t, secrettestRunnerAnswer(tc.out))
			if got, err := defaultSecret(ctx, ref); err != nil || got != tc.want {
				t.Fatalf("defaultSecret = %q, %v; want %q", got, err, tc.want)
			}
			got, err := newSecretCache(nil).get(ctx, ref)
			if tc.cacheErr != nil {
				if got != "" || !errors.Is(err, tc.cacheErr) {
					t.Fatalf("cache.get = %q, %v; want an empty value and %v", got, err, tc.cacheErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("cache.get = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestDefaultSecretKeychainFailure shows that a runner error is an error, that the output of a failed run is not
// returned or named, and that the failure is not cached (Requirement 14.7).
func TestDefaultSecretKeychainFailure(t *testing.T) {
	const ref = "keychain:airlock-secrettest-failure"
	ctx := secrettestContext(t)
	exit := errors.New("tsv-exit status 44")
	spy := installKeychainRunner(t, func(*exec.Cmd) ([]byte, error) {
		return []byte(secrettestMarker + "\n"), exit
	})

	got, err := defaultSecret(ctx, ref)
	if got != "" || !errors.Is(err, exit) {
		t.Fatalf("defaultSecret = %q, %v; want an empty value and an error that wraps the runner error", got, err)
	}
	if strings.Contains(err.Error(), secrettestMarker) {
		t.Fatalf("error %q holds the output of the failed run", err)
	}

	cache := newSecretCache(nil)
	for i := 0; i < 2; i++ {
		if got, err := cache.get(ctx, ref); got != "" || !errors.Is(err, exit) {
			t.Fatalf("cache.get #%d = %q, %v; want an empty value and the runner error", i+1, got, err)
		}
	}
	if n := spy.Count(); n != 3 {
		t.Fatalf("keychain runner calls = %d, want 3 (one direct, two through the cache): a failure was cached", n)
	}
}

// TestDefaultSecretKeychainRunnerSemantics runs the production runner on harmless stand-in commands, through the
// real Default_Secret_Func: the standard output is the secret, the standard error is not, and a non-zero exit is an
// error whose output is dropped. The command that buildSecurityCmd built is recorded and never started.
func TestDefaultSecretKeychainRunnerSemantics(t *testing.T) {
	const ref = "keychain:airlock-secrettest-semantics"
	ctx := secrettestContext(t)

	tests := []struct {
		name     string
		stand    func() *exec.Cmd
		want     string
		wantExit int // -1: no error expected
	}{
		{"standard output is the secret", func() *exec.Cmd { return exec.Command("/bin/echo", "tsv-out") }, "tsv-out", -1},
		{"standard error is not part of it", func() *exec.Cmd {
			return exec.Command("/bin/sh", "-c", "echo tsv-out; echo "+secrettestMarker+" >&2")
		}, "tsv-out", -1},
		{"a non-zero exit is an error", func() *exec.Cmd {
			return exec.Command("/bin/sh", "-c", "echo "+secrettestMarker+"; exit 44")
		}, "", 44},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spy := installKeychainRunner(t, func(*exec.Cmd) ([]byte, error) {
				return secrettestProductionRunner(tc.stand())
			})
			got, err := defaultSecret(ctx, ref)
			if tc.wantExit < 0 {
				if err != nil || got != tc.want {
					t.Fatalf("defaultSecret = %q, %v; want %q", got, err, tc.want)
				}
			} else {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) || exitErr.ExitCode() != tc.wantExit || got != "" {
					t.Fatalf("defaultSecret = %q, %v; want an empty value and an exit error with code %d", got, err, tc.wantExit)
				}
				if err != nil && strings.Contains(err.Error(), secrettestMarker) {
					t.Fatalf("error %q holds the output of the failed run", err)
				}
			}
			if spy.Count() != 1 {
				t.Fatalf("keychain runner calls = %d, want 1", spy.Count())
			}
			secrettestCheckSecurityCmd(t, spy.Cmds()[0], "secrettest-semantics")
		})
	}
}

// ---------------------------------------------------------------------------------------------------------------
// Malformed references (Requirement 14.8)
// ---------------------------------------------------------------------------------------------------------------

// TestDefaultSecretMalformedReference shows that a string that is not a Credential_Reference is an error before the
// environment is read and before a process is started. Most rows plant the environment variable that a lax parse of
// the string would read (the text with its stray character trimmed, or with a case or length rule ignored). A result
// of tsv-planted would show that the variable was read. TestDefaultSecretWellFormedReference holds the matching
// controls, in which the same kind of variable is read.
func TestDefaultSecretMalformedReference(t *testing.T) {
	ctx := secrettestContext(t)
	spy := installKeychainRunner(t, nil)

	tests := []struct {
		name    string
		ref     string
		planted string // the variable that a lax parse would read; empty when the row has none
	}{
		{"empty", "", ""},
		{"no scheme", "AIRLOCK_SECRETTEST_BAD", "AIRLOCK_SECRETTEST_BAD"},
		{"unknown scheme", "file:/etc/passwd", ""},
		{"a URL", "https://example.test/x", ""},

		{"env: with no name", "env:", ""},
		{"env: with the bare prefix", "env:AIRLOCK_", "AIRLOCK_"},
		{"env: without the AIRLOCK_ prefix", "env:SECRETTEST_BAD", "SECRETTEST_BAD"},
		{"env: with another prefix", "env:HOME", "HOME"},
		{"env: lower case name", "env:AIRLOCK_secrettest_bad", "AIRLOCK_secrettest_bad"},
		{"env: dash in the name", "env:AIRLOCK_SECRETTEST-BAD", "AIRLOCK_SECRETTEST-BAD"},
		{"env: trailing newline", "env:AIRLOCK_SECRETTEST_NL\n", "AIRLOCK_SECRETTEST_NL"},
		{"env: trailing space", "env:AIRLOCK_SECRETTEST_SP ", "AIRLOCK_SECRETTEST_SP"},
		{"env: leading space", " env:AIRLOCK_SECRETTEST_LEAD", "AIRLOCK_SECRETTEST_LEAD"},
		{"env: upper case scheme", "ENV:AIRLOCK_SECRETTEST_UP", "AIRLOCK_SECRETTEST_UP"},
		{"env: a stray prefix", "xenv:AIRLOCK_SECRETTEST_PRE", "AIRLOCK_SECRETTEST_PRE"},
		{"env: 65 characters after AIRLOCK_", "env:AIRLOCK_" + strings.Repeat("A", 65), "AIRLOCK_" + strings.Repeat("A", 65)},

		{"keychain: with no name", "keychain:", ""},
		{"keychain: with the bare prefix", "keychain:airlock-", ""},
		{"keychain: without the airlock- prefix", "keychain:secrettest", ""},
		{"keychain: upper case name", "keychain:airlock-UPPER", ""},
		{"keychain: underscore in the name", "keychain:airlock-a_b", ""},
		{"keychain: space in the name", "keychain:airlock-a b", ""},
		{"keychain: option injection", "keychain:airlock-a -w", ""},
		{"keychain: trailing newline", "keychain:airlock-a\n", ""},
		{"keychain: leading space", " keychain:airlock-a", ""},
		{"keychain: a stray prefix", "xkeychain:airlock-a", ""},
		{"keychain: upper case scheme", "KEYCHAIN:airlock-a", ""},
		{"keychain: 65 characters", "keychain:airlock-" + strings.Repeat("a", 65), ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.planted != "" {
				t.Setenv(tc.planted, "tsv-planted")
			}
			got, err := defaultSecret(ctx, tc.ref)
			if got != "" || !errors.Is(err, errCredentialRef) {
				t.Fatalf("defaultSecret(%q) = %q, %v; want an empty value and errCredentialRef", tc.ref, got, err)
			}
			got, err = newSecretCache(nil).get(ctx, tc.ref)
			if tc.ref == "" {
				// An empty reference is a different failure: a route without a credential (Requirement 14.5).
				if got != "" || !errors.Is(err, errNoCredential) {
					t.Fatalf("cache.get(%q) = %q, %v; want errNoCredential", tc.ref, got, err)
				}
				return
			}
			if got != "" || !errors.Is(err, errCredentialRef) {
				t.Fatalf("cache.get(%q) = %q, %v; want an empty value and errCredentialRef", tc.ref, got, err)
			}
		})
	}
	if spy.Count() != 0 {
		t.Fatalf("keychain runner calls = %d, want 0: a malformed reference must start no process", spy.Count())
	}
}

// TestDefaultSecretWellFormedReference holds the controls of TestDefaultSecretMalformedReference: references at the
// edges of the grammar are accepted, and a variable of the same kind that the malformed rows plant is read.
func TestDefaultSecretWellFormedReference(t *testing.T) {
	ctx := secrettestContext(t)

	envTests := []struct{ name, variable string }{
		{"one character", "AIRLOCK_A"},
		{"digits and underscores", "AIRLOCK_SECRETTEST_0_9"},
		{"the longest name", "AIRLOCK_" + strings.Repeat("A", 64)},
	}
	for _, tc := range envTests {
		t.Run("env: "+tc.name, func(t *testing.T) {
			spy := installKeychainRunner(t, nil)
			t.Setenv(tc.variable, "tsv-planted")
			got, err := defaultSecret(ctx, "env:"+tc.variable)
			if err != nil || got != "tsv-planted" {
				t.Fatalf("defaultSecret = %q, %v; want %q", got, err, "tsv-planted")
			}
			if spy.Count() != 0 {
				t.Fatalf("keychain runner calls = %d, want 0", spy.Count())
			}
		})
	}

	keychainTests := []struct{ name, x string }{
		{"one character", "a"},
		{"digits and dashes", "0-9--z"},
		{"the longest name", strings.Repeat("a", 64)},
	}
	for _, tc := range keychainTests {
		t.Run("keychain: "+tc.name, func(t *testing.T) {
			spy := installKeychainRunner(t, secrettestRunnerAnswer("tsv-keychain\n"))
			got, err := defaultSecret(ctx, "keychain:airlock-"+tc.x)
			if err != nil || got != "tsv-keychain" {
				t.Fatalf("defaultSecret = %q, %v; want %q", got, err, "tsv-keychain")
			}
			if spy.Count() != 1 {
				t.Fatalf("keychain runner calls = %d, want 1", spy.Count())
			}
		})
	}
}
