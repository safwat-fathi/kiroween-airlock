package egress

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

// This file holds secret resolution (Requirement 14): the shared secret cache that Factotum and the MCP gateway
// both use, and Default_Secret_Func, the production resolver that reads the host environment and the macOS Keychain.
//
// A secret lives in memory only. It is never written to a file, an Event, a log or a response to the guest. The
// caller of secretCache.get turns every failure into 502 plus a Deny_Event that names the Credential_Reference and
// carries no error text (Requirement 14.5), so nothing here puts a secret into an error message either.

// securityTool is the Keychain_Tool. It is started by this absolute path and never found through PATH
// (Requirements 14.7, 29.3). Only this file names it.
const securityTool = "/usr/bin/security"

// airlockEnvPrefix starts the name of every environment variable that airlock itself reads as a secret source or
// as configuration. No such variable reaches the Keychain_Tool (Requirement 14.9).
const airlockEnvPrefix = "AIRLOCK_"

var (
	// errNoCredential is returned for an empty Credential_Reference: a route without a credential cannot be served
	// with one (Requirement 14.5).
	errNoCredential = errors.New("egress: route has no credential reference")

	// errSecretValue is returned when the resolver succeeds but its value is empty or holds a control byte. Such a
	// value could inject a header line, so it counts as a failure (Requirement 14.5, A-8).
	errSecretValue = errors.New("egress: resolved secret is empty or holds a control byte")

	// errCredentialRef is returned by Default_Secret_Func for a string that is not a Credential_Reference
	// (Requirement 14.8).
	errCredentialRef = errors.New("egress: not a credential reference")

	// errSecretUnset is returned by Default_Secret_Func for an environment variable that is unset or empty
	// (Requirement 14.6).
	errSecretUnset = errors.New("egress: environment variable is unset or empty")
)

var (
	// keychainRef matches keychain:airlock-<x>; the one group is <x> (Requirement 14.7).
	keychainRef = regexp.MustCompile(`\Akeychain:airlock-([a-z0-9-]{1,64})\z`)

	// envRef matches env:AIRLOCK_<X>; the one group is the whole variable name, AIRLOCK_<X> (Requirement 14.6).
	envRef = regexp.MustCompile(`\Aenv:(AIRLOCK_[A-Z0-9_]{1,64})\z`)
)

// keychainRunner runs the command that buildSecurityCmd built and returns its standard output. Only _test.go files
// assign it, so that no test starts the real Keychain_Tool (Requirement 30.3). Production code reads it at the moment
// it runs the command.
var keychainRunner = func(cmd *exec.Cmd) ([]byte, error) {
	return cmd.Output()
}

// secretResolver turns a Credential_Reference into a secret. ctx is the context of the request that needs the
// secret.
type secretResolver func(ctx context.Context, ref string) (string, error)

// secretCache is the secret cache that every Factotum and MCP request shares, keyed by Credential_Reference
// (design decision I-3): two routes that share one reference share one cache slot and resolve once. The outer mutex
// guards only the map, so a slow resolution for one reference never blocks another.
type secretCache struct {
	resolve secretResolver

	mu    sync.Mutex
	slots map[string]*secretSlot
}

// secretSlot is the cache entry of one Credential_Reference. value and ready are read and written only by the
// goroutine that holds lock.
//
// lock is a one-place semaphore and not a sync.Mutex, so that a request that waits behind a slow resolution (a
// Keychain prompt, for instance) gives up when its own context ends. A mutex would hold that request past the
// MCP_Call_Timeout of Requirement 21.7.
type secretSlot struct {
	lock  chan struct{}
	value string
	ready bool
}

// newSecretCache returns an empty cache that resolves through secret. A nil secret selects Default_Secret_Func
// (Requirement 2.6). A non-nil secret does not take a context, so it runs to the end once it has started.
func newSecretCache(secret func(ref string) (string, error)) *secretCache {
	resolve := secretResolver(defaultSecret)
	if secret != nil {
		resolve = func(_ context.Context, ref string) (string, error) {
			return secret(ref)
		}
	}
	return &secretCache{resolve: resolve, slots: make(map[string]*secretSlot)}
}

// slot returns the slot of ref, creating it on first use.
func (c *secretCache) slot(ref string) *secretSlot {
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.slots[ref]
	if !ok {
		s = &secretSlot{lock: make(chan struct{}, 1)}
		c.slots[ref] = s
	}
	return s
}

// get returns the secret for the Credential_Reference ref (Requirements 14.1 to 14.5).
//
//   - A cached secret is returned without calling the resolver.
//   - Otherwise the resolver is called. Requests that arrive for the same reference while one call runs wait for it
//     and then use its value, so a reference that resolves is resolved once (Requirement 14.3).
//   - A failure is never cached: an error, an empty value, and a value that holds a byte below 0x20 or the byte
//     0x7f each leave the slot empty, so the next request calls the resolver again (Requirements 14.4, 14.5).
//     A request that waited behind a failed call calls the resolver itself.
//   - An empty ref is a failure and calls nothing (Requirement 14.5).
//   - A request whose ctx has ended returns the context error. It does not start a resolution, and it stops
//     waiting for one that another request runs.
//
// An error that has a cause wraps it with %w. The error text never holds the secret, but the text of an error from
// a Config.Secret function is not controlled here, so a caller must not copy it to an Event or a response; it
// reports the reference instead (Requirement 14.5).
func (c *secretCache) get(ctx context.Context, ref string) (string, error) {
	if ref == "" {
		return "", errNoCredential
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("egress: resolve credential: %w", err)
	}

	s := c.slot(ref)
	select {
	case s.lock <- struct{}{}:
	case <-ctx.Done():
		return "", fmt.Errorf("egress: wait for credential: %w", ctx.Err())
	}
	defer func() { <-s.lock }()

	if s.ready {
		return s.value, nil
	}
	// The wait may have ended at the same moment as the context. Do not start a resolution for a request that is
	// already gone.
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("egress: resolve credential: %w", err)
	}

	value, err := c.resolve(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("egress: resolve credential %q: %w", ref, err)
	}
	if !validSecretValue(value) {
		return "", fmt.Errorf("egress: resolve credential %q: %w", ref, errSecretValue)
	}
	s.value, s.ready = value, true
	return value, nil
}

// validSecretValue reports whether v may be used as a secret: it is not empty and holds no byte below 0x20 and no
// 0x7f. A byte of either kind could end the header value and start a new header line (Requirement 14.5). Bytes of
// 0x80 and above are allowed.
func validSecretValue(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if b := v[i]; b < 0x20 || b == 0x7f {
			return false
		}
	}
	return true
}

// defaultSecret is Default_Secret_Func (Requirements 14.6 to 14.9). It is the resolver that a nil Config.Secret
// selects.
//
//   - env:AIRLOCK_<X> returns the value of the host environment variable AIRLOCK_<X>, or an error when the variable
//     is unset or empty.
//   - keychain:airlock-<x> runs the Keychain_Tool, with the context of the request, and returns its output without
//     one trailing newline, or an error when the exit status is not 0.
//   - Any other string is an error, returned before the environment is read and before a process starts.
//
// It does not check the value it returns; secretCache.get does that for every resolver.
func defaultSecret(ctx context.Context, ref string) (string, error) {
	if m := envRef.FindStringSubmatch(ref); m != nil {
		value := os.Getenv(m[1])
		if value == "" {
			return "", fmt.Errorf("egress: %s: %w", m[1], errSecretUnset)
		}
		return value, nil
	}
	if m := keychainRef.FindStringSubmatch(ref); m != nil {
		out, err := keychainRunner(buildSecurityCmd(ctx, m[1]))
		if err != nil {
			return "", fmt.Errorf("egress: keychain item airlock-%s: %w", m[1], err)
		}
		return strings.TrimSuffix(string(out), "\n"), nil
	}
	return "", fmt.Errorf("egress: %q: %w", ref, errCredentialRef)
}

// buildSecurityCmd builds, and does not start, the command that reads one Keychain item (Requirements 14.7, 14.9):
//
//	/usr/bin/security find-generic-password -s airlock-<x> -w
//
// x is the <x> of keychain:airlock-<x>, without the "airlock-" prefix. The caller has already matched it against
// [a-z0-9-]{1,64}. The command is bound to ctx, so it is killed when the request ends. Its environment is the host
// environment without any variable whose name begins with AIRLOCK_.
func buildSecurityCmd(ctx context.Context, x string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, securityTool, "find-generic-password", "-s", "airlock-"+x, "-w")
	cmd.Env = environWithoutAirlock(os.Environ())
	return cmd
}

// environWithoutAirlock returns env without the entries whose name begins with AIRLOCK_. The result is never nil,
// even when nothing is left: a nil Cmd.Env means "inherit the whole environment", which would hand every AIRLOCK_*
// variable to the child.
func environWithoutAirlock(env []string) []string {
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if !strings.HasPrefix(kv, airlockEnvPrefix) {
			out = append(out, kv)
		}
	}
	return out
}
