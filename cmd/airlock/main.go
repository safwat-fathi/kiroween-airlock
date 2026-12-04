// Command airlock runs package installs and AI coding agents inside a capability-confined macOS microVM.
package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

var guestEnvNameRE = regexp.MustCompile(`\A[A-Z][A-Z0-9_]*\z`)

var blockedGuestEnv = map[string]struct{}{
	"PATH":                {},
	"HOME":                {},
	"TMPDIR":              {},
	"PWD":                 {},
	"TERM":                {},
	"SHELL":               {},
	"USER":                {},
	"IFS":                 {},
	"NODE_OPTIONS":        {},
	"NODE_EXTRA_CA_CERTS": {},
	"SSL_CERT_FILE":       {},
	"SSL_CERT_DIR":        {},
	"CURL_CA_BUNDLE":      {},
	"REQUESTS_CA_BUNDLE":  {},
	"PYTHONPATH":          {},
	"PYTHONSTARTUP":       {},
	"PYTHONHOME":          {},
	"PERL5OPT":            {},
	"RUBYOPT":             {},
	"BASH_ENV":            {},
	"ENV":                 {},
	"GIT_SSH_COMMAND":     {},
	"COMPOSER_HOME":       {},
}

// CheckGuestEnvName validates an explicit --env variable name, blocking linker, proxy, and shell-injection vars.
func CheckGuestEnvName(name string) error {
	if !guestEnvNameRE.MatchString(name) {
		return fmt.Errorf("invalid guest env name %q", name)
	}
	if strings.HasPrefix(name, "LD_") || strings.HasPrefix(name, "DYLD_") || strings.HasSuffix(name, "_PROXY") {
		return fmt.Errorf("disallowed guest env name %q", name)
	}
	if _, blocked := blockedGuestEnv[name]; blocked {
		return fmt.Errorf("disallowed guest env name %q", name)
	}
	return nil
}

func main() {
	os.Exit(dispatch(os.Args[1:]))
}

func dispatch(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 2
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "setup":
		return cmdSetup(rest)
	case "init":
		return cmdInit(rest)
	case "run":
		return cmdRun(rest)
	case "diff":
		return cmdDiff(rest)
	case "rollback":
		return cmdRollback(rest)
	case "verify":
		return cmdVerify(rest)
	case "state":
		return cmdState(rest)
	case "clean":
		return cmdClean(rest)
	case "policy":
		return cmdPolicy(rest)
	case "-h", "--help", "help":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "airlock: unknown command %q\n", sub)
		printUsage(os.Stderr)
		return 2
	}
}

func printUsage(w *os.File) {
	_, _ = fmt.Fprint(w, `Usage: airlock <command> [options]

Commands:
  setup          Configure airlock and build the guest microVM image
  init           Create per-project airlock.toml narrowing config
  run            Run a command inside the capability-confined microVM
  diff           Show changes made by a session
  rollback       Undo changes made by a session
  verify         Verify hash-chained session audit logs
  state          Print the session state directory for a project
  clean          Remove old session directories
  policy check   Check path policy rules for read or write
`)
}
