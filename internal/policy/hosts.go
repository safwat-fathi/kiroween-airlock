package policy

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// hostPosition is where a host appears in a permit. The syntax rules are the same everywhere; the GitHub rule
// depends on the position (D-8, D-9).
type hostPosition int

const (
	hostConnect          hostPosition = iota + 1 // general or per-phase Connect_Host
	hostRegistryUpstream                         // host of a Registry_Route upstream URL
	hostProviderUpstream                         // host of a Provider_Route upstream URL
	hostMCP                                      // host of an MCP server URL
)

// maxHostLen is the longest host accepted, in bytes (Requirement 3.11).
const maxHostLen = 253

// hostLabelRE is one dot-separated label of a host (Requirement 3.11).
var hostLabelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// The GitHub hosts named by the host-rules table in the design.
const (
	gitHubHost         = "github.com"
	gitHubHostSuffix   = ".github.com"
	gitHubAPIHost      = "api.github.com"
	gitHubCodeloadHost = "codeload.github.com"
)

// isBannedGitHubHost reports whether host is a Banned_GitHub_Host: github.com or any name under it.
func isBannedGitHubHost(host string) bool {
	return host == gitHubHost || strings.HasSuffix(host, gitHubHostSuffix)
}

// isGitHubArchiveHost reports whether host is exactly one of the two GitHub_Archive_Hosts.
func isGitHubArchiveHost(host string) bool {
	return host == gitHubAPIHost || host == gitHubCodeloadHost
}

// hostSyntaxProblem returns why host is not an acceptable host name, or "" when it is. The checks run in a fixed
// order so the reason is deterministic: empty, too long, uppercase, trailing dot, IP literal, label syntax.
func hostSyntaxProblem(host string) string {
	switch {
	case host == "":
		return "host is empty"
	case len(host) > maxHostLen:
		return fmt.Sprintf("host is %d bytes, over the limit of %d", len(host), maxHostLen)
	case strings.IndexFunc(host, func(r rune) bool { return r >= 'A' && r <= 'Z' }) >= 0:
		return "host contains an uppercase letter"
	case strings.HasSuffix(host, "."):
		return "host ends with \".\""
	case isIPLiteral(host):
		return "host is an IP address literal"
	}
	for i, label := range strings.Split(host, ".") {
		if !hostLabelRE.MatchString(label) {
			return fmt.Sprintf("label %d of the host is not a valid DNS label", i+1)
		}
	}
	return ""
}

// isIPLiteral reports whether host is, or may be read by a resolver as, an IP address. It parses without the net
// package (Requirement 2.4) and errs towards rejection:
//   - anything containing ':' or '[' (IPv6, with or without brackets or a zone);
//   - one to four dot-separated parts that are each a decimal, octal or 0x-hex number, the forms inet_aton accepts
//     (1.2.3.4, 127.1, 2130706433, 0x7f.0.0.1);
//   - a name whose last label is all digits, since no top-level domain is numeric.
func isIPLiteral(host string) bool {
	if strings.ContainsAny(host, ":[]") {
		return true
	}
	parts := strings.Split(host, ".")
	if isDigits(parts[len(parts)-1]) {
		return true
	}
	if len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if !isInetAtonPart(p) {
			return false
		}
	}
	return true
}

// isInetAtonPart reports whether p is a number in one of the bases inet_aton accepts.
func isInetAtonPart(p string) bool {
	if rest, ok := strings.CutPrefix(strings.ToLower(p), "0x"); ok {
		return strings.Trim(rest, "0123456789abcdef") == ""
	}
	return isDigits(p)
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

// checkHost validates host for the given position: the syntax rules, then the GitHub rule. The error names the field
// and the host.
func checkHost(field string, pos hostPosition, host string) error {
	if p := hostSyntaxProblem(host); p != "" {
		return invalidf(field, "host \"%s\": %s", host, p)
	}
	if !isBannedGitHubHost(host) {
		return nil
	}
	if pos == hostRegistryUpstream {
		if isGitHubArchiveHost(host) {
			return nil
		}
		return invalidf(field, "host \"%s\" is under github.com; only %s and %s are allowed, and only as registry route upstreams",
			host, gitHubAPIHost, gitHubCodeloadHost)
	}
	return invalidf(field, "host \"%s\" is under github.com, which is never allowed here", host)
}

// urlRules selects the URL checks beyond scheme and host.
type urlRules int

const (
	urlAllowQuery urlRules = iota + 1 // MCP server URLs: query and fragment allowed (Requirement 3.10)
	urlBase                           // registry and provider upstreams: no query or fragment (Requirements 3.18, 3.19)
)

// checkHTTPSURL validates raw as an absolute https URL with a non-empty host that passes checkHost for pos, and
// returns that host without any port. Every position rejects user information, percent-encoding in the authority,
// an empty or invalid port, and bytes outside printable ASCII; urlBase also rejects a query and a fragment. The
// error names the field and, for host errors, the host. It never echoes the URL, whose user information, path or
// query may hold a secret.
func checkHTTPSURL(field string, pos hostPosition, rules urlRules, raw string) (string, error) {
	if i := strings.IndexFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f }); i >= 0 {
		return "", invalidf(field, "URL has a space, control or non-ASCII character at byte %d", i)
	}
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		return "", invalidf(field, "URL is not an absolute https:// URL")
	}
	authority := rest
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		authority = rest[:i]
	}
	if strings.Contains(authority, "@") {
		return "", invalidf(field, "URL contains user information")
	}
	if strings.Contains(authority, "%") {
		return "", invalidf(field, "URL has percent-encoding in its host")
	}
	if rules == urlBase && strings.ContainsAny(rest, "?#") {
		return "", invalidf(field, "URL has a query or fragment")
	}
	if strings.HasPrefix(authority, "[") {
		return "", invalidf(field, "host \"%s\": host is an IP address literal", authority)
	}
	host := authority
	if i := strings.LastIndexByte(authority, ':'); i >= 0 {
		host = authority[:i]
		if !validPort(authority[i+1:]) {
			return "", invalidf(field, "URL has an invalid port")
		}
	}
	if host == "" {
		return "", invalidf(field, "URL has no host")
	}
	if err := checkHost(field, pos, host); err != nil {
		return "", err
	}
	// The manual checks above decide; net/url confirms the rest of the URL is well formed and agrees on the host.
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Hostname() != host {
		return "", invalidf(field, "URL is not a well-formed absolute https URL")
	}
	return host, nil
}

// validPort reports whether p is a decimal port 1..65535 without a leading zero.
func validPort(p string) bool {
	if !isDigits(p) || p[0] == '0' || len(p) > 5 {
		return false
	}
	n, err := strconv.Atoi(p)
	return err == nil && n >= 1 && n <= 65535
}

// Route-prefix rules (Requirements 3.18, 3.19).
const (
	registryPrefixRoot = "/pkg/"
	mcpPrefixRoot      = "/mcp/"
)

// routePrefixProblem returns why prefix is not a well-formed route prefix, or "" when it is: it must start and end
// with '/', hold at least one segment, have no empty, "." or ".." segment, and use only bytes in [a-z0-9._/-].
func routePrefixProblem(prefix string) string {
	if len(prefix) < 2 || !strings.HasPrefix(prefix, "/") || !strings.HasSuffix(prefix, "/") {
		return "must start and end with \"/\" and hold at least one segment"
	}
	if i := strings.IndexFunc(prefix, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '_' || r == '/' || r == '-')
	}); i >= 0 {
		return fmt.Sprintf("byte %d is outside [a-z0-9._/-]", i)
	}
	for _, seg := range strings.Split(prefix[1:len(prefix)-1], "/") {
		switch seg {
		case "":
			return "has an empty segment"
		case ".", "..":
			return fmt.Sprintf("has a \"%s\" segment", seg)
		}
	}
	return ""
}

// checkRegistryPrefix validates a Registry_Route prefix: well formed and strictly under /pkg/.
func checkRegistryPrefix(field, prefix string) error {
	if p := routePrefixProblem(prefix); p != "" {
		return invalidf(field, "route prefix \"%s\" %s", prefix, p)
	}
	if !strings.HasPrefix(prefix, registryPrefixRoot) || prefix == registryPrefixRoot {
		return invalidf(field, "registry route prefix \"%s\" is not under %s", prefix, registryPrefixRoot)
	}
	return nil
}

// checkProviderPrefix validates a Provider_Route prefix: well formed and not under /pkg/ or /mcp/.
func checkProviderPrefix(field, prefix string) error {
	if p := routePrefixProblem(prefix); p != "" {
		return invalidf(field, "route prefix \"%s\" %s", prefix, p)
	}
	for _, reserved := range []string{registryPrefixRoot, mcpPrefixRoot} {
		if strings.HasPrefix(prefix, reserved) {
			return invalidf(field, "provider route prefix \"%s\" is under the reserved %s", prefix, reserved)
		}
	}
	return nil
}
