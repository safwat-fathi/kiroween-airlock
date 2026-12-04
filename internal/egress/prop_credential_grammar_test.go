package egress

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"airlock/internal/policy"
	"pgregory.net/rapid"
)

// Feature: egress, Property 23: Credential_Reference grammar is total
//
// For any string, Default_Secret_Func returns an error without reading the environment or starting a process exactly
// when the string does not match the keychain:airlock-<x> or env:AIRLOCK_<X> grammar.
//
// The model is two regular expressions written in this test from Requirement 14 and the glossary: keychain:airlock-
// followed by 1 to 64 of [a-z0-9-], and env:AIRLOCK_ followed by 1 to 64 of [A-Z0-9_], each anchored at both ends of
// the text. The generator draws valid references (with lengths at 1 and 64), near-misses made by one edit to a valid
// reference (a changed, inserted or removed character, a trailing newline or space, a changed case, a 65-character
// name) and unrelated strings.
//
// "Reads nothing" is shown from two sides. A spy runner records every command that the keychain branch builds, and
// the run fails when an invalid reference reached it. For the environment, every iteration plants a variable under the
// name that a lax reading of the string would use (the text after "env:", and the text with its trailing newline or
// space trimmed) with a known value, and an invalid reference must not return that value. A valid reference of the
// env kind returns the planted value, which is the control.
//
// A second assertion hands each valid reference to policy.Parse in a small permit, which must accept it, and hands
// each invalid reference that can be written in a TOML string to the same permit, which must refuse it, so the copy
// of the grammar in this package cannot drift away from the one in internal/policy.
//
// Counters fail the run when no valid reference of either kind, no near-miss and no 64-character name was drawn.
//
// **Validates: Requirements 14.8**

var (
	p23KeychainModel = regexp.MustCompile(`\Akeychain:airlock-[a-z0-9-]{1,64}\z`)
	p23EnvModel      = regexp.MustCompile(`\Aenv:AIRLOCK_[A-Z0-9_]{1,64}\z`)
)

// p23PolicyDoc is a small permit with one provider route whose Credential_Reference is ref.
func p23PolicyDoc(ref string) string {
	return "[[egress.providers]]\n" +
		"name = \"p\"\n" +
		"prefix = \"/provider/p/\"\n" +
		"upstream = \"https://api.p.test.example/\"\n" +
		"auth_header = \"x-api-key\"\n" +
		"credential = \"" + ref + "\"\n"
}

// p23TOMLSafe reports whether ref can sit inside a TOML basic string unescaped: printable ASCII without a quote or a
// backslash.
func p23TOMLSafe(ref string) bool {
	for i := 0; i < len(ref); i++ {
		if c := ref[i]; c < 0x20 || c > 0x7e || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func p23Gen() *rapid.Generator[string] {
	// A tail is either random, or one character repeated up to the edges of the length rule.
	tail := func(t *rapid.T, class, chars string) string {
		if rapid.Bool().Draw(t, "edge length") {
			n := rapid.SampledFrom([]int{1, 2, 63, 64}).Draw(t, "length")
			c := rapid.SampledFrom([]byte(chars)).Draw(t, "character")
			return strings.Repeat(string(c), n)
		}
		return rapid.StringMatching(`[`+class+`]{1,64}`).Draw(t, "tail")
	}
	valid := rapid.Custom(func(t *rapid.T) string {
		if rapid.Bool().Draw(t, "env") {
			return "env:AIRLOCK_" + tail(t, "A-Z0-9_", "AZ09_")
		}
		return "keychain:airlock-" + tail(t, "a-z0-9-", "az09-")
	})
	nearMiss := rapid.Custom(func(t *rapid.T) string {
		ref := valid.Draw(t, "base")
		switch rapid.IntRange(0, 9).Draw(t, "edit") {
		case 0:
			return ref + "\n"
		case 1:
			return ref + " "
		case 2:
			return " " + ref
		case 3:
			return strings.ToLower(ref)
		case 4:
			return strings.ToUpper(ref)
		case 5:
			i := rapid.IntRange(0, len(ref)-1).Draw(t, "index")
			return ref[:i] + ref[i+1:]
		case 6:
			i := rapid.IntRange(0, len(ref)).Draw(t, "index")
			return ref[:i] + string(rapid.SampledFrom([]rune{'a', 'Z', '_', '-', ' ', '\n', '/', ':', 'é', '\x00'}).Draw(t, "inserted")) + ref[i:]
		case 7:
			i := rapid.IntRange(0, len(ref)-1).Draw(t, "index")
			return ref[:i] + "!" + ref[i+1:]
		case 8:
			// One character too many in the name: a 65-character tail, and a valid tail with one more character.
			prefix, c := "keychain:airlock-", "a"
			if strings.HasPrefix(ref, "env:") {
				prefix, c = "env:AIRLOCK_", "A"
			}
			if rapid.Bool().Draw(t, "exact 65") {
				return prefix + strings.Repeat(c, 65)
			}
			return ref + c
		default:
			return strings.Replace(ref, ":", "", 1)
		}
	})
	return rapid.OneOf(valid, valid, nearMiss, nearMiss, rapid.String(), rapid.StringMatching(`(env|keychain):[A-Za-z0-9_ -]{0,12}`))
}

func TestProp23CredentialReferenceGrammarIsTotal(t *testing.T) {
	ctx := secrettestContext(t)
	spy := installKeychainRunner(t, secrettestRunnerAnswer("tsv-p23-keychain\n"))
	var validEnv, validKeychain, invalid, longest, drift int

	rapid.Check(t, func(rt *rapid.T) {
		ref := p23Gen().Draw(rt, "reference")
		isEnv, isKeychain := p23EnvModel.MatchString(ref), p23KeychainModel.MatchString(ref)
		if isEnv && isKeychain {
			rt.Fatalf("the model matches %q as both kinds", ref)
		}
		valid := isEnv || isKeychain

		// Plant the variables that a lax reading would read, with a value that no resolver would invent.
		for _, name := range []string{
			strings.TrimPrefix(ref, "env:"),
			strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ref), "env:")),
		} {
			if name != "" && !strings.ContainsAny(name, "=\x00") && utf8.ValidString(name) {
				t.Setenv(name, "tsv-p23-planted")
			}
		}

		before := spy.Count()
		got, err := defaultSecret(ctx, ref)
		ran := spy.Count() - before

		switch {
		case isEnv:
			validEnv++
			if err != nil || got != "tsv-p23-planted" {
				rt.Fatalf("valid env reference %q = %q, %v", ref, got, err)
			}
			if ran != 0 {
				rt.Fatalf("an env reference started a process")
			}
		case isKeychain:
			validKeychain++
			if len(ref) == len("keychain:airlock-")+64 {
				longest++
			}
			if err != nil || got != "tsv-p23-keychain" || ran != 1 {
				rt.Fatalf("valid keychain reference %q = %q, %v after %d runner calls; want the runner's answer after one call", ref, got, err, ran)
			}
		default:
			invalid++
			if err == nil || got != "" || !errors.Is(err, errCredentialRef) {
				rt.Fatalf("invalid reference %q = %q, %v; want errCredentialRef", ref, got, err)
			}
			if ran != 0 {
				rt.Fatalf("invalid reference %q started a process", ref)
			}
			if got == "tsv-p23-planted" {
				rt.Fatalf("invalid reference %q read the environment", ref)
			}
		}
		if isEnv && len(ref) == len("env:AIRLOCK_")+64 {
			longest++
		}

		// No drift from internal/policy.
		if valid || p23TOMLSafe(ref) {
			_, perr := policy.Parse([]byte(p23PolicyDoc(ref)))
			if valid && perr != nil {
				rt.Fatalf("policy.Parse refused the valid reference %q: %v", ref, perr)
			}
			if !valid && perr == nil {
				rt.Fatalf("policy.Parse accepted the reference %q that this package refuses", ref)
			}
			drift++
		}
	})

	if validEnv == 0 || validKeychain == 0 || invalid == 0 || longest == 0 || drift == 0 {
		vacuous(t, "vacuous run: valid env %d, valid keychain %d, invalid %d, 64-character names %d, policy checks %d",
			validEnv, validKeychain, invalid, longest, drift)
	}
}
