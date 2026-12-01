package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Decision table tests for the Decider (Requirements 8, 9, 10 and 15.4). Every row compares the returned Verdict
// for equality with the exact expected Verdict (Requirement 22.5).

var (
	dtabPhases   = []Phase{PkgInstall, AgentCode}
	dtabReadOps  = []Op{OpLookup, OpRead, OpReadlink}
	dtabWriteOps = []Op{OpWrite, OpCreate, OpRemove, OpRename, OpSymlink, OpSetAttr}
	dtabNeverOps = []Op{OpLink, OpMknod}
	dtabAllOps   = slices.Concat(dtabReadOps, dtabWriteOps, dtabNeverOps)
	// Phase and Op values outside the declared constants, including the zero values.
	dtabBadPhases = []Phase{PhaseInvalid, Phase(-1), Phase(3), Phase(99)}
	dtabBadOps    = []Op{OpInvalid, Op(-1), OpMknod + 1, Op(99)}
)

// dtabRow is one decision table row: every Op in ops, in every Phase in phs (both valid phases when phs is nil), on
// path must give want.
type dtabRow struct {
	name string
	phs  []Phase
	ops  []Op
	path string
	want Verdict
}

func dtabOpName(op Op) string {
	switch op {
	case OpInvalid:
		return "OpInvalid"
	case OpLookup:
		return "OpLookup"
	case OpRead:
		return "OpRead"
	case OpReadlink:
		return "OpReadlink"
	case OpWrite:
		return "OpWrite"
	case OpCreate:
		return "OpCreate"
	case OpRemove:
		return "OpRemove"
	case OpRename:
		return "OpRename"
	case OpSymlink:
		return "OpSymlink"
	case OpSetAttr:
		return "OpSetAttr"
	case OpLink:
		return "OpLink"
	case OpMknod:
		return "OpMknod"
	default:
		return fmt.Sprintf("Op(%d)", int(op))
	}
}

func dtabVerdictName(v Verdict) string {
	switch v {
	case Deny:
		return "Deny"
	case Allow:
		return "Allow"
	case Canary:
		return "Canary"
	default:
		return fmt.Sprintf("Verdict(%d)", int(v))
	}
}

// dtabBoth returns a permit document that gives both phases the same rule lines.
func dtabBoth(rules string) string {
	return "[phases.\"pkg:install\"]\n" + rules + "\n[phases.\"agent:code\"]\n" + rules + "\n"
}

// dtabPermit parses doc and fails the test if Parse rejects it.
func dtabPermit(t *testing.T, doc string) Permit {
	t.Helper()
	p, err := Parse([]byte(doc))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

// dtabDecider builds a Decider from p and opts and fails the test if that fails.
func dtabDecider(t *testing.T, p Permit, opts ...Option) *Decider {
	t.Helper()
	d, err := p.Decider(opts...)
	if err != nil {
		t.Fatalf("Decider: %v", err)
	}
	if d == nil {
		t.Fatal("Decider returned nil with a nil error")
	}
	return d
}

func dtabDefaultPermit(t *testing.T) Permit {
	t.Helper()
	return dtabPermit(t, string(DefaultPermitBytes()))
}

// dtabCheck runs every row against d.
func dtabCheck(t *testing.T, d *Decider, rows []dtabRow) {
	t.Helper()
	for _, r := range rows {
		phs := r.phs
		if phs == nil {
			phs = dtabPhases
		}
		if len(r.ops) == 0 {
			t.Fatalf("row %q has no ops", r.name)
		}
		for _, ph := range phs {
			for _, op := range r.ops {
				if got := d.Decide(ph, op, r.path); got != r.want {
					t.Errorf("%s: Decide(Phase(%d), %s, %q) = %s, want %s",
						r.name, int(ph), dtabOpName(op), r.path, dtabVerdictName(got), dtabVerdictName(r.want))
				}
			}
		}
	}
}

// Permits shared by several tables.

// dtabLadderDoc has one path per rung of the Requirement 10.6 ladder, the same in both phases.
var dtabLadderDoc = dtabBoth(`writable = ["src", "secret", "mixed", ".git", ".airlock", "conf"]
deny = ["src/generated", "mixed"]
canaries = ["secret", "mixed", ".airlock/key", "**/.env"]`)

// dtabAttackWritableDoc makes every built-in protected path writable (Requirement 8.7).
var dtabAttackWritableDoc = dtabBoth(`writable = ["**", ".git/**", ".git/hooks/*", ".airlock"]`)

// dtabAttackCanaryDoc puts canary and deny patterns over the built-in protected paths (Requirement 8.7).
var dtabAttackCanaryDoc = dtabBoth(`writable = ["**", ".git", ".airlock/**"]
deny = [".git/hooks", ".airlock/state"]
canaries = [".git/config", ".airlock", ".airlock/**"]`)

// TestDecideTableLadder has rows for each rung (a) to (h) of Requirement 10.6, in order.
func TestDecideTableLadder(t *testing.T) {
	d := dtabDecider(t, dtabPermit(t, dtabLadderDoc), WithProtected("conf/permit.toml"))
	dtabCheck(t, d, []dtabRow{
		// (a) Hidden_Path → Deny, even though ".airlock" is writable and ".airlock/key" is a canary.
		{name: "(a) hidden root", ops: dtabAllOps, path: ".airlock", want: Deny},
		{name: "(a) hidden descendant", ops: dtabAllOps, path: ".airlock/state", want: Deny},
		{name: "(a) hidden beats canary", ops: dtabAllOps, path: ".airlock/key", want: Deny},
		// (b) Link and Mknod → Deny, even on writable, canary and root paths.
		{name: "(b) link on writable", ops: dtabNeverOps, path: "src/a.js", want: Deny},
		{name: "(b) link on canary", ops: dtabNeverOps, path: "secret", want: Deny},
		{name: "(b) link on root", ops: dtabNeverOps, path: "", want: Deny},
		// (c) write-class on a Protected_Path or the root → Deny, even when writable.
		{name: "(c) .git write", ops: dtabWriteOps, path: ".git", want: Deny},
		{name: "(c) .git/config write", ops: dtabWriteOps, path: ".git/config", want: Deny},
		{name: "(c) WithProtected write", ops: dtabWriteOps, path: "conf/permit.toml", want: Deny},
		{name: "(c) root write", ops: dtabWriteOps, path: "", want: Deny},
		{name: "(c) .git read falls through to (g)", ops: dtabReadOps, path: ".git/config", want: Allow},
		{name: "(c) WithProtected read falls through to (g)", ops: dtabReadOps, path: "conf/permit.toml", want: Allow},
		{name: "(c) root read falls through to (g)", ops: dtabReadOps, path: "", want: Allow},
		// (d) Canary_Pattern → Canary for reads, Deny for writes.
		{name: "(d) canary read", ops: dtabReadOps, path: "secret", want: Canary},
		{name: "(d) canary write", ops: dtabWriteOps, path: "secret", want: Deny},
		{name: "(d) nested canary read", ops: dtabReadOps, path: "sub/.env", want: Canary},
		{name: "(d) nested canary write", ops: dtabWriteOps, path: "sub/.env", want: Deny},
		// (e) Deny_Pattern → Deny for every Op, even under a Writable_Pattern.
		{name: "(e) deny read", ops: dtabReadOps, path: "src/generated/x.js", want: Deny},
		{name: "(e) deny write", ops: dtabWriteOps, path: "src/generated/x.js", want: Deny},
		// (f) write-class under a Writable_Pattern → Allow.
		{name: "(f) writable", ops: dtabWriteOps, path: "src/a.js", want: Allow},
		{name: "(f) writable beside a protected path", ops: dtabWriteOps, path: "conf/other.toml", want: Allow},
		// (g) read-class → Allow.
		{name: "(g) read", ops: dtabReadOps, path: "README.md", want: Allow},
		// (h) otherwise → Deny.
		{name: "(h) write outside writable", ops: dtabWriteOps, path: "README.md", want: Deny},
	})
}

// TestDecideTableBuiltinProtections covers Requirement 8.1, 8.2, 8.6, 8.7 and 8.8 under permits that try to open up
// the protected paths, a Permit with no path rules, and the Default_Permit.
func TestDecideTableBuiltinProtections(t *testing.T) {
	protectionRows := []dtabRow{
		{name: "8.1 .git", ops: dtabWriteOps, path: ".git", want: Deny},
		{name: "8.1 .git/config", ops: dtabWriteOps, path: ".git/config", want: Deny},
		{name: "8.1 .git/hooks", ops: dtabWriteOps, path: ".git/hooks", want: Deny},
		{name: "8.1 .git/hooks/pre-commit", ops: dtabWriteOps, path: ".git/hooks/pre-commit", want: Deny},
		{name: "8.1 .GIT/config", ops: dtabWriteOps, path: ".GIT/config", want: Deny},
		{name: "8.1 .Git/HOOKS/post-checkout", ops: dtabWriteOps, path: ".Git/HOOKS/post-checkout", want: Deny},
		{name: "8.2 .airlock", ops: dtabAllOps, path: ".airlock", want: Deny},
		{name: "8.2 .airlock/state", ops: dtabAllOps, path: ".airlock/state", want: Deny},
		{name: "8.2 .airlock/sub/deep", ops: dtabAllOps, path: ".airlock/sub/deep", want: Deny},
		{name: "8.2 .AIRLOCK/state", ops: dtabAllOps, path: ".AIRLOCK/state", want: Deny},
		{name: "8.2 .Airlock", ops: dtabAllOps, path: ".Airlock", want: Deny},
		{name: "8.6 root", ops: dtabWriteOps, path: "", want: Deny},
	}

	t.Run("attack writable", func(t *testing.T) {
		d := dtabDecider(t, dtabPermit(t, dtabAttackWritableDoc))
		dtabCheck(t, d, protectionRows)
		dtabCheck(t, d, []dtabRow{
			{name: "writable ** still allows elsewhere", ops: dtabWriteOps, path: "src/a.js", want: Allow},
			{name: ".git stays readable", ops: dtabReadOps, path: ".git/config", want: Allow},
			{name: ".GIT stays readable", ops: dtabReadOps, path: ".GIT/config", want: Allow},
			// 8.8: names that only start with .git or .airlock, and nested .git/.airlock (D-23), follow the permit.
			{name: "8.8 .gitignore", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: ".gitignore", want: Allow},
			{name: "8.8 .gitattributes", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: ".gitattributes", want: Allow},
			{name: "8.8 .github", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: ".github/workflows/ci.yml", want: Allow},
			{name: "8.8 .GitIgnore", ops: dtabWriteOps, path: ".GitIgnore", want: Allow},
			{name: "8.8 .airlock-old", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: ".airlock-old", want: Allow},
			{name: "8.8 .airlockx/state", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: ".airlockx/state", want: Allow},
			{name: "D-23 sub/.git/config", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: "sub/.git/config", want: Allow},
			{name: "D-23 sub/.airlock/state", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: "sub/.airlock/state", want: Allow},
		})
	})

	t.Run("attack canary and deny", func(t *testing.T) {
		d := dtabDecider(t, dtabPermit(t, dtabAttackCanaryDoc))
		dtabCheck(t, d, protectionRows)
		dtabCheck(t, d, []dtabRow{
			{name: "canary on .git/config read", ops: dtabReadOps, path: ".git/config", want: Canary},
			{name: "canary on .GIT/CONFIG read", ops: dtabReadOps, path: ".GIT/CONFIG", want: Canary},
			{name: "deny on .git/hooks read", ops: dtabReadOps, path: ".git/hooks/pre-commit", want: Deny},
			{name: "plain .git read", ops: dtabReadOps, path: ".git/HEAD", want: Allow},
			{name: "canary on .airlock read is Deny", ops: dtabReadOps, path: ".airlock", want: Deny},
			{name: "canary on .airlock/** read is Deny", ops: dtabReadOps, path: ".airlock/key", want: Deny},
			{name: "8.8 .gitignore", ops: dtabWriteOps, path: ".gitignore", want: Allow},
		})
	})

	t.Run("no path rules", func(t *testing.T) {
		d := dtabDecider(t, Permit{})
		dtabCheck(t, d, protectionRows)
		dtabCheck(t, d, []dtabRow{
			{name: "read allowed", ops: dtabReadOps, path: "src/a.js", want: Allow},
			{name: "write not writable", ops: dtabWriteOps, path: "src/a.js", want: Deny},
			{name: "8.8 .gitignore read", ops: dtabReadOps, path: ".gitignore", want: Allow},
			{name: "8.8 .gitignore write", ops: dtabWriteOps, path: ".gitignore", want: Deny},
		})
	})

	t.Run("default permit", func(t *testing.T) {
		d := dtabDecider(t, dtabDefaultPermit(t))
		dtabCheck(t, d, protectionRows)
		pkg, agent := []Phase{PkgInstall}, []Phase{AgentCode}
		dtabCheck(t, d, []dtabRow{
			{name: "8.8 .gitignore pkg read", phs: pkg, ops: dtabReadOps, path: ".gitignore", want: Allow},
			{name: "8.8 .gitignore pkg write", phs: pkg, ops: dtabWriteOps, path: ".gitignore", want: Deny},
			{name: "8.8 .gitignore agent write", phs: agent, ops: dtabWriteOps, path: ".gitignore", want: Allow},
			{name: "8.8 .github agent read", phs: agent, ops: dtabReadOps, path: ".github/workflows/ci.yml", want: Deny},
			{name: "8.8 .github pkg read", phs: pkg, ops: dtabReadOps, path: ".github/workflows/ci.yml", want: Allow},
			{name: "8.8 .airlock-old agent", phs: agent, ops: slices.Concat(dtabReadOps, dtabWriteOps), path: ".airlock-old", want: Allow},
			{name: "D-23 sub/.git/config agent deny pattern", phs: agent, ops: dtabAllOps, path: "sub/.git/config", want: Deny},
			{name: "D-23 sub/.git/config pkg read", phs: pkg, ops: dtabReadOps, path: "sub/.git/config", want: Allow},
			{name: "root .git agent read", phs: agent, ops: dtabReadOps, path: ".git/config", want: Allow},
		})
	})
}

// TestDecideTableLinkMknod covers Requirement 8.5 and rung (b): Link and Mknod are denied for every permit, phase
// and path, including the root and writable paths.
func TestDecideTableLinkMknod(t *testing.T) {
	permits := map[string]Permit{
		"zero":            {},
		"ladder":          dtabPermit(t, dtabLadderDoc),
		"attack writable": dtabPermit(t, dtabAttackWritableDoc),
		"attack canary":   dtabPermit(t, dtabAttackCanaryDoc),
		"default":         dtabDefaultPermit(t),
	}
	paths := []string{"", "src/a.js", "node_modules/pkg/index.js", "vendor/autoload.php", "package.json",
		".git/config", ".airlock", ".env", "secret", ".gitignore", "sub/.git/config"}
	for name, p := range permits {
		t.Run(name, func(t *testing.T) {
			d := dtabDecider(t, p)
			rows := make([]dtabRow, 0, len(paths))
			for _, path := range paths {
				rows = append(rows, dtabRow{name: "8.5", ops: dtabNeverOps, path: path, want: Deny})
			}
			dtabCheck(t, d, rows)
		})
	}
	// Not vacuous: the same paths are writable under the attacking permit for an ordinary write.
	d := dtabDecider(t, permits["attack writable"])
	dtabCheck(t, d, []dtabRow{
		{name: "write allowed where link is denied", ops: dtabWriteOps, path: "src/a.js", want: Allow},
	})
}

// TestDecideTableInvalidPhaseAndOp covers Requirement 10.2, 10.3 and 10.4.
func TestDecideTableInvalidPhaseAndOp(t *testing.T) {
	var zeroVerdict Verdict
	if zeroVerdict != Deny {
		t.Errorf("zero Verdict = %s, want Deny", dtabVerdictName(zeroVerdict))
	}
	var zeroOp Op
	if zeroOp != OpInvalid {
		t.Errorf("zero Op = %d, want OpInvalid", int(zeroOp))
	}
	var zeroPhase Phase
	if zeroPhase != PhaseInvalid {
		t.Errorf("zero Phase = %d, want PhaseInvalid", int(zeroPhase))
	}

	for name, p := range map[string]Permit{
		"attack writable": dtabPermit(t, dtabAttackWritableDoc),
		"default":         dtabDefaultPermit(t),
	} {
		t.Run(name, func(t *testing.T) {
			d := dtabDecider(t, p)
			paths := []string{"", "src/a.js", "node_modules/x", ".env", ".git/config"}
			var rows []dtabRow
			for _, path := range paths {
				rows = append(rows,
					dtabRow{name: "10.3 invalid phase", phs: dtabBadPhases, ops: slices.Concat(dtabAllOps, dtabBadOps), path: path, want: Deny},
					dtabRow{name: "10.4 undefined op", ops: dtabBadOps, path: path, want: Deny},
				)
			}
			dtabCheck(t, d, rows)
		})
	}
	// Not vacuous: valid phase and op on the same path is allowed.
	d := dtabDecider(t, dtabPermit(t, dtabAttackWritableDoc))
	dtabCheck(t, d, []dtabRow{
		{name: "valid phase and op", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: "src/a.js", want: Allow},
	})
}

// TestDecideTableRejectedPaths covers Requirement 10.5: a path the Canonicalizer rejects is denied for every Op,
// even when the uncanonicalized text would match a Writable_Pattern.
func TestDecideTableRejectedPaths(t *testing.T) {
	long := strings.Repeat("a/", 2049) + "a" // 4,099 bytes of short components
	paths := []string{
		"/src/a.js",
		"/",
		"..",
		".",
		"../x",
		"src/../src/a.js",
		"src/./a.js",
		"./src/a.js",
		"a//b",
		"src/",
		"a\x00b",
		"a\tb",
		"\xff",
		"src/\xc3",
		"src/a\u200b.js", // Cf (zero-width space)
		"src/a\ufe0f.js", // variation selector
		"src/a\u00ad.js", // soft hyphen, Cf
		strings.Repeat("x", 256),
		long,
	}
	for _, path := range paths {
		if _, err := Canonical(path); !errors.Is(err, ErrBadPath) {
			t.Fatalf("Canonical(%q) error = %v, want ErrBadPath (row would not test 10.5)", path, err)
		}
	}
	d := dtabDecider(t, dtabPermit(t, dtabAttackWritableDoc))
	rows := []dtabRow{
		{name: "accepted path control", ops: slices.Concat(dtabReadOps, dtabWriteOps), path: "src/a.js", want: Allow},
	}
	for _, path := range paths {
		rows = append(rows, dtabRow{name: "10.5 rejected path", ops: slices.Concat(dtabAllOps, dtabBadOps), path: path, want: Deny})
	}
	dtabCheck(t, d, rows)
}

// TestDecideTableCanaryPrecedence covers Requirement 9.1, 9.2 and 9.3: a canary wins over writable and deny
// patterns of the same phase, including for case and NFC/NFD variants.
func TestDecideTableCanaryPrecedence(t *testing.T) {
	d := dtabDecider(t, dtabPermit(t, dtabBoth(`writable = ["secret", "mixed", "caf\u00e9", "blocked"]
deny = ["mixed", "blocked"]
canaries = ["secret", "mixed", "blocked/key", "caf\u00e9"]`)))
	writeAndNever := slices.Concat(dtabWriteOps, dtabNeverOps)
	dtabCheck(t, d, []dtabRow{
		{name: "9.3 canary over writable read", ops: dtabReadOps, path: "secret", want: Canary},
		{name: "9.3 canary over writable write", ops: writeAndNever, path: "secret", want: Deny},
		{name: "9.1 canary descendant read", ops: dtabReadOps, path: "secret/inner", want: Canary},
		{name: "9.1 canary case variant read", ops: dtabReadOps, path: "SECRET", want: Canary},
		{name: "9.3 canary over deny and writable read", ops: dtabReadOps, path: "mixed", want: Canary},
		{name: "9.3 canary over deny and writable write", ops: writeAndNever, path: "mixed", want: Deny},
		{name: "9.3 canary over deny read", ops: dtabReadOps, path: "blocked/key", want: Canary},
		{name: "9.3 canary over deny write", ops: writeAndNever, path: "blocked/key", want: Deny},
		{name: "deny beside canary read", ops: dtabReadOps, path: "blocked/other", want: Deny},
		{name: "deny beside canary write", ops: dtabWriteOps, path: "blocked/other", want: Deny},
		{name: "9.1 NFC canary read", ops: dtabReadOps, path: "caf\u00e9", want: Canary},
		{name: "9.1 NFD canary read", ops: dtabReadOps, path: "cafe\u0301", want: Canary},
		{name: "9.1 upper NFC canary read", ops: dtabReadOps, path: "CAF\u00c9", want: Canary},
		{name: "9.1 upper NFD canary read", ops: dtabReadOps, path: "CAFE\u0301", want: Canary},
		{name: "9.2 NFD canary write", ops: writeAndNever, path: "cafe\u0301", want: Deny},
		{name: "9.2 upper NFC canary write", ops: writeAndNever, path: "CAF\u00c9", want: Deny},
	})
}

// TestDecideTableCanaryOtherPhase covers Requirement 9.5: a canary of one phase has no effect on the other.
func TestDecideTableCanaryOtherPhase(t *testing.T) {
	withCanaries := dtabPermit(t, `[phases."pkg:install"]
writable = ["token", "sub"]
canaries = ["token", "**/.npmrc"]

[phases."agent:code"]
writable = ["token", "sub"]
`)
	without := dtabPermit(t, dtabBoth(`writable = ["token", "sub"]`))
	d := dtabDecider(t, withCanaries)
	pkg, agent := []Phase{PkgInstall}, []Phase{AgentCode}
	dtabCheck(t, d, []dtabRow{
		{name: "pkg canary read", phs: pkg, ops: dtabReadOps, path: "token", want: Canary},
		{name: "pkg canary write", phs: pkg, ops: dtabWriteOps, path: "token", want: Deny},
		{name: "pkg nested canary read", phs: pkg, ops: dtabReadOps, path: "sub/.npmrc", want: Canary},
		{name: "9.5 agent read", phs: agent, ops: dtabReadOps, path: "token", want: Allow},
		{name: "9.5 agent write", phs: agent, ops: dtabWriteOps, path: "token", want: Allow},
		{name: "9.5 agent nested read", phs: agent, ops: dtabReadOps, path: "sub/.npmrc", want: Allow},
		{name: "9.5 agent nested write", phs: agent, ops: dtabWriteOps, path: "sub/.npmrc", want: Allow},
		{name: "9.5 agent unwritable write", phs: agent, ops: dtabWriteOps, path: "x/.npmrc", want: Deny},
	})
	// 9.5 as stated: the agent:code verdict equals the verdict under the same permit with no canaries at all.
	ref := dtabDecider(t, without)
	for _, path := range []string{"token", "TOKEN", "token/x", "sub/.npmrc", "x/.npmrc", ".npmrc"} {
		for _, op := range dtabAllOps {
			if got, want := d.Decide(AgentCode, op, path), ref.Decide(AgentCode, op, path); got != want {
				t.Errorf("9.5: Decide(AgentCode, %s, %q) = %s, without canaries %s",
					dtabOpName(op), path, dtabVerdictName(got), dtabVerdictName(want))
			}
		}
	}
}

// TestDecideTableDenyBeatsWritable covers Requirement 10.11.
func TestDecideTableDenyBeatsWritable(t *testing.T) {
	d := dtabDecider(t, dtabPermit(t, dtabBoth(`writable = ["src", "**/node_modules"]
deny = ["src/generated", "src/*.lock", "**/node_modules/.bin"]`)))
	dtabCheck(t, d, []dtabRow{
		{name: "10.11 deny dir", ops: dtabAllOps, path: "src/generated", want: Deny},
		{name: "10.11 deny descendant", ops: dtabAllOps, path: "src/generated/a.js", want: Deny},
		{name: "10.11 deny case variant", ops: dtabAllOps, path: "SRC/Generated/a.js", want: Deny},
		{name: "10.11 deny star", ops: dtabAllOps, path: "src/yarn.lock", want: Deny},
		{name: "10.11 deny doublestar", ops: dtabAllOps, path: "a/node_modules/.bin/tsc", want: Deny},
		{name: "writable control write", ops: dtabWriteOps, path: "src/a.js", want: Allow},
		{name: "writable control read", ops: dtabReadOps, path: "src/a.js", want: Allow},
		{name: "writable doublestar control", ops: dtabWriteOps, path: "a/node_modules/x/index.js", want: Allow},
	})
}

// TestDecideTableWritableOtherPhase covers Requirement 10.7: a Writable_Pattern of one phase does not allow writes
// in the other.
func TestDecideTableWritableOtherPhase(t *testing.T) {
	d := dtabDecider(t, dtabPermit(t, `[phases."pkg:install"]
writable = ["build"]

[phases."agent:code"]
writable = ["docs"]
`))
	pkg, agent := []Phase{PkgInstall}, []Phase{AgentCode}
	dtabCheck(t, d, []dtabRow{
		{name: "pkg own writable", phs: pkg, ops: dtabWriteOps, path: "build/x", want: Allow},
		{name: "10.7 agent not writable", phs: agent, ops: dtabWriteOps, path: "build/x", want: Deny},
		{name: "agent own writable", phs: agent, ops: dtabWriteOps, path: "docs/x", want: Allow},
		{name: "10.7 pkg not writable", phs: pkg, ops: dtabWriteOps, path: "docs/x", want: Deny},
		{name: "reads unaffected", ops: dtabReadOps, path: "build/x", want: Allow},
		{name: "10.7 neither", ops: dtabWriteOps, path: "other", want: Deny},
	})
}

// TestDecideTableWithProtected covers Requirement 8.3 (including case and NFC/NFD variants of both the registered
// path and the query) and the literal and wildcard handling of WithProtected paths.
func TestDecideTableWithProtected(t *testing.T) {
	d := dtabDecider(t, dtabPermit(t, dtabAttackWritableDoc),
		WithProtected("permit.toml"),
		WithProtected("Conf/Caf\u00c9.TOML"), // registered with upper case
		WithProtected("data/cafe\u0301"),     // registered in NFD
		WithProtected("rules/*.toml"),
		WithProtected("a?b"),
		WithProtected("x[1]"),
	)
	readWrite := slices.Concat(dtabReadOps, dtabWriteOps)
	dtabCheck(t, d, []dtabRow{
		{name: "8.3 exact", ops: dtabWriteOps, path: "permit.toml", want: Deny},
		{name: "8.3 case variant", ops: dtabWriteOps, path: "PERMIT.TOML", want: Deny},
		{name: "8.3 descendant", ops: dtabWriteOps, path: "permit.toml/x", want: Deny},
		{name: "8.3 read allowed", ops: dtabReadOps, path: "permit.toml", want: Allow},
		{name: "8.3 sibling", ops: readWrite, path: "permit.toml.bak", want: Allow},
		{name: "8.3 nested same name", ops: readWrite, path: "sub/permit.toml", want: Allow},
		{name: "8.3 upper registration, NFC query", ops: dtabWriteOps, path: "conf/caf\u00e9.toml", want: Deny},
		{name: "8.3 upper registration, upper NFD query", ops: dtabWriteOps, path: "CONF/CAFE\u0301.TOML", want: Deny},
		{name: "8.3 NFD registration, NFC query", ops: dtabWriteOps, path: "data/caf\u00e9", want: Deny},
		{name: "8.3 NFD registration, upper NFC query", ops: dtabWriteOps, path: "DATA/CAF\u00c9/x", want: Deny},
		{name: "8.3 NFD registration, NFD query", ops: dtabWriteOps, path: "data/cafe\u0301", want: Deny},
		{name: "8.3 other conf file", ops: dtabWriteOps, path: "conf/cafe.toml", want: Allow},
		{name: "8.3 star", ops: dtabWriteOps, path: "rules/a.toml", want: Deny},
		{name: "8.3 star case variant", ops: dtabWriteOps, path: "Rules/A.TOML", want: Deny},
		{name: "8.3 star other suffix", ops: dtabWriteOps, path: "rules/a.json", want: Allow},
		{name: "8.3 star parent", ops: dtabWriteOps, path: "rules", want: Allow},
		{name: "8.3 literal ?", ops: dtabWriteOps, path: "a?b", want: Deny},
		{name: "8.3 ? is not a wildcard", ops: dtabWriteOps, path: "axb", want: Allow},
		{name: "8.3 literal []", ops: dtabWriteOps, path: "x[1]", want: Deny},
		{name: "8.3 [] is not a class", ops: dtabWriteOps, path: "x1", want: Allow},
		{name: "built-in still holds", ops: dtabWriteOps, path: ".git/config", want: Deny},
	})
}

// TestDecideTableWithProtectedErrors covers Requirement 8.4 and D-27: a bad or empty WithProtected path gives an
// ErrBadPath error and no Decider, even beside valid options.
func TestDecideTableWithProtectedErrors(t *testing.T) {
	p := dtabPermit(t, dtabAttackWritableDoc)
	bad := []string{"", "/permit.toml", "/", "../permit.toml", "a/../b", "a//b", "a/./b", ".", "a/", "bad\x00name",
		"\xff", "a\u200bb", strings.Repeat("x", 256)}
	for _, path := range bad {
		for name, opts := range map[string][]Option{
			"alone":  {WithProtected(path)},
			"after":  {WithProtected("permit.toml"), WithProtected(path)},
			"before": {WithProtected(path), WithProtected("permit.toml")},
		} {
			d, err := p.Decider(opts...)
			if !errors.Is(err, ErrBadPath) {
				t.Errorf("WithProtected(%q) %s: err = %v, want ErrBadPath", path, name, err)
			}
			if d != nil {
				t.Errorf("WithProtected(%q) %s: returned a Decider with err %v", path, name, err)
			}
		}
	}
	for _, path := range []string{"permit.toml", "a?b", "x[1]{2}", "conf/*.toml", "**/permit.toml", "PERMIT.TOML"} {
		if d, err := p.Decider(WithProtected(path)); err != nil || d == nil {
			t.Errorf("WithProtected(%q): d = %v, err = %v, want a Decider and no error", path, d, err)
		}
	}
}

// TestDecideTableWithProtectedNoEffectElsewhere covers Requirement 8.9: WithProtected leaves the Verdict of every
// path it does not cover unchanged, for every permit, phase and Op.
func TestDecideTableWithProtectedNoEffectElsewhere(t *testing.T) {
	opts := []Option{WithProtected("permit.toml"), WithProtected("rules/*.toml"), WithProtected("a?b")}
	uncovered := []string{"", "src/a.js", "permit.toml.bak", "sub/permit.toml", "rules", "rules/a.json",
		"rules/sub/a.json", "axb", "ab", ".git/config", ".airlock", ".env", "a/b/.env.production", "node_modules/x",
		"package.json", ".gitignore", "secret", "src/generated/x.js", "/permit.toml", "../permit.toml"}
	phases := slices.Concat(dtabPhases, dtabBadPhases)
	ops := slices.Concat(dtabAllOps, dtabBadOps)
	for name, p := range map[string]Permit{
		"zero":            {},
		"ladder":          dtabPermit(t, dtabLadderDoc),
		"attack writable": dtabPermit(t, dtabAttackWritableDoc),
		"default":         dtabDefaultPermit(t),
	} {
		t.Run(name, func(t *testing.T) {
			plain := dtabDecider(t, p)
			prot := dtabDecider(t, p, opts...)
			for _, ph := range phases {
				for _, op := range ops {
					for _, path := range uncovered {
						if got, want := prot.Decide(ph, op, path), plain.Decide(ph, op, path); got != want {
							t.Errorf("8.9: Decide(Phase(%d), %s, %q) = %s with WithProtected, %s without",
								int(ph), dtabOpName(op), path, dtabVerdictName(got), dtabVerdictName(want))
						}
					}
				}
			}
		})
	}
	// Not vacuous: a covered path does change verdict under a permit that makes it writable.
	p := dtabPermit(t, dtabAttackWritableDoc)
	dtabCheck(t, dtabDecider(t, p), []dtabRow{{name: "unprotected", ops: dtabWriteOps, path: "permit.toml", want: Allow}})
	dtabCheck(t, dtabDecider(t, p, opts...), []dtabRow{{name: "protected", ops: dtabWriteOps, path: "permit.toml", want: Deny}})
}

// TestDecideTableNilDecider covers the nil *Decider: every call is Deny.
func TestDecideTableNilDecider(t *testing.T) {
	var d *Decider
	dtabCheck(t, d, []dtabRow{
		{name: "nil decider", phs: slices.Concat(dtabPhases, dtabBadPhases), ops: slices.Concat(dtabAllOps, dtabBadOps), path: "src/a.js", want: Deny},
		{name: "nil decider root", phs: slices.Concat(dtabPhases, dtabBadPhases), ops: slices.Concat(dtabAllOps, dtabBadOps), path: "", want: Deny},
		{name: "nil decider bad path", ops: dtabAllOps, path: "../x", want: Deny},
	})
}

// TestDecideTableDefaultPermit covers Requirement 15.4 and the Default_Permit's phase rules.
func TestDecideTableDefaultPermit(t *testing.T) {
	d := dtabDecider(t, dtabDefaultPermit(t))
	writeAndNever := slices.Concat(dtabWriteOps, dtabNeverOps)
	var rows []dtabRow
	for _, path := range []string{".env", "sub/.env", "a/b/.env", ".env.local", "a/b/.env.production", ".ENV", "Sub/.Env.Local"} {
		rows = append(rows,
			dtabRow{name: "15.4 canary read", ops: dtabReadOps, path: path, want: Canary},
			dtabRow{name: "15.4 canary write", ops: writeAndNever, path: path, want: Deny},
		)
	}
	pkg, agent := []Phase{PkgInstall}, []Phase{AgentCode}
	rows = append(rows,
		dtabRow{name: "not a canary", ops: dtabReadOps, path: ".envrc.bak", want: Allow},
		dtabRow{name: "pkg node_modules", phs: pkg, ops: dtabWriteOps, path: "node_modules/x/index.js", want: Allow},
		dtabRow{name: "pkg nested node_modules", phs: pkg, ops: dtabWriteOps, path: "packages/a/node_modules/x", want: Allow},
		dtabRow{name: "pkg vendor", phs: pkg, ops: dtabWriteOps, path: "vendor/autoload.php", want: Allow},
		dtabRow{name: "pkg manifest", phs: pkg, ops: dtabWriteOps, path: "package.json", want: Allow},
		dtabRow{name: "pkg lockfile", phs: pkg, ops: dtabWriteOps, path: "pnpm-lock.yaml", want: Allow},
		dtabRow{name: "pkg source write", phs: pkg, ops: dtabWriteOps, path: "src/index.js", want: Deny},
		dtabRow{name: "pkg source read", phs: pkg, ops: dtabReadOps, path: "src/index.js", want: Allow},
		dtabRow{name: "agent source write", phs: agent, ops: dtabWriteOps, path: "src/index.js", want: Allow},
		dtabRow{name: "agent root write", phs: agent, ops: dtabWriteOps, path: "", want: Deny},
		dtabRow{name: "agent .vscode", phs: agent, ops: dtabAllOps, path: ".vscode/settings.json", want: Deny},
		dtabRow{name: "agent .envrc", phs: agent, ops: dtabAllOps, path: ".envrc", want: Deny},
		dtabRow{name: "pkg .envrc read", phs: pkg, ops: dtabReadOps, path: ".envrc", want: Allow},
		dtabRow{name: "agent .git write", phs: agent, ops: dtabWriteOps, path: ".git/hooks/pre-commit", want: Deny},
	)
	dtabCheck(t, d, rows)
}
