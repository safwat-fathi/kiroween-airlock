package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Test support for the audit package: the Record generator, a helper that builds a valid log file, and a helper that
// gives each rapid check a fresh directory. Property tests and the corruption generator build on these.
//
// A rapid property that touches files looks like this:
//
//	func TestPropN(t *testing.T) {
//		isolateEnv(t)
//		outer := t.TempDir()
//		rapid.Check(t, func(rt *rapid.T) {
//			dir := freshDir(rt, outer)
//			recs := genRecords(recordOpts{}, 1, 20).Draw(rt, "records")
//			path := buildLog(rt, dir, recs)
//			...
//		})
//	}

// recordOpts selects what genRecord, genText and genDecision may produce. The zero value is the safe default: valid
// UTF-8 only, and Seq, Prev and Hash left empty.
type recordOpts struct {
	// invalidUTF8 lets string fields hold bytes that are not valid UTF-8. The encoder replaces such bytes with U+FFFD,
	// so a property that asserts a round trip must leave this false (Requirement 5 criterion 7). Properties about the
	// line framing (Requirement 5 criterion 6) turn it on.
	invalidUTF8 bool
	// chainJunk fills Seq, Prev and Hash with arbitrary values. Append must ignore all three and assign its own, so a
	// property that sets this checks that it does.
	chainJunk bool
}

// namedDecisions are the five Decision values airlock writes (the Decision* constants), in the order of the constants.
var namedDecisions = []string{DecisionAllow, DecisionDeny, DecisionCanary, DecisionHidden, DecisionJournalError}

// nearMissDecisions are strings close to a named Decision, or close to "allow" in particular. Append syncs for every
// one of them, because only the exact string "allow" skips the sync (Requirement 7). The empty string is in
// listedDecisions and not here.
var nearMissDecisions = []string{
	"Allow", "ALLOW", " allow", "allow ", "allow\n", "allow\x00", "alloW", "allowed", "all0w", "allow\u200b",
	"Deny", "DENY", "deny ", "Canary", "hidden\t", "journal_error", "journal-error ", "Journal-Error", "other", "unknown",
}

// listedDecisions are the Decision values the generator picks most often: the five named values, the two spellings of
// allow that the spec names, and the empty string.
var listedDecisions = append(slices.Clone(namedDecisions), "Allow", "ALLOW", "")

// hostileStrings are valid UTF-8 strings built to break a line-oriented format or a JSON encoder: every byte that
// could end a line or a string, an escape sequence, an embedded JSON object, HTML, terminal escapes and a few
// multi-byte characters.
var hostileStrings = []string{
	"\n", "\r", "\r\n", "\x00", `"`, `\`, `\"`, `\\`, `\n`, "a\nb", "line1\nline2\r\nline3", "nul\x00byte",
	`"quoted"`, `back\slash`, `{"hash":"x"}`, `","hash":"x`, "<script>&amp;</script>", "\u2028\u2029", "\t", "\x1b[31m",
	"\x7f", "é", "e\u0301", "日本語", "😀", "\ufeff", "\uffff", "\ufffd",
}

// hostileRunes are the runes that hostile strings are made of, for strings built one rune at a time.
var hostileRunes = []rune{'\n', '\r', 0, '"', '\\', '/', '<', '>', '&', '\t', 0x1b, 0x7f, 0x2028, 0x2029, 'é', '日', 'a', 'b', ' '}

// invalidUTF8Strings are strings that are not valid UTF-8: a lone continuation byte, a lone lead byte, an overlong
// encoding, an encoded surrogate, a truncated multi-byte sequence and invalid bytes between valid text.
var invalidUTF8Strings = []string{
	"\xff", "\xfe\xff", "\x80", "\xc3\x28", "\xc0\xaf", "\xe2\x82", "\xed\xa0\x80", "\xf0\x9f\x98", "a\xffb", "ok\x00\xc3",
}

var (
	plausiblePhases  = []string{"pkg:install", "agent:code", "", "unknown"}
	plausibleOps     = []string{"open", "read", "write", "rename", "unlink", "mkdir", "readlink", "walk", "create", "setattr"}
	plausiblePaths   = []string{"src/index.js", ".env", ".git/hooks/pre-commit", "node_modules/.bin/tool", "a/b/c.txt", ".airlock/state", "", "../x"}
	plausibleDetails = []string{"", "matched rule write.deny", "canary tripped", "verdict=deny reason=hidden", "journal pre-image failed"}
)

// genText returns a generator for one string field. A fifth of the values are empty, hostile or built from hostile
// runes, and the rest are one of the plausible values, a plausible value with a hostile string joined to it, or an
// arbitrary valid string. With opts.invalidUTF8 a further share holds bytes that are not valid UTF-8. Without it every
// value is valid UTF-8.
func genText(opts recordOpts, plausible []string) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		kinds := 6
		if opts.invalidUTF8 {
			kinds = 9
		}
		switch rapid.IntRange(0, kinds-1).Draw(t, "textKind") {
		case 0:
			return ""
		case 1:
			return rapid.SampledFrom(plausible).Draw(t, "plausible")
		case 2:
			return rapid.SampledFrom(hostileStrings).Draw(t, "hostile")
		case 3:
			return rapid.StringOfN(rapid.SampledFrom(hostileRunes), 1, 12, -1).Draw(t, "hostileRunes")
		case 4:
			return rapid.SampledFrom(plausible).Draw(t, "plausible") + rapid.SampledFrom(hostileStrings).Draw(t, "hostile")
		case 5:
			return rapid.StringN(0, 24, -1).Draw(t, "arbitrary")
		case 6:
			return rapid.SampledFrom(invalidUTF8Strings).Draw(t, "invalid")
		case 7:
			return string(rapid.SliceOfN(rapid.Byte(), 1, 16).Draw(t, "rawBytes"))
		default:
			return rapid.SampledFrom(plausible).Draw(t, "plausible") + rapid.SampledFrom(invalidUTF8Strings).Draw(t, "invalid") +
				rapid.SampledFrom(hostileStrings).Draw(t, "hostile")
		}
	})
}

// genDecision returns a generator for the Decision field: mostly the five named values, "Allow", "ALLOW" and the empty
// string, then near-misses of the named values, then arbitrary text. Property 9 relies on all three groups.
func genDecision(opts recordOpts) *rapid.Generator[string] {
	return rapid.Custom(func(t *rapid.T) string {
		switch rapid.IntRange(0, 9).Draw(t, "decisionKind") {
		case 0, 1, 2, 3, 4, 5:
			return rapid.SampledFrom(listedDecisions).Draw(t, "listed")
		case 6, 7:
			return rapid.SampledFrom(nearMissDecisions).Draw(t, "nearMiss")
		default:
			return genText(opts, listedDecisions).Draw(t, "arbitraryDecision")
		}
	})
}

// Bounds of the instants genTime draws: the first and last second of the years 1 and 9999. Inside them the encoder
// never fails, whatever the zone. Outside them a Record cannot be encoded.
var (
	minRecordUnix = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	maxRecordUnix = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
)

// genTime returns a generator for Record.Time: an instant that encodes, in UTC or in a fixed zone with an offset (Append
// stores UTC either way), with whole seconds and the largest sub-second value drawn more often than chance gives.
func genTime() *rapid.Generator[time.Time] {
	return rapid.Custom(func(t *rapid.T) time.Time {
		var sec int64
		switch rapid.IntRange(0, 4).Draw(t, "secKind") {
		case 0:
			sec = minRecordUnix
		case 1:
			sec = maxRecordUnix
		case 2:
			sec = rapid.Int64Range(1_700_000_000, 1_900_000_000).Draw(t, "recentSec")
		default:
			sec = rapid.Int64Range(minRecordUnix, maxRecordUnix).Draw(t, "anySec")
		}
		var nsec int64
		switch rapid.IntRange(0, 3).Draw(t, "nsecKind") {
		case 0:
			nsec = 0
		case 1:
			nsec = 999_999_999
		default:
			nsec = rapid.Int64Range(0, 999_999_999).Draw(t, "nsec")
		}
		at := time.Unix(sec, nsec)
		if rapid.IntRange(0, 2).Draw(t, "zoneKind") == 0 {
			offset := rapid.IntRange(-14*3600, 14*3600).Draw(t, "zoneOffset")
			return at.In(time.FixedZone("fixture", offset))
		}
		return at.UTC()
	})
}

// genRecord returns a generator for a Record. The six fields the caller supplies (Time, Phase, Op, Path, Decision and
// Detail) are weighted toward the shapes the requirements name: the five named decisions, "Allow", "ALLOW" and the empty
// string, and strings holding \n, \r, NUL, " and \. With opts.invalidUTF8, strings may also hold bytes that are not valid
// UTF-8. Every record it returns encodes: its line is far below LineCap and its time is in range.
//
// Seq, Prev and Hash are left empty, unless opts.chainJunk fills them with arbitrary values that Append must ignore.
func genRecord(opts recordOpts) *rapid.Generator[Record] {
	return rapid.Custom(func(t *rapid.T) Record {
		r := Record{
			Time:     genTime().Draw(t, "time"),
			Phase:    genText(opts, plausiblePhases).Draw(t, "phase"),
			Op:       genText(opts, plausibleOps).Draw(t, "op"),
			Path:     genText(opts, plausiblePaths).Draw(t, "path"),
			Decision: genDecision(opts).Draw(t, "decision"),
			Detail:   genText(opts, plausibleDetails).Draw(t, "detail"),
		}
		if opts.chainJunk {
			r.Seq = rapid.Uint64().Draw(t, "junkSeq")
			r.Prev = genText(opts, []string{Genesis, strings.Repeat("0", 64)}).Draw(t, "junkPrev")
			r.Hash = genText(opts, []string{strings.Repeat("a", 64), strings.Repeat("0", 64)}).Draw(t, "junkHash")
		}
		return r
	})
}

// genRecords returns a generator for between minN and maxN Records, each from genRecord(opts).
func genRecords(opts recordOpts, minN, maxN int) *rapid.Generator[[]Record] {
	return rapid.SliceOfN(genRecord(opts), minN, maxN)
}

// logFileName is the name buildLog gives the log inside the directory it is given.
const logFileName = "audit.jsonl"

// buildLog makes a valid log: it creates dir/audit.jsonl with Create, appends recs in order with Append, closes the log
// with Close, and returns the path. The log is closed on every path. It ends the test through tb.Fatalf on any error, so
// recs must be encodable (genRecord's are). dir must exist and must not already hold logFileName; give each rapid check
// its own directory from freshDir.
//
// With no records the file is empty. The records in the file differ from recs in Seq, Prev, Hash and the zone of Time,
// which Append assigns, and in any byte of a string field that is not valid UTF-8, which the encoder replaces.
func buildLog(tb rapid.TB, dir string, recs []Record) string {
	tb.Helper()
	path := filepath.Join(dir, logFileName)
	l, err := Create(path)
	if err != nil {
		tb.Fatalf("buildLog: Create(%q) = %v", path, err)
	}
	for i, r := range recs {
		if err := l.Append(r); err != nil {
			if cerr := l.Close(); cerr != nil {
				tb.Logf("buildLog: Close after a failed Append: %v", cerr)
			}
			tb.Fatalf("buildLog: Append of record %d of %d = %v", i+1, len(recs), err)
		}
	}
	if err := l.Close(); err != nil {
		tb.Fatalf("buildLog: Close = %v", err)
	}
	return path
}

// freshDir makes a new, empty directory under outer and returns its path. A rapid check runs its body many times, and
// rapid.T has no TempDir, so each check takes its fixture from here, with outer being the t.TempDir() of the test that
// called rapid.Check. The test removes outer, and so every directory freshDir made, when it ends. tb may be a
// *testing.T or a *rapid.T.
func freshDir(tb rapid.TB, outer string) string {
	tb.Helper()
	dir, err := os.MkdirTemp(outer, "check-*")
	if err != nil {
		tb.Fatalf("freshDir: %v", err)
	}
	return dir
}

// generatorExamples is how many seeded examples the generator tests draw. Example(seed) is deterministic, so the
// coverage counts below are the same on every run and the tests cannot flake.
const generatorExamples = 3000

func TestGenRecordCoversTheNamedShapes(t *testing.T) {
	counts := map[string]int{}
	note := func(name string, hit bool) {
		if hit {
			counts[name]++
		}
	}
	g := genRecord(recordOpts{})
	for seed := 0; seed < generatorExamples; seed++ {
		r := g.Example(seed)
		for _, s := range []string{r.Phase, r.Op, r.Path, r.Decision, r.Detail} {
			note("valid UTF-8", utf8.ValidString(s))
			note("newline", strings.Contains(s, "\n"))
			note("carriage return", strings.Contains(s, "\r"))
			note("NUL", strings.Contains(s, "\x00"))
			note("double quote", strings.Contains(s, `"`))
			note("backslash", strings.Contains(s, `\`))
			note("invalid UTF-8", !utf8.ValidString(s))
		}
		for _, d := range namedDecisions {
			note("decision "+d, r.Decision == d)
		}
		note(`decision "Allow"`, r.Decision == "Allow")
		note(`decision "ALLOW"`, r.Decision == "ALLOW")
		note("decision empty", r.Decision == "")
		note("decision near-miss", slices.Contains(nearMissDecisions, r.Decision))
		note("time in UTC", r.Time.Location() == time.UTC)
		note("time in a fixed zone", r.Time.Location() != time.UTC)
		note("time with zero nanoseconds", r.Time.Nanosecond() == 0)
		note("time with 999999999 nanoseconds", r.Time.Nanosecond() == 999_999_999)
		note("chain fields empty", r.Seq == 0 && r.Prev == "" && r.Hash == "")
	}

	if counts["invalid UTF-8"] != 0 {
		t.Errorf("the default generator produced %d strings that are not valid UTF-8, want none", counts["invalid UTF-8"])
	}
	want := []string{
		"valid UTF-8", "newline", "carriage return", "NUL", "double quote", "backslash",
		`decision "Allow"`, `decision "ALLOW"`, "decision empty", "decision near-miss",
		"time in UTC", "time in a fixed zone", "time with zero nanoseconds", "time with 999999999 nanoseconds",
		"chain fields empty",
	}
	for _, d := range namedDecisions {
		want = append(want, "decision "+d)
	}
	for _, name := range want {
		if counts[name] == 0 {
			t.Errorf("%d examples never produced %q, so the generator does not reach it", generatorExamples, name)
		}
	}
	// Every field is hostile or empty often enough that a property sees the shapes in a handful of checks.
	if got := counts["decision "+DecisionAllow]; got < generatorExamples/30 {
		t.Errorf("decision %q appeared in %d of %d examples, want at least %d", DecisionAllow, got, generatorExamples, generatorExamples/30)
	}
}

func TestGenRecordInvalidUTF8IsBehindTheFlag(t *testing.T) {
	g := genRecord(recordOpts{invalidUTF8: true})
	invalid, validOnly := 0, 0
	for seed := 0; seed < generatorExamples; seed++ {
		r := g.Example(seed)
		bad := false
		for _, s := range []string{r.Phase, r.Op, r.Path, r.Decision, r.Detail} {
			if !utf8.ValidString(s) {
				bad = true
			}
		}
		if bad {
			invalid++
		} else {
			validOnly++
		}
	}
	if invalid == 0 {
		t.Errorf("%d examples with invalidUTF8 set never held a string that is not valid UTF-8", generatorExamples)
	}
	if validOnly == 0 {
		t.Errorf("%d examples with invalidUTF8 set were all invalid; valid records must still appear", generatorExamples)
	}
	for _, s := range invalidUTF8Strings {
		if utf8.ValidString(s) {
			t.Errorf("invalidUTF8Strings holds %q, which is valid UTF-8", s)
		}
	}
	for _, s := range slices.Concat(hostileStrings, nearMissDecisions, listedDecisions) {
		if !utf8.ValidString(s) {
			t.Errorf("a pool that the default generator draws from holds %q, which is not valid UTF-8", s)
		}
	}
}

func TestGenRecordChainJunk(t *testing.T) {
	g := genRecord(recordOpts{chainJunk: true})
	junk := 0
	for seed := 0; seed < 200; seed++ {
		r := g.Example(seed)
		if r.Seq != 0 || r.Prev != "" || r.Hash != "" {
			junk++
		}
	}
	if junk == 0 {
		t.Error("chainJunk set, but no example had a non-empty Seq, Prev or Hash")
	}
}

// TestGenRecordIsEncodable checks that every record the generator can produce, with every option on, encodes and fits
// the line cap, so a property that fails on one has found a defect in the package and not in the generator.
func TestGenRecordIsEncodable(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		opts := recordOpts{invalidUTF8: rapid.Bool().Draw(rt, "invalidUTF8"), chainJunk: rapid.Bool().Draw(rt, "chainJunk")}
		r := genRecord(opts).Draw(rt, "record")
		r.Time = r.Time.UTC()
		line, err := encodeLine(r)
		if err != nil {
			rt.Fatalf("encodeLine(%+v) = %v", r, err)
		}
		if len(line) > LineCap {
			rt.Fatalf("line of %d bytes exceeds LineCap", len(line))
		}
		if !opts.invalidUTF8 {
			for _, s := range []string{r.Phase, r.Op, r.Path, r.Decision, r.Detail} {
				if !utf8.ValidString(s) {
					rt.Fatalf("invalidUTF8 is off, but a field holds %q", s)
				}
			}
		}
	})
}

func TestBuildLogBuildsAValidLog(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		recs := genRecords(recordOpts{chainJunk: true}, 0, 12).Draw(rt, "records")

		path := buildLog(rt, dir, recs)

		if path != filepath.Join(dir, logFileName) {
			rt.Fatalf("buildLog path = %q, want %q", path, filepath.Join(dir, logFileName))
		}
		data, err := os.ReadFile(path)
		if err != nil {
			rt.Fatal(err)
		}
		if got := bytes.Count(data, []byte{'\n'}); got != len(recs) {
			rt.Fatalf("the file holds %d lines, want %d", got, len(recs))
		}
		if len(data) > 0 && data[len(data)-1] != '\n' {
			rt.Fatalf("the file does not end in a newline")
		}
		n, torn, err := Verify(path)
		if n != len(recs) || torn || err != nil {
			rt.Fatalf("Verify = (%d, %v, %v), want (%d, false, nil)", n, torn, err, len(recs))
		}
		info, err := os.Stat(path)
		if err != nil {
			rt.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			rt.Fatalf("mode = %v, want 0600", info.Mode().Perm())
		}
	})
}

func TestBuildLogRefusesAnExistingLog(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	buildLog(t, dir, nil)

	spy := &spyTB{TB: t}
	func() {
		defer func() { _ = recover() }()
		buildLog(spy, dir, nil)
	}()
	if !spy.fatal {
		t.Fatal("buildLog on a directory that already holds the log did not fail the test")
	}
	if info, err := os.Stat(filepath.Join(dir, logFileName)); err != nil || info.Size() != 0 {
		t.Fatalf("existing log changed: info=%v err=%v", info, err)
	}
}

// spyTB wraps a TB and turns Fatalf into a recorded flag plus a panic, so a test can see that a helper ended the test
// without ending itself.
type spyTB struct {
	rapid.TB
	fatal bool
}

func (s *spyTB) Fatalf(format string, args ...any) {
	s.fatal = true
	panic("spyTB: fatal")
}

func TestFreshDirGivesDistinctEmptyDirectories(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	seen := map[string]bool{}
	for i := 0; i < 5; i++ {
		dir := freshDir(t, outer)
		if filepath.Dir(dir) != outer {
			t.Fatalf("freshDir = %q, want a direct child of %q", dir, outer)
		}
		if seen[dir] {
			t.Fatalf("freshDir returned %q twice", dir)
		}
		seen[dir] = true
		entries, err := os.ReadDir(dir)
		if err != nil || len(entries) != 0 {
			t.Fatalf("freshDir %q: entries=%v err=%v, want an empty directory", dir, entries, err)
		}
	}

	// Inside a rapid check, where there is no TempDir, it works the same way and still lands under outer.
	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		if filepath.Dir(dir) != outer || seen[dir] {
			rt.Fatalf("freshDir in a rapid check = %q, want a new child of %q", dir, outer)
		}
		seen[dir] = true
	})
}
