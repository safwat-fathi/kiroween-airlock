package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Property 13 checks Requirement 9 criterion 12: the error Verify returns for a defect states a 1-based line number and
// one fixed defect kind, and nothing from the file. It builds a log whose records carry distinctive, secret-looking
// content in Phase, Op, Path and Detail, breaks it in one way, and judges the text of every error against four rules:
//
//   - it matches ^audit: verify: line N: audit: log is corrupt: KIND$ exactly, with N the line the defect is on and KIND
//     one of the seven fixed kinds;
//   - it holds none of the run-time markers that were injected;
//   - it shares no 8 bytes in a row with any line of the log, the one the corruption started from included, which covers
//     raw line bytes, a field of a decoded line, a quoted or escaped copy of either, and a clipped copy of a line over
//     LineCap;
//   - for Verify, it holds neither the path argument, its directory, its file name, nor a marker in that name. The same
//     log is also run through verifyReader, which is given no path, and the two error texts must be equal.
//
// The content is built at run time: each marker is a two-letter field tag, a hyphen and 5 to 37 random letters, digits
// and underscores, so markers are 8 to 40 bytes and no marker is part of another one or of the fixed text of an error.
// Some are wrapped in the prefix of a well-known credential format and in hostile characters (quote, backslash,
// newline, NUL, U+2028, a fragment of JSON), which the encoder escapes. The prefixes are in etSecretPrefixes, written in
// pieces, so that no line of this file looks like a key to scripts/kiro-secret-scan.py.
//
// The ways the log is broken (etAllClasses):
//
//	byteFlip, deleteLine, swapLines, repeatLine, reRender
//	    one corruption of the generator in gen_corrupt_test.go, over a log of 1 to 50 records.
//	prevBreak, hashBreak
//	    one line is rewritten as a canonical line with the right Seq, with a Prev (or a Hash) that is not the right one,
//	    and with the Hash recomputed where only Prev changed. The new value is a 64-digit hex string or a marker. A
//	    verifier that put the offending field in the message would leak it.
//	garbageLine
//	    a complete line that is not a record, among valid lines, followed by nothing, by valid lines, or by a Torn_Tail.
//	overLongLine, overLongTail
//	    a line of LineCap+1 bytes or more, with its newline or as a Torn_Tail, either a record that is correct in every
//	    way but its length or raw text. A verifier that echoed what it had read of the line would leak it.
//
// The injected content is in every record, or in one record that may or may not be the defective line. The property
// counts what it reached and fails on zero for every class, every kind it can reach, a defective line that holds the
// content and one that does not. The kind "sequence number overflow" cannot be reached through a log: it needs a record
// with Seq 18446744073709551615 and so 2^64-1 valid records before it. TestProp13OverflowKindHasTheFixedShape builds its
// text with corrupt() instead. Every helper here starts with "et".

// etFixedKinds is the fixed set of kinds an error text may name, written out here and not taken from the kind constants,
// so that a change to a constant is a change this test notices (TestProp13FixedKindsAreTheConstants).
var etFixedKinds = []string{
	"line too long",
	"malformed JSON",
	"non-canonical encoding",
	"sequence number out of order",
	"sequence number overflow",
	"prev does not chain",
	"hash mismatch",
}

// etOverflowKind is the one kind in etFixedKinds that no log reaches.
const etOverflowKind = "sequence number overflow"

// etErrShape is the exact shape of a defect's error text. Group 1 is the line number, group 2 the kind. Go's $ without
// the m flag matches only at the end of the text, so a trailing newline fails.
var etErrShape = func() *regexp.Regexp {
	alts := make([]string, len(etFixedKinds))
	for i, k := range etFixedKinds {
		alts[i] = regexp.QuoteMeta(k)
	}
	return regexp.MustCompile(`^audit: verify: line ([1-9][0-9]*): audit: log is corrupt: (` + strings.Join(alts, "|") + `)$`)
}()

// etSecretPrefixes are the starts of well-known credential formats and of credential-bearing text, each written in
// pieces. A value is one of them followed by a marker. The empty prefix gives a plain marker.
var etSecretPrefixes = []string{
	"",
	"s" + "k-ant-" + "api03-",
	"AK" + "IA",
	"g" + "hp_",
	"xox" + "b-",
	"Bearer ",
	"password=",
	strings.Repeat("-", 5) + "BEGIN PRIVATE " + "KEY" + strings.Repeat("-", 5) + " ",
}

// etHostile are the strings a value may start or end with: nothing (three times in thirteen), and characters and
// fragments that a careless message would pass through or that the JSON encoder must escape.
var etHostile = []string{"", "", "", `"`, `\`, "\n", "\r\n", "\x00", `","hash":"x`, `{"seq":1}`, "<&>", "\u2028", "é"}

// etMarkerAlphabet is what the random part of a marker is drawn from. It has no hyphen, so a marker holds exactly one
// hyphen, at offset 2, and a marker is never a substring of a marker with another tag.
const etMarkerAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"

// etDrawMarker draws a marker of 8 to 40 bytes that starts with tag and a hyphen.
func etDrawMarker(t *rapid.T, tag string) string {
	tail := rapid.StringOfN(rapid.SampledFrom([]rune(etMarkerAlphabet)), 5, 37, -1).Draw(t, tag+" marker")
	return tag + "-" + tail
}

// etDrawShape draws one of etSecretPrefixes.
func etDrawShape(t *rapid.T, label string) string {
	return rapid.SampledFrom(etSecretPrefixes).Draw(t, label+" shape")
}

// etContent is the content injected into a record: a value for each of four fields and the markers inside them.
type etContent struct {
	phase, op, path, detail string
	markers                 []string
	shaped                  bool // some value starts with the prefix of a credential format
	hostile                 bool // some value starts or ends with a hostile string
}

func etDrawContent(t *rapid.T) etContent {
	var c etContent
	for _, f := range []struct {
		tag string
		dst *string
	}{{"ph", &c.phase}, {"op", &c.op}, {"pa", &c.path}, {"de", &c.detail}} {
		marker := etDrawMarker(t, f.tag)
		before := rapid.SampledFrom(etHostile).Draw(t, f.tag+" before")
		shape := etDrawShape(t, f.tag)
		after := rapid.SampledFrom(etHostile).Draw(t, f.tag+" after")
		*f.dst = before + shape + marker + after
		c.markers = append(c.markers, marker)
		c.shaped = c.shaped || shape != ""
		c.hostile = c.hostile || before != "" || after != ""
	}
	return c
}

// etDrawInjection returns the indices of the records that carry the content: all of them a third of the time, otherwise
// one, with the first and last records drawn as often as the ones between.
func etDrawInjection(t *rapid.T, n int) []int {
	if rapid.IntRange(0, 2).Draw(t, "injection") == 0 {
		all := make([]int, n)
		for i := range all {
			all[i] = i
		}
		return all
	}
	return []int{gcDrawIndex(t, "injected record", 0, n-1)}
}

// The classes of corruption other than the five of the generator.
const (
	etPrevBreak = "prevBreak"
	etHashBreak = "hashBreak"
	etGarbage   = "garbageLine"
	etLongLine  = "overLongLine"
	etLongTail  = "overLongTail"
)

// etCustomClasses are the classes this file builds itself. Each fits a log of one record.
var etCustomClasses = []string{etPrevBreak, etHashBreak, etGarbage, etLongLine, etLongTail}

// etAllClasses lists every class the property draws, the five of the generator first.
var etAllClasses = func() []string {
	var all []string
	for _, k := range allCorruptKinds {
		all = append(all, k.String())
	}
	return append(all, etCustomClasses...)
}()

// etGenericKind returns the generator's corruption kind for a class name.
func etGenericKind(class string) (corruptKind, bool) {
	for _, k := range allCorruptKinds {
		if k.String() == class {
			return k, true
		}
	}
	return 0, false
}

// etCase is one damaged log and what the error for it must say.
type etCase struct {
	class string
	// orig is the valid log the corruption started from. data is the damaged log, the bytes Verify reads. logs holds both.
	orig, data []byte
	logs       [][]byte
	// markers are the markers that were put into the log, in orig or in data.
	markers []string
	// wantLine is the 1-based line of the first defect, one more than the records that verify before it. wantKind is the
	// kind the error must name, or "" when any kind will do.
	wantLine int
	wantKind string
	content  etContent
}

// etHolds reports whether line holds any of the markers.
func etHolds(line []byte, markers []string) bool {
	for _, m := range markers {
		if bytes.Contains(line, []byte(m)) {
			return true
		}
	}
	return false
}

// etDefectLine returns the line of data that the defect is on, without its newline, or nil when data has no such line.
func etDefectLine(data []byte, wantLine int) []byte {
	lines := bytes.Split(data, []byte{'\n'})
	if wantLine < 1 || wantLine > len(lines) {
		return nil
	}
	return lines[wantLine-1]
}

// etDrawCase draws a log with content injected into one record or all of them, and breaks it in one way.
func etDrawCase(t *rapid.T) etCase {
	t.Helper()
	n := gcDrawLogSize(t, 1)
	content := etDrawContent(t)
	recs := genRecords(recordOpts{}, n, n).Draw(t, "records")
	for _, i := range etDrawInjection(t, n) {
		recs[i].Phase, recs[i].Op, recs[i].Path, recs[i].Detail = content.phase, content.op, content.path, content.detail
	}
	orig := gcMemoryLog(t, recs)

	var fit []string
	for _, k := range allCorruptKinds {
		if k.minLines() <= n {
			fit = append(fit, k.String())
		}
	}
	fit = append(fit, etCustomClasses...)
	class := rapid.SampledFrom(fit).Draw(t, "class")

	cs := etCase{class: class, orig: orig, markers: slices.Clone(content.markers), content: content}
	if k, ok := etGenericKind(class); ok {
		c := corruptLog(t, orig, k)
		cs.data, cs.wantLine, cs.wantKind = c.Corrupted, c.WantLine, c.WantKind
	} else {
		switch class {
		case etPrevBreak:
			etBreakChain(t, &cs, false)
		case etHashBreak:
			etBreakChain(t, &cs, true)
		case etGarbage:
			etAddGarbage(t, &cs)
		case etLongLine:
			etAddOverLong(t, &cs, false)
		case etLongTail:
			etAddOverLong(t, &cs, true)
		default:
			t.Fatalf("etDrawCase: unknown class %q", class)
		}
	}
	cs.logs = [][]byte{cs.orig, cs.data}
	for _, m := range cs.markers {
		if !bytes.Contains(cs.orig, []byte(m)) && !bytes.Contains(cs.data, []byte(m)) {
			t.Fatalf("etDrawCase: marker %q is in neither the valid log nor the damaged one, so the case proves nothing", m)
		}
	}
	return cs
}

// etBreakChain rewrites one line as a canonical line with the right Seq and a Prev, or a Hash, that is wrong. A wrong
// Prev gets the Hash that covers it, so the Prev check is the first to fail and the kind is "prev does not chain". A
// wrong Hash leaves the rest alone, and the kind is "hash mismatch". The wrong value is a 64-digit hex string or a
// marker with a credential prefix, which a verifier that quoted the field would leak.
func etBreakChain(t *rapid.T, cs *etCase, hash bool) {
	t.Helper()
	lines := gcSplitLines(t, cs.orig)
	i := gcDrawIndex(t, "broken line", 0, len(lines)-1)
	var rec Record
	if err := json.Unmarshal(lines[i], &rec); err != nil {
		t.Fatalf("etBreakChain: line %d does not decode: %v", i+1, err)
	}
	tag, old, kind := "pv", rec.Prev, kindPrev
	if hash {
		tag, old, kind = "hx", rec.Hash, kindHash
	}
	var repl string
	if rapid.Bool().Draw(t, "broken with a marker") {
		marker := etDrawMarker(t, tag)
		repl = etDrawShape(t, tag) + marker
		cs.markers = append(cs.markers, marker)
	} else {
		repl = rapid.StringOfN(rapid.SampledFrom([]rune("0123456789abcdef")), 64, 64, -1).Draw(t, "broken with hex")
	}
	if repl == old {
		repl += "0"
	}
	if hash {
		rec.Hash = repl
	} else {
		rec.Prev = repl
		body, err := encodeBody(rec)
		if err != nil {
			t.Fatalf("etBreakChain: encodeBody: %v", err)
		}
		rec.Hash = chainHash(rec.Prev, body)
	}
	line, err := encodeLine(rec)
	if err != nil {
		t.Fatalf("etBreakChain: encodeLine: %v", err)
	}
	lines[i] = bytes.TrimSuffix(line, []byte{'\n'})
	cs.data, cs.wantLine, cs.wantKind = gcJoinLines(lines), i+1, kind
}

// etAddGarbage puts a complete line that is not a record after i valid lines, and follows it with nothing, with the rest
// of the valid lines, or with a Torn_Tail. The line holds a marker. Its kind is "malformed JSON", except for a JSON object
// that is not a canonical record, which is "non-canonical encoding", and for random bytes, where either may do.
func etAddGarbage(t *rapid.T, cs *etCase) {
	t.Helper()
	lines := gcSplitLines(t, cs.orig)
	i := gcDrawIndex(t, "valid lines before the garbage", 0, len(lines))
	marker := etDrawMarker(t, "gb")
	shaped := etDrawShape(t, "garbage") + marker
	oneLine := func(s string) string { return strings.ReplaceAll(s, "\n", " ") }

	// The marker is registered only when it is written into the log: a clipped line does not hold it.
	embedded := true
	var garbage []byte
	wantKind := kindMalformed
	switch rapid.IntRange(0, 4).Draw(t, "garbage form") {
	case 0: // text that is not JSON
		garbage = []byte(oneLine(shaped + " " + cs.content.detail))
	case 1: // a proper prefix of a record line
		src := lines[rapid.IntRange(0, len(lines)-1).Draw(t, "clipped line")]
		garbage = slices.Clone(src[:rapid.IntRange(1, len(src)-1).Draw(t, "clip at")])
		embedded = false
	case 2: // a JSON object that decodes and is not canonical
		b, err := json.Marshal(map[string]string{"phase": cs.content.phase, "detail": shaped})
		if err != nil {
			t.Fatalf("etAddGarbage: %v", err)
		}
		garbage, wantKind = b, kindNonCanonical
	case 3: // a JSON string
		b, err := json.Marshal(shaped + cs.content.path)
		if err != nil {
			t.Fatalf("etAddGarbage: %v", err)
		}
		garbage = b
	default: // random bytes around the marker
		raw := rapid.SliceOfN(rapid.Byte(), 8, 64).Draw(t, "random bytes")
		raw = bytes.ReplaceAll(raw, []byte{'\n'}, []byte{' '})
		garbage = append(append(raw, ' '), shaped...)
		wantKind = ""
	}

	out := gcJoinLines(append(slices.Clone(lines[:i]), garbage))
	switch rapid.IntRange(0, 2).Draw(t, "after the garbage") {
	case 1:
		out = append(out, gcJoinLines(lines[i:])...)
	case 2:
		out = append(out, "torn "+shaped...)
		embedded = true
	}
	if embedded {
		cs.markers = append(cs.markers, marker)
	}
	cs.data, cs.wantLine, cs.wantKind = out, i+1, wantKind
}

// etAddOverLong puts a line longer than LineCap after i valid lines: LineCap+1 bytes or more counting its newline, or,
// for a Torn_Tail, LineCap+1 bytes or more with no newline at all. The line is a record that is correct in every way but
// its length (right Seq, right Prev, right Hash) or raw text made of the markers.
func etAddOverLong(t *rapid.T, cs *etCase, torn bool) {
	t.Helper()
	lines := gcSplitLines(t, cs.orig)
	i := gcDrawIndex(t, "valid lines before the long line", 0, len(lines))
	var extra int
	switch rapid.IntRange(0, 3).Draw(t, "extra kind") {
	case 0:
		extra = 0
	case 1:
		extra = 1
	case 2:
		extra = rapid.SampledFrom([]int{verifyBufSize - 1, verifyBufSize, verifyBufSize + 1}).Draw(t, "extra at the read buffer")
	default:
		extra = rapid.IntRange(2, 3*verifyBufSize).Draw(t, "extra")
	}
	total := LineCap + 1 + extra // with the newline
	if torn {
		total++ // the newline is dropped below, and the tail must still be longer than LineCap
	}
	marker := etDrawMarker(t, "gb")
	cs.markers = append(cs.markers, marker)
	shaped := etDrawShape(t, "long line") + marker

	var big []byte
	if rapid.Bool().Draw(t, "long line is a record") {
		prev := Genesis
		if i > 0 {
			var last Record
			if err := json.Unmarshal(lines[i-1], &last); err != nil {
				t.Fatalf("etAddOverLong: line %d does not decode: %v", i, err)
			}
			prev = last.Hash
		}
		withMarker := cs.content
		withMarker.detail += " " + shaped
		big = etRecordLine(t, withMarker, uint64(i+1), prev, total)
	} else {
		unit := strings.Join([]string{cs.content.phase, cs.content.op, cs.content.path, cs.content.detail, shaped}, " ")
		unit = strings.ReplaceAll(unit, "\n", " ") + " "
		big = append(bytes.Repeat([]byte(unit), total/len(unit)+1)[:total-1], '\n')
	}
	if torn {
		big = big[:len(big)-1]
	}
	out := append(gcJoinLines(lines[:i]), big...)
	if !torn && rapid.Bool().Draw(t, "line after the long line") {
		out = append(out, shaped+"\n"...)
	}
	cs.data, cs.wantLine, cs.wantKind = out, i+1, kindLineTooLong
}

// etRecordLine returns the line of a record with the given Seq and Prev, the content in its fields, a correct Hash and
// exactly total bytes counting the newline, by padding Detail with 'x'.
func etRecordLine(tb rapid.TB, c etContent, seq uint64, prev string, total int) []byte {
	tb.Helper()
	rec := Record{
		Seq: seq, Time: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), Phase: c.phase, Op: c.op, Path: c.path,
		Decision: DecisionDeny, Detail: c.detail, Prev: prev, Hash: strings.Repeat("0", 64),
	}
	base, err := encodeLine(rec)
	if err != nil {
		tb.Fatalf("etRecordLine: encodeLine: %v", err)
	}
	if total < len(base) {
		tb.Fatalf("etRecordLine: a record needs %d bytes, more than the %d asked for", len(base), total)
	}
	rec.Detail += strings.Repeat("x", total-len(base))
	body, err := encodeBody(rec)
	if err != nil {
		tb.Fatalf("etRecordLine: encodeBody: %v", err)
	}
	rec.Hash = chainHash(rec.Prev, body)
	line, err := encodeLine(rec)
	if err != nil || len(line) != total {
		tb.Fatalf("etRecordLine: line of %d bytes and error %v, want %d bytes", len(line), err, total)
	}
	return line
}

// etWindow is the length of the shared run of bytes that counts as a copy of the log.
const etWindow = 8

// etSharedWindow returns an 8-byte window of text that occurs in any of the logs. A window of text never holds '\n', so a
// window found in a log lies inside one line. Two strings share a run of 8 or more bytes exactly when they share a window.
func etSharedWindow(text string, logs [][]byte) (string, bool) {
	seen := map[string]bool{}
	for i := 0; i+etWindow <= len(text); i++ {
		w := text[i : i+etWindow]
		if seen[w] {
			continue
		}
		seen[w] = true
		for _, l := range logs {
			if bytes.Contains(l, []byte(w)) {
				return w, true
			}
		}
	}
	return "", false
}

// etClip shortens text for a failure message, so a mutant that leaks a whole line does not print it.
func etClip(text string) string {
	if len(text) > 160 {
		return text[:160] + "..."
	}
	return text
}

// etJudge returns the kind an error text names, or an error naming the first rule the text breaks. markers and logs are
// what the text must not hold or share a window with, and paths are strings it must not hold.
func etJudge(text string, wantLine int, wantKind string, markers []string, logs [][]byte, paths []string) (string, error) {
	m := etErrShape.FindStringSubmatch(text)
	if m == nil {
		return "", fmt.Errorf("the error text is not \"audit: verify: line N: audit: log is corrupt: KIND\" with a fixed kind: %q", etClip(text))
	}
	if n, err := strconv.Atoi(m[1]); err != nil || n != wantLine {
		return "", fmt.Errorf("the error names line %s, want line %d: %q", m[1], wantLine, etClip(text))
	}
	kind := m[2]
	if wantKind != "" && kind != wantKind {
		return "", fmt.Errorf("the error names kind %q, want %q: %q", kind, wantKind, etClip(text))
	}
	for _, mk := range markers {
		if strings.Contains(text, mk) {
			return "", fmt.Errorf("the error text holds the injected marker %q: %q", mk, etClip(text))
		}
	}
	for _, p := range paths {
		if p != "" && strings.Contains(text, p) {
			return "", fmt.Errorf("the error text holds the path %q: %q", p, etClip(text))
		}
	}
	if w, ok := etSharedWindow(text, logs); ok {
		return "", fmt.Errorf("the error text shares the %d bytes %q with a line of the log: %q", etWindow, w, etClip(text))
	}
	return kind, nil
}

// etRequire ends the test through tb unless (records, tornTail, err) is the verdict the case demands and the error text
// passes etJudge. It returns the kind the error names.
func etRequire(tb rapid.TB, via string, cs etCase, paths []string, records int, tornTail bool, err error) string {
	tb.Helper()
	if err == nil {
		tb.Fatalf("%s accepted the log (%d records, tornTail=%v), want a defect at line %d: class %s", via, records, tornTail, cs.wantLine, cs.class)
	}
	if !errors.Is(err, ErrCorrupt) {
		tb.Fatalf("%s error %q does not wrap ErrCorrupt: class %s", via, etClip(err.Error()), cs.class)
	}
	if tornTail || records != cs.wantLine-1 {
		tb.Fatalf("%s = (%d, %v, %q), want %d records and no torn tail: class %s", via, records, tornTail, etClip(err.Error()), cs.wantLine-1, cs.class)
	}
	kind, jerr := etJudge(err.Error(), cs.wantLine, cs.wantKind, cs.markers, cs.logs, paths)
	if jerr != nil {
		tb.Fatalf("%s: class %s: %v", via, cs.class, jerr)
	}
	return kind
}

// etWriteLog writes data to a file in dir whose name holds nameMarker and returns its path.
func etWriteLog(tb rapid.TB, dir, nameMarker string, data []byte) string {
	tb.Helper()
	path := filepath.Join(dir, "log-"+nameMarker+".jsonl")
	// airlock:allow-host-fs the file lives in a test fixture directory under t.TempDir()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		tb.Fatalf("etWriteLog: %v", err)
	}
	return path
}

// Feature: quota-audit-journal, Property 13: Verify error text never carries log content
func TestProp13VerifyErrorTextNeverCarriesLogContent(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	classes := map[string]int{}
	kinds := map[string]int{}
	var checks, holds, notHolds, shaped, hostile, marked int

	rapid.Check(t, func(rt *rapid.T) {
		cs := etDrawCase(rt)
		checks++
		classes[cs.class]++
		if cs.content.shaped {
			shaped++
		}
		if cs.content.hostile {
			hostile++
		}
		if len(cs.markers) > len(cs.content.markers) {
			marked++
		}
		if etHolds(etDefectLine(cs.data, cs.wantLine), cs.markers) {
			holds++
		} else {
			notHolds++
		}

		dir := freshDir(rt, outer)
		nameMarker := etDrawMarker(rt, "fp")
		path := etWriteLog(rt, dir, nameMarker, cs.data)

		records, torn, err := Verify(path)
		kind := etRequire(rt, "Verify", cs, []string{path, dir, filepath.Base(path), nameMarker}, records, torn, err)
		kinds[kind]++

		rrecords, rtorn, rerr := verifyReader(bytes.NewReader(cs.data), nil)
		etRequire(rt, "verifyReader", cs, nil, rrecords, rtorn, rerr)
		if records != rrecords || torn != rtorn || err.Error() != rerr.Error() {
			rt.Fatalf("Verify = (%d, %v, %q) and verifyReader = (%d, %v, %q) differ: class %s",
				records, torn, etClip(err.Error()), rrecords, rtorn, etClip(rerr.Error()), cs.class)
		}

		// airlock:allow-host-fs the directory is a test fixture directory under t.TempDir()
		if err := os.RemoveAll(dir); err != nil {
			rt.Fatalf("remove fixture: %v", err)
		}
	})

	if checks == 0 {
		t.Fatal("rapid ran no checks")
	}
	for _, class := range etAllClasses {
		if classes[class] == 0 {
			t.Errorf("%d checks never broke a log with class %s", checks, class)
		}
	}
	for _, kind := range etFixedKinds {
		if kind != etOverflowKind && kinds[kind] == 0 {
			t.Errorf("%d checks never reached the defect kind %q", checks, kind)
		}
	}
	for name, n := range map[string]int{
		"a defective line that holds injected content":                   holds,
		"a defective line that holds none of it":                         notHolds,
		"a value with a credential prefix":                               shaped,
		"a value with a hostile character":                               hostile,
		"a marker in the broken Prev, the broken Hash or a garbage line": marked,
	} {
		if n == 0 {
			t.Errorf("%d checks never reached %s", checks, name)
		}
	}
}

// TestProp13FixedKindsAreTheConstants ties the list of kinds in this file to the constants Verify uses.
func TestProp13FixedKindsAreTheConstants(t *testing.T) {
	want := []string{kindLineTooLong, kindMalformed, kindNonCanonical, kindSeq, kindSeqOverflow, kindPrev, kindHash}
	if !slices.Equal(etFixedKinds, want) {
		t.Fatalf("etFixedKinds = %q, want the kind constants %q", etFixedKinds, want)
	}
	if etOverflowKind != kindSeqOverflow {
		t.Fatalf("etOverflowKind = %q, want %q", etOverflowKind, kindSeqOverflow)
	}
}

// TestProp13OverflowKindHasTheFixedShape builds the text of every kind, the unreachable overflow kind included, with
// corrupt(), and requires the error to wrap ErrCorrupt and to pass the same judgement as a text from Verify.
func TestProp13OverflowKindHasTheFixedShape(t *testing.T) {
	for _, kind := range etFixedKinds {
		err := corrupt(7, kind)
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("corrupt(7, %q) = %q, want errors.Is(err, ErrCorrupt)", kind, err)
		}
		if got, jerr := etJudge(err.Error(), 7, kind, nil, nil, nil); jerr != nil || got != kind {
			t.Errorf("etJudge(%q) = (%q, %v), want (%q, nil)", err, got, jerr, kind)
		}
	}
}

// TestProp13CheckerRejectsLeaks shows that the judgement can fail. The first rows are shape defects. The later rows give
// each of the other three rules a text that passes the shape, so that rule is the only thing that can reject it: a marker,
// a log, or a path that equals a piece of the fixed text.
func TestProp13CheckerRejectsLeaks(t *testing.T) {
	const ok = "audit: verify: line 3: audit: log is corrupt: hash mismatch"
	tests := []struct {
		name     string
		text     string
		wantLine int
		wantKind string
		markers  []string
		logs     [][]byte
		paths    []string
		pass     bool
	}{
		{name: "the fixed shape", text: ok, wantLine: 3, pass: true},
		{name: "the fixed shape with the kind required", text: ok, wantLine: 3, wantKind: "hash mismatch", pass: true},
		{name: "a different marker, log and path", text: ok, wantLine: 3, markers: []string{"pa-Zk3_x9QwE"},
			logs: [][]byte{[]byte(`{"seq":1,"path":"pa-Zk3_x9QwE"}` + "\n")}, paths: []string{"/tmp/audit.jsonl"}, pass: true},
		{name: "a log that shares seven bytes", text: ok, wantLine: 3, logs: [][]byte{[]byte("xmismatc ")}, pass: true},
		{name: "the wrong line", text: ok, wantLine: 4},
		{name: "the wrong kind", text: ok, wantLine: 3, wantKind: "prev does not chain"},
		{name: "line zero", text: "audit: verify: line 0: audit: log is corrupt: hash mismatch", wantLine: 0},
		{name: "a leading zero", text: "audit: verify: line 03: audit: log is corrupt: hash mismatch", wantLine: 3},
		{name: "a sign", text: "audit: verify: line +3: audit: log is corrupt: hash mismatch", wantLine: 3},
		{name: "no line number", text: "audit: verify: audit: log is corrupt: hash mismatch", wantLine: 3},
		{name: "a kind outside the set", text: "audit: verify: line 3: audit: log is corrupt: bad checksum", wantLine: 3},
		{name: "a path before the text", text: "/tmp/audit.jsonl: " + ok, wantLine: 3},
		{name: "text after the kind", text: ok + ": pa-Zk3_x9QwE", wantLine: 3},
		{name: "a field after the kind", text: ok + ` {"seq":3}`, wantLine: 3},
		{name: "a trailing newline", text: ok + "\n", wantLine: 3},
		{name: "a second line", text: ok + "\n" + ok, wantLine: 3},
		{name: "an open error", text: "audit: verify: open /tmp/audit.jsonl: no such file or directory", wantLine: 3},
		{name: "empty", text: "", wantLine: 3},
		{name: "a marker that equals part of the text", text: ok, wantLine: 3, markers: []string{"hash mismatch"}},
		{name: "a log line that holds part of the text", text: ok, wantLine: 3,
			logs: [][]byte{[]byte(`{"detail":"x audit: log is corrupt: y"}` + "\n")}},
		{name: "a log that shares exactly eight bytes", text: ok, wantLine: 3, logs: [][]byte{[]byte("..mismatch..")}},
		{name: "a log that is the text", text: ok, wantLine: 3, logs: [][]byte{[]byte(ok + "\n")}},
		{name: "a path that equals part of the text", text: ok, wantLine: 3, paths: []string{"log is corrupt"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			kind, err := etJudge(tc.text, tc.wantLine, tc.wantKind, tc.markers, tc.logs, tc.paths)
			if tc.pass && (err != nil || kind == "") {
				t.Fatalf("etJudge = (%q, %v), want a kind and nil", kind, err)
			}
			if !tc.pass && err == nil {
				t.Fatalf("etJudge = (%q, nil), want an error", kind)
			}
		})
	}
}
