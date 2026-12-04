package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Property 8 appends records through Create and Append, reads the file back, decodes every line with encoding/json into
// a Record, and compares the six fields the caller supplied with what was appended. It does not call Verify, encodeLine
// or any other encoder function, so a defect that Append and the code Verify uses share cannot hide from it. Every helper
// here starts with "rt".

// rtMaxRecords bounds the records of one check. A record whose Decision is not "allow" is fsynced, and on macOS an fsync
// is a full flush, so the bound keeps 1,000 checks fast.
const rtMaxRecords = 12

// rtHostileChars are the characters Property 8 must see in a caller field at least once across a run: the ones that end
// a line or a string in a naive encoder, and the three that encoding/json escapes as HTML by default.
var rtHostileChars = []string{"\n", "\r", "\x00", `"`, `\`, "<", ">", "&"}

// rtHostileFragments are valid UTF-8 strings built from rtHostileChars and a few look-alikes. A fragment is appended to
// a field after genRecord has built it, so the property does not depend on how often the generator picks a hostile value.
var rtHostileFragments = []string{
	"\n", "\r", "\r\n", "\x00", `"`, `\`, `\"`, `\n`, `\u0000`, "<", ">", "&", "<script>&amp;</script>", "&lt;", "\u2028",
}

// rtGenRecord returns a generator for a Record whose string fields are all valid UTF-8 (the zero recordOpts) and whose
// fields often end in a hostile fragment. Seq, Prev and Hash are empty.
func rtGenRecord() *rapid.Generator[Record] {
	return rapid.Custom(func(t *rapid.T) Record {
		r := genRecord(recordOpts{}).Draw(t, "base")
		for i, field := range []*string{&r.Phase, &r.Op, &r.Path, &r.Decision, &r.Detail} {
			if rapid.IntRange(0, 2).Draw(t, fmt.Sprintf("hostileField%d", i)) == 0 {
				*field += rapid.SampledFrom(rtHostileFragments).Draw(t, fmt.Sprintf("hostileFragment%d", i))
			}
		}
		return r
	})
}

// rtFields returns the string fields of r that the caller supplies, in the order of the Record.
func rtFields(r Record) []string {
	return []string{r.Phase, r.Op, r.Path, r.Decision, r.Detail}
}

// rtIsHash reports whether s is 64 lower-case hexadecimal digits.
func rtIsHash(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// rtLines splits the bytes of a log into its lines. An empty file has no lines. A file that does not end in '\n' is an
// error, because Append never leaves a torn line behind.
func rtLines(data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if data[len(data)-1] != '\n' {
		return nil, errors.New("the file does not end in a newline")
	}
	return bytes.Split(data[:len(data)-1], []byte{'\n'}), nil
}

// rtCompare checks one decoded record against the record the caller appended. Phase, Op, Path, Decision and Detail must
// be equal as strings. Time must be the same instant as sent.Time and must be stored in UTC, because Append converts it
// before encoding (the encoder writes a zone offset only to the minute). Seq, Prev and Hash must be what Append assigns:
// wantSeq, wantPrev, and a lower-case SHA-256 hex digest. It returns nil, or an error that lists every difference.
func rtCompare(got, sent Record, wantSeq uint64, wantPrev string) error {
	var bad []string
	diff := func(name string, got, want any) {
		bad = append(bad, fmt.Sprintf("%s = %q, want %q", name, fmt.Sprint(got), fmt.Sprint(want)))
	}
	if got.Seq != wantSeq {
		diff("seq", got.Seq, wantSeq)
	}
	if got.Prev != wantPrev {
		diff("prev", got.Prev, wantPrev)
	}
	if !rtIsHash(got.Hash) {
		diff("hash", got.Hash, "64 lower-case hex digits")
	}
	if got.Phase != sent.Phase {
		diff("phase", got.Phase, sent.Phase)
	}
	if got.Op != sent.Op {
		diff("op", got.Op, sent.Op)
	}
	if got.Path != sent.Path {
		diff("path", got.Path, sent.Path)
	}
	if got.Decision != sent.Decision {
		diff("decision", got.Decision, sent.Decision)
	}
	if got.Detail != sent.Detail {
		diff("detail", got.Detail, sent.Detail)
	}
	want := sent.Time.UTC()
	if !got.Time.Equal(want) {
		diff("time", got.Time.Format(time.RFC3339Nano), want.Format(time.RFC3339Nano))
	}
	if _, off := got.Time.Zone(); off != 0 {
		diff("time zone offset in seconds", off, 0)
	}
	if len(bad) == 0 {
		return nil
	}
	return errors.New(strings.Join(bad, "; "))
}

// rtCoverage counts what the checks of one run reached, so the test can fail on a case that never happened.
type rtCoverage struct {
	logs        int // checks that appended at least one record
	records     int // records appended
	nonUTCTimes int // records appended with a Time that is not in UTC
	subSecond   int // records appended with a Time that has a sub-second part
	chars       map[string]int
}

// Feature: quota-audit-journal, Property 8: Audit append round trip
func TestProp8AuditAppendRoundTrip(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	cov := rtCoverage{chars: map[string]int{}}

	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		sent := rapid.SliceOfN(rtGenRecord(), 0, rtMaxRecords).Draw(rt, "records")
		for i, r := range sent {
			for _, s := range rtFields(r) {
				if !utf8.ValidString(s) {
					rt.Fatalf("the generator produced record %d with %q, which is not valid UTF-8, so a round trip is not owed", i+1, s)
				}
			}
		}

		path := buildLog(rt, dir, sent)

		// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
		data, err := os.ReadFile(path)
		if err != nil {
			rt.Fatalf("ReadFile = %v", err)
		}
		lines, err := rtLines(data)
		if err != nil {
			rt.Fatalf("%v (%d records appended)", err, len(sent))
		}
		if len(lines) != len(sent) {
			rt.Fatalf("the file holds %d lines, the caller appended %d records", len(lines), len(sent))
		}

		prev := Genesis
		for i, line := range lines {
			var got Record
			if err := json.Unmarshal(line, &got); err != nil {
				rt.Fatalf("line %d does not decode: %v\nline: %q", i+1, err, line)
			}
			if err := rtCompare(got, sent[i], uint64(i+1), prev); err != nil {
				rt.Fatalf("line %d does not round trip: %v\nsent: %+v\nline: %q", i+1, err, sent[i], line)
			}
			prev = got.Hash
		}

		if len(sent) > 0 {
			cov.logs++
		}
		for _, r := range sent {
			cov.records++
			if r.Time.Location() != time.UTC {
				cov.nonUTCTimes++
			}
			if r.Time.Nanosecond() != 0 {
				cov.subSecond++
			}
			for _, s := range rtFields(r) {
				for _, c := range rtHostileChars {
					if strings.Contains(s, c) {
						cov.chars[c]++
					}
				}
			}
		}
	})

	if cov.logs == 0 {
		t.Error("no check appended a record")
	}
	if cov.nonUTCTimes == 0 {
		t.Error("no record was appended with a Time outside UTC, so the conversion to UTC was never exercised")
	}
	if cov.subSecond == 0 {
		t.Error("no record was appended with a sub-second Time")
	}
	for _, c := range rtHostileChars {
		if cov.chars[c] == 0 {
			t.Errorf("no appended field held %q", c)
		}
	}
}

// TestProp8CompareRejectsDifferences shows the comparison in Property 8 can fail. It starts from a record that rtCompare
// accepts, changes one thing at a time, and requires an error that names the change. Without it, a comparison that
// accepted everything would make the property pass vacuously.
func TestProp8CompareRejectsDifferences(t *testing.T) {
	zone := time.FixedZone("fixture", 3*3600+25*60+45)
	sentAt := time.Date(2026, 1, 2, 3, 4, 5, 123456789, zone)
	sent := Record{Time: sentAt, Phase: "pkg:install", Op: "write", Path: "a\n\"b\\<>&", Decision: DecisionDeny, Detail: "d\x00"}
	hash := strings.Repeat("ab", 32)
	good := Record{
		Seq: 3, Time: sentAt.UTC(), Phase: sent.Phase, Op: sent.Op, Path: sent.Path, Decision: sent.Decision, Detail: sent.Detail,
		Prev: "previous", Hash: hash,
	}
	if err := rtCompare(good, sent, 3, "previous"); err != nil {
		t.Fatalf("rtCompare on a faithful record = %v, want nil", err)
	}

	tests := []struct {
		name string
		edit func(r *Record)
		want string // a substring of the error
	}{
		{"seq", func(r *Record) { r.Seq = 4 }, "seq ="},
		{"prev", func(r *Record) { r.Prev = "other" }, "prev ="},
		{"hash empty", func(r *Record) { r.Hash = "" }, "hash ="},
		{"hash short", func(r *Record) { r.Hash = hash[:63] }, "hash ="},
		{"hash upper case", func(r *Record) { r.Hash = strings.ToUpper(hash) }, "hash ="},
		{"phase dropped", func(r *Record) { r.Phase = "" }, "phase ="},
		{"op changed", func(r *Record) { r.Op = "read" }, "op ="},
		{"path newline lost", func(r *Record) { r.Path = strings.ReplaceAll(r.Path, "\n", "") }, "path ="},
		{"path html escaped", func(r *Record) { r.Path = strings.ReplaceAll(r.Path, "<", `\u003c`) }, "path ="},
		{"decision case changed", func(r *Record) { r.Decision = "DENY" }, "decision ="},
		{"detail dropped", func(r *Record) { r.Detail = "" }, "detail ="},
		{"detail NUL lost", func(r *Record) { r.Detail = "d" }, "detail ="},
		{"time one nanosecond off", func(r *Record) { r.Time = r.Time.Add(time.Nanosecond) }, "time ="},
		{"time truncated to seconds", func(r *Record) { r.Time = r.Time.Truncate(time.Second) }, "time ="},
		{"time truncated to the minute", func(r *Record) { r.Time = sentAt.Truncate(time.Minute).UTC() }, "time ="},
		{"time left in the caller's zone", func(r *Record) { r.Time = sentAt }, "time zone offset"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := good
			tc.edit(&got)
			err := rtCompare(got, sent, 3, "previous")
			if err == nil {
				t.Fatal("rtCompare accepted a record that differs from the one appended")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("rtCompare error = %q, want it to contain %q", err, tc.want)
			}
		})
	}

	// The same instant in another zone is not a difference of instant, but it is a difference of storage.
	t.Run("same instant in another zone", func(t *testing.T) {
		got := good
		got.Time = sentAt
		err := rtCompare(got, sent, 3, "previous")
		if err == nil || strings.Contains(err.Error(), "time =") {
			t.Fatalf("rtCompare = %v, want only the zone offset to be reported", err)
		}
	})
}
