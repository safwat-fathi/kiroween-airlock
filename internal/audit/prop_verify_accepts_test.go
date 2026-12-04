package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Property 11 checks that Verify accepts every log that Append produces, and that it reads the file without touching
// it. Each check builds a log through Create and Append in one of five shapes (no record, one record, a few, a large
// log, and several goroutines appending at once), gives the file a fixed old modification time and a mode drawn from a
// few values, takes a snapshot of the file and its directory, calls Verify, and takes a second snapshot. The log must
// verify as (record count, no torn tail, nil error), and the two snapshots must agree on the file's bytes, size, mode
// and modification time and on the names in the directory. Records may hold bytes that are not valid UTF-8 and strings
// with \n, \r, NUL, " and \, and may carry junk in Seq, Prev and Hash that Append must ignore.
//
// The file's mode and modification time are set before the snapshot so that the comparison has something to detect: a
// Verify that opened the file for writing would fail on a read-only fixture, one that changed the mode would show
// against a mode that is not 0600, and one that rewrote the file or touched its times would show against a time far in
// the past. Every helper here starts with "acc".

// accShape is the way a check builds its log.
type accShape int

const (
	accEmpty      accShape = iota // no record: the file is empty
	accOne                        // exactly one record
	accFew                        // 2 to accLargeMin-1 records
	accLarge                      // accLargeMin to accMaxRecords records
	accConcurrent                 // 2 to 8 goroutines append 1 to 6 records each
)

const (
	accMaxRecords = 50 // the largest log of the sequential shapes
	accLargeMin   = 40 // the fewest records of a large log
	accShowLimit  = 1500
)

var accShapes = []accShape{accEmpty, accOne, accFew, accLarge, accConcurrent}

func (s accShape) String() string {
	switch s {
	case accEmpty:
		return "empty log"
	case accOne:
		return "one-record log"
	case accFew:
		return "few-record log"
	case accLarge:
		return "large log"
	case accConcurrent:
		return "concurrent log"
	}
	return fmt.Sprintf("accShape(%d)", int(s))
}

// accRanges is the record count range of each sequential shape.
var accRanges = map[accShape][2]int{
	accEmpty: {0, 0},
	accOne:   {1, 1},
	accFew:   {2, accLargeMin - 1},
	accLarge: {accLargeMin, accMaxRecords},
}

// The mode and modification time a check gives the fixture before the first snapshot. A mode that is not 0600 shows a
// Verify that sets it back; a read-only mode shows a Verify that opens the file for writing; a time long past shows a
// Verify that rewrites or touches the file.
var (
	accModes = []fs.FileMode{0o600, 0o400, 0o640, 0o444}
	accTimes = []time.Time{time.Unix(1_000_000_000, 0), time.Unix(1_500_000_000, 123_456_789)}
)

// accSnap is what a check compares before and after Verify.
type accSnap struct {
	data    []byte
	size    int64
	mode    fs.FileMode
	mtime   time.Time
	entries []string // the names in the file's directory, sorted
}

// accTake reads the file at path and the names in its directory, and ends the test through tb on any error. It does
// not follow a symlink.
func accTake(tb rapid.TB, path string) accSnap {
	tb.Helper()
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("ReadFile(%q) = %v", path, err)
	}
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	info, err := os.Lstat(path)
	if err != nil {
		tb.Fatalf("Lstat(%q) = %v", path, err)
	}
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	dirEntries, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		tb.Fatalf("ReadDir(%q) = %v", filepath.Dir(path), err)
	}
	names := make([]string, len(dirEntries))
	for i, e := range dirEntries {
		names[i] = e.Name()
	}
	slices.Sort(names)
	return accSnap{data: data, size: info.Size(), mode: info.Mode(), mtime: info.ModTime(), entries: names}
}

// accFirstDiff returns the offset of the first byte at which a and b differ, or the length of the shorter when one is a
// prefix of the other.
func accFirstDiff(a, b []byte) int {
	n := min(len(a), len(b))
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	return n
}

// accDiff returns an error naming every way in which after differs from before, and nil when they agree on the bytes,
// size, mode and modification time of the file and on the names in its directory.
func accDiff(before, after accSnap) error {
	var problems []string
	if !bytes.Equal(before.data, after.data) {
		problems = append(problems, fmt.Sprintf("bytes changed (%d bytes before, %d after, first difference at offset %d)",
			len(before.data), len(after.data), accFirstDiff(before.data, after.data)))
	}
	if before.size != after.size {
		problems = append(problems, fmt.Sprintf("size changed from %d to %d", before.size, after.size))
	}
	if before.mode != after.mode {
		problems = append(problems, fmt.Sprintf("mode changed from %v to %v", before.mode, after.mode))
	}
	if !before.mtime.Equal(after.mtime) {
		problems = append(problems, fmt.Sprintf("modification time changed from %v to %v", before.mtime, after.mtime))
	}
	if !slices.Equal(before.entries, after.entries) {
		problems = append(problems, fmt.Sprintf("directory entries changed from %q to %q", before.entries, after.entries))
	}
	if len(problems) == 0 {
		return nil
	}
	return errors.New(strings.Join(problems, "; "))
}

// accSetMeta gives the file at path the mode and the modification time (and access time) a check wants. The time goes
// first, so that a read-only mode cannot get in its way.
func accSetMeta(tb rapid.TB, path string, mode fs.FileMode, at time.Time) {
	tb.Helper()
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	if err := os.Chtimes(path, at, at); err != nil {
		tb.Fatalf("Chtimes(%q) = %v", path, err)
	}
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	if err := os.Chmod(path, mode); err != nil {
		tb.Fatalf("Chmod(%q, %v) = %v", path, mode, err)
	}
}

// accShow quotes data for a failure message, cut to accShowLimit bytes.
func accShow(data []byte) string {
	if len(data) <= accShowLimit {
		return fmt.Sprintf("%q", data)
	}
	return fmt.Sprintf("%q... (%d more bytes)", data[:accShowLimit], len(data)-accShowLimit)
}

// accNote counts, in seen, the kinds of record content that recs hold, so that the property can fail when a run never
// reached one of them.
func accNote(seen map[string]int, recs []Record) {
	for _, r := range recs {
		for _, s := range []string{r.Phase, r.Op, r.Path, r.Decision, r.Detail} {
			if !utf8.ValidString(s) {
				seen["a field with invalid UTF-8"]++
			}
			if strings.Contains(s, "\x00") {
				seen["a field with NUL"]++
			}
			if strings.Contains(s, "\n") {
				seen["a field with a newline"]++
			}
			if strings.Contains(s, `"`) || strings.Contains(s, `\`) {
				seen["a field with a quote or backslash"]++
			}
		}
		if r.Seq != 0 || r.Prev != "" || r.Hash != "" {
			seen["a record with Seq, Prev or Hash set by the caller"]++
		}
		for _, d := range namedDecisions {
			if r.Decision == d {
				seen["decision "+d]++
			}
		}
	}
}

// accBuild builds the log of one check at dir/logFileName through Create and Append, and returns its path and the
// number of records appended.
func accBuild(rt *rapid.T, dir string, shape accShape, opts recordOpts, seen map[string]int) (path string, want int) {
	rt.Helper()
	if shape == accConcurrent {
		workers := rapid.IntRange(2, 8).Draw(rt, "goroutines")
		parts := make([][]Record, workers)
		for i := range parts {
			parts[i] = genRecords(opts, 1, 6).Draw(rt, fmt.Sprintf("records of goroutine %d", i+1))
			want += len(parts[i])
			accNote(seen, parts[i])
		}
		path = filepath.Join(dir, logFileName)
		chainAppend(rt, path, parts)
		return path, want
	}

	bounds, ok := accRanges[shape]
	if !ok {
		rt.Fatalf("no record range for %v", shape)
	}
	var recs []Record
	if bounds[1] > 0 {
		recs = genRecords(opts, bounds[0], bounds[1]).Draw(rt, "records")
	}
	accNote(seen, recs)
	return buildLog(rt, dir, recs), len(recs)
}

// Feature: quota-audit-journal, Property 11: Verify accepts every log Append produces
func TestProp11VerifyAcceptsEveryLogAppendProduces(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	seen := map[string]int{}
	var checks int

	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		checks++
		opts := recordOpts{
			invalidUTF8: rapid.Bool().Draw(rt, "invalidUTF8"),
			chainJunk:   rapid.Bool().Draw(rt, "chainJunk"),
		}
		shape := rapid.SampledFrom(accShapes).Draw(rt, "shape")
		mode := rapid.SampledFrom(accModes).Draw(rt, "mode")
		mtime := rapid.SampledFrom(accTimes).Draw(rt, "mtime")
		seen["shape: "+shape.String()]++
		if mode != 0o600 {
			seen["a file mode other than 0600"]++
		}

		path, want := accBuild(rt, dir, shape, opts, seen)
		accSetMeta(rt, path, mode, mtime)
		before := accTake(rt, path)

		got, torn, err := Verify(path)
		if got != want || torn || err != nil {
			rt.Fatalf("Verify = (%d, %v, %v), want (%d, false, nil)\nshape: %v, file mode %v, the file holds %d lines\nfile: %s",
				got, torn, err, want, shape, mode, bytes.Count(before.data, []byte{'\n'}), accShow(before.data))
		}

		after := accTake(rt, path)
		if err := accDiff(before, after); err != nil {
			rt.Fatalf("Verify changed the file or its directory: %v\nshape: %v, file mode %v", err, shape, mode)
		}
	})

	if checks == 0 {
		t.Fatal("rapid ran no checks")
	}
	var missed []string
	for _, s := range accShapes {
		if seen["shape: "+s.String()] == 0 {
			missed = append(missed, "shape: "+s.String())
		}
	}
	for _, name := range []string{
		"a file mode other than 0600",
		"a field with invalid UTF-8", "a field with NUL", "a field with a newline", "a field with a quote or backslash",
		"a record with Seq, Prev or Hash set by the caller",
	} {
		if seen[name] == 0 {
			missed = append(missed, name)
		}
	}
	for _, d := range namedDecisions {
		if seen["decision "+d] == 0 {
			missed = append(missed, "decision "+d)
		}
	}
	for _, name := range missed {
		t.Errorf("%d checks never reached %q, so the property did not cover it", checks, name)
	}
}

// TestProp11SnapshotDetectsChanges shows that the before and after comparison can fail: each row changes a valid log
// in one way after the first snapshot, and the comparison must report that way. Without it, a comparison that agreed
// on everything would make Property 11 pass vacuously.
func TestProp11SnapshotDetectsChanges(t *testing.T) {
	isolateEnv(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	recs := []Record{
		{Time: at, Phase: "pkg:install", Op: "open", Path: "a.txt", Decision: DecisionAllow},
		{Time: at, Phase: "agent:code", Op: "write", Path: ".env", Decision: DecisionCanary, Detail: "d"},
	}
	oldTime := accTimes[0]

	tests := []struct {
		name string
		edit func(t *testing.T, path string)
		want []string // substrings of the error; nil means the comparison must report no difference
	}{
		{"nothing changed", func(t *testing.T, path string) {}, nil},
		{"one byte flipped, size, mode and time restored", func(t *testing.T, path string) {
			data := accRead(t, path)
			data[len(data)/2] ^= 0x01
			accWrite(t, path, data)
			accSetMeta(t, path, 0o600, oldTime)
		}, []string{"bytes changed"}},
		{"one byte appended", func(t *testing.T, path string) {
			accWrite(t, path, append(accRead(t, path), 'x'))
			accSetMeta(t, path, 0o600, oldTime)
		}, []string{"bytes changed", "size changed"}},
		{"file truncated by one byte", func(t *testing.T, path string) {
			data := accRead(t, path)
			accWrite(t, path, data[:len(data)-1])
			accSetMeta(t, path, 0o600, oldTime)
		}, []string{"bytes changed", "size changed"}},
		{"mode changed", func(t *testing.T, path string) {
			accSetMeta(t, path, 0o640, oldTime)
		}, []string{"mode changed"}},
		{"modification time changed", func(t *testing.T, path string) {
			accSetMeta(t, path, 0o600, oldTime.Add(time.Second))
		}, []string{"modification time changed"}},
		{"file added to the directory", func(t *testing.T, path string) {
			accWrite(t, path+".tmp", []byte("x"))
		}, []string{"directory entries changed"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := buildLog(t, t.TempDir(), recs)
			accSetMeta(t, path, 0o600, oldTime)
			before := accTake(t, path)
			if n, torn, err := Verify(path); n != len(recs) || torn || err != nil {
				t.Fatalf("Verify on the fixture = (%d, %v, %v), want (%d, false, nil)", n, torn, err, len(recs))
			}
			if err := accDiff(before, accTake(t, path)); err != nil {
				t.Fatalf("Verify on the fixture changed it: %v", err)
			}

			tc.edit(t, path)
			err := accDiff(before, accTake(t, path))
			if tc.want == nil {
				if err != nil {
					t.Fatalf("accDiff = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatal("accDiff reported no difference after the edit")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("accDiff = %q, want it to contain %q", err, w)
				}
			}
		})
	}
}

// accRead returns the bytes of the file at path and ends the test on any error.
func accRead(t *testing.T, path string) []byte {
	t.Helper()
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// accWrite writes data to the file at path, creating it with mode 0600, and ends the test on any error.
func accWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
