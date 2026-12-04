package audit

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Property 7 checks the line framing of Append (Requirement 5 criterion 6) on the bytes the Log hands to its file, with
// a checker that does not call encodeLine, encodeBody, encodeJSON or Verify. It runs every generated sequence of
// records twice: through a Log over memFile, where it sees each Write call on its own, and through a real file made by
// Create, where it sees the bytes each Append added to the file. The records may hold bytes that are not valid UTF-8 and
// strings with \n, \r, NUL, " and \, so a hostile field that the encoder leaves raw would put a second \n in a line, or
// no \n at the end. Every helper here starts with "nl".

// nlSingleLine returns an error unless chunk is exactly one audit line: some content, then one '\n' that is the last
// byte, with no other '\n' byte anywhere in it.
func nlSingleLine(chunk []byte) error {
	switch n := bytes.Count(chunk, []byte{'\n'}); {
	case n == 0:
		return fmt.Errorf("%d bytes hold no newline, want exactly one at the end", len(chunk))
	case n > 1:
		return fmt.Errorf("%d bytes hold %d newlines, want exactly one at the end", len(chunk), n)
	case chunk[len(chunk)-1] != '\n':
		return fmt.Errorf("the only newline is at byte %d of %d, not the last byte", bytes.IndexByte(chunk, '\n'), len(chunk))
	case len(chunk) == 1:
		return errors.New("the line is a bare newline, with no record before it")
	}
	return nil
}

// nlCheckFile returns an error unless data splits on '\n' into exactly want non-empty lines with nothing after the last
// '\n'. An empty file holds no lines and is valid only for want == 0.
func nlCheckFile(data []byte, want int) error {
	parts := bytes.Split(data, []byte{'\n'})
	if tail := parts[len(parts)-1]; len(tail) != 0 {
		return fmt.Errorf("%d bytes follow the last newline", len(tail))
	}
	lines := parts[:len(parts)-1]
	if len(lines) != want {
		return fmt.Errorf("the file splits into %d lines, want %d", len(lines), want)
	}
	for i, line := range lines {
		if len(line) == 0 {
			return fmt.Errorf("line %d is empty", i+1)
		}
	}
	return nil
}

// nlFields returns the five string fields of r that the generator fills with hostile text.
func nlFields(r Record) []string {
	return []string{r.Phase, r.Op, r.Path, r.Decision, r.Detail}
}

// nlNote adds to seen one entry for every kind of hostile content that any string field of r holds.
func nlNote(seen map[string]int, r Record) {
	for _, s := range nlFields(r) {
		for name, hit := range map[string]bool{
			"invalid UTF-8":   !utf8.ValidString(s),
			"newline":         strings.Contains(s, "\n"),
			"carriage return": strings.Contains(s, "\r"),
			"NUL":             strings.Contains(s, "\x00"),
			"double quote":    strings.Contains(s, `"`),
			"backslash":       strings.Contains(s, `\`),
		} {
			if hit {
				seen[name]++
			}
		}
	}
}

// nlCheckMem appends recs through a Log over memFile and fails tb unless every Append made exactly one Write whose bytes
// are one audit line, and the bytes that landed split into one line per record.
func nlCheckMem(tb rapid.TB, recs []Record) {
	tb.Helper()
	m := newMemFile()
	l := newLog(m, 0)
	for i, r := range recs {
		before := len(m.writeCalls())
		landed := len(m.bytes())
		if err := l.Append(r); err != nil {
			tb.Fatalf("memFile: Append of record %d of %d = %v", i+1, len(recs), err)
		}
		calls := m.writeCalls()
		if len(calls) != before+1 {
			tb.Fatalf("memFile: Append of record %d made %d Write calls, want 1", i+1, len(calls)-before)
		}
		if err := nlSingleLine(calls[before]); err != nil {
			tb.Fatalf("memFile: record %d (%+v): %v\nwritten: %q", i+1, r, err, calls[before])
		}
		if got := m.bytes()[landed:]; !bytes.Equal(got, calls[before]) {
			tb.Fatalf("memFile: record %d added %q to the file, but the Write call held %q", i+1, got, calls[before])
		}
	}
	if err := l.Close(); err != nil {
		tb.Fatalf("memFile: Close = %v", err)
	}
	if got := len(m.writeCalls()); got != len(recs) {
		tb.Fatalf("memFile: %d Write calls for %d records", got, len(recs))
	}
	if err := nlCheckFile(m.bytes(), len(recs)); err != nil {
		tb.Fatalf("memFile: %v\nfile: %q", err, m.bytes())
	}
}

// nlReadFile returns the bytes of the file at path, ending the test through tb on any error.
func nlReadFile(tb rapid.TB, path string) []byte {
	tb.Helper()
	// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
	data, err := os.ReadFile(path)
	if err != nil {
		tb.Fatalf("ReadFile(%q) = %v", path, err)
	}
	return data
}

// nlCheckFileLog appends recs through a Log made by Create at path and fails tb unless the bytes each Append added to the
// file are one audit line, and the finished file splits into one line per record with nothing after the last '\n'.
func nlCheckFileLog(tb rapid.TB, path string, recs []Record) {
	tb.Helper()
	l, err := Create(path)
	if err != nil {
		tb.Fatalf("Create(%q) = %v", path, err)
	}
	size := 0
	for i, r := range recs {
		if err := l.Append(r); err != nil {
			_ = l.Close()
			tb.Fatalf("file: Append of record %d of %d = %v", i+1, len(recs), err)
		}
		data := nlReadFile(tb, path)
		if len(data) <= size {
			_ = l.Close()
			tb.Fatalf("file: Append of record %d left the file at %d bytes, from %d", i+1, len(data), size)
		}
		if err := nlSingleLine(data[size:]); err != nil {
			_ = l.Close()
			tb.Fatalf("file: record %d (%+v): %v\nadded: %q", i+1, r, err, data[size:])
		}
		size = len(data)
	}
	if err := l.Close(); err != nil {
		tb.Fatalf("file: Close = %v", err)
	}
	data := nlReadFile(tb, path)
	if len(data) != size {
		tb.Fatalf("file: Close changed the file from %d to %d bytes", size, len(data))
	}
	if err := nlCheckFile(data, len(recs)); err != nil {
		tb.Fatalf("file: %v\nfile: %q", err, data)
	}
}

// Feature: quota-audit-journal, Property 7: An audit line always has exactly one trailing newline
func TestProp7AnAuditLineAlwaysHasExactlyOneTrailingNewline(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	seen := map[string]int{}
	var checks int

	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		recs := genRecords(recordOpts{invalidUTF8: true}, 1, 12).Draw(rt, "records")
		checks++
		for _, r := range recs {
			nlNote(seen, r)
		}

		nlCheckMem(rt, recs)
		nlCheckFileLog(rt, filepath.Join(dir, logFileName), recs)
	})

	if checks == 0 {
		t.Fatal("rapid ran no checks")
	}
	for _, name := range []string{"invalid UTF-8", "newline", "carriage return", "NUL", "double quote", "backslash"} {
		if seen[name] == 0 {
			t.Errorf("%d checks never appended a record with a field holding %s, so the property did not reach it", checks, name)
		}
	}
}

// TestProp7CheckerRejectsBadFraming shows the checker can fail: each row is a framing defect that Property 7 must catch.
// Without it, a checker that accepted every chunk would make the property pass vacuously.
func TestProp7CheckerRejectsBadFraming(t *testing.T) {
	line := `{"seq":1}` + "\n"
	for _, tc := range []struct {
		name  string
		chunk string
		ok    bool
	}{
		{"one line", line, true},
		{"a bare newline", "\n", false},
		{"nothing", "", false},
		{"no trailing newline", strings.TrimSuffix(line, "\n"), false},
		{"newline twice at the end", line + "\n", false},
		{"newline inside the line", `{"path":"a` + "\n" + `b"}` + "\n", false},
		{"newline inside and none at the end", `{"path":"a` + "\n" + `b"}`, false},
		{"carriage return inside is not a newline", `{"path":"a` + "\r" + `b"}` + "\n", true},
		{"two lines", line + line, false},
	} {
		t.Run("single line/"+tc.name, func(t *testing.T) {
			err := nlSingleLine([]byte(tc.chunk))
			if tc.ok && err != nil {
				t.Fatalf("nlSingleLine(%q) = %v, want nil", tc.chunk, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("nlSingleLine(%q) = nil, want an error", tc.chunk)
			}
		})
	}

	for _, tc := range []struct {
		name string
		data string
		want int
		ok   bool
	}{
		{"two lines", line + line, 2, true},
		{"an empty file and no records", "", 0, true},
		{"an empty file and one record", "", 1, false},
		{"no trailing newline", line + strings.TrimSuffix(line, "\n"), 2, false},
		{"bytes after the last newline", line + "x", 1, false},
		{"a blank line", line + "\n" + line, 3, false},
		{"one line too many", line + line, 1, false},
		{"one line too few", line, 2, false},
	} {
		t.Run("file/"+tc.name, func(t *testing.T) {
			err := nlCheckFile([]byte(tc.data), tc.want)
			if tc.ok && err != nil {
				t.Fatalf("nlCheckFile(%q, %d) = %v, want nil", tc.data, tc.want, err)
			}
			if !tc.ok && err == nil {
				t.Fatalf("nlCheckFile(%q, %d) = nil, want an error", tc.data, tc.want)
			}
		})
	}
}
