package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"
)

// Property 6 checks the hash chain with a checker of its own. The checker does not call Verify, encodeBody,
// encodeLine, encodeJSON or chainHash. It splits the file on '\n', decodes each line, cuts the hash field off the end
// of the line by byte surgery, and recomputes the SHA-256 itself, so a defect shared by Append and the code Verify
// uses cannot hide from it. Every helper here starts with "chain".

const (
	chainHashKey = `,"hash":"`
	chainHashLen = 64
	// chainTailLen is the length of `,"hash":"<64 hex>"}`, the end of every line.
	chainTailLen = len(chainHashKey) + chainHashLen + len(`"}`)
)

// chainSplit cuts the hash field off the end of line. It returns the Record_Body (the line with `,"hash":"<64 hex>"}`
// replaced by `}`) and the hash text, and an error when the line does not end in that shape.
func chainSplit(line []byte) (body []byte, hash string, err error) {
	if len(line) <= chainTailLen {
		return nil, "", errors.New("line is too short to end in a hash field")
	}
	cut := len(line) - chainTailLen
	tail := line[cut:]
	if !bytes.HasPrefix(tail, []byte(chainHashKey)) || !bytes.HasSuffix(tail, []byte(`"}`)) {
		return nil, "", errors.New(`line does not end in ,"hash":"<64 hex>"}`)
	}
	hash = string(tail[len(chainHashKey) : len(chainHashKey)+chainHashLen])
	for i := 0; i < len(hash); i++ {
		if c := hash[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return nil, "", errors.New("hash field is not 64 lower-case hex digits")
		}
	}
	return append(slices.Clone(line[:cut]), '}'), hash, nil
}

// chainRecompute returns the lower-case hex SHA-256 of prev followed by body.
func chainRecompute(prev string, body []byte) string {
	h := sha256.New()
	h.Write([]byte(prev))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// chainCheck is the independent checker. It returns the records of data in file order, or an error naming the first
// line that breaks the chain: a file that does not end in '\n', a line that does not decode, a Seq that is not 1, 2,
// 3, a Prev that is not Genesis and then the previous Hash, or a Hash that is not SHA-256 of Prev followed by the body.
// An empty file is a valid chain of no records.
func chainCheck(data []byte) ([]Record, error) {
	parts := bytes.Split(data, []byte{'\n'})
	if len(parts[len(parts)-1]) != 0 {
		return nil, errors.New("the file does not end in a newline")
	}
	lines := parts[:len(parts)-1]

	recs := make([]Record, 0, len(lines))
	wantPrev := Genesis
	for i, line := range lines {
		n := i + 1
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("line %d: does not decode: %w", n, err)
		}
		if rec.Seq != uint64(n) {
			return nil, fmt.Errorf("line %d: seq is %d, want %d", n, rec.Seq, n)
		}
		if rec.Prev != wantPrev {
			return nil, fmt.Errorf("line %d: prev is %q, want %q", n, rec.Prev, wantPrev)
		}
		body, hash, err := chainSplit(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if want := chainRecompute(wantPrev, body); hash != want || rec.Hash != want {
			return nil, fmt.Errorf("line %d: hash is %q (field %q), want %q", n, hash, rec.Hash, want)
		}
		wantPrev = hash
		recs = append(recs, rec)
	}
	return recs, nil
}

// chainKey names a record by the six fields the caller supplies. The time goes in as seconds and nanoseconds, because
// UnixNano overflows in the years the generator reaches. %q is injective on strings, so two records share a key only
// when they are equal in every caller-supplied field.
func chainKey(r Record) string {
	at := r.Time.UTC()
	return fmt.Sprintf("%d.%09d|%q|%q|%q|%q|%q", at.Unix(), at.Nanosecond(), r.Phase, r.Op, r.Path, r.Decision, r.Detail)
}

func chainKeys(recs []Record) []string {
	keys := make([]string, len(recs))
	for i, r := range recs {
		keys[i] = chainKey(r)
	}
	return keys
}

// chainAppend creates a log at path and appends parts[i] from goroutine i, each in its own order. With one part the
// caller's goroutine does the appends. With more, every goroutine waits behind a barrier and the barrier opens when all
// are ready, so Append calls overlap under -race. It closes the log and ends the test through tb on any error.
func chainAppend(tb rapid.TB, path string, parts [][]Record) {
	tb.Helper()
	l, err := Create(path)
	if err != nil {
		tb.Fatalf("Create(%q) = %v", path, err)
	}
	errs := make([]error, len(parts))
	if len(parts) == 1 {
		for _, r := range parts[0] {
			if err := l.Append(r); err != nil {
				errs[0] = err
				break
			}
		}
	} else {
		var ready, done sync.WaitGroup
		start := make(chan struct{})
		for i := range parts {
			ready.Add(1)
			done.Add(1)
			go func() {
				defer done.Done()
				ready.Done()
				<-start
				for _, r := range parts[i] {
					if err := l.Append(r); err != nil {
						errs[i] = err
						return
					}
					runtime.Gosched() // give the other goroutines a turn between records
				}
			}()
		}
		ready.Wait()
		close(start)
		done.Wait()
	}
	closeErr := l.Close()
	for i, err := range errs {
		if err != nil {
			tb.Fatalf("Append from goroutine %d of %d = %v", i+1, len(parts), err)
		}
	}
	if closeErr != nil {
		tb.Fatalf("Close = %v", closeErr)
	}
}

// Feature: quota-audit-journal, Property 6: Append builds a correct hash chain
func TestProp6AppendBuildsACorrectHashChain(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	var single, concurrent int

	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		opts := recordOpts{chainJunk: rapid.Bool().Draw(rt, "chainJunk")}

		// One goroutine appends 0 to 20 records in order, or 2 to 8 goroutines append 1 to 6 records each at once.
		workers := 1
		if rapid.Bool().Draw(rt, "concurrent") {
			workers = rapid.IntRange(2, 8).Draw(rt, "workers")
		}
		var parts [][]Record
		if workers == 1 {
			single++
			parts = [][]Record{genRecords(opts, 0, 20).Draw(rt, "records")}
		} else {
			concurrent++
			for i := 0; i < workers; i++ {
				parts = append(parts, genRecords(opts, 1, 6).Draw(rt, fmt.Sprintf("records of goroutine %d", i+1)))
			}
		}
		var want []Record
		for _, p := range parts {
			want = append(want, p...)
		}

		path := filepath.Join(dir, logFileName)
		chainAppend(rt, path, parts)

		// airlock:allow-host-fs the log lives in a test fixture directory under t.TempDir()
		data, err := os.ReadFile(path)
		if err != nil {
			rt.Fatalf("ReadFile = %v", err)
		}
		got, err := chainCheck(data)
		if err != nil {
			rt.Fatalf("the file is not a valid chain (%d goroutines): %v", workers, err)
		}

		// Every appended record is in the file exactly once, with the fields the caller supplied.
		gotKeys, wantKeys := chainKeys(got), chainKeys(want)
		if workers > 1 {
			// The order across goroutines is the scheduler's, so compare as multisets.
			slices.Sort(gotKeys)
			slices.Sort(wantKeys)
		}
		if !slices.Equal(gotKeys, wantKeys) {
			rt.Fatalf("the file holds %d records, the callers appended %d, and they differ (%d goroutines)\n got: %q\nwant: %q",
				len(got), len(want), workers, gotKeys, wantKeys)
		}
	})

	if single == 0 {
		t.Error("no check appended from a single goroutine")
	}
	if concurrent == 0 {
		t.Error("no check appended from 2 to 8 concurrent goroutines")
	}
}

// chainJoin joins lines back into file bytes, one '\n' after each.
func chainJoin(lines [][]byte) []byte {
	return append(bytes.Join(lines, []byte{'\n'}), '\n')
}

// chainReline rebuilds a line from a Record_Body and a hash.
func chainReline(body []byte, hash string) []byte {
	return []byte(string(body[:len(body)-1]) + chainHashKey + hash + `"}`)
}

// TestProp6CheckerRejectsBrokenChains shows the checker can fail: each row breaks a valid log in one way and the
// checker must report that way. Without it, a checker that accepted everything would make Property 6 pass vacuously.
func TestProp6CheckerRejectsBrokenChains(t *testing.T) {
	isolateEnv(t)
	at := time.Date(2026, 1, 2, 3, 4, 5, 6, time.UTC)
	recs := []Record{
		{Time: at, Phase: "pkg:install", Op: "open", Path: "a.txt", Decision: DecisionAllow},
		{Time: at, Phase: "pkg:install", Op: "write", Path: "b.txt", Decision: DecisionDeny, Detail: "d"},
		{Time: at, Phase: "agent:code", Op: "read", Path: ".env", Decision: DecisionCanary},
		{Time: at, Phase: "agent:code", Op: "walk", Path: "src", Decision: DecisionAllow},
	}
	valid, err := os.ReadFile(buildLog(t, t.TempDir(), recs)) // airlock:allow-host-fs fixture under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := chainCheck(valid); err != nil || len(got) != len(recs) {
		t.Fatalf("chainCheck on a valid log = (%d records, %v), want (%d, nil)", len(got), err, len(recs))
	}
	if got, err := chainCheck(nil); err != nil || len(got) != 0 {
		t.Fatalf("chainCheck on an empty file = (%d records, %v), want (0, nil)", len(got), err)
	}
	lines := bytes.Split(bytes.TrimSuffix(valid, []byte{'\n'}), []byte{'\n'})
	if len(lines) != len(recs) {
		t.Fatalf("fixture has %d lines, want %d", len(lines), len(recs))
	}
	with := func(edit func(l [][]byte) [][]byte) []byte {
		return chainJoin(edit(slices.Clone(lines)))
	}
	// A line that is internally consistent after the edit, so only the chain rules can reject it.
	reforged := func(i int, edit func(body []byte) (newBody []byte, hashOver string)) []byte {
		body, _, err := chainSplit(lines[i])
		if err != nil {
			t.Fatal(err)
		}
		newBody, hashOver := edit(body)
		out := slices.Clone(lines)
		out[i] = chainReline(newBody, chainRecompute(hashOver, newBody))
		return chainJoin(out)
	}
	prevOf := func(i int) string {
		_, h, err := chainSplit(lines[i-1])
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	zeros := strings.Repeat("0", chainHashLen)

	tests := []struct {
		name string
		data []byte
		want string // a substring of the error
	}{
		{"no trailing newline", valid[:len(valid)-1], "newline"},
		{"partial last line", valid[:len(valid)-10], "newline"},
		{"blank line", with(func(l [][]byte) [][]byte { return slices.Insert(l, 2, []byte{}) }), "decode"},
		{"first record deleted", with(func(l [][]byte) [][]byte { return slices.Delete(l, 0, 1) }), "seq is 2, want 1"},
		{"middle record deleted", with(func(l [][]byte) [][]byte { return slices.Delete(l, 1, 2) }), "seq is 3, want 2"},
		{"record repeated", with(func(l [][]byte) [][]byte { return slices.Insert(l, 2, l[1]) }), "seq is 2, want 3"},
		{"records swapped", with(func(l [][]byte) [][]byte { l[1], l[2] = l[2], l[1]; return l }), "seq is 3, want 2"},
		{"hash digit changed", with(func(l [][]byte) [][]byte {
			c := slices.Clone(l[1])
			i := len(c) - len(`"}`) - 1
			if c[i] == '0' {
				c[i] = '1'
			} else {
				c[i] = '0'
			}
			l[1] = c
			return l
		}), "hash is"},
		{"hash not hex", with(func(l [][]byte) [][]byte {
			c := slices.Clone(l[0])
			c[len(c)-len(`"}`)-1] = 'G'
			l[0] = c
			return l
		}), "hex"},
		{"hash upper case", with(func(l [][]byte) [][]byte {
			c := slices.Clone(l[2])
			for i := len(c) - len(`"}`) - chainHashLen; i < len(c)-len(`"}`); i++ {
				if c[i] >= 'a' && c[i] <= 'f' {
					c[i] -= 'a' - 'A'
				}
			}
			l[2] = c
			return l
		}), "hex"},
		{"body field changed", with(func(l [][]byte) [][]byte {
			l[1] = bytes.Replace(l[1], []byte(`"path":"b.txt"`), []byte(`"path":"c.txt"`), 1)
			return l
		}), "hash is"},
		{"first prev is not Genesis", reforged(0, func(b []byte) ([]byte, string) {
			nb := bytes.Replace(b, []byte(`"prev":"`+Genesis+`"`), []byte(`"prev":"`+zeros+`"`), 1)
			return nb, zeros
		}), "prev is"},
		{"prev is not the previous hash", reforged(2, func(b []byte) ([]byte, string) {
			nb := bytes.Replace(b, []byte(`"prev":"`+prevOf(2)+`"`), []byte(`"prev":"`+zeros+`"`), 1)
			return nb, zeros
		}), "prev is"},
		{"hash computed without prev", reforged(1, func(b []byte) ([]byte, string) { return b, "" }), "hash is"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Equal(tc.data, valid) {
				t.Fatal("the row did not change the log, so it proves nothing")
			}
			_, err := chainCheck(tc.data)
			if err == nil {
				t.Fatal("chainCheck accepted a broken chain")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("chainCheck error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}
