//go:build darwin

package journal

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"pgregory.net/rapid"
)

// Property 25 checks that Created and Renamed are lazy records (Requirements 15.1, 15.3 and 15.5, and 15.6 for the
// read side): neither call ever fsyncs the Undo_Log, each successful call appends exactly one whole line with a single
// Write, a failed call appends nothing, and the line can be read from the file as soon as the call returns.
//
// Each check builds a project with a pool of 1 to 20 paths (regular files, directories, symlinks, symlinks whose
// target is missing, and absent names, some below a directory) and a Journal whose undo descriptor is a countingUndo
// with the real Sync (journalOpts{wrap: true}), so Syncs() counts every call that would reach the disk. It then draws a
// sequence of Created and Renamed calls over the pool:
//
//   - Created on an existing entry of each type, and Created on an absent path (an error that wraps fs.ErrNotExist);
//   - Renamed between two pool paths, with src equal to dst, and between arbitrary strings (Renamed makes no capfs
//     call, so any non-empty valid UTF-8 string is a path for it).
//
// After every call the test checks, in this order:
//
//  1. the Sync count of the undo descriptor equals the count before the call (plus 1 only for the BeforeModify
//     cross-check below), also when the call returned an error;
//  2. the call returned what the model says (nil, or an error wrapping fs.ErrNotExist for a Created on an absent path);
//  3. the Write count grew by exactly 1 for a successful call and by 0 for a failed one;
//  4. the line that reached the file ends in exactly one "\n" and decodes to the model's create or rename record;
//  5. a descriptor opened AFTER the call sees a file that grew by exactly that one line: its size equals the model's
//     total and its last bytes are the line, preceded by the "\n" of the line before (or the start of the file);
//  6. a descriptor opened BEFORE the whole sequence (Requirement 15.6) reads, from its own offset to EOF, exactly the
//     new line (or nothing, after a failed call);
//  7. readUndo (a third, separately opened descriptor, which decodes the whole file) sees exactly the model's number
//     of records and the last one equals the model's. It decodes every line, so it runs after every call while the log
//     is short and then every lzScanEvery calls, and a full comparison of the whole log runs at the end of the check.
//     Checks 5 and 6 are the cheap ones that run after every call of a 1,000-call sequence.
//
// The cross-check: a few BeforeModify calls on three entries that Created and Renamed never touch (a file, a directory
// and a symlink) are mixed into the sequence. The first call for an entry saves it and must add exactly one Write and
// exactly one Sync, which shows that the counter counts and that checks 1 to 7 hold for a call that does fsync. A
// second call for the same entry is a no-op and adds nothing. They are the only calls of the check that fsync.
//
// The sequence length is drawn with a weight: mostly 1 to 100 calls, sometimes up to 1,000. The count guards at the end
// fail the test when a case the property depends on was never reached. Every name here starts with "lz", so it cannot
// collide with the other test files of the package.

// lzKind is the type of a pool entry.
type lzKind int

const (
	lzKindFile     lzKind = iota // a regular file
	lzKindDir                    // a directory
	lzKindSymlink                // a symlink to an existing entry
	lzKindDangling               // a symlink whose target does not exist
	lzKindAbsent                 // nothing at the path
)

func (k lzKind) String() string {
	switch k {
	case lzKindFile:
		return "file"
	case lzKindDir:
		return "dir"
	case lzKindSymlink:
		return "symlink"
	case lzKindDangling:
		return "dangling-symlink"
	case lzKindAbsent:
		return "absent"
	default:
		return fmt.Sprintf("lzKind(%d)", int(k))
	}
}

// recType is the entry type that a create record must carry for an entry of kind k. It is a literal of the on-disk
// vocabulary and not the constant of undo.go, so a changed constant does not change what the test expects.
func (k lzKind) recType() string {
	switch k {
	case lzKindFile:
		return "file"
	case lzKindDir:
		return "dir"
	case lzKindSymlink, lzKindDangling:
		return "symlink"
	default:
		return ""
	}
}

// lzEntry is one path of the pool.
type lzEntry struct {
	path string
	kind lzKind
}

// lzOpKind is the hook of one generated call.
type lzOpKind int

const (
	lzOpCreated lzOpKind = iota
	lzOpRenamed
	lzOpModify // the BeforeModify cross-check
)

// lzOp is one generated call.
type lzOp struct {
	kind      lzOpKind
	idx       int    // the pool index (Created) or the cross-check index (BeforeModify)
	src, dst  string // Renamed
	arbitrary bool   // Renamed: the paths were drawn as arbitrary strings
	text      string // for failure messages
}

// lzRec is the record that a call must append. It is the model's own type and shares no code with undoRecord.
type lzRec struct {
	kind, path, typ, target, from, to string
	mode                              *uint32
	size, pre                         *uint64
}

func lzU32(v uint32) *uint32 { return &v }
func lzU64(v uint64) *uint64 { return &v }

func lzPtrEq[T comparable](got, want *T) bool {
	if got == nil || want == nil {
		return got == want
	}
	return *got == *want
}

func lzPtrStr[T any](p *T) string {
	if p == nil {
		return "<absent>"
	}
	return fmt.Sprint(*p)
}

// lzDiff compares a decoded record with the model's and returns "" when they agree.
func lzDiff(got undoRecord, want lzRec) string {
	var bad []string
	str := func(name, g, w string) {
		if g != w {
			bad = append(bad, fmt.Sprintf("%s %q, want %q", name, g, w))
		}
	}
	str("kind", got.Kind, want.kind)
	str("path", got.Path, want.path)
	str("type", got.Type, want.typ)
	str("target", got.Target, want.target)
	str("from", got.From, want.from)
	str("to", got.To, want.to)
	if !lzPtrEq(got.Mode, want.mode) {
		bad = append(bad, fmt.Sprintf("mode %s, want %s", lzPtrStr(got.Mode), lzPtrStr(want.mode)))
	}
	if !lzPtrEq(got.Size, want.size) {
		bad = append(bad, fmt.Sprintf("size %s, want %s", lzPtrStr(got.Size), lzPtrStr(want.size)))
	}
	if !lzPtrEq(got.Pre, want.pre) {
		bad = append(bad, fmt.Sprintf("pre %s, want %s", lzPtrStr(got.Pre), lzPtrStr(want.pre)))
	}
	return strings.Join(bad, "; ")
}

// lzMod is an entry of the BeforeModify cross-check and the record that its first BeforeModify must append.
type lzMod struct {
	path string
	tag  string // the coverage name: file, dir or symlink
	rec  lzRec
}

// lzModPrefix starts the name of every cross-check entry. The arbitrary Renamed paths never start with it, so a
// Renamed call cannot move or drop the Entry_State of a cross-check entry, which would make a later BeforeModify save
// again and change what the model expects.
const lzModPrefix = "mod-"

// lzMaxModCalls caps the BeforeModify calls of one check, so that the sequence ends and a replayed buffer cannot
// choose them forever.
const lzMaxModCalls = 12

// lzFullScanUpTo and lzScanEvery set how often readUndo, which decodes the whole log, runs: after every call while the
// log holds at most lzFullScanUpTo records, and after that every lzScanEvery calls. A 1,000-call sequence then decodes
// a few tens of thousands of lines and not half a million.
const (
	lzFullScanUpTo = 40
	lzScanEvery    = 25
)

// lzArbPath draws a path for an arbitrary Renamed call: 1 to 12 runes of valid UTF-8, which may hold a quote, a
// backslash, a newline, NUL or "/" (Renamed makes no capfs call, so any of them is only a string).
var lzArbPath = rapid.StringN(1, 12, -1).Filter(func(s string) bool {
	return utf8.ValidString(s) && !strings.HasPrefix(s, lzModPrefix)
})

// lzKinds is the weighted choice of a pool entry's kind.
var lzKinds = []lzKind{lzKindFile, lzKindFile, lzKindDir, lzKindSymlink, lzKindDangling, lzKindAbsent}

// lzRequiredCoverage are the cases that the run must reach at least once.
var lzRequiredCoverage = []string{
	"created/file",
	"created/dir",
	"created/symlink",
	"created/dangling-symlink",
	"created/absent",
	"renamed",
	"renamed/same",
	"renamed/arbitrary",
	"modify/sync/file",
	"modify/sync/dir",
	"modify/sync/symlink",
	"modify/noop",
	"sequence>=500",
}

// lzBuildPool draws and builds the pool of 1 to 20 paths below project. The names are single lower-case letters, so
// that the case-insensitive file system of macOS never merges two of them, and some are below the directory "sub".
func lzBuildPool(rt *rapid.T, project string) []lzEntry {
	rt.Helper()
	n := rapid.IntRange(1, 20).Draw(rt, "pool size")
	pool := make([]lzEntry, n)
	for i := range pool {
		name := string(rune('a' + i))
		if rapid.IntRange(0, 4).Draw(rt, "nested") == 0 {
			name = "sub/" + name
		}
		kind := rapid.SampledFrom(lzKinds).Draw(rt, "kind")
		switch kind {
		case lzKindFile:
			addFile(rt, project, name, []byte(name), 0o644)
		case lzKindDir:
			addDir(rt, project, name, 0o755)
		case lzKindSymlink:
			addSymlink(rt, project, name, lzModPrefix+"file")
		case lzKindDangling:
			addSymlink(rt, project, name, "no-such-target")
		}
		pool[i] = lzEntry{path: name, kind: kind}
	}
	return pool
}

// lzBuildMods builds the three cross-check entries and returns them with the record that the first BeforeModify of
// each must append. The file is the only one that is saved, so its Pre_Image number is 1.
func lzBuildMods(rt *rapid.T, project string) []lzMod {
	rt.Helper()
	data := bytes.Repeat([]byte{'m'}, rapid.IntRange(0, 64).Draw(rt, "mod file size"))
	addFile(rt, project, lzModPrefix+"file", data, 0o600)
	addDir(rt, project, lzModPrefix+"dir", 0o750)
	addSymlink(rt, project, lzModPrefix+"link", lzModPrefix+"file")
	return []lzMod{
		{path: lzModPrefix + "file", tag: "file", rec: lzRec{
			kind: "modify", path: lzModPrefix + "file", typ: "file",
			mode: lzU32(0o600), size: lzU64(uint64(len(data))), pre: lzU64(1),
		}},
		{path: lzModPrefix + "dir", tag: "dir", rec: lzRec{
			kind: "modify", path: lzModPrefix + "dir", typ: "dir", mode: lzU32(0o750),
		}},
		{path: lzModPrefix + "link", tag: "symlink", rec: lzRec{
			kind: "modify", path: lzModPrefix + "link", typ: "symlink", target: lzModPrefix + "file",
		}},
	}
}

// lzDrawLength draws the number of Created and Renamed calls of a check: mostly 1 to 100, sometimes 101 to 499, and
// 12 times in 100 at least 500, up to the 1,000 of Requirement 15.5.
func lzDrawLength(rt *rapid.T) int {
	rt.Helper()
	switch c := rapid.IntRange(0, 99).Draw(rt, "length class"); {
	case c < 75:
		return rapid.IntRange(1, 100).Draw(rt, "calls")
	case c < 88:
		return rapid.IntRange(101, 499).Draw(rt, "calls")
	case c < 96:
		return rapid.IntRange(500, 999).Draw(rt, "calls")
	default:
		return 1000
	}
}

func lzRenamedOp(src, dst string, arbitrary bool) lzOp {
	return lzOp{
		kind: lzOpRenamed, src: src, dst: dst, arbitrary: arbitrary,
		text: fmt.Sprintf("Renamed(%q, %q)", src, dst),
	}
}

// lzDrawOp draws the next call. Created comes first in the range, so that a shrunk sequence tends to Created calls.
// The BeforeModify cross-check is drawn only while allowModify is true.
func lzDrawOp(rt *rapid.T, pool []lzEntry, mods []lzMod, allowModify bool) lzOp {
	rt.Helper()
	sel := rapid.IntRange(0, 99).Draw(rt, "op")
	if sel >= 90 && !allowModify {
		sel = 0
	}
	entry := func(label string) int { return rapid.IntRange(0, len(pool)-1).Draw(rt, label) }
	switch {
	case sel < 40:
		i := entry("created entry")
		return lzOp{kind: lzOpCreated, idx: i, text: fmt.Sprintf("Created(%q) [%s]", pool[i].path, pool[i].kind)}
	case sel < 65:
		a, b := entry("src entry"), entry("dst entry")
		return lzRenamedOp(pool[a].path, pool[b].path, false)
	case sel < 75:
		a := entry("same entry")
		return lzRenamedOp(pool[a].path, pool[a].path, false)
	case sel < 90:
		src := lzArbPath.Draw(rt, "arbitrary src")
		var dst string
		switch rapid.IntRange(0, 2).Draw(rt, "dst source") {
		case 0:
			dst = lzArbPath.Draw(rt, "arbitrary dst")
		case 1:
			dst = pool[entry("dst entry")].path
		default:
			dst = src
		}
		return lzRenamedOp(src, dst, true)
	default:
		m := rapid.IntRange(0, len(mods)-1).Draw(rt, "cross-check entry")
		return lzOp{kind: lzOpModify, idx: m, text: fmt.Sprintf("BeforeModify(%q) [cross-check]", mods[m].path)}
	}
}

// lzFail stops the check with the failing call and the calls before it.
func lzFail(rt *rapid.T, ops []lzOp, total int, format string, args ...any) {
	rt.Helper()
	var trail []string
	for i := max(0, len(ops)-10); i < len(ops); i++ {
		trail = append(trail, fmt.Sprintf("%d: %s", i+1, ops[i].text))
	}
	rt.Fatalf("call %d (a sequence of %d Created and Renamed calls) %s: %s\nlast calls:\n  %s",
		len(ops), total, ops[len(ops)-1].text, fmt.Sprintf(format, args...), strings.Join(trail, "\n  "))
}

// lzCheckTail opens undo.jsonl afresh and checks what a descriptor opened after a call sees: the file holds size
// bytes and, when line is not nil, ends in exactly that line, which starts at the start of the file or just after a
// "\n". It returns a description of the first difference, or "".
func lzCheckTail(path string, size int64, line []byte) string {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Sprintf("opening undo.jsonl: %v", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return fmt.Sprintf("stat of undo.jsonl: %v", err)
	}
	if fi.Size() != size {
		return fmt.Sprintf("a fresh descriptor sees %d bytes, want %d", fi.Size(), size)
	}
	if line == nil {
		return ""
	}
	start := size - int64(len(line))
	from := start
	if start > 0 {
		from = start - 1 // the byte before the line must be the "\n" that ended the line before
	}
	buf := make([]byte, size-from)
	if n, err := f.ReadAt(buf, from); n != len(buf) {
		return fmt.Sprintf("reading the last %d bytes of undo.jsonl gave %d bytes (%v)", len(buf), n, err)
	}
	if start > 0 {
		if buf[0] != '\n' {
			return fmt.Sprintf("the byte before the new line is %q, want the newline that ends the line before", buf[0])
		}
		buf = buf[1:]
	}
	if !bytes.Equal(buf, line) {
		return fmt.Sprintf("the end of undo.jsonl is %q, want the line %q", buf, line)
	}
	return ""
}

// Feature: quota-audit-journal, Property 25: Created and Renamed never fsync
//
// **Validates: Requirements 15.1, 15.3, 15.5**
func TestProp25CreatedRenamedNeverFsync(t *testing.T) {
	isolateEnv(t)
	noSync(t) // the Pre_Image fsync of the BeforeModify cross-check; the undo log keeps its real Sync
	outer := t.TempDir()
	cov := map[string]int{}
	totalCalls, longest := 0, 0

	rapid.Check(t, func(rt *rapid.T) {
		fx := newJournalIn(rt, freshDir(rt, outer), journalOpts{wrap: true})
		cu := fx.Undo
		undoPath := filepath.Join(fx.Session, undoLogName)
		pool := lzBuildPool(rt, fx.Project)
		mods := lzBuildMods(rt, fx.Project)

		// The descriptor that is open before the first call (Requirement 15.6). It is read after every call, from its
		// own offset, so it must see each new line without being reopened.
		old, err := os.Open(undoPath)
		if err != nil {
			rt.Fatalf("opening undo.jsonl before the sequence: %v", err)
		}
		rt.Cleanup(func() { old.Close() })

		var (
			lines    [][]byte // what reached the file, in order, captured at the moment of each Write
			size     int64    // the model's size of undo.jsonl
			want     []lzRec  // the model's records
			syncs    int      // the model's Sync count: one per first BeforeModify of a cross-check entry
			modSaved = make([]bool, len(mods))
			ops      []lzOp
		)
		cu.onWrite = func(line []byte) { lines = append(lines, line) }

		n := lzDrawLength(rt)
		done, modCalls := 0, 0
		for done < n {
			op := lzDrawOp(rt, pool, mods, modCalls < lzMaxModCalls)
			ops = append(ops, op)
			fail := func(format string, args ...any) {
				rt.Helper()
				lzFail(rt, ops, n, format, args...)
			}

			// What the call must do.
			var (
				call     func() error
				wantRec  *lzRec
				wantErr  error
				wantSync int
			)
			switch op.kind {
			case lzOpCreated:
				e := pool[op.idx]
				call = func() error { return fx.J.Created(e.path) }
				if e.kind == lzKindAbsent {
					wantErr = fs.ErrNotExist
				} else {
					wantRec = &lzRec{kind: "create", path: e.path, typ: e.kind.recType()}
				}
			case lzOpRenamed:
				call = func() error { return fx.J.Renamed(op.src, op.dst) }
				wantRec = &lzRec{kind: "rename", from: op.src, to: op.dst}
			default:
				m := mods[op.idx]
				call = func() error { return fx.J.BeforeModify(m.path) }
				if !modSaved[op.idx] {
					r := m.rec
					wantRec, wantSync = &r, 1
				}
				modCalls++
			}

			w0, s0, nLines := cu.Writes(), cu.Syncs(), len(lines)
			err := call()
			w1, s1 := cu.Writes(), cu.Syncs()

			// 1. No fsync, except the one of a first BeforeModify.
			if s1 != s0+wantSync {
				fail("the undo log was synced %d times (from %d to %d), want exactly %d", s1-s0, s0, s1, wantSync)
			}
			// 2. The result.
			switch {
			case wantErr == nil && err != nil:
				fail("returned %v, want nil", err)
			case wantErr != nil && !errors.Is(err, wantErr):
				fail("returned %v, want an error wrapping %v", err, wantErr)
			}
			// 3. One Write for a success, none for a failure or a no-op.
			wantWrites := 0
			if wantRec != nil {
				wantWrites = 1
			}
			if w1 != w0+wantWrites || len(lines) != nLines+wantWrites {
				fail("the undo log got %d Write calls (%d lines), want exactly %d", w1-w0, len(lines)-nLines, wantWrites)
			}

			// 4. The line that reached the file.
			var line []byte
			if wantRec != nil {
				line = lines[len(lines)-1]
				if len(line) == 0 || line[len(line)-1] != '\n' || bytes.Count(line, []byte{'\n'}) != 1 {
					fail("the written line %q does not end in exactly one newline", line)
				}
				rec, derr := decodeUndo(line)
				if derr != nil {
					fail("the written line %q does not decode: %v", line, derr)
				}
				if d := lzDiff(rec, *wantRec); d != "" {
					fail("the written record differs from the model: %s (line %q)", d, line)
				}
				size += int64(len(line))
			}

			// 5. A descriptor opened after the call.
			if msg := lzCheckTail(undoPath, size, line); msg != "" {
				fail("%s", msg)
			}
			// 6. The descriptor opened before the sequence.
			got, rerr := io.ReadAll(old)
			if rerr != nil {
				fail("reading through the descriptor opened before the sequence: %v", rerr)
			}
			if !bytes.Equal(got, line) {
				fail("the descriptor opened before the sequence read %q, want exactly %q", got, line)
			}

			if wantRec != nil {
				want = append(want, *wantRec)
			}
			syncs += wantSync
			if op.kind == lzOpModify {
				modSaved[op.idx] = true
			}

			// 7. A third descriptor, which decodes the whole log.
			if len(want) <= lzFullScanUpTo || len(ops)%lzScanEvery == 0 {
				recs := readUndo(rt, fx.J)
				if len(recs) != len(want) {
					fail("readUndo found %d records, want %d", len(recs), len(want))
				}
				if len(recs) > 0 {
					if d := lzDiff(recs[len(recs)-1], want[len(want)-1]); d != "" {
						fail("the last record read through a separate descriptor differs from the model: %s", d)
					}
				}
			}

			// The case that this call reached. Only Created and Renamed count toward the length of the sequence.
			switch op.kind {
			case lzOpCreated:
				done++
				cov["created/"+pool[op.idx].kind.String()]++
			case lzOpRenamed:
				done++
				cov["renamed"]++
				if op.src == op.dst {
					cov["renamed/same"]++
				}
				if op.arbitrary {
					cov["renamed/arbitrary"]++
				}
			default:
				if wantSync == 1 {
					cov["modify/sync/"+mods[op.idx].tag]++
				} else {
					cov["modify/noop"]++
				}
			}
		}

		// The whole log, once, at the end of the check.
		fail := func(format string, args ...any) {
			rt.Helper()
			lzFail(rt, ops, n, format, args...)
		}
		if cu.Writes() != len(want) || len(lines) != len(want) {
			fail("the undo log got %d Write calls (%d lines), want %d", cu.Writes(), len(lines), len(want))
		}
		if cu.Syncs() != syncs {
			fail("the undo log was synced %d times, want %d (one per first BeforeModify of a cross-check entry)", cu.Syncs(), syncs)
		}
		recs := readUndo(rt, fx.J)
		if len(recs) != len(want) {
			fail("readUndo found %d records, want %d", len(recs), len(want))
		}
		for i, r := range recs {
			if d := lzDiff(r, want[i]); d != "" {
				fail("record %d differs from the model: %s", i+1, d)
			}
		}
		file, err := os.ReadFile(undoPath)
		if err != nil {
			fail("reading undo.jsonl: %v", err)
		}
		if !bytes.Equal(file, bytes.Join(lines, nil)) || !bytes.Equal(file, bytes.Join(cu.Lines(), nil)) {
			fail("undo.jsonl is not the concatenation of the lines that were written, in order (%d bytes)", len(file))
		}
		if rest, rerr := io.ReadAll(old); rerr != nil || len(rest) != 0 {
			fail("the descriptor opened before the sequence has %d unread bytes left (%v)", len(rest), rerr)
		}

		totalCalls += len(ops)
		longest = max(longest, done)
		if done >= 500 {
			cov["sequence>=500"]++
		}
		if done == 1000 {
			cov["sequence==1000"]++
		}
	})

	t.Logf("%d calls in all, the longest sequence had %d Created and Renamed calls; coverage: %v", totalCalls, longest, cov)
	for _, k := range lzRequiredCoverage {
		if cov[k] == 0 {
			t.Errorf("the run never reached %s; coverage: %v", k, cov)
		}
	}
}
