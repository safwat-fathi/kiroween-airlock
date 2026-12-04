package audit

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"pgregory.net/rapid"
)

// The entry kinds and the concurrent case that Property 5 must reach. The test counts each one across the run and fails
// when a count is zero, so a generator that stops drawing one of them cannot leave the property passing on the rest.
const (
	cxKindFile         = "regular file"
	cxKindDir          = "directory"
	cxKindLinkExisting = "symlink to an existing target"
	cxKindLinkMissing  = "symlink to a missing target"
	cxKindConcurrent   = "concurrent creation of one new path"
)

var cxKinds = []string{cxKindFile, cxKindDir, cxKindLinkExisting, cxKindLinkMissing, cxKindConcurrent}

// cxFileModes are the permission bits a fixture file or directory may carry. All keep the owner able to read the entry,
// so the test can compare bytes, and to remove it at cleanup. A file with no write permission still has to give
// fs.ErrExist and not a permission error.
var (
	cxFileModes = []fs.FileMode{0o600, 0o644, 0o640, 0o400, 0o444}
	cxDirModes  = []fs.FileMode{0o700, 0o755, 0o750}
)

// cxSnap is everything the test compares about one entry before and after a refused Create: its identity, its type and
// permission bits, and its content. The content of a regular file is its bytes, of a symlink its target text and of a
// directory a listing of its direct children (names, modes and, for regular files, size and bytes). A symlink is
// never followed.
type cxSnap struct {
	path    string
	info    fs.FileInfo
	mode    fs.FileMode
	content string
}

// cxTake records the state of the entry at path. A path that cannot be inspected ends the check, because a fixture that
// cannot be read cannot prove that Create left it alone.
func cxTake(tb rapid.TB, path string) cxSnap {
	tb.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		tb.Fatalf("cxTake: Lstat(%q): %v", path, err)
	}
	s := cxSnap{path: path, info: info, mode: info.Mode()}
	switch {
	case info.Mode().IsRegular():
		b, err := os.ReadFile(path)
		if err != nil {
			tb.Fatalf("cxTake: ReadFile(%q): %v", path, err)
		}
		s.content = string(b)
	case info.Mode()&fs.ModeSymlink != 0:
		target, err := os.Readlink(path)
		if err != nil {
			tb.Fatalf("cxTake: Readlink(%q): %v", path, err)
		}
		s.content = target
	case info.IsDir():
		entries, err := os.ReadDir(path)
		if err != nil {
			tb.Fatalf("cxTake: ReadDir(%q): %v", path, err)
		}
		var sb strings.Builder
		for _, e := range entries {
			ci, err := e.Info()
			if err != nil {
				tb.Fatalf("cxTake: Info(%q in %q): %v", e.Name(), path, err)
			}
			fmt.Fprintf(&sb, "%q %v", e.Name(), ci.Mode())
			if ci.Mode().IsRegular() {
				b, err := os.ReadFile(filepath.Join(path, e.Name()))
				if err != nil {
					tb.Fatalf("cxTake: ReadFile(%q in %q): %v", e.Name(), path, err)
				}
				fmt.Fprintf(&sb, " %d %q", ci.Size(), b)
			}
			sb.WriteByte('\n')
		}
		s.content = sb.String()
	default:
		tb.Fatalf("cxTake: %q has mode %v, which the fixtures never create", path, info.Mode())
	}
	return s
}

func cxTakeAll(tb rapid.TB, paths []string) []cxSnap {
	tb.Helper()
	out := make([]cxSnap, len(paths))
	for i, p := range paths {
		out[i] = cxTake(tb, p)
	}
	return out
}

// cxDiff returns "" when after describes the same entry as before, and otherwise a sentence naming the first
// difference: a different file (an entry removed and made again), another type or permission bits, or other content.
func cxDiff(before, after cxSnap) string {
	switch {
	case !os.SameFile(before.info, after.info):
		return fmt.Sprintf("%q is now a different file (removed and made again)", before.path)
	case before.mode != after.mode:
		return fmt.Sprintf("%q changed mode from %v to %v", before.path, before.mode, after.mode)
	case before.content != after.content:
		return fmt.Sprintf("%q changed content from %q to %q", before.path, before.content, after.content)
	}
	return ""
}

// cxCloseAll closes every non-nil Log, so a check that is about to fail leaves no descriptor open.
func cxCloseAll(tb rapid.TB, logs []*Log) {
	tb.Helper()
	for _, l := range logs {
		if l == nil {
			continue
		}
		if err := l.Close(); err != nil {
			tb.Logf("cxCloseAll: Close = %v", err)
		}
	}
}

// cxName draws a short lower-case ASCII name. Names stay lower-case because APFS is case-insensitive (Decision D-13).
func cxName() *rapid.Generator[string] {
	return rapid.StringOfN(rapid.SampledFrom([]rune("abcdefghij")), 1, 8, -1)
}

// cxContent draws the bytes of a fixture file: empty, short, or containing every byte value.
func cxContent() *rapid.Generator[[]byte] {
	return rapid.SliceOfN(rapid.Byte(), 0, 64)
}

// cxWriteFile makes a regular file with exact permission bits, whatever the umask.
func cxWriteFile(tb rapid.TB, path string, data []byte, mode fs.FileMode) {
	tb.Helper()
	if err := os.WriteFile(path, data, 0o600); err != nil {
		tb.Fatalf("cxWriteFile: %v", err)
	}
	if err := os.Chmod(path, mode); err != nil {
		tb.Fatalf("cxWriteFile: chmod: %v", err)
	}
}

// cxWriteDir makes a directory holding 0 to 3 small files, with exact permission bits.
func cxWriteDir(rt *rapid.T, path string) {
	rt.Helper()
	if err := os.Mkdir(path, 0o700); err != nil {
		rt.Fatalf("cxWriteDir: %v", err)
	}
	names := rapid.SliceOfNDistinct(cxName(), 0, 3, func(s string) string { return s }).Draw(rt, "childNames")
	for _, n := range names {
		cxWriteFile(rt, filepath.Join(path, "child-"+n), cxContent().Draw(rt, "childData"), rapid.SampledFrom(cxFileModes).Draw(rt, "childMode"))
	}
	if err := os.Chmod(path, rapid.SampledFrom(cxDirModes).Draw(rt, "dirMode")); err != nil {
		rt.Fatalf("cxWriteDir: chmod: %v", err)
	}
}

// cxRefusedFixture is a directory holding one entry, and what the test must check after Create is called on it.
type cxRefusedFixture struct {
	path     string   // the path given to Create
	watch    []string // entries that must be unchanged afterwards: both fixture directories, the entry, and its target
	dangling string   // for a symlink to a missing target, the path where nothing may appear; "" otherwise
}

// cxLinkText returns the text of a symlink that points at a target named name, and the host path of that target. The
// four placements are a relative and an absolute link to a target beside the link, and an absolute and a relative link
// to a target in the other fixture directory.
func cxLinkText(tb rapid.TB, dir, other, name string, placement int) (text, target string) {
	tb.Helper()
	switch placement {
	case 0:
		return name, filepath.Join(dir, name)
	case 1:
		return filepath.Join(dir, name), filepath.Join(dir, name)
	case 2:
		return filepath.Join(other, name), filepath.Join(other, name)
	default:
		rel, err := filepath.Rel(dir, other)
		if err != nil {
			tb.Fatalf("cxLinkText: %v", err)
		}
		return filepath.Join(rel, name), filepath.Join(other, name)
	}
}

// cxBuildRefused makes one entry of the given kind at a new path in dir. other is a second, empty directory that a
// symlink may point into; an unwanted target created there shows up as a change to it.
func cxBuildRefused(rt *rapid.T, kind, dir, other string) cxRefusedFixture {
	rt.Helper()
	path := filepath.Join(dir, "log-"+cxName().Draw(rt, "pathName")+".jsonl")
	fx := cxRefusedFixture{path: path, watch: []string{dir, other, path}}
	switch kind {
	case cxKindFile:
		cxWriteFile(rt, path, cxContent().Draw(rt, "data"), rapid.SampledFrom(cxFileModes).Draw(rt, "mode"))
	case cxKindDir:
		cxWriteDir(rt, path)
	case cxKindLinkExisting:
		text, target := cxLinkText(rt, dir, other, "target-"+cxName().Draw(rt, "targetName"), rapid.IntRange(0, 3).Draw(rt, "placement"))
		if rapid.Bool().Draw(rt, "targetIsDir") {
			cxWriteDir(rt, target)
		} else {
			cxWriteFile(rt, target, cxContent().Draw(rt, "targetData"), rapid.SampledFrom(cxFileModes).Draw(rt, "targetMode"))
		}
		if err := os.Symlink(text, path); err != nil {
			rt.Fatalf("Symlink(%q, %q): %v", text, path, err)
		}
		if _, err := os.Stat(path); err != nil {
			rt.Fatalf("fixture: the symlink at %q does not reach its target %q: %v", path, target, err)
		}
		fx.watch = append(fx.watch, target)
	case cxKindLinkMissing:
		text, target := cxLinkText(rt, dir, other, "missing-"+cxName().Draw(rt, "targetName"), rapid.IntRange(0, 3).Draw(rt, "placement"))
		if err := os.Symlink(text, path); err != nil {
			rt.Fatalf("Symlink(%q, %q): %v", text, path, err)
		}
		if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
			rt.Fatalf("fixture: Stat of the dangling symlink %q = %v, want fs.ErrNotExist", path, err)
		}
		if _, err := os.Lstat(target); !errors.Is(err, fs.ErrNotExist) {
			rt.Fatalf("fixture: the target %q of the dangling symlink exists or cannot be checked: %v", target, err)
		}
		fx.dangling = target
	default:
		rt.Fatalf("cxBuildRefused: unknown kind %q", kind)
	}
	return fx
}

// cxCheckRefused calls Create on an existing entry and checks Requirement 4 criteria 3 and 7: a nil Log, an error for
// which errors.Is(err, fs.ErrExist) holds, the entry and everything around it unchanged, and nothing at a dangling
// symlink's target.
func cxCheckRefused(rt *rapid.T, fx cxRefusedFixture) {
	rt.Helper()
	before := cxTakeAll(rt, fx.watch)

	l, err := Create(fx.path)
	if l != nil {
		cxCloseAll(rt, []*Log{l})
		rt.Fatalf("Create(%q) returned a Log for an entry that already exists (err = %v)", fx.path, err)
	}
	if !errors.Is(err, fs.ErrExist) {
		rt.Fatalf("Create(%q) on an existing entry = %v, want an error for which errors.Is(err, fs.ErrExist) holds", fx.path, err)
	}

	after := cxTakeAll(rt, fx.watch)
	for i := range before {
		if d := cxDiff(before[i], after[i]); d != "" {
			rt.Fatalf("Create(%q) was refused, but %s", fx.path, d)
		}
	}
	if fx.dangling != "" {
		if _, err := os.Lstat(fx.dangling); !errors.Is(err, fs.ErrNotExist) {
			rt.Fatalf("Create(%q) was refused, but the symlink's target %q now exists or cannot be checked: %v", fx.path, fx.dangling, err)
		}
	}
}

// cxCreateResult is what one goroutine got back from Create.
type cxCreateResult struct {
	log *Log
	err error
}

// cxCheckConcurrent has 2 to 16 goroutines call Create on one new path, released together, and checks Requirement 4
// criterion 6: exactly one non-nil Log, an error for which errors.Is(err, fs.ErrExist) holds for every other call, and
// after the winner is closed a regular file of size 0 with mode 0600 and nothing else in the directory.
func cxCheckConcurrent(rt *rapid.T, dir string) {
	rt.Helper()
	n := rapid.IntRange(2, 16).Draw(rt, "goroutines")
	path := filepath.Join(dir, "log-"+cxName().Draw(rt, "pathName")+".jsonl")

	results := make([]cxCreateResult, n)
	start := make(chan struct{})
	var ready, done sync.WaitGroup
	for i := range n {
		ready.Add(1)
		done.Add(1)
		go func() {
			defer done.Done()
			ready.Done()
			<-start
			l, err := Create(path)
			results[i] = cxCreateResult{log: l, err: err}
		}()
	}
	ready.Wait()
	close(start)
	done.Wait()

	var logs []*Log
	for _, r := range results {
		if r.log != nil {
			logs = append(logs, r.log)
		}
	}
	if len(logs) != 1 {
		cxCloseAll(rt, logs)
		rt.Fatalf("%d goroutines called Create(%q); %d got a Log, want exactly 1", n, path, len(logs))
	}
	for i, r := range results {
		switch {
		case r.log != nil && r.err != nil:
			cxCloseAll(rt, logs)
			rt.Fatalf("goroutine %d got a Log and the error %v", i, r.err)
		case r.log == nil && !errors.Is(r.err, fs.ErrExist):
			cxCloseAll(rt, logs)
			rt.Fatalf("goroutine %d got no Log and the error %v, want errors.Is(err, fs.ErrExist)", i, r.err)
		}
	}
	if err := logs[0].Close(); err != nil {
		rt.Fatalf("Close of the winning Log = %v", err)
	}

	info, err := os.Lstat(path)
	if err != nil {
		rt.Fatalf("Lstat(%q) after the race: %v", path, err)
	}
	if !info.Mode().IsRegular() {
		rt.Fatalf("%q has mode %v after the race, want a regular file", path, info.Mode())
	}
	if info.Size() != 0 {
		rt.Fatalf("%q has size %d after the race, want 0", path, info.Size())
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		rt.Fatalf("%q has permission bits %v after the race, want 0600", path, perm)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		rt.Fatalf("ReadDir(%q): %v", dir, err)
	}
	if len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		rt.Fatalf("%q holds %d entries after the race, want only %q", dir, len(entries), filepath.Base(path))
	}
}

// Feature: quota-audit-journal, Property 5: Create is exclusive
//
// For a path at which a regular file, a directory, a symlink to an existing target or a symlink to a missing target
// exists, Create returns a nil Log and an error for which errors.Is(err, fs.ErrExist) holds, leaves the entry and its
// surroundings unchanged, and creates nothing at a symlink's target. For 2 to 16 goroutines that call Create on one
// not-yet-existing path behind a barrier, exactly one gets a Log and every other gets an fs.ErrExist error.
//
// **Validates: Requirements 4.3, 4.6, 4.7**
func TestProp5CreateIsExclusive(t *testing.T) {
	isolateEnv(t)
	outer := t.TempDir()
	counts := map[string]int{}

	rapid.Check(t, func(rt *rapid.T) {
		dir := freshDir(rt, outer)
		kind := rapid.SampledFrom(cxKinds).Draw(rt, "kind")
		if kind == cxKindConcurrent {
			cxCheckConcurrent(rt, dir)
		} else {
			cxCheckRefused(rt, cxBuildRefused(rt, kind, dir, freshDir(rt, outer)))
		}
		counts[kind]++
	})

	for _, kind := range cxKinds {
		if counts[kind] == 0 {
			t.Errorf("the run never reached %q, so Property 5 did not check it (counts: %v)", kind, counts)
		}
	}
}
