package egress

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// key64 returns a Cache_Key made of 64 copies of the hex digit c.
func key64(c byte) string { return strings.Repeat(string(c), 64) }

// storeEntry writes a complete Cache_Entry for key into dir, as a store would leave it.
func storeEntry(t testing.TB, s *pkgStore, key string, body []byte, contentType string) {
	t.Helper()
	w, ok := s.begin(key)
	if !ok {
		t.Fatalf("begin(%s) refused", key)
	}
	if _, err := w.Write(body); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.commit(200, contentType); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// TestPkgStoreFilesAndModes shows Requirements 28.1 and 28.2: the directory is made with 0700 when it is missing, each
// file with 0600, every name is a Cache_Key and a fixed suffix, and a lookup creates nothing.
func TestPkgStoreFilesAndModes(t *testing.T) {
	isolateEnv(t)
	dir := filepath.Join(t.TempDir(), "cache", "pkg")
	s := newPkgStore(dir, 1<<20)
	key := cacheKey("/pkg/npm/left-pad/-/left-pad-1.0.0.tgz")

	if f, _, ok := s.lookup(key); ok || f != nil {
		t.Fatal("a hit in a directory that does not exist")
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("a lookup made the directory: %v", err)
	}

	w, ok := s.begin(key)
	if !ok {
		t.Fatal("begin refused")
	}
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("directory mode %v, err %v; want 0700", st.Mode().Perm(), err)
	}
	if names := cacheNames(t, dir); len(names) != 1 || names[0] != key+".tmp" {
		t.Fatalf("after begin: %v, want only %s.tmp", names, key)
	}
	if _, err := w.Write([]byte("tarball")); err != nil {
		t.Fatal(err)
	}
	if err := w.commit(200, "application/octet-stream"); err != nil {
		t.Fatal(err)
	}

	names := cacheNames(t, dir)
	if len(names) != 2 || names[0] != key+".bin" || names[1] != key+".meta" {
		t.Fatalf("after commit: %v, want %s.bin and %s.meta", names, key, key)
	}
	for _, name := range names {
		if !cacheFileName.MatchString(name) {
			t.Errorf("file name %q does not match the cache name pattern", name)
		}
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, err %v; want 0600", name, info.Mode().Perm(), err)
		}
	}

	f, meta, ok := s.lookup(key)
	if !ok {
		t.Fatal("a stored entry is a miss")
	}
	defer f.Close()
	body, _ := io.ReadAll(f)
	if string(body) != "tarball" || meta.Size != 7 || meta.ContentType != "application/octet-stream" || meta.Status != 200 {
		t.Errorf("body %q, meta %+v", body, meta)
	}
}

// TestPkgCacheKey shows that the Cache_Key is the lowercase hex SHA-256 of the decoded path, and that it depends on the
// whole path.
func TestPkgCacheKey(t *testing.T) {
	// The FIPS 180 test vector for "abc": the key is the SHA-256 of the text as it is, with its case.
	if got := cacheKey("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("cacheKey(abc) = %s", got)
	}
	if cacheKey("/pkg/npm/A") == cacheKey("/pkg/npm/a") {
		t.Error("the key ignores the case of the path")
	}
	got := cacheKey("/pkg/npm/a")
	if len(got) != 64 || got != strings.ToLower(got) || !cacheFileName.MatchString(got+".bin") {
		t.Errorf("key %q is not 64 lowercase hex digits", got)
	}
	if cacheKey("/pkg/npm/a") != got || cacheKey("/pkg/npm/b") == got || cacheKey("/pkg/npm/a/") == got || cacheKey("/pkg/pypi/a") == got {
		t.Error("the key does not depend on the whole path")
	}
}

// TestPkgStoreValidity shows Requirements 28.3 and 28.4: an entry is a hit only when both files exist, the .meta file
// decodes and the size of the .bin file equals the recorded size, and any other state removes both files and is a miss.
func TestPkgStoreValidity(t *testing.T) {
	isolateEnv(t)
	good := `{"status":200,"contentType":"text/x","size":5}`
	tests := []struct {
		name string
		bin  *string // nil: no file
		meta *string
		hit  bool
	}{
		{"consistent", ptr("hello"), &good, true},
		{"consistent with an empty content type", ptr("hello"), ptr(`{"status":200,"contentType":"","size":5}`), true},
		{"no .meta", ptr("hello"), nil, false},
		{"no .bin", nil, &good, false},
		{"neither", nil, nil, false},
		{".bin shorter than recorded", ptr("hell"), &good, false},
		{".bin longer than recorded", ptr("hello!"), &good, false},
		{".bin empty, record says 5", ptr(""), &good, false},
		{"empty record, empty body", ptr(""), ptr(`{"status":200,"contentType":"","size":0}`), true},
		{".meta is not JSON", ptr("hello"), ptr("garbage"), false},
		{".meta is empty", ptr("hello"), ptr(""), false},
		{".meta is truncated", ptr("hello"), ptr(`{"status":200,"contentT`), false},
		{".meta has a text size", ptr("hello"), ptr(`{"status":200,"contentType":"x","size":"5"}`), false},
		{".meta has a negative size", ptr("hello"), ptr(`{"status":200,"contentType":"x","size":-5}`), false},
		{".meta has no size, body is not empty", ptr("hello"), ptr(`{"status":200,"contentType":"x"}`), false},
		{".meta is an array", ptr("hello"), ptr(`[5]`), false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			s := newPkgStore(dir, 1<<20)
			key := key64('c')
			if tc.bin != nil {
				mustWrite(t, filepath.Join(dir, key+".bin"), *tc.bin)
			}
			if tc.meta != nil {
				mustWrite(t, filepath.Join(dir, key+".meta"), *tc.meta)
			}
			other := key64('d') // a second, valid entry that must survive
			storeEntry(t, s, other, []byte("keep"), "t")

			f, _, ok := s.lookup(key)
			if f != nil {
				f.Close()
			}
			if ok != tc.hit {
				t.Fatalf("hit = %v, want %v", ok, tc.hit)
			}
			names := cacheNames(t, dir)
			if tc.hit {
				return
			}
			for _, n := range names {
				if strings.HasPrefix(n, key) {
					t.Errorf("%s was not removed after a miss", n)
				}
			}
			if countSuffix(names, ".bin") != 1 || countSuffix(names, ".meta") != 1 {
				t.Errorf("the other entry was touched: %v", names)
			}
		})
	}
}

func ptr(s string) *string { return &s }

func mustWrite(t testing.TB, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestPkgStoreOff shows Requirement 28.7: a limit of 0 or less, or no directory, gives no store, and a nil store reads
// and writes nothing.
func TestPkgStoreOff(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "never")
	for name, s := range map[string]*pkgStore{
		"zero limit":     newPkgStore(dir, 0),
		"negative limit": newPkgStore(dir, -1),
		"no directory":   newPkgStore("", 1<<20),
	} {
		if s != nil {
			t.Errorf("%s: a store was made", name)
		}
		if f, _, ok := s.lookup(key64('a')); ok || f != nil {
			t.Errorf("%s: a hit from a nil store", name)
		}
		if w, ok := s.begin(key64('a')); ok || w != nil {
			t.Errorf("%s: a writer from a nil store", name)
		}
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the directory exists: %v", err)
	}
	if newPkgStore(dir, 1) == nil {
		t.Error("a limit of 1 is a limit")
	}
}

// TestPkgStoreOneWriterPerKey shows that a second download of a key does not share the temporary file of the first, and
// that the key is free again after a commit or an abort.
func TestPkgStoreOneWriterPerKey(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	s := newPkgStore(dir, 1<<20)
	key := key64('e')

	w1, ok := s.begin(key)
	if !ok {
		t.Fatal("first begin refused")
	}
	if _, ok := s.begin(key); ok {
		t.Fatal("a second writer for one key")
	}
	if _, ok := s.begin(key64('f')); !ok {
		t.Fatal("another key was refused")
	}
	_, _ = w1.Write([]byte("abc"))
	w1.abort()
	if names := cacheNames(t, dir); countSuffix(names, key+".tmp") != 0 {
		t.Errorf("abort left %v", names)
	}
	w3, ok := s.begin(key)
	if !ok {
		t.Fatal("the key was not free after an abort")
	}
	_, _ = w3.Write([]byte("abc"))
	if err := w3.commit(200, "t"); err != nil {
		t.Fatal(err)
	}
	if w, ok := s.begin(key); !ok {
		t.Fatal("the key was not free after a commit")
	} else {
		w.abort()
	}

	// A temporary file that is already there (a crash left it) means no caching of that key.
	stale := key64('9')
	mustWrite(t, filepath.Join(dir, stale+".tmp"), "stale")
	if _, ok := s.begin(stale); ok {
		t.Error("a writer was made over an existing temporary file")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, stale+".tmp")); string(b) != "stale" {
		t.Errorf("the existing temporary file was changed: %q", b)
	}
}

// TestPkgStoreBeginFailsWhenDirIsAFile shows Requirement 27.6 from the store side: a directory that cannot be made gives
// no writer.
func TestPkgStoreBeginFailsWhenDirIsAFile(t *testing.T) {
	isolateEnv(t)
	file := filepath.Join(t.TempDir(), "notadir")
	mustWrite(t, file, "x")
	s := newPkgStore(file, 1<<20)
	if w, ok := s.begin(key64('a')); ok || w != nil {
		t.Error("a writer in a path that is a file")
	}
	if f, _, ok := s.lookup(key64('a')); ok || f != nil {
		t.Error("a hit in a path that is a file")
	}
}

// TestPlanEviction is the table of the pure eviction plan (Requirements 28.5 and 28.6).
func TestPlanEviction(t *testing.T) {
	at := func(sec int) time.Time { return time.Unix(1_700_000_000+int64(sec), 0) }
	bin := func(c byte, size int64) cacheFile { return cacheFile{key64(c) + ".bin", size, at(0)} }
	meta := func(c byte, size int64, sec int) cacheFile { return cacheFile{key64(c) + ".meta", size, at(sec)} }
	tmp := func(c byte, size int64) cacheFile { return cacheFile{key64(c) + ".tmp", size, at(0)} }
	n := func(c byte, suffix string) string { return key64(c) + suffix }

	tests := []struct {
		name  string
		files []cacheFile
		max   int64
		want  []string
	}{
		{"nothing listed", nil, 10, nil},
		{"under the limit", []cacheFile{bin('a', 50), meta('a', 10, 1)}, 100, nil},
		{"at the limit", []cacheFile{bin('a', 90), meta('a', 10, 1)}, 100, nil},
		{"one over, the only entry goes (target 90)", []cacheFile{bin('a', 91), meta('a', 10, 1)}, 100, []string{n('a', ".meta"), n('a', ".bin")}},
		{"oldest first", []cacheFile{bin('a', 30), meta('a', 10, 5), bin('b', 30), meta('b', 10, 1), bin('c', 30), meta('c', 10, 9)}, 100,
			[]string{n('b', ".meta"), n('b', ".bin")}},
		{"stops at the target and not the limit", []cacheFile{bin('a', 30), meta('a', 10, 1), bin('b', 30), meta('b', 10, 2), bin('c', 30), meta('c', 10, 3)}, 100,
			[]string{n('a', ".meta"), n('a', ".bin")}},
		{"goes on while above the target", []cacheFile{bin('a', 30), meta('a', 10, 1), bin('b', 30), meta('b', 10, 2), bin('c', 30), meta('c', 10, 3), bin('d', 30), meta('d', 10, 4)}, 100,
			[]string{n('a', ".meta"), n('a', ".bin"), n('b', ".meta"), n('b', ".bin")}},
		{"ties by key", []cacheFile{bin('b', 60), meta('b', 10, 1), bin('a', 60), meta('a', 10, 1)}, 100,
			[]string{n('a', ".meta"), n('a', ".bin")}},
		{"the mtime of the .meta decides, not the .bin", []cacheFile{
			{n('a', ".bin"), 60, at(100)}, meta('a', 10, 9),
			{n('b', ".bin"), 60, at(0)}, meta('b', 10, 3)}, 100,
			[]string{n('b', ".meta"), n('b', ".bin")}},
		{"orphans before complete entries", []cacheFile{bin('a', 30), meta('a', 10, 1), bin('f', 60), meta('e', 5, 0)}, 100,
			[]string{n('e', ".meta"), n('f', ".bin")}},
		{"an orphan .meta and an orphan .bin, by name", []cacheFile{meta('c', 20, 0), bin('b', 70), bin('d', 20)}, 100,
			[]string{n('b', ".bin")}},
		{".tmp files are not counted and not removed", []cacheFile{tmp('a', 1000), bin('b', 91), meta('b', 10, 1)}, 100,
			[]string{n('b', ".meta"), n('b', ".bin")}},
		{"a listing of .tmp files only", []cacheFile{tmp('a', 1000), tmp('b', 1000)}, 10, nil},
		{"names that are not cache names are ignored", []cacheFile{{"README", 1000, at(0)}, {"x.bin", 1000, at(0)}, {strings.ToUpper(key64('a')) + ".bin", 1000, at(0)}}, 10, nil},
		{"integer division of the target", []cacheFile{bin('a', 5), meta('a', 5, 1), bin('b', 1), meta('b', 0, 2)}, 10, []string{n('a', ".meta"), n('a', ".bin")}},
		{"a limit of 1", []cacheFile{bin('a', 1), meta('a', 1, 1)}, 1, []string{n('a', ".meta"), n('a', ".bin")}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := planEviction(tc.files, tc.max)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("plan\n got %v\nwant %v", short(got), short(tc.want))
			}
		})
	}
}

// short makes a plan readable: each name is its first digit and its suffix.
func short(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = n[:1] + n[64:]
	}
	return out
}

// TestPkgStoreEvictsOnCommit shows the wiring of the plan: a store that pushes the total over the limit removes the
// oldest entries, by the mtime of the .meta, down to the target, and leaves temporary files alone.
func TestPkgStoreEvictsOnCommit(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	s := newPkgStore(dir, 1000)
	keys := []string{key64('1'), key64('2'), key64('3')}
	body := make([]byte, 300)
	for i, k := range keys {
		storeEntry(t, s, k, body, "t")
		// Make the .meta files older in a known order, whatever the clock did.
		old := time.Unix(1_700_000_000+int64(i), 0)
		if err := os.Chtimes(filepath.Join(dir, k+".meta"), old, old); err != nil {
			t.Fatal(err)
		}
	}
	stray := filepath.Join(dir, key64('8')+".tmp")
	mustWrite(t, stray, strings.Repeat("x", 5000))
	orphan := filepath.Join(dir, key64('7')+".bin")
	mustWrite(t, orphan, "orphan")

	storeEntry(t, s, key64('4'), body, "t")

	names := cacheNames(t, dir)
	var total int64
	for _, n := range names {
		if strings.HasSuffix(n, ".tmp") {
			continue
		}
		info, _ := os.Stat(filepath.Join(dir, n))
		total += info.Size()
	}
	if total > 900 {
		t.Errorf("total %d after eviction, want at most 900", total)
	}
	if _, err := os.Stat(stray); err != nil {
		t.Errorf("the temporary file was removed: %v", err)
	}
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Errorf("the orphan was kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, keys[0]+".bin")); !os.IsNotExist(err) {
		t.Errorf("the oldest entry was kept: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, key64('4')+".bin")); err != nil {
		t.Errorf("the newest entry was removed: %v", err)
	}
}

// TestPkgStoreServeEntry shows the answer of a hit: 200, the stored type and length, and no body for a HEAD.
func TestPkgStoreServeEntry(t *testing.T) {
	isolateEnv(t)
	dir := t.TempDir()
	s := newPkgStore(dir, 1<<20)
	key := key64('a')
	storeEntry(t, s, key, []byte("0123456789"), "application/zip")
	for _, head := range []bool{false, true} {
		f, meta, ok := s.lookup(key)
		if !ok {
			t.Fatal("miss")
		}
		rec := newRecorder()
		if !serveEntry(rec, f, meta, head) {
			t.Fatal("serveEntry reported a short body")
		}
		wantBody := "0123456789"
		if head {
			wantBody = ""
		}
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/zip" || rec.Header().Get("Content-Length") != "10" || rec.Body.String() != wantBody {
			t.Errorf("head=%v: status %d, headers %v, body %q", head, rec.Code, rec.Header(), rec.Body.String())
		}
	}
}
