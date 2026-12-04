package egress

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file holds the package cache on disk (Requirement 28): the Cache_Key, the file names, the validity rule for a
// Cache_Entry, the store (one writer per key, bin before meta) and the eviction. Every file name is a Cache_Key and a
// fixed suffix, so no guest byte forms part of a path (Requirement 28.2). The files are written without Sync
// (Requirement 28.1).

const (
	suffixBin  = ".bin"
	suffixMeta = ".meta"
	suffixTmp  = ".tmp"

	cacheDirMode  = 0o700
	cacheFileMode = 0o600
)

// cacheFileName matches the name of a file that the store creates.
var cacheFileName = regexp.MustCompile(`\A([0-9a-f]{64})(\.bin|\.meta|\.tmp)\z`)

// cacheKey returns the Cache_Key of a decoded request path: the lowercase hexadecimal SHA-256 of "/pkg/<sub>/<rest>".
func cacheKey(decodedPath string) string {
	sum := sha256.Sum256([]byte(decodedPath))
	return hex.EncodeToString(sum[:])
}

// pkgMeta is the content of a .meta file.
type pkgMeta struct {
	Status      int    `json:"status"`
	ContentType string `json:"contentType"`
	Size        int64  `json:"size"`
}

// pkgStore is the cache directory. It is nil when the cache is off, and every method accepts a nil store.
type pkgStore struct {
	dir string
	max int64

	mu       sync.Mutex      // serializes commit, eviction and the removal of invalid entries
	inflight map[string]bool // the keys that have a writer (one download per key writes <key>.tmp)
}

// newPkgStore returns the store of dir with the limit max, or nil when the cache is off: a limit of 0 or less, or no
// directory (Requirement 28.7).
func newPkgStore(dir string, max int64) *pkgStore {
	if dir == "" || max <= 0 {
		return nil
	}
	return &pkgStore{dir: dir, max: max, inflight: map[string]bool{}}
}

func (s *pkgStore) path(key, suffix string) string { return filepath.Join(s.dir, key+suffix) }

// lookup returns the open body file and the record of a valid Cache_Entry. An entry is valid when both files exist, the
// .meta file decodes and the size of the .bin file equals the size in the .meta file (Requirement 28.3). The .bin file
// is opened first and its open size is the one compared, so that a replacement that happens afterwards cannot make
// the answer shorter than its Content-Length. Any other state removes both files and is a miss (Requirement 28.4).
func (s *pkgStore) lookup(key string) (*os.File, pkgMeta, bool) {
	if s == nil {
		return nil, pkgMeta{}, false
	}
	if f, meta, ok := s.open(key); ok {
		return f, meta, true
	}
	// Not valid. Look again with the lock held: a store between its two renames shows a .bin without its .meta.
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, meta, ok := s.open(key); ok {
		return f, meta, true
	}
	s.removeEntry(key)
	return nil, pkgMeta{}, false
}

// open applies the validity rule without removing anything.
func (s *pkgStore) open(key string) (*os.File, pkgMeta, bool) {
	f, err := os.Open(s.path(key, suffixBin)) // airlock:allow-host-fs cache dir is outside the project
	if err != nil {
		return nil, pkgMeta{}, false
	}
	raw, err := os.ReadFile(s.path(key, suffixMeta)) // airlock:allow-host-fs cache dir is outside the project
	if err != nil {
		_ = f.Close()
		return nil, pkgMeta{}, false
	}
	var meta pkgMeta
	st, statErr := f.Stat()
	if json.Unmarshal(raw, &meta) != nil || statErr != nil || st.Size() != meta.Size {
		_ = f.Close()
		return nil, pkgMeta{}, false
	}
	return f, meta, true
}

// removeEntry removes both files of key, .meta first. The caller holds s.mu.
func (s *pkgStore) removeEntry(key string) {
	_ = os.Remove(s.path(key, suffixMeta)) // airlock:allow-host-fs cache dir is outside the project
	_ = os.Remove(s.path(key, suffixBin))  // airlock:allow-host-fs cache dir is outside the project
}

// pkgWriter is the one writer of a key. Its file is <key>.tmp.
type pkgWriter struct {
	s    *pkgStore
	key  string
	f    *os.File
	size int64
}

// begin makes the writer of key, or reports false when this download must stream without caching: the cache is off, the
// directory cannot be made, another download holds the key, or <key>.tmp exists already (Requirement 27.6 and the
// one-writer rule of task 11.2).
func (s *pkgStore) begin(key string) (*pkgWriter, bool) {
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inflight[key] {
		return nil, false
	}
	if err := os.MkdirAll(s.dir, cacheDirMode); err != nil { // airlock:allow-host-fs cache dir is outside the project
		return nil, false
	}
	f, err := os.OpenFile(s.path(key, suffixTmp), os.O_WRONLY|os.O_CREATE|os.O_EXCL, cacheFileMode) // airlock:allow-host-fs cache dir is outside the project
	if err != nil {
		return nil, false
	}
	s.inflight[key] = true
	return &pkgWriter{s: s, key: key, f: f}, true
}

// Write appends to the temporary file.
func (w *pkgWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	w.size += int64(n)
	return n, err
}

// release gives the key back.
func (w *pkgWriter) release() {
	w.s.mu.Lock()
	delete(w.s.inflight, w.key)
	w.s.mu.Unlock()
}

// abort closes and removes the temporary file and stores nothing.
func (w *pkgWriter) abort() {
	_ = w.f.Close()
	_ = os.Remove(w.s.path(w.key, suffixTmp)) // airlock:allow-host-fs cache dir is outside the project
	w.release()
}

// commit turns the temporary file into the Cache_Entry (Requirement 27.4): the body is renamed to <key>.bin, then the
// record is written through <key>.tmp, which the first rename has freed, and renamed to <key>.meta, so that a reader that
// finds the .meta finds a complete .bin. Then it evicts. A failure removes what it made and returns the error; the guest has
// its body already.
func (w *pkgWriter) commit(status int, contentType string) error {
	s := w.s
	defer w.release()
	if err := w.f.Close(); err != nil {
		_ = os.Remove(s.path(w.key, suffixTmp)) // airlock:allow-host-fs cache dir is outside the project
		return fmt.Errorf("close cache file: %w", err)
	}
	record, err := json.Marshal(pkgMeta{Status: status, ContentType: contentType, Size: w.size})
	if err != nil {
		_ = os.Remove(s.path(w.key, suffixTmp)) // airlock:allow-host-fs cache dir is outside the project
		return fmt.Errorf("encode cache record: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.Rename(s.path(w.key, suffixTmp), s.path(w.key, suffixBin)); err != nil { // airlock:allow-host-fs cache dir is outside the project
		_ = os.Remove(s.path(w.key, suffixTmp)) // airlock:allow-host-fs cache dir is outside the project
		return fmt.Errorf("store cache body: %w", err)
	}
	if err := writeFileExcl(s.path(w.key, suffixTmp), record); err != nil {
		_ = os.Remove(s.path(w.key, suffixBin)) // airlock:allow-host-fs cache dir is outside the project
		return fmt.Errorf("write cache record: %w", err)
	}
	if err := os.Rename(s.path(w.key, suffixTmp), s.path(w.key, suffixMeta)); err != nil { // airlock:allow-host-fs cache dir is outside the project
		_ = os.Remove(s.path(w.key, suffixTmp)) // airlock:allow-host-fs cache dir is outside the project
		_ = os.Remove(s.path(w.key, suffixBin)) // airlock:allow-host-fs cache dir is outside the project
		return fmt.Errorf("store cache record: %w", err)
	}
	s.evict()
	return nil
}

// writeFileExcl creates name with mode 0600, writes data and closes it.
func writeFileExcl(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, cacheFileMode) // airlock:allow-host-fs cache dir is outside the project
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(name) // airlock:allow-host-fs cache dir is outside the project
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name) // airlock:allow-host-fs cache dir is outside the project
		return err
	}
	return nil
}

// cacheFile is one file of a listing of the Cache_Dir.
type cacheFile struct {
	name  string
	size  int64
	mtime time.Time
}

// evictTarget is the Evict_Target: max times 9, divided by 10, with integer division (Requirement 28.5).
func evictTarget(max int64) int64 { return max * 9 / 10 }

// planEviction is the pure part of the eviction (Requirements 28.5, 28.6). files is a listing of the Cache_Dir. When
// the total size of the .bin and .meta files is at most max it returns nothing. Otherwise it returns the names to remove,
// in order, until the total is at most the Evict_Target: first every file with no partner, by name, and then complete
// entries by the mtime of the .meta file and then by key, each entry with its .meta before its .bin. .tmp files, and
// names that are not cache names, are left alone. The check against the target is made after each orphan and after each
// whole entry, so that an entry is never left with only a .bin.
func planEviction(files []cacheFile, max int64) []string {
	type entry struct {
		key       string
		bin, meta *cacheFile
	}
	entries := map[string]*entry{}
	var total int64
	for i := range files {
		f := &files[i]
		m := cacheFileName.FindStringSubmatch(f.name)
		if m == nil || m[2] == suffixTmp {
			continue
		}
		e := entries[m[1]]
		if e == nil {
			e = &entry{key: m[1]}
			entries[m[1]] = e
		}
		if m[2] == suffixBin {
			e.bin = f
		} else {
			e.meta = f
		}
		total += f.size
	}
	if total <= max {
		return nil
	}
	target := evictTarget(max)

	var orphans, complete []*entry
	for _, e := range entries {
		if e.bin == nil || e.meta == nil {
			orphans = append(orphans, e)
		} else {
			complete = append(complete, e)
		}
	}
	sort.Slice(orphans, func(i, j int) bool { return orphans[i].key < orphans[j].key })
	sort.Slice(complete, func(i, j int) bool {
		a, b := complete[i], complete[j]
		if !a.meta.mtime.Equal(b.meta.mtime) {
			return a.meta.mtime.Before(b.meta.mtime)
		}
		return a.key < b.key
	})

	var plan []string
	for _, e := range append(orphans, complete...) {
		if total <= target {
			break
		}
		if e.meta != nil {
			plan = append(plan, e.meta.name)
			total -= e.meta.size
		}
		if e.bin != nil {
			plan = append(plan, e.bin.name)
			total -= e.bin.size
		}
	}
	return plan
}

// evict lists the Cache_Dir, plans and removes. The caller holds s.mu. A listing or removal that fails leaves the files
// as they are: the cache may then be over its limit until the next store, and no request is affected.
func (s *pkgStore) evict() {
	entries, err := os.ReadDir(s.dir) // airlock:allow-host-fs cache dir is outside the project
	if err != nil {
		return
	}
	files := make([]cacheFile, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !cacheFileName.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		files = append(files, cacheFile{name: e.Name(), size: info.Size(), mtime: info.ModTime()})
	}
	for _, name := range planEviction(files, s.max) {
		if strings.ContainsRune(name, filepath.Separator) {
			continue
		}
		_ = os.Remove(filepath.Join(s.dir, name)) // airlock:allow-host-fs cache dir is outside the project
	}
}

// serveEntry writes the answer of a valid Cache_Entry: 200, the stored Content-Type and the stored size as
// Content-Length, and the body for a GET (Requirement 28.3). It closes f, and reports whether the whole body was sent.
func serveEntry(w http.ResponseWriter, f *os.File, meta pkgMeta, head bool) bool {
	defer f.Close()
	if meta.ContentType != "" {
		w.Header().Set("Content-Type", meta.ContentType)
	}
	w.Header().Set("Content-Length", strconv.FormatInt(meta.Size, 10))
	w.WriteHeader(http.StatusOK)
	if head {
		return true
	}
	n, err := io.CopyN(w, f, meta.Size)
	return err == nil && n == meta.Size
}
