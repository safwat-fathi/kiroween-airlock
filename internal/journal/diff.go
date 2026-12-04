//go:build darwin

package journal

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"syscall"

	"airlock/internal/capfs"
)

// DiffOptions are the options of Diff. Summarize replaces the items inside each Package_Output_Tree with one Summary.
type DiffOptions struct{ Summarize bool }

// Diff reports how the project now differs from what it held when the session began, one Item for each entry whose
// current state differs from its baseline, in ascending byte order of the current path. With opts.Summarize the items
// inside a Package_Output_Tree are replaced by one Summary per tree (see Summarize).
//
// Diff answers one question exactly: which paths hold something now that differs from what they held at the start? It
// never needs a copy of the original tree. For a path that a record names, the record holds the original state. For a
// path that only renames touched, the original state is whatever is now at the path it moved to. The steps:
//
//  1. Snapshot. Diff takes the lock, reads undo.jsonl strictly (a torn final line is dropped) and releases the lock. A
//     missing or empty log returns nil and nil. From here Diff holds no lock, so a slow comparison does not stop the
//     guest.
//  2. Index. The modify, remove and create records are indexed by path, and the rename records by both of their paths.
//  3. Candidates. For every path p that record i names (both paths of a rename), the paths p, back(p, i) and fwd(p, i)
//     are candidates: the entry at its place at the start, at the place the record named it, and at its place now. A
//     path below a renamed directory that has no record of its own is not a candidate (Requirement 19 criterion 8).
//  4. Original state orig(x): the records are scanned oldest first with a running path q that starts as x. A rename that
//     has q at or below its target gives absent; one that has q at or below its source moves q to the target; a modify
//     or remove record of q gives the state it holds; a create record of q gives absent, and so does a create or remove
//     record of a directory above q that comes before any record of q (nothing was under that directory); after the last
//     record the answer is the current state at q.
//  5. Current state cur(x): Stat, Readlink and the mode bits through the Capfs_Root, without following a symlink and
//     without opening a FIFO, socket or device. ENOENT and ENOTDIR mean absent. Any other error makes the item of x
//     not-compared, and the error is joined into the result (Requirement 20 criterion 10). The one exception is a
//     path that was absent at the start and now lies behind a symlinked directory: both states are absent, so there is
//     no item and no error (see classify).
//  6. Differences. x differs when orig(x) and cur(x) differ in presence, type, permission bits, symlink target or file
//     bytes. Bytes are compared only for two regular files of equal size, by streaming. The kind follows from the pair:
//     absent then present is added, present then absent is removed, different types is type-changed, the same type with
//     only the bits different is mode-changed, anything else is modified.
//  7. Rename merge. A removed item at x and an added item at y, where y is x with every rename applied in order, become
//     one item with Orig x and Path y. Its kind is renamed when the two states are equal in type, bits and content, and
//     otherwise the kind that step 6 gives for the pair.
//
// The text of every item is made last, so Summarize mode skips it, and the tool runs, for the entries that a Summary
// replaces. A file diff goes through two Diff_Temp_Files (see diffRunner). Diff changes nothing but its temporary
// files, which it removes before it returns (Requirement 20 criteria 4 and 12). It runs on a Journal whose log has
// failed. On a closed Journal it returns an error wrapping ErrClosed.
//
// A failure to read the current state, a tool that cannot start or exits with status 2 or more, and a Diff_Temp_File
// that cannot be made each make the item of that entry not-compared and add an error. Diff returns the items it has and
// the errors joined with errors.Join.
//
// Diff opens a regular file after it has seen one at the path. A guest that replaces the file with a FIFO in between
// can make that open block, as the hooks' open of a file to save can; the open takes no flag that avoids it.
func (j *Journal) Diff(opts DiffOptions) ([]Entry, error) {
	j.mu.Lock()
	if err := j.checkOpen("diff"); err != nil {
		j.mu.Unlock()
		return nil, err
	}
	recs, err := j.readUndoRecords()
	limits := j.diffLimits
	j.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if len(recs) == 0 {
		return nil, nil
	}

	d := newDiffer(j.root, filepath.Join(j.dir, preDirName), recs)
	items := d.compare()

	runner := newDiffRunner(j.dir, limits)
	names := packageNames(j.permit)
	for i := range items {
		it := &items[i]
		if opts.Summarize {
			if _, inTree := packageTree(it.Path, names); inTree {
				continue // a Summary replaces it, so it needs no text and no tool run
			}
		}
		d.describe(runner, it)
	}

	out := make([]Item, len(items))
	for i, it := range items {
		out[i] = it.Item
	}
	var entries []Entry
	if opts.Summarize {
		entries = Summarize(out, j.permit)
	} else {
		entries = individually(out)
	}
	return entries, errors.Join(d.errs...)
}

// stateKind is what a path holds.
type stateKind uint8

const (
	stAbsent     stateKind = iota
	stFile                 // a regular file
	stDir                  // a directory
	stSymlink              // a symlink
	stOther                // a FIFO, socket or device, which Diff never opens
	stUnreadable           // the state could not be read; fsState.err says why
)

// fsState is the state of one path, either from a record or read from the project.
type fsState struct {
	kind   stateKind
	mode   uint32 // the low nine permission bits; unused for a symlink
	size   int64  // a regular file
	pre    uint64 // the Pre_Image number when the state comes from a record, else 0
	at     string // the project path to read the bytes from when pre is 0
	target string // a symlink
	tname  string // the type of an stOther
	err    error  // stUnreadable
}

// typeName names the type of a state in the text of an item.
func (s fsState) typeName() string {
	switch s.kind {
	case stFile:
		return "file"
	case stDir:
		return "directory"
	case stSymlink:
		return "symlink"
	case stOther:
		return s.tname
	}
	return "nothing"
}

// hasMode reports whether the permission bits of s mean anything: a symlink and an absent path have none.
func (s fsState) hasMode() bool { return s.kind == stFile || s.kind == stDir || s.kind == stOther }

// describe is the one-line description of a state.
func (s fsState) describe() string {
	switch s.kind {
	case stFile:
		return fmt.Sprintf("file (mode %04o, %d bytes)", s.mode, s.size)
	case stDir:
		return fmt.Sprintf("directory (mode %04o)", s.mode)
	case stSymlink:
		return fmt.Sprintf("symlink -> %s", s.target)
	case stOther:
		return fmt.Sprintf("%s (mode %04o)", s.tname, s.mode)
	}
	return "nothing"
}

// diffItem is an Item with the states it was made from.
type diffItem struct {
	Item
	o, c   fsState
	reason string // set when Kind is not-compared
}

// differ holds the working state of one Diff call. It is not safe for concurrent use.
type differ struct {
	root   *capfs.Root
	preDir string
	recs   []undoRecord

	points  map[string][]int // modify, remove and create records by path, in log order
	toIdx   map[string][]int // rename records by their target path, in log order
	fromIdx map[string][]int // rename records by their source path, in log order

	cur  map[string]fsState // the current state by path, read once
	errs []error
}

func newDiffer(root *capfs.Root, preDir string, recs []undoRecord) *differ {
	d := &differ{
		root: root, preDir: preDir, recs: recs,
		points: map[string][]int{}, toIdx: map[string][]int{}, fromIdx: map[string][]int{},
		cur: map[string]fsState{},
	}
	for i, r := range recs {
		if r.Kind == undoKindRename {
			d.toIdx[r.To] = append(d.toIdx[r.To], i)
			d.fromIdx[r.From] = append(d.fromIdx[r.From], i)
			continue
		}
		d.points[r.Path] = append(d.points[r.Path], i)
	}
	return d
}

// compare runs steps 3 to 7 and returns the items in ascending order of the current path, without text.
func (d *differ) compare() []diffItem {
	// Step 3: the candidate paths.
	cands := map[string]struct{}{}
	for i, r := range d.recs {
		paths := []string{r.Path}
		if r.Kind == undoKindRename {
			paths = []string{r.From, r.To}
		}
		for _, p := range paths {
			cands[p] = struct{}{}
			cands[d.back(p, i)] = struct{}{}
			cands[d.fwd(p, i)] = struct{}{}
		}
	}

	byPath := map[string]*diffItem{}
	merged := map[string]string{} // the original path of a merged rename -> its current path
	d.classifyAll(cands, byPath)
	d.mergeRenames(byPath, merged)

	// A moved directory whose own item did not merge (its old name is in use again, or its new name held something
	// before) does not carry its children with it in the report, so each child is a candidate of its own. The children
	// of a directory that merged stay out (Requirement 19 criterion 8).
	if extra := d.expandMoved(merged, cands); len(extra) > 0 {
		d.classifyAll(extra, byPath)
		d.mergeRenames(byPath, merged)
	}

	// An entry that was renamed and has not otherwise changed, below a directory that was moved with it, is reported by
	// the directory (Requirement 19 criterion 8), also when records of its own (it was renamed inside the directory and
	// back, say) made it a candidate.
	for x, y := range merged {
		it := byPath[y]
		if it == nil || it.Orig != x || it.Kind != KindRenamed {
			continue
		}
		for a := parentPath(x); a != ""; a = parentPath(a) {
			if ay, ok := merged[a]; ok && y == ay+x[len(a):] {
				delete(byPath, y)
				break
			}
		}
	}

	// A removed or added item for an entry that only moved with a directory above it is no change: the entry is at the
	// matching path below the moved directory, in the state it had. Records of the entry's own (it was named by a
	// rename record of the directory's new place, say) made it a candidate, but the directory's item reports the move
	// (Requirement 19 criterion 8).
	movedTo := make(map[string]string, len(merged)) // the current path of a merged move -> its original path
	for x0, y0 := range merged {
		movedTo[y0] = x0
	}
	for x, it := range byPath {
		if it.Orig != it.Path || (it.Kind != KindRemoved && it.Kind != KindAdded) {
			continue
		}
		for a := parentPath(x); a != ""; a = parentPath(a) {
			var o, c fsState
			switch it.Kind {
			case KindRemoved: // x is an original path: its copy is below the directory's new place
				ay, ok := merged[a]
				if !ok {
					continue
				}
				o, c = it.o, d.current(ay+x[len(a):])
			default: // x is a current path: its original is below the directory's original place
				ax, ok := movedTo[a]
				if !ok {
					continue
				}
				o, c = d.orig(ax+x[len(a):]), it.c
			}
			if o.kind == stUnreadable || c.kind == stUnreadable {
				continue
			}
			if kind, _ := d.classify(x, o, c); kind == "" {
				delete(byPath, x)
				break
			}
		}
	}

	items := make([]diffItem, 0, len(byPath))
	for _, it := range byPath {
		items = append(items, *it)
	}
	slices.SortFunc(items, func(a, b diffItem) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Orig, b.Orig))
	})
	return items
}

// classifyAll runs steps 4 to 6 for every path of paths and adds an item to byPath for each that differs.
func (d *differ) classifyAll(paths map[string]struct{}, byPath map[string]*diffItem) {
	order := make([]string, 0, len(paths))
	for p := range paths {
		order = append(order, p)
	}
	sort.Strings(order)
	for _, x := range order {
		o, c := d.orig(x), d.current(x)
		kind, reason := d.classify(x, o, c)
		if kind == "" {
			continue
		}
		byPath[x] = &diffItem{Item: Item{Kind: kind, Path: x, Orig: x}, o: o, c: c, reason: reason}
	}
}

// mergeRenames is step 7. It joins a removed item at x with an added item at y, where y is x with every rename applied,
// and notes the pair in merged.
func (d *differ) mergeRenames(byPath map[string]*diffItem, merged map[string]string) {
	order := make([]string, 0, len(byPath))
	for x, it := range byPath {
		if it.Kind == KindRemoved {
			order = append(order, x)
		}
	}
	sort.Strings(order)
	for _, x := range order {
		it := byPath[x]
		y := d.fwd(x, -1)
		if y == x {
			continue
		}
		t := byPath[y]
		if t == nil || t.Kind != KindAdded {
			continue
		}
		m := &diffItem{Item: Item{Path: y, Orig: x}, o: it.o, c: t.c}
		m.Kind, m.reason = d.classify(x, m.o, m.c)
		if m.Kind == "" {
			m.Kind = KindRenamed
		}
		delete(byPath, x)
		byPath[y] = m
		merged[x] = y
	}
}

// expandMoved returns the new candidate paths below every directory that a rename record moved and whose item did not
// merge. For each such directory, now at p and started at x, every entry below p now is a candidate at p/rest and at
// x/rest. Paths that are already candidates are not returned.
func (d *differ) expandMoved(merged map[string]string, have map[string]struct{}) map[string]struct{} {
	extra := map[string]struct{}{}
	walked := map[string]bool{}
	for i, r := range d.recs {
		if r.Kind != undoKindRename {
			continue
		}
		x, p := d.back(r.From, i), d.fwd(r.To, i)
		if x == p || merged[x] == p || walked[x+"\x00"+p] {
			continue
		}
		walked[x+"\x00"+p] = true
		if d.current(p).kind != stDir {
			continue
		}
		d.walkBelow(p, "", func(rest string) {
			for _, c := range []string{p + "/" + rest, x + "/" + rest} {
				if _, ok := have[c]; !ok {
					extra[c] = struct{}{}
				}
			}
		})
	}
	return extra
}

// walkBelow calls visit with the path, relative to dir, of every entry below the directory dir, depth first. It lists
// through the Capfs_Root and does not enter a symlink. A directory that cannot be listed ends that branch: the entries
// of a directory that cannot be read are not candidates, and the error is added to the result.
func (d *differ) walkBelow(dir, rel string, visit func(rest string)) {
	full := dir
	if rel != "" {
		full = dir + "/" + rel
	}
	entries, err := d.root.ReadDir(full)
	if err != nil {
		if !rollbackAbsent(err) {
			d.fail(full, fmt.Errorf("list: %w", err))
		}
		return
	}
	for _, e := range entries {
		child := e.Name()
		if rel != "" {
			child = rel + "/" + e.Name()
		}
		visit(child)
		if e.IsDir() {
			d.walkBelow(dir, child, visit)
		}
	}
}

// ancestors calls f for p and then for every path above it, until f returns true.
func ancestors(p string, f func(string) bool) {
	for q := p; q != ""; q = parentPath(q) {
		if f(q) {
			return
		}
	}
}

// under reports whether p is base or a path below it.
func under(p, base string) bool {
	return p == base || (len(p) > len(base) && p[len(base)] == '/' && p[:len(base)] == base)
}

// fwd applies the rename records after index after, in order, to p: a path at or below a source becomes the same path
// below the target. fwd(p, -1) applies every rename.
func (d *differ) fwd(p string, after int) string {
	for {
		best := -1
		ancestors(p, func(q string) bool {
			list := d.fromIdx[q]
			if k := sort.SearchInts(list, after+1); k < len(list) && (best < 0 || list[k] < best) {
				best = list[k]
			}
			return false
		})
		if best < 0 {
			return p
		}
		r := d.recs[best]
		p = r.To + p[len(r.From):]
		after = best
	}
}

// back applies the rename records before index before, newest first, to p: a path at or below a target becomes the same
// path below the source.
func (d *differ) back(p string, before int) string {
	for {
		best := -1
		ancestors(p, func(q string) bool {
			list := d.toIdx[q]
			if k := sort.SearchInts(list, before) - 1; k >= 0 && list[k] > best {
				best = list[k]
			}
			return false
		})
		if best < 0 {
			return p
		}
		r := d.recs[best]
		p = r.From + p[len(r.To):]
		before = best
	}
}

// orig is the state at the start of the entry that was at x (step 4).
func (d *differ) orig(x string) fsState {
	q, pos := x, 0
	for {
		// The first rename from pos on that has q at or below its source or its target.
		r, viaTo := -1, false
		ancestors(q, func(a string) bool {
			if list := d.toIdx[a]; len(list) > 0 {
				if k := sort.SearchInts(list, pos); k < len(list) && (r < 0 || list[k] < r) {
					r, viaTo = list[k], true
				}
			}
			if list := d.fromIdx[a]; len(list) > 0 {
				if k := sort.SearchInts(list, pos); k < len(list) && (r < 0 || list[k] < r) {
					r, viaTo = list[k], false
				}
			}
			return false
		})
		limit := len(d.recs)
		if r >= 0 {
			limit = r
		}
		// A record of q before that rename (or before the end) decides, unless a create or remove record of a directory
		// above q comes first: the directory was absent (create) or empty (remove) at that point, so nothing was at q.
		own, anc := len(d.recs), len(d.recs)
		list := d.points[q]
		if k := sort.SearchInts(list, pos); k < len(list) && list[k] < limit {
			own = list[k]
		}
		for a := parentPath(q); a != ""; a = parentPath(a) {
			al := d.points[a]
			for k := sort.SearchInts(al, pos); k < len(al) && al[k] < min(limit, anc); k++ {
				if kind := d.recs[al[k]].Kind; kind == undoKindCreate || kind == undoKindRemove {
					anc = al[k]
					break
				}
			}
		}
		switch {
		case anc < own:
			return fsState{kind: stAbsent}
		case own < len(d.recs):
			return d.recordState(d.recs[own])
		}
		switch {
		case r < 0:
			return d.current(q)
		case viaTo:
			return fsState{kind: stAbsent}
		}
		rec := d.recs[r]
		q = rec.To + q[len(rec.From):]
		pos = r + 1
	}
}

// recordState is the state that a modify, remove or create record holds.
func (d *differ) recordState(r undoRecord) fsState {
	if r.Kind == undoKindCreate {
		return fsState{kind: stAbsent}
	}
	switch r.Type {
	case undoTypeFile:
		return fsState{kind: stFile, mode: *r.Mode & 0o777, size: int64(*r.Size), pre: *r.Pre}
	case undoTypeDir:
		return fsState{kind: stDir, mode: *r.Mode & 0o777}
	case undoTypeSymlink:
		return fsState{kind: stSymlink, target: r.Target}
	}
	return fsState{kind: stUnreadable, err: fmt.Errorf("%w: unknown record shape", ErrUndoLog)}
}

// current is the state now at path (step 5). A result is kept, so a path is read once.
func (d *differ) current(path string) fsState {
	if s, ok := d.cur[path]; ok {
		return s
	}
	s := d.readCurrent(path)
	d.cur[path] = s
	return s
}

func (d *differ) readCurrent(path string) fsState {
	fi, err := d.root.Stat(path)
	if err != nil {
		if rollbackAbsent(err) {
			return fsState{kind: stAbsent}
		}
		return fsState{kind: stUnreadable, err: fmt.Errorf("stat: %w", err)}
	}
	mode := fi.Mode()
	perm := uint32(mode.Perm())
	switch {
	case mode.IsRegular():
		return fsState{kind: stFile, mode: perm, size: fi.Size(), at: path}
	case mode.IsDir():
		return fsState{kind: stDir, mode: perm, at: path}
	case mode&os.ModeSymlink != 0:
		target, err := d.root.Readlink(path)
		if err != nil {
			if rollbackAbsent(err) {
				return fsState{kind: stAbsent}
			}
			return fsState{kind: stUnreadable, err: fmt.Errorf("readlink: %w", err)}
		}
		return fsState{kind: stSymlink, target: target, at: path}
	}
	name := "device"
	switch {
	case mode&os.ModeNamedPipe != 0:
		name = "fifo"
	case mode&os.ModeSocket != 0:
		name = "socket"
	case mode&os.ModeCharDevice != 0:
		name = "character device"
	}
	return fsState{kind: stOther, mode: perm, tname: name, at: path}
}

// classify gives the kind of the difference between o and c, or "" when there is none (step 6). When a state cannot be
// read or two files cannot be compared, it returns not-compared with the reason and adds the error to the result.
func (d *differ) classify(x string, o, c fsState) (Kind, string) {
	// A path behind a symlinked directory holds no project entry that capfs can reach, so for a path that was absent
	// at the start the two states are equal: the entry is absent in both and there is nothing to report. Without this,
	// a directory that a session removed and replaced by a symlink would make every path that a record names below
	// it a not-compared item with an error, although the tree differs from the start at the symlink only.
	if o.kind == stUnreadable && errors.Is(o.err, capfs.ErrSymlink) {
		// The same holds for a baseline that is read from the project at the place a rename moved it to: the entry that
		// moved was a symlink, or has been replaced by one, and nothing below a symlink is part of the tree.
		o = fsState{kind: stAbsent}
	}
	if o.kind == stAbsent && c.kind == stUnreadable && errors.Is(c.err, capfs.ErrSymlink) {
		return "", ""
	}
	for _, s := range []fsState{o, c} {
		if s.kind == stUnreadable {
			d.fail(x, s.err)
			return KindNotCompared, "the state of the entry could not be read"
		}
	}
	switch {
	case o.kind == stAbsent && c.kind == stAbsent:
		return "", ""
	case o.kind == stAbsent:
		return KindAdded, ""
	case c.kind == stAbsent:
		return KindRemoved, ""
	case o.kind != c.kind || (o.kind == stOther && o.tname != c.tname):
		return KindTypeChanged, ""
	}
	contentDiffers := false
	switch o.kind {
	case stSymlink:
		contentDiffers = o.target != c.target
	case stFile:
		if o.size != c.size {
			contentDiffers = true
			break
		}
		same, err := d.sameBytes(o, c)
		if err != nil {
			d.fail(x, err)
			return KindNotCompared, "the contents could not be compared"
		}
		contentDiffers = !same
	}
	switch {
	case contentDiffers:
		return KindModified, ""
	case o.hasMode() && o.mode != c.mode:
		return KindModeChanged, ""
	}
	return "", ""
}

// fail adds an error for the entry at x to the result.
func (d *differ) fail(x string, err error) {
	d.errs = append(d.errs, fmt.Errorf("journal: diff %q: %w", x, err))
}

// open opens the bytes of a regular file state: the Pre_Image for a state from a record, the project file otherwise.
func (d *differ) open(s fsState) (io.ReadCloser, error) {
	if s.pre != 0 {
		name := preName(s.pre)
		// airlock:allow-host-fs the Pre_Image is a file in pre/ inside the Session_Dir, which is outside the project
		f, err := os.Open(filepath.Join(d.preDir, name))
		if err != nil {
			return nil, fmt.Errorf("%w: pre/%s: %w", ErrPreImage, name, err)
		}
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() || fi.Size() != s.size {
			_ = f.Close()
			return nil, fmt.Errorf("%w: pre/%s is not a regular file of %d bytes", ErrPreImage, name, s.size)
		}
		return f, nil
	}
	f, err := d.root.OpenFile(s.at, os.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("stat the opened file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("open: %w", syscall.EINVAL)
	}
	return f, nil
}

// sameBytes reports whether two regular-file states hold the same bytes, reading both in blocks.
func (d *differ) sameBytes(a, b fsState) (bool, error) {
	fa, err := d.open(a)
	if err != nil {
		return false, err
	}
	defer fa.Close() //nolint:errcheck // a read-only descriptor holds nothing that needs a flush
	fb, err := d.open(b)
	if err != nil {
		return false, err
	}
	defer fb.Close() //nolint:errcheck // as above
	bufA, bufB := make([]byte, 64<<10), make([]byte, 64<<10)
	for {
		na, errA := io.ReadFull(fa, bufA)
		nb, errB := io.ReadFull(fb, bufB)
		if na != nb || !bytes.Equal(bufA[:na], bufB[:nb]) {
			return false, nil
		}
		endA := errors.Is(errA, io.EOF) || errors.Is(errA, io.ErrUnexpectedEOF)
		endB := errors.Is(errB, io.EOF) || errors.Is(errB, io.ErrUnexpectedEOF)
		switch {
		case errA != nil && !endA:
			return false, fmt.Errorf("read: %w", errA)
		case errB != nil && !endB:
			return false, fmt.Errorf("read: %w", errB)
		case endA && endB:
			return true, nil
		case endA != endB:
			return false, nil
		}
	}
}

// modeLine states both permission bits in octal.
func modeLine(o, c fsState) string { return fmt.Sprintf("mode %04o -> %04o", o.mode, c.mode) }

// describe makes the text of the item. It runs the Diff_Tool for a regular file that was added or modified. An item that
// cannot be compared becomes not-compared with the reason as its text.
func (d *differ) describe(runner *diffRunner, it *diffItem) {
	bitsDiffer := it.o.hasMode() && it.c.hasMode() && it.o.mode != it.c.mode
	switch it.Kind {
	case KindNotCompared:
		it.Text = it.reason
	case KindRemoved:
		it.Text = "removed " + it.o.describe()
	case KindRenamed:
		it.Text = "renamed " + it.c.describe()
	case KindModeChanged:
		it.Text = "mode changed: " + modeLine(it.o, it.c)
	case KindTypeChanged:
		it.Text = fmt.Sprintf("type changed: %s -> %s", it.o.typeName(), it.c.typeName())
		if bitsDiffer {
			it.Text += "; " + modeLine(it.o, it.c)
		}
	case KindAdded:
		if it.c.kind != stFile {
			it.Text = "added " + it.c.describe()
			return
		}
		d.fileDiff(runner, it, fsState{kind: stAbsent}, "")
	case KindModified:
		if it.c.kind != stFile {
			it.Text = fmt.Sprintf("symlink target changed: %s -> %s", it.o.target, it.c.target)
			return
		}
		head := ""
		if bitsDiffer {
			head = modeLine(it.o, it.c) + "\n"
		}
		d.fileDiff(runner, it, it.o, head)
	}
}

// fileDiff sets the text of it to head followed by the unified diff of oldSide and the current file. An absent oldSide
// is an empty side.
func (d *differ) fileDiff(runner *diffRunner, it *diffItem, oldSide fsState, head string) {
	var oldR, newR io.Reader
	for _, side := range []struct {
		s   fsState
		dst *io.Reader
	}{{oldSide, &oldR}, {it.c, &newR}} {
		if side.s.kind != stFile {
			continue
		}
		f, err := d.open(side.s)
		if err != nil {
			d.fail(it.Path, err)
			it.Kind, it.Text = KindNotCompared, "the contents could not be read"
			return
		}
		defer f.Close() //nolint:errcheck // a read-only descriptor holds nothing that needs a flush
		*side.dst = f
	}
	res := runner.compare(context.Background(), oldR, newR)
	if res.err != nil {
		d.fail(it.Path, res.err)
	}
	if res.reason != "" {
		it.Kind, it.Text = KindNotCompared, res.reason
		return
	}
	it.Text, it.Truncated = head+res.text, res.truncated
}
