//go:build darwin

package journal

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"airlock/internal/capfs"
)

// rolledBackLogName is the name that a successful Rollback gives to the log it retires, inside the Session_Dir.
const rolledBackLogName = "rolled-back.jsonl"

const (
	// rollbackPermMask keeps the nine permission bits of a recorded mode. A record may carry more bits, because the
	// decoder does not range-check mode, and Rollback never writes setuid, setgid, sticky or type bits.
	rollbackPermMask = 0o777

	// rollbackOwnerWrite is the owner-write bit, the one that the permission override adds.
	rollbackOwnerWrite = 0o200

	// rollbackDirMode is the mode that Mkdir gives a restored directory before Chmod sets the recorded bits. The
	// process umask can only narrow it, and Chmod then sets the recorded bits exactly (Requirement 17 criterion 3).
	rollbackDirMode = 0o700

	// rollbackFileMode is the mode of a restored file that Rollback creates, before Chmod sets the recorded bits.
	rollbackFileMode = 0o600
)

// Rollback puts the project back as it was before the first record of undo.jsonl: it undoes the records one at a time
// from the newest to the oldest, and when every step has succeeded it retires the log.
//
// It holds the Journal lock from the read of the log to the end of the Retire, so no hook can append a record in
// between. It runs on a Journal whose undo log has failed (Requirement 16 criterion 3): it checks only that the
// Journal is open. A closed Journal returns an error wrapping ErrClosed and changes nothing.
//
// The log is read through a separate read descriptor, and every complete line is decoded strictly before anything
// changes. A line that does not decode returns an error wrapping ErrUndoLog and changes nothing. A torn final line
// (bytes after the last newline) is ignored, because the hook that wrote it returned an error and the operation never
// ran. A missing log, an empty log, and a log with no complete line return nil and change nothing, not even the
// Entry_State.
//
// A step changes the project only through the Capfs_Root methods OpenFile, Mkdir, Chmod, Remove, Rename and Symlink,
// and looks first with Stat and Readlink. It never removes recursively. The steps, per record:
//
//   - modify or remove, regular file: the Pre_Image must exist and have the size the record states, else the step
//     fails with an error wrapping ErrPreImage before anything at the path changes. Another type of entry at the path
//     (a symlink, or a directory with nothing in it) is removed first. A file that lacks owner-write gets the
//     permission override (below). The file is then created (O_EXCL) or opened (O_TRUNC), the Pre_Image bytes are
//     copied into it and fsynced, and Chmod sets the recorded permission bits (the low nine, whatever the umask).
//   - modify or remove, directory: Mkdir when the path is absent (after removing a non-directory there), then Chmod
//     to the recorded bits.
//   - modify or remove, symlink: nothing when the path already holds a symlink with the recorded target; otherwise
//     whatever is there is removed and the symlink is created.
//   - create: Remove the entry. An absent entry is success. A directory that is not empty fails the step with ENOTEMPTY
//     and its children stay.
//   - rename: Rename(to, from) only when from is absent and to exists. Otherwise nothing changes for the record.
//
// Absent means ENOENT or ENOTDIR from the Capfs_Root. An error wrapping capfs.ErrSymlink, capfs.ErrEscapes or
// capfs.ErrInvalidPath always fails the step, whatever its errno (Requirement 17 criterion 10). The parent of an entry
// is never overridden, so a parent that cannot be written fails the step.
//
// Missing parents. Before a step makes an entry at a path (a file, directory or symlink that is restored, or a rename
// that goes back), the directories above the path that are absent are made with Mkdir, from the top down. Requirement
// 14 criterion 2 lets a directory that the session created disappear without a record (BeforeRemove and BeforeRename
// write nothing for a created entry), yet an older record can still name a path below it: a rename that moved a child
// out, or a save of an entry that was moved in. Without the parent the older step cannot go back, and the entries it
// would move stay behind. Every directory made this way was created in the session, because a directory that the
// session did not create has a record of its own that is newer and has been undone by then, so an older create
// record removes it again (Requirement 17 criterion 9: the Journal still removes only what a create record or a type
// replacement names). A parent that exists but cannot be written still fails the step.
//
// Permission override (Decision D-1). When the regular file to restore lacks owner-write, the step notes the bits it
// found (prev), calls Chmod(prev|0200), restores the bytes and then calls Chmod to the recorded bits. If any part of
// the step that follows the override fails, the step makes one best-effort Chmod(prev), so the entry is left as it was
// found, and adds that call's error to the step error. When that call also fails the entry keeps prev|0200, which
// differs from the original by the owner-write bit only, and the error text says so. The log is kept, so a repeated
// Rollback ends with the recorded bits.
//
// A step that fails does not stop the others, with one exception that keeps a repeated Rollback correct. An older step
// that names a path related to the path of a step that failed (the same path, one above it or one below it) is not run:
// it fails with an error wrapping errBlockedByFailure, and its own paths are blocked in turn. Such a step reads the
// state that the failed step should have left (a rename goes back only when its source is absent, and a restore
// overwrites whatever is at the path), so run on the unchanged state it would skip a move and then overwrite the moved
// entry. Left undone, it runs in the repeated Rollback after the newer step has succeeded. Steps on unrelated paths run
// as before. Each failure is reported as
//
//	journal: rollback: undo.jsonl line N (kind "path"): cause
//
// where N is the 1-based line of the record, kind is the record kind, and the path is quoted with %q (a rename shows
// "from" -> "to"). The cause is wrapped with %w, so errors.Is finds capfs.ErrSymlink, capfs.ErrEscapes, ErrPreImage
// and the errno. Rollback returns errors.Join of the step errors, newest record first. The path in the text is
// guest-chosen, so cmd/airlock passes the message through proto.Sanitize before it prints it.
//
// Retire. When no step failed, Rollback renames undo.jsonl to rolled-back.jsonl, which replaces an earlier one, creates
// a new empty undo.jsonl (O_EXCL, 0600), makes the new file the Journal's undo descriptor, closes the old descriptor,
// and clears the failure latch, because the new log is a new file. pre/ is not touched and the Pre_Image numbering
// goes on. Then it returns nil. The next record goes to the new log, and the old descriptor, with anything a test
// wrapped around it, is gone.
//
// When a step failed, undo.jsonl stays byte-identical, rolled-back.jsonl is neither created nor changed, the latch is
// not cleared, and the error is non-nil. After any Rollback that ran a step, whether or not it succeeded, the
// Entry_State is cleared: the tree changed, and a stale saved or created flag would make a later hook skip a save the
// log needs.
//
// Repeating a Rollback (Requirement 18 criteria 7 and 8). The steps are not safe to run a second time on a tree that
// the first run changed. A create step removes whatever is at its path, so run again after an older rename has gone
// back, it would remove the entry that the rename had just put there, and nothing could bring it back. The Journal
// therefore remembers, in memory, the lines that a failed Rollback undid, and the next Rollback on the same Journal
// runs only the others: the steps that failed or were not run, which (by the rule above) share no path with a step that
// ran after them in the first Rollback. The memory is dropped when the log changes (a hook appends a record, or a Retire
// replaces the log). A Journal that is opened afresh on the Session_Dir has no such memory and runs every step, so a
// failed Rollback followed by a new process can fail again, or undo a step twice. The progress is not persisted,
// because the design keeps undo.jsonl byte-identical and names no other file for it.
//
// A failure of Retire itself is returned and does not undo the restore:
//   - the rename failed: undo.jsonl and the descriptor are as they were, and a repeated Rollback tries the Retire again
//     (the steps are all remembered as undone);
//   - the new log could not be created: the old log is already rolled-back.jsonl, so the Journal sets its failure
//     latch. Every later hook returns an error and appends nothing, so nothing is ever written to the retired log
//     through the old descriptor, which stays open for Close. Open on the Session_Dir creates a fresh undo.jsonl;
//   - closing the old descriptor failed: the Retire is complete, and the close error is returned.
func (j *Journal) Rollback() error {
	const op = "rollback"
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkOpen(op); err != nil {
		return err
	}

	recs, err := j.readUndoRecords()
	if err != nil {
		return err
	}
	if len(recs) == 0 {
		return nil
	}

	run := &rollbackRun{root: j.root, preDir: filepath.Join(j.dir, preDirName)}
	var (
		errs    []error
		blocked = newPathSet() // the paths of the steps that failed or were left undone, see errBlockedByFailure
	)
	var succeeded []int
	for i := len(recs) - 1; i >= 0; i-- {
		line := i + 1
		if j.undone[line] {
			continue // undone by an earlier Rollback that failed on another step
		}
		paths := recordPaths(recs[i])
		var err error
		if first, hit := blocked.touches(paths); hit {
			err = fmt.Errorf("%w: it names a path that the step of line %d left unchanged", errBlockedByFailure, first)
		} else {
			err = run.undo(recs[i])
		}
		if err != nil {
			errs = append(errs, rollbackStepError(line, recs[i], err))
			blocked.add(line, paths)
			continue
		}
		succeeded = append(succeeded, line)
	}
	j.state = stateTree{}

	// The log is kept when a step failed, and when the Retire fails: the steps that succeeded are not run again.
	keep := func() {
		if j.undone == nil {
			j.undone = make(map[int]bool, len(succeeded))
		}
		for _, line := range succeeded {
			j.undone[line] = true
		}
	}
	if len(errs) > 0 {
		keep()
		return errors.Join(errs...)
	}
	if err := j.retire(); err != nil {
		keep()
		return err
	}
	j.undone = nil
	return nil
}

// readUndoRecords reads undo.jsonl through a read descriptor of its own and returns every complete line, decoded
// strictly, in file order. A missing file gives no records and no error. A line that does not decode returns an error
// wrapping ErrUndoLog. A torn final line is not returned. It changes nothing. The caller holds j.mu.
func (j *Journal) readUndoRecords() ([]undoRecord, error) {
	// airlock:allow-host-fs undo.jsonl is a file inside the Session_Dir, which is outside the project
	f, err := os.Open(filepath.Join(j.dir, undoLogName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("journal: rollback: open %s: %w", undoLogName, err)
	}
	defer f.Close() //nolint:errcheck // a read-only descriptor holds nothing that needs a flush

	var recs []undoRecord
	if _, _, err := scanUndoLog(f, func(rec undoRecord) { recs = append(recs, rec) }); err != nil {
		return nil, err
	}
	return recs, nil
}

// retire replaces the undo log after a Rollback in which every step succeeded. See Rollback for the order and for
// what each failure leaves behind. The caller holds j.mu.
//
// The new file is created before the old descriptor is closed, so the Journal holds a usable descriptor at every
// point, and a failure to create the new file leaves the old descriptor open for Close.
func (j *Journal) retire() error {
	undoPath := filepath.Join(j.dir, undoLogName)
	// airlock:allow-host-fs both logs are files inside the Session_Dir, which is outside the project
	if err := os.Rename(undoPath, filepath.Join(j.dir, rolledBackLogName)); err != nil {
		return fmt.Errorf("journal: rollback: retire: rename %s to %s: %w", undoLogName, rolledBackLogName, err)
	}

	// airlock:allow-host-fs undo.jsonl is a file inside the Session_Dir, which is outside the project
	fresh, err := os.OpenFile(undoPath, os.O_RDWR|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		j.failed = fmt.Errorf("journal: rollback: retire: create new %s: %w", undoLogName, err)
		return j.failed
	}
	old := j.undo
	j.undo = fresh
	j.failed = nil
	if err := old.Close(); err != nil {
		return fmt.Errorf("journal: rollback: retire: close old %s: %w", undoLogName, err)
	}
	return nil
}

// errBlockedByFailure is the cause of a step that Rollback did not run, because an older record than the failed step
// names a related path. See Rollback.
var errBlockedByFailure = errors.New("not run")

// recordPaths returns the paths that undoing rec reads or changes: the path of the record, or both paths of a rename.
func recordPaths(rec undoRecord) []string {
	if rec.Kind == undoKindRename {
		return []string{rec.From, rec.To}
	}
	return []string{rec.Path}
}

// pathSet holds paths that Rollback has blocked, and answers whether another path is the same as one of them, below
// one of them or above one of them. Both questions take time proportional to the depth of the path.
type pathSet struct {
	exact map[string]int // a blocked path -> the 1-based line of the first step that blocked it
	above map[string]int // every path above a blocked path (and the path itself) -> the same line
}

func newPathSet() *pathSet { return &pathSet{exact: map[string]int{}, above: map[string]int{}} }

// add blocks every path of a step, naming its line.
func (s *pathSet) add(line int, paths []string) {
	for _, p := range paths {
		if _, ok := s.exact[p]; !ok {
			s.exact[p] = line
		}
		for q := p; q != ""; q = parentPath(q) {
			if _, ok := s.above[q]; !ok {
				s.above[q] = line
			}
		}
	}
}

// touches reports whether one of paths is a blocked path, below one, or above one, and the line that blocked it.
func (s *pathSet) touches(paths []string) (line int, hit bool) {
	for _, p := range paths {
		for q := p; q != ""; q = parentPath(q) {
			if l, ok := s.exact[q]; ok {
				return l, true
			}
		}
		if l, ok := s.above[p]; ok {
			return l, true
		}
	}
	return 0, false
}

// parentPath returns the path above p, and "" for a path with one component (or an empty path).
func parentPath(p string) string {
	if i := strings.LastIndexByte(p, '/'); i > 0 {
		return p[:i]
	}
	return ""
}

// rollbackStepError is the error of one failed step: the 1-based line of the record, its kind, its path (or both paths
// of a rename), and the cause, which stays wrapped with %w. Paths are quoted so that a newline or an escape sequence
// in a guest-chosen name cannot add a line or move the cursor.
func rollbackStepError(line int, rec undoRecord, cause error) error {
	arg := fmt.Sprintf("%q", rec.Path)
	if rec.Kind == undoKindRename {
		arg = fmt.Sprintf("%q -> %q", rec.From, rec.To)
	}
	return fmt.Errorf("journal: rollback: %s line %d (%s %s): %w", undoLogName, line, rec.Kind, arg, cause)
}

// rollbackAbsent reports whether err from the Capfs_Root means that nothing is at the path: the errno is ENOENT or
// ENOTDIR. An error that wraps capfs.ErrSymlink, capfs.ErrEscapes or capfs.ErrInvalidPath is never absence, even when
// it also wraps ENOTDIR, which capfs reports for a symlink in a middle component.
func rollbackAbsent(err error) bool {
	if errors.Is(err, capfs.ErrSymlink) || errors.Is(err, capfs.ErrEscapes) || errors.Is(err, capfs.ErrInvalidPath) {
		return false
	}
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTDIR)
}

// rollbackRun undoes records against one Capfs_Root and one Pre_Image directory. It holds no state between records.
type rollbackRun struct {
	root   *capfs.Root
	preDir string // <Session_Dir>/pre
}

// undo undoes one record. The record came from decodeUndo, and checkUndo repeats its check so that a record the table
// does not allow fails the step instead of reaching a nil pointer or an unknown case.
func (r *rollbackRun) undo(rec undoRecord) error {
	if reason := checkUndo(rec); reason != "" {
		return fmt.Errorf("%w: %s", ErrUndoLog, reason)
	}
	switch rec.Kind {
	case undoKindModify, undoKindRemove:
		switch rec.Type {
		case undoTypeFile:
			return r.restoreFile(rec)
		case undoTypeDir:
			return r.restoreDir(rec)
		case undoTypeSymlink:
			return r.restoreSymlink(rec)
		}
	case undoKindCreate:
		return r.remove(rec.Path)
	case undoKindRename:
		return r.undoRename(rec.From, rec.To)
	}
	return fmt.Errorf("%w: unknown record shape", ErrUndoLog)
}

// lookup returns the entry at path without following a symlink. A nil FileInfo with a nil error means the path is
// absent (see rollbackAbsent). Every other error is returned wrapped, with its capfs sentinel visible.
func (r *rollbackRun) lookup(path string) (os.FileInfo, error) {
	fi, err := r.root.Stat(path)
	if err != nil {
		if rollbackAbsent(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat: %w", err)
	}
	return fi, nil
}

// remove removes the entry at path with the Capfs_Root's non-recursive Remove. An absent entry is success. A directory
// that is not empty fails with ENOTEMPTY, and its children stay.
func (r *rollbackRun) remove(path string) error {
	if err := r.root.Remove(path); err != nil && !rollbackAbsent(err) {
		return fmt.Errorf("remove: %w", err)
	}
	return nil
}

// chmod sets the permission bits of the entry at path.
func (r *rollbackRun) chmod(path string, bits fs.FileMode) error {
	if err := r.root.Chmod(path, bits); err != nil {
		return fmt.Errorf("chmod %04o: %w", uint32(bits), err)
	}
	return nil
}

// ensureParent makes the directories above path that are absent, from the top down, each with Mkdir and the mode
// rollbackDirMode. A directory that exists is left alone, whatever its type or mode: the step's own call then succeeds
// or fails on it, so a parent that cannot be written still fails the step. A path directly below the root has nothing
// to make. The caller has already examined path through the Capfs_Root, so a path that capfs rejects never gets here.
func (r *rollbackRun) ensureParent(path string) error {
	i := strings.LastIndexByte(path, '/')
	if i < 0 {
		return nil
	}
	return r.ensureDir(path[:i])
}

// ensureDir makes the directory dir and every absent directory above it. See ensureParent.
func (r *rollbackRun) ensureDir(dir string) error {
	cur, err := r.lookup(dir)
	if err != nil || cur != nil {
		return err
	}
	if err := r.ensureParent(dir); err != nil {
		return err
	}
	if err := r.root.Mkdir(dir, rollbackDirMode); err != nil {
		return fmt.Errorf("mkdir parent %q: %w", dir, err)
	}
	return nil
}

// openPreImage opens Pre_Image number num and checks that it is a regular file of exactly size bytes. It changes
// nothing in the project, and the caller calls it before it changes anything at the path, so a missing or wrong-sized
// Pre_Image restores nothing. The error wraps ErrPreImage and, when there is one, the operating-system error. The name
// in the text is built from the number alone (preName).
func (r *rollbackRun) openPreImage(num, size uint64) (*os.File, error) {
	name := preName(num)
	// airlock:allow-host-fs the Pre_Image is a file in pre/ inside the Session_Dir, which is outside the project
	f, err := os.Open(filepath.Join(r.preDir, name))
	if err != nil {
		return nil, fmt.Errorf("%w: pre/%s: %w", ErrPreImage, name, err)
	}
	fi, err := f.Stat()
	switch {
	case err != nil:
		f.Close() //nolint:errcheck // an error path: a read-only descriptor holds nothing that needs a flush
		return nil, fmt.Errorf("%w: pre/%s: %w", ErrPreImage, name, err)
	case !fi.Mode().IsRegular():
		f.Close() //nolint:errcheck // as above
		return nil, fmt.Errorf("%w: pre/%s is not a regular file", ErrPreImage, name)
	case fi.Size() < 0 || uint64(fi.Size()) != size:
		f.Close() //nolint:errcheck // as above
		return nil, fmt.Errorf("%w: pre/%s holds %d bytes and the record states %d", ErrPreImage, name, fi.Size(), size)
	}
	return f, nil
}

// restoreFile undoes a modify or remove record of a regular file. The order matters: the Pre_Image is checked before
// anything at the path changes; a non-file at the path is removed without recursion; the permission override comes
// before the open; the bytes are copied and fsynced before the recorded bits are set.
func (r *rollbackRun) restoreFile(rec undoRecord) error {
	path, size, bits := rec.Path, *rec.Size, fs.FileMode(*rec.Mode&rollbackPermMask)

	pre, err := r.openPreImage(*rec.Pre, size)
	if err != nil {
		return err
	}
	defer pre.Close() //nolint:errcheck // a read-only descriptor holds nothing that needs a flush

	cur, err := r.lookup(path)
	if err != nil {
		return err
	}
	var (
		create     = cur == nil
		found      fs.FileMode // the bits the file had, valid when overridden is true
		overridden bool
	)
	switch {
	case cur == nil:
	case cur.Mode().IsRegular():
		if found = cur.Mode().Perm(); found&rollbackOwnerWrite == 0 {
			if err := r.chmod(path, found|rollbackOwnerWrite); err != nil {
				return fmt.Errorf("override: %w", err)
			}
			overridden = true
		}
	default: // a symlink, a directory, or another type: a type replacement, never recursive
		if err := r.remove(path); err != nil {
			return err
		}
		create = true
	}

	if create {
		if err := r.ensureParent(path); err != nil {
			return err
		}
	}
	err = r.writeFile(path, pre, size, create)
	if err == nil {
		err = r.chmod(path, bits)
	}
	if err != nil && overridden {
		err = r.revertOverride(path, found, err)
	}
	return err
}

// writeFile writes the size bytes of pre into the regular file at path and fsyncs them. With create it makes the file
// with O_EXCL, so an entry that appeared since the lookup fails the step instead of being written through. Otherwise
// it opens the existing file with O_TRUNC. The fsync goes through syncFile, the seam of the Pre_Image fsync. It does
// not set the final permission bits: the caller does, after the bytes.
func (r *rollbackRun) writeFile(path string, pre *os.File, size uint64, create bool) (err error) {
	flags := os.O_WRONLY | os.O_TRUNC
	if create {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}
	f, err := r.root.OpenFile(path, flags, rollbackFileMode)
	if err != nil {
		return fmt.Errorf("open for write: %w", err)
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = fmt.Errorf("close: %w", cerr)
		}
	}()

	// size equals the size of the opened Pre_Image (openPreImage), so the conversion cannot overflow.
	if _, cerr := io.CopyN(f, pre, int64(size)); cerr != nil {
		if errors.Is(cerr, io.EOF) {
			cerr = io.ErrUnexpectedEOF
		}
		return fmt.Errorf("copy pre-image: %w", cerr)
	}
	if serr := syncFile(f); serr != nil {
		return fmt.Errorf("fsync: %w", serr)
	}
	return nil
}

// revertOverride makes the one best-effort Chmod(prev) of Decision D-1, after a failure that followed the permission
// override, and returns cause with that call's error added when it failed. Both stay visible to errors.Is.
func (r *rollbackRun) revertOverride(path string, prev fs.FileMode, cause error) error {
	if err := r.root.Chmod(path, prev); err != nil {
		return fmt.Errorf("%w; taking the temporary owner-write bit off again also failed, so the entry keeps mode %04o instead of %04o: %w",
			cause, uint32(prev|rollbackOwnerWrite), uint32(prev), err)
	}
	return cause
}

// restoreDir undoes a modify or remove record of a directory: a non-directory at the path is removed, Mkdir creates
// the directory when it is absent, and Chmod sets the recorded bits, so the process umask cannot narrow the mode. A
// directory that is already there keeps its children and gets only the Chmod.
func (r *rollbackRun) restoreDir(rec undoRecord) error {
	path, bits := rec.Path, fs.FileMode(*rec.Mode&rollbackPermMask)

	cur, err := r.lookup(path)
	if err != nil {
		return err
	}
	if cur != nil && !cur.Mode().IsDir() {
		if err := r.remove(path); err != nil {
			return err
		}
		cur = nil
	}
	if cur == nil {
		if err := r.ensureParent(path); err != nil {
			return err
		}
		if err := r.root.Mkdir(path, rollbackDirMode); err != nil {
			return fmt.Errorf("mkdir: %w", err)
		}
	}
	return r.chmod(path, bits)
}

// restoreSymlink undoes a modify or remove record of a symlink. A symlink that already holds the recorded target is
// left alone. Any other entry is removed without recursion, and the symlink is created.
func (r *rollbackRun) restoreSymlink(rec undoRecord) error {
	path := rec.Path

	cur, err := r.lookup(path)
	if err != nil {
		return err
	}
	if cur != nil {
		if cur.Mode()&fs.ModeSymlink != 0 {
			got, err := r.root.Readlink(path)
			if err != nil {
				return fmt.Errorf("readlink: %w", err)
			}
			if got == rec.Target {
				return nil
			}
		}
		if err := r.remove(path); err != nil {
			return err
		}
	}
	if err := r.ensureParent(path); err != nil {
		return err
	}
	if err := r.root.Symlink(rec.Target, path); err != nil {
		return fmt.Errorf("symlink: %w", err)
	}
	return nil
}

// undoRename undoes a rename record. The entry at to goes back to from only when from is absent and to exists. When
// from exists, or when to is gone, nothing changes for the record. An error from either lookup fails the step, so a
// path that capfs refuses is never skipped because the other path would have made the step a no-op.
func (r *rollbackRun) undoRename(from, to string) error {
	src, err := r.lookup(from)
	if err != nil {
		return err
	}
	dst, err := r.lookup(to)
	if err != nil {
		return err
	}
	if src != nil || dst == nil {
		return nil
	}
	if err := r.ensureParent(from); err != nil {
		return err
	}
	if err := r.root.Rename(to, from); err != nil {
		return fmt.Errorf("rename back: %w", err)
	}
	return nil
}
