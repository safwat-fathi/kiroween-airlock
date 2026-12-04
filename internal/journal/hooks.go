//go:build darwin

package journal

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"

	"airlock/internal/capfs"
)

// Test seams. All three are package-level variables, because the Journal struct is fixed by journal.go and a test
// replaces them with no Journal in hand. They are unexported, so no caller outside the package can set them. A test
// sets one before it calls a hook and restores it at cleanup, and it never runs in parallel with another test that
// touches a Journal (tests do not call t.Parallel).
var (
	// testFault is nil in production. When it is not nil, a hook calls it with the name of the next step of a save,
	// and a non-nil result fails that step as if the operation had failed with that error. The steps are stepOpen,
	// stepCreatePre, stepCopy, stepFsyncPre, stepWriteRecord and stepFsyncUndo, called in that order for a regular
	// file. A directory or a symlink calls only the last two. A fault is raised before the step runs, so a fault at
	// stepWriteRecord or stepFsyncUndo leaves no record in the log and does not latch the failure latch (a failing
	// descriptor, which a test installs as j.undo, does that).
	testFault func(step string) error

	// testAfterStat is nil in production. When it is not nil, the save of a regular file calls it with the path after
	// Stat and the budget take, and immediately before the open, so a test can change the file in that window.
	testAfterStat func(path string)

	// syncFile is the fsync of a Pre_Image. Every Pre_Image fsync goes through it. A test replaces it with a counting
	// no-op so that a property over many saves does not spend its time in F_FULLFSYNC.
	syncFile func(*os.File) error = (*os.File).Sync
)

// The steps that testFault is called with.
const (
	stepOpen        = "open"
	stepCreatePre   = "create-pre"
	stepCopy        = "copy"
	stepFsyncPre    = "fsync-pre"
	stepWriteRecord = "write-record"
	stepFsyncUndo   = "fsync-undo"
)

var (
	// errNoStat is returned when a capfs result or an open descriptor reports no device and inode. capfs always
	// reports them, so this is a fail-closed branch.
	errNoStat = errors.New("journal: file status carries no device and inode")

	// errSwapped is returned when the descriptor a save opened is not the entry that Stat examined: a different
	// device or inode, or no longer a regular file.
	errSwapped = errors.New("journal: entry changed between stat and open")

	// errGrew is returned when a file holds more bytes than Stat reported. The Journal took only that many bytes
	// from the Pre_Image_Budget and copies no more.
	errGrew = errors.New("journal: file grew after it was examined")

	// errNoPreNumber is returned when the next Pre_Image number would wrap to 0, which no record can carry.
	errNoPreNumber = errors.New("journal: no pre-image number left")
)

// hookFault calls testFault for step and returns what it returns, unchanged, so the caller wraps the cause with %w. It
// returns nil in production, where testFault is nil.
func hookFault(step string) error {
	if testFault == nil {
		return nil
	}
	return testFault(step)
}

// hookPath refuses the one path that capfs accepts for Stat but that names no entry a hook can save: the empty path,
// which Stat reports as the root itself. Every other malformed path (absolute, "..", ".", an empty component, NUL)
// goes to capfs unchanged, and capfs refuses it with its own sentinel. The error wraps capfs.ErrInvalidPath, as
// capfs does for the operations that refuse "".
func hookPath(op, path string) error {
	if path == "" {
		return fmt.Errorf("journal: %s: %w: empty path", op, capfs.ErrInvalidPath)
	}
	return nil
}

// entryType maps the type bits of a file mode to the undo record entry type. ok is false for a FIFO, a socket, a
// device or any other type that a record cannot describe.
func entryType(m fs.FileMode) (typ string, ok bool) {
	switch m.Type() {
	case 0: // a regular file has no type bits
		return undoTypeFile, true
	case fs.ModeDir:
		return undoTypeDir, true
	case fs.ModeSymlink:
		return undoTypeSymlink, true
	default:
		return "", false
	}
}

// BeforeModify saves the entry at path before the guest changes its content or attributes, so that Rollback can put
// it back. path is relative to the Capfs_Root and is passed to it unchanged.
//
// When the Entry_State of path is saved or created it returns nil at once: it takes nothing from the budget, copies
// nothing and appends no record. Otherwise it examines the entry with Stat, and then:
//
//   - a missing entry returns an error wrapping fs.ErrNotExist;
//   - a FIFO, socket or device returns an error wrapping ErrUnsupportedType, and is never opened;
//   - a directory appends a modify record with its permission bits, and a symlink one with its target, and each
//     fsyncs the undo log;
//   - a regular file is copied into a Pre_Image: see savePreImage.
//
// When it returns nil, the Entry_State of path is saved and the record is durable. When it returns an error it has
// appended no record and has left no Pre_Image of its own, and it changed no byte of the project. The error wraps its
// cause, so errors.Is finds capfs.ErrSymlink, capfs.ErrEscapes, quota.ErrFull and the operating-system errors.
// A write or fsync failure of the undo log also latches the Journal (see appendUndo).
//
// Concurrent calls for one entry run one after the other: the Journal lock is held from the state check to the
// record.
func (j *Journal) BeforeModify(path string) error {
	const op = "before modify"
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkWritable(op); err != nil {
		return err
	}
	if err := hookPath(op, path); err != nil {
		return err
	}
	if j.state.get(path) != stateNone {
		return nil
	}
	if err := j.save(op, undoKindModify, path, false); err != nil {
		return err
	}
	j.state.set(path, stateSaved)
	return nil
}

// BeforeRemove saves the entry at path before the guest removes it, and appends a remove record that recreates it.
//
// It behaves as BeforeModify with the record kind remove, with three differences. An entry whose Entry_State is
// created returns nil with no record, because Rollback needs nothing to put back. An entry that does not exist
// returns nil with no record. An entry whose Entry_State is saved is saved again, because the removal needs a record
// of its own that recreates the entry. After every nil return it drops the Entry_State of path and of every entry
// below it.
func (j *Journal) BeforeRemove(path string) error {
	const op = "before remove"
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkWritable(op); err != nil {
		return err
	}
	return j.beforeRemove(op, path)
}

// BeforeRename is called before the guest renames src onto dst. The rename replaces whatever is at dst, so it is
// exactly BeforeRemove(dst): the journal saves the target and ignores src, also when src equals dst. The entry at src
// needs no save, because Renamed records the move and Rollback moves it back.
func (j *Journal) BeforeRename(src, dst string) error {
	const op = "before rename"
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkWritable(op); err != nil {
		return err
	}
	return j.beforeRemove(op, dst)
}

// beforeRemove is the body of BeforeRemove and BeforeRename, after the lock and the checks. The caller holds j.mu.
func (j *Journal) beforeRemove(op, path string) error {
	if err := hookPath(op, path); err != nil {
		return err
	}
	if j.state.get(path) != stateCreated {
		if err := j.save(op, undoKindRemove, path, true); err != nil {
			return err
		}
	}
	j.state.drop(path)
	return nil
}

// Created records that the entry at path now exists, after the guest created it. It examines the entry with Stat and
// appends one create record that carries the entry type, with a single Write and no fsync, then sets the Entry_State
// of path to created. A path at which nothing exists returns an error wrapping fs.ErrNotExist and appends no record.
// A FIFO, socket or device returns an error wrapping ErrUnsupportedType and appends no record.
func (j *Journal) Created(path string) error {
	const op = "created"
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkWritable(op); err != nil {
		return err
	}
	if err := hookPath(op, path); err != nil {
		return err
	}
	fi, err := j.root.Stat(path)
	if err != nil {
		return fmt.Errorf("journal: %s %q: %w", op, path, err)
	}
	typ, ok := entryType(fi.Mode())
	if !ok {
		return fmt.Errorf("journal: %s %q: %w", op, path, ErrUnsupportedType)
	}
	if err := j.appendUndo(undoRecord{Kind: undoKindCreate, Path: path, Type: typ}, false); err != nil {
		return fmt.Errorf("journal: %s %q: %w", op, path, err)
	}
	j.state.set(path, stateCreated)
	return nil
}

// Renamed records a rename that succeeded: it appends one rename record with a single Write and no fsync, then moves
// the Entry_State of src and of every entry below it to the matching paths below dst, and discards the state that dst
// and the entries below it held (see stateTree.move). Nothing is examined: the rename has already happened, and the
// record is only a pair of paths. Rollback refuses a path that capfs rejects, so a malformed path here costs a failed
// undo step and never an escape.
func (j *Journal) Renamed(src, dst string) error {
	const op = "renamed"
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := j.checkWritable(op); err != nil {
		return err
	}
	if err := j.appendUndo(undoRecord{Kind: undoKindRename, From: src, To: dst}, false); err != nil {
		return fmt.Errorf("journal: %s %q to %q: %w", op, src, dst, err)
	}
	j.state.move(src, dst)
	return nil
}

// save examines the entry at path and appends a record of kind that holds what the entry has now. It does not touch
// the Entry_State. missingOK makes a missing entry a nil return with no record (BeforeRemove); otherwise a missing
// entry returns an error wrapping fs.ErrNotExist. The caller holds j.mu.
//
// The type comes from one Stat. A FIFO, socket or device returns ErrUnsupportedType before anything is opened, so no
// save can block on a FIFO that has no writer.
func (j *Journal) save(op, kind, path string, missingOK bool) error {
	fi, err := j.root.Stat(path)
	if err != nil {
		if missingOK && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("journal: %s %q: %w", op, path, err)
	}
	typ, ok := entryType(fi.Mode())
	if !ok {
		return fmt.Errorf("journal: %s %q: %w", op, path, ErrUnsupportedType)
	}
	switch typ {
	case undoTypeFile:
		return j.savePreImage(op, kind, path, fi)
	case undoTypeDir:
		mode := uint32(fi.Mode().Perm())
		_, err := j.appendDurable(op, path, undoRecord{Kind: kind, Path: path, Type: undoTypeDir, Mode: &mode})
		return err
	case undoTypeSymlink:
		target, err := j.root.Readlink(path)
		if err != nil {
			return fmt.Errorf("journal: %s %q: %w", op, path, err)
		}
		_, err = j.appendDurable(op, path, undoRecord{Kind: kind, Path: path, Type: undoTypeSymlink, Target: target})
		return err
	default:
		return fmt.Errorf("journal: %s %q: %w", op, path, ErrUnsupportedType)
	}
}

// savePreImage copies the regular file at path, which Stat reported as fi, into a new Pre_Image and appends a record
// of kind for it. The caller holds j.mu. The steps, in this order:
//
//  1. Take the Stat size s from the budget. An error wrapping quota.ErrFull returns before any byte is read and
//     before any file is created.
//  2. Open the file O_RDONLY through the Capfs_Root. The opened descriptor must be a regular file with the Dev and
//     Ino that Stat reported, else the entry was swapped and the save fails.
//  3. Create pre/NNNNNN with O_EXCL and 0600, where NNNNNN is the number nextPre names. A file that already has that
//     name is left unchanged and the save fails. nextPre advances only after the create succeeds.
//  4. Copy through a reader limited to s+1 bytes. More than s bytes means the file grew after Stat and fails the save.
//     Fewer is allowed, and the record holds the count copied.
//  5. Read the permission bits (the low nine) from the open descriptor, fsync the Pre_Image (through syncFile) and
//     close it.
//  6. Append the record, with the bytes copied and the bits, and fsync the undo log.
//
// A failure from step 3 on closes both files and removes the Pre_Image this call created, whatever the step, with one
// exception: when the record was written and only its fsync failed, the record is in the log and names the Pre_Image,
// so the Pre_Image stays (see appendDurable). The bytes taken in step 1 are not refunded, because Budget has no refund
// (Decision D-6). No byte of the project changes.
func (j *Journal) savePreImage(op, kind, path string, fi os.FileInfo) (err error) {
	fail := func(what string, cause error) error {
		return fmt.Errorf("journal: %s %q: %s: %w", op, path, what, cause)
	}
	st, ok := fi.Sys().(*unix.Stat_t)
	if !ok {
		return fail("stat", errNoStat)
	}
	if j.nextPre == 0 || j.nextPre == math.MaxUint64 {
		return fail("number the pre-image", errNoPreNumber)
	}

	size := fi.Size()
	if err := j.budget.Take(size); err != nil {
		return fail(fmt.Sprintf("take %d bytes from the pre-image budget", size), err)
	}

	if testAfterStat != nil {
		testAfterStat(path)
	}
	if err := hookFault(stepOpen); err != nil {
		return fail("open", err)
	}
	// OpenRegular opens without blocking, so a FIFO swapped in after the Stat is refused instead of waiting for a
	// writer; it is reported like any other swap.
	src, err := j.root.OpenRegular(path)
	if errors.Is(err, capfs.ErrNotRegular) {
		return fail("open", errSwapped)
	}
	if err != nil {
		return fail("open", err)
	}
	defer src.Close() //nolint:errcheck // a read-only descriptor holds nothing that needs a flush

	opened, err := src.Stat()
	if err != nil {
		return fail("stat the opened file", err)
	}
	ost, ok := opened.Sys().(*syscall.Stat_t)
	switch {
	case !ok:
		return fail("stat the opened file", errNoStat)
	case !opened.Mode().IsRegular() || ost.Dev != st.Dev || ost.Ino != st.Ino:
		return fail("open", errSwapped)
	}

	var (
		pre      *os.File
		prePath  string
		created  bool
		recorded bool // the record is in the log, so the Pre_Image it names must stay (see appendDurable)
	)
	defer func() {
		if err == nil {
			return
		}
		if pre != nil {
			pre.Close() //nolint:errcheck // an error path: the file is removed next
		}
		if created && !recorded {
			// airlock:allow-host-fs the Pre_Image is a file in pre/ inside the Session_Dir, which is outside the project
			if rmErr := os.Remove(prePath); rmErr != nil {
				err = fmt.Errorf("%w; removing the partial pre-image also failed: %w", err, rmErr)
			}
		}
	}()

	num := j.nextPre
	prePath = filepath.Join(j.dir, preDirName, preName(num))
	if err = hookFault(stepCreatePre); err != nil {
		return fail("create the pre-image", err)
	}
	// airlock:allow-host-fs the Pre_Image is a file in pre/ inside the Session_Dir, which is outside the project
	pre, err = os.OpenFile(prePath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fail("create the pre-image", err)
	}
	created = true
	j.nextPre++

	if err = hookFault(stepCopy); err != nil {
		return fail("copy", err)
	}
	n, err := io.Copy(pre, io.LimitReader(src, size+1))
	if err != nil {
		return fail("copy", err)
	}
	if n > size {
		return fail("copy", errGrew)
	}

	now, err := src.Stat()
	if err != nil {
		return fail("stat the opened file", err)
	}
	mode := uint32(now.Mode().Perm())

	if err = hookFault(stepFsyncPre); err != nil {
		return fail("fsync the pre-image", err)
	}
	if err = syncFile(pre); err != nil {
		return fail("fsync the pre-image", err)
	}
	closeErr := pre.Close()
	pre = nil
	if closeErr != nil {
		return fail("close the pre-image", closeErr)
	}

	copied := uint64(n)
	recorded, err = j.appendDurable(op, path, undoRecord{
		Kind: kind, Path: path, Type: undoTypeFile, Mode: &mode, Size: &copied, Pre: &num,
	})
	return err
}

// appendDurable appends rec to undo.jsonl with one Write and then fsyncs the log. The caller holds j.mu. The two
// test faults come first, so a fault leaves no record. A write or fsync failure latches the Journal, and the error
// wraps the cause.
//
// recorded is true when the whole line was written, whether or not the fsync then succeeded. A failed fsync leaves the
// record in the log, where it may have reached the disk, so the Pre_Image that the record names must stay: Rollback
// would otherwise fail that record with ErrPreImage for good. recorded is false for every failure before or in the
// Write, because a torn line is ignored by Rollback and discarded at the next Open.
//
// The fsync is made here and not through appendUndo(rec, true) so that a write failure and a fsync failure can be told
// apart. It latches exactly as appendUndo does.
func (j *Journal) appendDurable(op, path string, rec undoRecord) (recorded bool, err error) {
	for _, step := range [...]string{stepWriteRecord, stepFsyncUndo} {
		if err := hookFault(step); err != nil {
			return false, fmt.Errorf("journal: %s %q: %s: %w", op, path, step, err)
		}
	}
	if err := j.appendUndo(rec, false); err != nil {
		return false, fmt.Errorf("journal: %s %q: %w", op, path, err)
	}
	if err := j.undo.Sync(); err != nil {
		j.failed = fmt.Errorf("journal: fsync %s: %w", undoLogName, err)
		return true, fmt.Errorf("journal: %s %q: %w", op, path, j.failed)
	}
	return true, nil
}
