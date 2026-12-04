//go:build darwin

// Package journal is the write-ahead undo log for the project files a guest changes. Before the 9P server lets the
// guest modify, remove or replace an entry, a hook saves what the entry held (a Pre_Image for a regular file, the
// bits for a directory, the target for a symlink) and appends one Undo_Record to undo.jsonl. Rollback replays the log
// newest to oldest through capfs, and Diff reports the net change since the session began.
//
// All state lives in the Session_Dir, which is outside the project and is chosen by cmd/airlock:
//
//	<Session_Dir>/            0700
//	  undo.jsonl              0600  one Undo_Record per line, append only
//	  rolled-back.jsonl       0600  the last retired log
//	  pre/                    0700
//	    000001  000002  ...   0600  raw bytes of a regular file before it changed
//	  diff-*                  0600  Diff_Temp_Files, removed before Diff returns and at Open
//
// A project path is read or changed only through the *capfs.Root that Open receives. The journal never closes that
// Root, and it never passes a project path to os, syscall or golang.org/x/sys/unix. Every os call in this package
// names the Session_Dir or a path inside it, and carries an airlock:allow-host-fs marker.
//
// Open takes no lock on the Session_Dir (Decision D-11). Two processes that open one Session_Dir would interleave
// records and number Pre_Images from the same starting point, so cmd/airlock must exclude a second process: it must
// hold an exclusive lock on a file in the state directory for the life of a session, and take it before it runs
// airlock rollback or airlock diff on a session that may still be live.
package journal

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"airlock/internal/capfs"
	"airlock/internal/policy"
	"airlock/internal/quota"
)

var (
	// ErrClosed is returned by Close on a closed Journal, and wrapped by the error every other method returns on a
	// closed Journal. A method that returns it has changed nothing.
	ErrClosed = errors.New("journal: closed")

	// ErrUnsupportedType is returned by a hook for an entry that is not a regular file, a directory or a symlink (a
	// FIFO, a socket or a device). The hook creates no Pre_Image and appends no record.
	ErrUnsupportedType = errors.New("journal: entry is not a regular file, directory or symlink")

	// ErrPreImage reports a Pre_Image that is missing or does not have the size its record states.
	ErrPreImage = errors.New("journal: pre-image missing or wrong size")

	// ErrUndoLog reports an undo.jsonl that cannot be used: a complete line that does not decode, found by Open or by
	// Rollback. Its text names a line number and a fixed reason and never any text from the line.
	ErrUndoLog = errors.New("journal: undo log cannot be used")
)

// errNilRoot and errEmptySessionDir are returned by Open before it touches the disk.
var (
	errNilRoot         = errors.New("journal: open: nil capfs root")
	errEmptySessionDir = errors.New("journal: open: empty session directory")
)

// errPreNumbersExhausted is returned by Open when the largest Pre_Image number is already the largest uint64, so
// that no further number exists. Numbers start at 1, and a wrap to 0 would name a Pre_Image no record can carry.
var errPreNumbersExhausted = errors.New("journal: open: pre-image numbers exhausted")

// Names inside the Session_Dir (see the package comment).
const (
	undoLogName    = "undo.jsonl"
	preDirName     = "pre"
	diffTempPrefix = "diff-"
)

// minPreDigits is the fewest decimal digits in the name of a Pre_Image. preName writes at least six.
const minPreDigits = 6

// undoFile is the part of *os.File that the Journal uses for undo.jsonl. Open sets Journal.undo to the *os.File it
// opened, with O_APPEND, so a Write goes to the end of the file in one call and no user-space buffer holds a record.
//
// The interface is unexported and Open is the only constructor of a Journal, so a caller outside the package cannot
// supply a file of its own. A test in this package counts calls or injects a failure by wrapping the descriptor after
// Open, with the lock held, because every other method reads the field under that lock:
//
//	j.mu.Lock()
//	j.undo = &countingUndo{undoFile: j.undo} // embeds the real file, overrides Write, Sync or Close
//	j.mu.Unlock()
//
// Close then calls Sync and Close on the wrapper, which passes them on.
type undoFile interface {
	Write(p []byte) (int, error)
	Sync() error
	Close() error
}

// Journal is the write-ahead undo log of one session. Build one with Open. It is safe for concurrent use.
//
// One mutex covers the undo file, the next Pre_Image number, the state trie, the failure latch and the closed flag
// (Decision D-12). A hook holds it from its first read of the state until its record is written, which holds every
// concurrent call for the same entry until the running call has finished, and gives undo.jsonl one total order.
//
// Every method that needs the lock takes it at its start. The helpers checkOpen, checkWritable and appendUndo expect
// the caller to hold it.
type Journal struct {
	mu sync.Mutex

	root    *capfs.Root   // borrowed from the caller: Close never closes it
	dir     string        // the Session_Dir, as Open received it
	permit  policy.Permit // names the Package_Output_Trees that Diff summarizes
	budget  *quota.Budget // the Pre_Image_Budget; nil is unlimited
	undo    undoFile      // undo.jsonl, opened O_APPEND; tests wrap it, see undoFile
	nextPre uint64        // the number of the next Pre_Image, at least 1
	state   stateTree     // Entry_State; in memory only, empty at Open

	// undone holds the 1-based lines of undo.jsonl that an earlier Rollback of this Journal undid, when that Rollback
	// failed on another step and so kept the log. The next Rollback does not run them again. nil when there is none. It
	// is in memory only (see Rollback), and it is dropped when the log changes: by a new record, or by a Retire.
	undone map[int]bool

	// diffLimits shortens the timeouts of Diff in a test. The zero value means the defaults (see diffRunner). Diff
	// reads it under mu.
	diffLimits diffLimits

	// failed is the first write or fsync failure of undo.jsonl. Once set, every method that changes the log returns
	// an error that wraps it. Diff and Rollback still run. A successful Rollback replaces the log and clears it.
	failed error
	closed bool
}

// Open starts a Journal in sessionDir, over the project that root confines.
//
// root must not be nil, and sessionDir must not be empty; Open returns an error for either before it touches the
// disk. A nil budget is unlimited. Open never closes root, now or later.
//
// Open first looks, and only then changes anything. It Lstats sessionDir, and pre/ and undo.jsonl inside it when
// they exist. An existing sessionDir or pre/ that is not a directory (a symlink counts as not one) or that grants
// any permission to group or other is an error, and so is an undo.jsonl that is not a regular file. Open does not
// tighten such a directory: it did not create it. When any of these checks fails, nothing has been created or
// changed.
//
// It then creates a missing sessionDir with every missing parent (0700), opens undo.jsonl with O_RDWR, O_CREATE and
// O_APPEND (0600), and decodes every complete line strictly. A complete line that does not decode returns an error
// wrapping ErrUndoLog and leaves undo.jsonl byte-identical; Open has created no pre/ and removed no file by then.
// Only after the whole log has decoded does Open create a missing pre/ (0700), remove Diff_Temp_Files (regular files
// named diff-*) that an earlier run left in sessionDir, and truncate the log when its last line has no terminating
// '\n', to the end of the last complete line, so that the next record starts at the beginning of a line. A log that
// ends in '\n' is never truncated.
//
// The first Pre_Image number is one more than the largest number found in a name of six or more decimal digits in
// pre/, or in a pre field of a decoded record. Other names in pre/ are ignored and not deleted. Entry_State starts
// empty, because it is never read from disk.
//
// Open takes no lock on sessionDir. See the package comment (Decision D-11).
func Open(root *capfs.Root, sessionDir string, permit policy.Permit, budget *quota.Budget) (*Journal, error) {
	if root == nil {
		return nil, errNilRoot
	}
	if sessionDir == "" {
		return nil, errEmptySessionDir
	}
	preDir := filepath.Join(sessionDir, preDirName)
	undoPath := filepath.Join(sessionDir, undoLogName)

	// Look first. Nothing below this block runs when one of these checks fails.
	sessionExists, err := checkPrivateDir(sessionDir, "session directory")
	if err != nil {
		return nil, err
	}
	preExists := false
	if sessionExists {
		if preExists, err = checkPrivateDir(preDir, "pre-image directory"); err != nil {
			return nil, err
		}
		// airlock:allow-host-fs undo.jsonl is a file inside the Session_Dir, which is outside the project
		fi, err := os.Lstat(undoPath)
		switch {
		case err == nil && !fi.Mode().IsRegular():
			return nil, fmt.Errorf("journal: open: %s is not a regular file", undoLogName)
		case err != nil && !errors.Is(err, fs.ErrNotExist):
			return nil, fmt.Errorf("journal: open: %w", err)
		}
	}

	if !sessionExists {
		// airlock:allow-host-fs the Session_Dir is chosen by cmd/airlock under the session state directory
		if err := os.MkdirAll(sessionDir, 0o700); err != nil {
			return nil, fmt.Errorf("journal: open: create session directory: %w", err)
		}
	}
	// airlock:allow-host-fs undo.jsonl is a file inside the Session_Dir, which is outside the project
	f, err := os.OpenFile(undoPath, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("journal: open: %w", err)
	}
	opened := false
	defer func() {
		if !opened {
			f.Close() //nolint:errcheck // an error path: the descriptor holds nothing that needs a flush
		}
	}()

	// Decode every complete line before changing anything else.
	var maxPre uint64
	end, torn, err := scanUndoLog(f, func(rec undoRecord) {
		if rec.Pre != nil && *rec.Pre > maxPre {
			maxPre = *rec.Pre
		}
	})
	if err != nil {
		return nil, err
	}

	if !preExists {
		// airlock:allow-host-fs pre/ is a directory inside the Session_Dir, which is outside the project
		if err := os.Mkdir(preDir, 0o700); err != nil {
			return nil, fmt.Errorf("journal: open: create pre-image directory: %w", err)
		}
	} else {
		// airlock:allow-host-fs pre/ is a directory inside the Session_Dir, which is outside the project
		names, err := os.ReadDir(preDir)
		if err != nil {
			return nil, fmt.Errorf("journal: open: list pre-image directory: %w", err)
		}
		for _, e := range names {
			if n, ok := preNumber(e.Name()); ok && n > maxPre {
				maxPre = n
			}
		}
	}
	if maxPre == math.MaxUint64 {
		return nil, errPreNumbersExhausted
	}

	if err := removeDiffTemps(sessionDir); err != nil {
		return nil, err
	}
	if torn {
		// airlock:allow-host-fs undo.jsonl is a file inside the Session_Dir, which is outside the project
		if err := f.Truncate(end); err != nil {
			return nil, fmt.Errorf("journal: open: discard torn final line of %s: %w", undoLogName, err)
		}
	}

	opened = true
	return &Journal{
		root:    root,
		dir:     sessionDir,
		permit:  permit,
		budget:  budget,
		undo:    f,
		nextPre: maxPre + 1,
	}, nil
}

// checkPrivateDir looks at path with Lstat. It reports exists false and a nil error when nothing is there. It
// returns an error when path exists and is not a directory (a symlink to a directory is not a directory here), or
// grants any permission to group or other, or cannot be examined. It changes nothing. what names the directory in the
// error text.
func checkPrivateDir(path, what string) (exists bool, err error) {
	// airlock:allow-host-fs the Session_Dir and pre/ are outside the project
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("journal: open: %s: %w", what, err)
	}
	if !fi.Mode().IsDir() {
		return false, fmt.Errorf("journal: open: %s is not a directory", what)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return false, fmt.Errorf("journal: open: %s grants permission to group or other (mode %04o)", what, fi.Mode().Perm())
	}
	return true, nil
}

// scanUndoLog reads r from its current position to its end and decodes every complete line with decodeUndo, calling
// visit with each record in file order. It never changes r.
//
// It returns end, the number of bytes up to and including the last '\n', and torn, which is true when bytes follow
// that last '\n'. A torn final line is neither decoded nor visited. A complete line that does not decode returns an
// error that wraps ErrUndoLog and names the 1-based line number and a fixed reason. Any other read error is returned
// wrapped and does not wrap ErrUndoLog.
func scanUndoLog(r io.Reader, visit func(undoRecord)) (end int64, torn bool, err error) {
	br := bufio.NewReader(r)
	for n := 1; ; n++ {
		line, rerr := br.ReadBytes('\n')
		if rerr == nil {
			rec, derr := decodeUndo(line)
			if derr != nil {
				return 0, false, fmt.Errorf("%w: line %d: %w", ErrUndoLog, n, derr)
			}
			visit(rec)
			end += int64(len(line))
			continue
		}
		if errors.Is(rerr, io.EOF) {
			return end, len(line) > 0, nil
		}
		return 0, false, fmt.Errorf("journal: read %s: %w", undoLogName, rerr)
	}
}

// preNumber returns the number in the name of a Pre_Image: a name of at least six characters, all ASCII decimal
// digits, that fits in a uint64. Any other name, including a longer digit string that overflows, is not a Pre_Image
// name and gives ok false.
func preNumber(name string) (n uint64, ok bool) {
	if len(name) < minPreDigits {
		return 0, false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < '0' || name[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(name, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

// removeDiffTemps removes the regular files named diff-* that an earlier run left in dir. A symlink, a directory or
// any other entry with such a name is left alone, and so is every name without the prefix.
func removeDiffTemps(dir string) error {
	// airlock:allow-host-fs the Session_Dir is outside the project
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("journal: open: list session directory: %w", err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), diffTempPrefix) || !e.Type().IsRegular() {
			continue
		}
		// airlock:allow-host-fs a Diff_Temp_File is a file inside the Session_Dir, which is outside the project
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("journal: open: remove stale diff file: %w", err)
		}
	}
	return nil
}

// checkOpen returns an error wrapping ErrClosed when the Journal is closed. op names the caller in the text. The
// caller holds j.mu. It is the only check that Diff and Rollback make before they run, so a failed undo log does not
// stop them.
func (j *Journal) checkOpen(op string) error {
	if j.closed {
		return fmt.Errorf("journal: %s: %w", op, ErrClosed)
	}
	return nil
}

// checkWritable is checkOpen followed by the failure latch: after a failed write or fsync of undo.jsonl it returns
// an error that wraps the first failure. Every method that changes the log or the Session_Dir starts with it, so a
// damaged log accepts no further change. The caller holds j.mu.
func (j *Journal) checkWritable(op string) error {
	if err := j.checkOpen(op); err != nil {
		return err
	}
	if j.failed != nil {
		return fmt.Errorf("journal: %s: undo log unusable after an earlier failure: %w", op, j.failed)
	}
	return nil
}

// appendUndo appends rec to undo.jsonl as one line, with a single Write call, and calls Sync when fsync is true. The
// caller holds j.mu.
//
// It refuses first, with the checks of checkWritable. A record that does not encode (a string that is not valid
// UTF-8, or a record that does not match the table of the design) returns the encoder's error with nothing written,
// and does not latch. A Write that fails or writes fewer bytes than the line, or a Sync that fails, sets the failure
// latch to an error that wraps the cause and returns that error, and every later call of appendUndo or checkWritable
// returns an error wrapping it. A failed Write may have left a torn final line. Nothing is written after it, and the
// next Open discards it.
func (j *Journal) appendUndo(rec undoRecord, fsync bool) error {
	if err := j.checkWritable("append undo record"); err != nil {
		return err
	}
	line, err := encodeUndo(rec)
	if err != nil {
		return fmt.Errorf("journal: encode undo record: %w", err)
	}
	j.undone = nil // the log is about to change, so the lines that an earlier Rollback undid no longer describe it
	n, err := j.undo.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		j.failed = fmt.Errorf("journal: write %s: %w", undoLogName, err)
		return j.failed
	}
	if fsync {
		if err := j.undo.Sync(); err != nil {
			j.failed = fmt.Errorf("journal: fsync %s: %w", undoLogName, err)
			return j.failed
		}
	}
	return nil
}

// Close syncs undo.jsonl, closes its descriptor and returns nil. It never closes the capfs.Root that Open received.
//
// The Journal is closed from the start of the call: when the sync or the close fails, Close still closes the
// descriptor, marks the Journal closed, and returns the errors joined, each wrapping its cause. A second Close
// returns ErrClosed and closes nothing. Every other method returns an error wrapping ErrClosed and changes nothing
// once the Journal is closed.
func (j *Journal) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()

	if j.closed {
		return ErrClosed
	}
	j.closed = true

	var syncErr, closeErr error
	if err := j.undo.Sync(); err != nil {
		syncErr = fmt.Errorf("journal: fsync %s on close: %w", undoLogName, err)
	}
	if err := j.undo.Close(); err != nil {
		closeErr = fmt.Errorf("journal: close %s: %w", undoLogName, err)
	}
	return errors.Join(syncErr, closeErr)
}
