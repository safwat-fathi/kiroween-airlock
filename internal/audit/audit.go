// Package audit is the append-only, hash-chained JSONL log of the decisions airlock makes during a session.
//
// Each Record is one line. The first record carries Prev equal to Genesis and every later record carries the Hash of
// the record before it, so an edited, deleted or reordered record breaks the chain and Verify reports it. Create makes
// a new log file and refuses to touch an existing entry, Append adds one record, and Close syncs and closes the file.
// Append and Verify share one encoder (encode.go), so the bytes that were hashed are the bytes that are checked.
//
// The package imports nothing from this module. It never reads a project path: the log path is chosen by the caller
// and lives under the session state directory.
package audit

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

var (
	// ErrFull is returned by Append when the log has reached the limit set with SetLimit. Nothing was written.
	ErrFull = errors.New("audit: log size limit reached")

	// ErrClosed is returned by Append and Close once Close has been called.
	ErrClosed = errors.New("audit: log is closed")

	// errLineTooLong is wrapped by the error Append returns for a record whose line would exceed LineCap.
	errLineTooLong = errors.New("audit: record line exceeds LineCap")
)

// logFile is the part of *os.File that Log uses. Tests substitute a fake to count calls and to inject failures. It is
// unexported and Create is the only exported constructor, so a caller cannot supply a file of its own.
type logFile interface {
	Write(p []byte) (int, error)
	Sync() error
	Close() error
}

// Log appends Records to one file. It is safe for concurrent use. Build one with Create.
type Log struct {
	mu     sync.Mutex
	f      logFile
	seq    uint64 // Seq of the last record written; 0 before the first
	prev   string // Hash of the last record written; Genesis before the first
	size   int64  // bytes written so far, plus the size the log started with
	limit  int64  // 0 means no limit
	failed error  // first write or sync failure; once set, Append refuses
	closed bool
}

// Create makes a new, empty log file at path and returns a Log that appends to it.
//
// The whole decision is the single OpenFile call. O_CREATE|O_EXCL makes the operating system refuse any existing
// entry atomically, a symlink with a missing target included, and create nothing at the symlink's target. Nothing is
// examined before the call. The file is created with mode 0600 before the umask applies. On failure Create returns a
// nil *Log and an error that wraps the operating-system error, so errors.Is(err, fs.ErrExist) holds for an existing
// entry. No descriptor is left open on failure.
func Create(path string) (*Log, error) {
	// airlock:allow-host-fs the audit path is chosen by cmd/airlock under the session state directory
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("audit: create: %w", err)
	}
	return newLog(f, 0), nil
}

// newLog wraps f in a Log whose next record is the first of a chain. size is the number of bytes f already holds.
func newLog(f logFile, size int64) *Log {
	return &Log{f: f, prev: Genesis, size: size}
}

// SetLimit sets the size limit in bytes for n > 0 and removes it for n <= 0. A record is written whole even when it
// takes the log past the limit, so the size can reach limit + LineCap - 1. Append refuses once size >= limit.
func (l *Log) SetLimit(n int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > 0 {
		l.limit = n
	} else {
		l.limit = 0
	}
}

// Append writes r as the next record of the chain.
//
// The caller supplies Time, Phase, Op, Path, Decision and Detail. Append ignores Seq, Prev and Hash in r, assigns
// them, and stores Time in UTC. It writes the line with one Write call, and it calls Sync exactly when Decision is not
// DecisionAllow, so a denial reaches the disk before Append returns and an allow does not wait for the disk.
//
// Append returns ErrClosed after Close, and an error wrapping the first earlier failure after a failed write or sync.
// It returns ErrFull, with no write and no sync, when the log has reached its limit. A time that cannot be encoded, or
// a line longer than LineCap, returns an error with nothing written and the Seq and Prev unchanged, so the next record
// gets the Seq and Prev this one would have had. A failed Write or Sync wraps the cause and latches the log: every
// later Append refuses.
func (l *Log) Append(r Record) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return ErrClosed
	}
	if l.failed != nil {
		return fmt.Errorf("audit: log unusable after an earlier failure: %w", l.failed)
	}
	if l.limit > 0 && l.size >= l.limit {
		return ErrFull
	}

	r.Seq = l.seq + 1
	r.Prev = l.prev
	r.Time = r.Time.UTC()
	r.Hash = ""
	body, err := encodeBody(r)
	if err != nil {
		return fmt.Errorf("audit: encode record: %w", err)
	}
	r.Hash = chainHash(r.Prev, body)
	line, err := encodeLine(r)
	if err != nil {
		return fmt.Errorf("audit: encode record: %w", err)
	}
	if len(line) > LineCap {
		return fmt.Errorf("%w: %d bytes", errLineTooLong, len(line))
	}

	n, err := l.f.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		l.failed = fmt.Errorf("audit: write: %w", err)
		return l.failed
	}
	l.seq = r.Seq
	l.prev = r.Hash
	l.size += int64(len(line))

	if r.Decision != DecisionAllow {
		if err := l.f.Sync(); err != nil {
			l.failed = fmt.Errorf("audit: sync: %w", err)
			return l.failed
		}
	}
	return nil
}

// Close syncs the file and closes the descriptor. The descriptor is closed even when the sync fails, and the returned
// error joins the sync error and the close error, so errors.Is still finds either cause. A second Close returns
// ErrClosed and closes nothing. After Close, Append returns ErrClosed.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return ErrClosed
	}
	l.closed = true

	var syncErr, closeErr error
	if err := l.f.Sync(); err != nil {
		syncErr = fmt.Errorf("audit: sync on close: %w", err)
	}
	if err := l.f.Close(); err != nil {
		closeErr = fmt.Errorf("audit: close: %w", err)
	}
	return errors.Join(syncErr, closeErr)
}
