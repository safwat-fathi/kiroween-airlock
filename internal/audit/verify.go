package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
)

// ErrCorrupt is wrapped by every defect Verify finds in the content of a log. An error that does not wrap it (the file
// cannot be opened or read) says nothing about the chain, so a caller that runs `airlock verify` can tell a damaged
// log from an unreadable one.
var ErrCorrupt = errors.New("audit: log is corrupt")

// The kinds of defect. Every Verify defect names exactly one of these strings and no content from the file
// (Requirement 9 criterion 12).
const (
	kindLineTooLong  = "line too long"
	kindMalformed    = "malformed JSON"
	kindNonCanonical = "non-canonical encoding"
	kindSeq          = "sequence number out of order"
	kindSeqOverflow  = "sequence number overflow"
	kindPrev         = "prev does not chain"
	kindHash         = "hash mismatch"
)

// verifyBufSize is the size of the read buffer verifyReader uses. It bounds the look-ahead.
const verifyBufSize = 64 << 10

// verifyStats records how much file content verifyReader held at once, so a test can show that the figure does not
// grow with the number of records. A nil *verifyStats is allowed and records nothing. Both figures count bytes of file
// content and not allocator overhead.
type verifyStats struct {
	// peakLine is the most bytes of one line read so far at any moment: the bytes already copied into the line buffer
	// plus the fragment just read. For an over-long line it includes the fragment that exposed the defect, so it never
	// exceeds LineCap + verifyBufSize.
	peakLine int
	// peakHeld is the most bytes held at any moment: peakLine's bytes plus the read-ahead still unread in the read
	// buffer. It never exceeds LineCap + verifyBufSize.
	peakHeld int
}

func (s *verifyStats) note(line, readAhead int) {
	if s == nil {
		return
	}
	if line > s.peakLine {
		s.peakLine = line
	}
	if held := line + readAhead; held > s.peakHeld {
		s.peakHeld = held
	}
}

// seqDefect returns the kind of defect when got is not the Seq that follows last, and "" when it is. last is the Seq
// of the previous record, and 0 before the first, so the first record must carry 1. After a record with Seq
// math.MaxUint64 no record can follow, whatever its Seq: last+1 would wrap to 0 and a Seq of 0 must not pass.
func seqDefect(last, got uint64) string {
	if last == math.MaxUint64 {
		return kindSeqOverflow
	}
	if got != last+1 {
		return kindSeq
	}
	return ""
}

// corrupt returns the error for a defect on line n (1-based). It carries the line number and one fixed kind and
// nothing from the file.
func corrupt(n int, kind string) error {
	return fmt.Errorf("audit: verify: line %d: %w: %s", n, ErrCorrupt, kind)
}

// Verify checks the log at path in one forward pass and returns the number of records it verified, whether the file
// ends in a Torn_Tail, and the first defect it found.
//
// Every complete line is checked: it must decode to a Record, be byte for byte the canonical encoding of that Record,
// carry the next Seq, chain from the previous Hash (the first from Genesis), and carry the right Hash. A final line
// with no '\n' is a torn tail: it is neither decoded nor counted, and it must be no longer than LineCap. The complete
// lines before it are checked in full.
//
// Verify opens the file read-only and never writes. An error to open or read the file wraps the operating-system error
// and does not wrap ErrCorrupt. A defect wraps ErrCorrupt, and then records is the number of lines that verified before
// the defect and tornTail is false.
func Verify(path string) (records int, tornTail bool, err error) {
	// airlock:allow-host-fs the audit path is chosen by cmd/airlock under the session state directory
	f, err := os.Open(path)
	if err != nil {
		return 0, false, fmt.Errorf("audit: verify: %w", err)
	}
	defer func() {
		// A close failure on a read-only descriptor does not change what was read, but a result is never reported
		// as clean when the file did not close cleanly.
		if cerr := f.Close(); cerr != nil {
			records, tornTail = 0, false
			err = errors.Join(err, fmt.Errorf("audit: verify: close: %w", cerr))
		}
	}()
	return verifyReader(f, nil)
}

// verifyReader is Verify over any reader, so the fuzz target and the memory test need no file. st may be nil.
//
// It reads with bufio.Reader.ReadSlice into one reusable line buffer. A line that fits the read buffer is used in
// place, so memory holds the line being checked, the read buffer (which holds the look-ahead) and, for a line longer
// than the read buffer, the line buffer. A line longer than LineCap is a defect as soon as it is seen to be too long,
// and no more of it is read.
func verifyReader(r io.Reader, st *verifyStats) (records int, tornTail bool, err error) {
	br := bufio.NewReaderSize(r, verifyBufSize)
	var (
		buf     []byte // reusable line buffer, used only for a line that spans more than one read-buffer fill
		lastSeq uint64 // Seq of the last verified record, 0 before the first
		prev    = Genesis
	)
	for {
		n := records + 1
		line, grown, tooLong, rerr := readLine(br, buf, st)
		buf = grown
		switch {
		case tooLong:
			return records, false, corrupt(n, kindLineTooLong)
		case rerr == io.EOF:
			// Nothing more to read. Whatever is left has no '\n': it is the Torn_Tail, and it is not looked at.
			return records, len(line) > 0, nil
		case rerr != nil:
			return records, false, fmt.Errorf("audit: verify: read: %w", rerr)
		}

		// A complete line, ending in '\n'. It is checked in full whether or not a torn tail follows (Requirement 10
		// criterion 1): the verdict on this line does not depend on what comes after it.
		var rec Record
		if jerr := json.Unmarshal(line[:len(line)-1], &rec); jerr != nil {
			return records, false, corrupt(n, kindMalformed)
		}
		// One comparison rejects an unknown field, a duplicate key, a different key order, added white space, a
		// different number or time format, and a value that decoded to the zero Record (null, {}).
		canon, encErr := encodeLine(rec)
		if encErr != nil || !bytes.Equal(canon, line) {
			return records, false, corrupt(n, kindNonCanonical)
		}

		if kind := seqDefect(lastSeq, rec.Seq); kind != "" {
			return records, false, corrupt(n, kind)
		}
		if rec.Prev != prev {
			return records, false, corrupt(n, kindPrev)
		}
		body, encErr := encodeBody(rec)
		if encErr != nil || rec.Hash != chainHash(rec.Prev, body) {
			return records, false, corrupt(n, kindHash)
		}

		records++
		lastSeq = rec.Seq
		prev = rec.Hash
	}
}

// readLine reads the next line from br.
//
// It returns the line with its '\n' when err is nil. At the end of input err is io.EOF and line holds what is left,
// which has no '\n' and is empty when the input ended on a line boundary. tooLong is true, and no more of the line is
// read, as soon as the line, counting its '\n' when it has one, is longer than LineCap. Any other error is a read
// error. buf is the reusable line buffer; the possibly grown buffer is returned for the next call. The returned line
// is valid until the next call.
func readLine(br *bufio.Reader, buf []byte, st *verifyStats) (line, grown []byte, tooLong bool, err error) {
	buf = buf[:0]
	for {
		frag, rerr := br.ReadSlice('\n')
		total := len(buf) + len(frag)
		st.note(total, br.Buffered())
		if total > LineCap {
			return nil, buf, true, nil
		}
		if rerr == bufio.ErrBufferFull {
			// The fragment is a full read buffer with no '\n' yet. Keep it and read on.
			buf = append(buf, frag...)
			continue
		}
		if len(buf) == 0 {
			// The whole line is in the read buffer: use it in place.
			return frag, buf, false, rerr
		}
		buf = append(buf, frag...)
		return buf, buf, false, rerr
	}
}
